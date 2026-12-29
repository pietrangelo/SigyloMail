//! Rules on the source files of a domain.

use std::path::Path;

use proc_macro2::{Delimiter, Ident, Spacing, TokenStream, TokenTree};
use syn::{
    Attribute, Item, ItemExternCrate, ItemMod, Macro, Meta, Path as SynPath, UseTree,
    ext::IdentExt,
    visit::{self, Visit},
};

use crate::{Rule, Violation};

/// The two rings of a domain crate, innermost first.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ring {
    /// Values, formats, deterministic rules.
    Core,
    /// Use cases and ports.
    Application,
}

impl Ring {
    /// Top-level modules that a path starting with `crate::` may enter from here.
    fn reachable(self) -> &'static [&'static str] {
        match self {
            Self::Core => &["core"],
            Self::Application => &["core", "application"],
        }
    }
}

/// `std` modules that reach the outside world or the clock.
const IMPURE_STD: &[&str] = &["fs", "net", "io", "process", "env", "thread", "time", "os", "path"];
/// Macros that read files or the environment at compile time.
const COMPILE_TIME_IO: &[&str] = &["include", "include_str", "include_bytes", "env", "option_env"];
/// Macros that write to the console: I/O, and the shortest way to leak a key.
const CONSOLE_IO: &[&str] = &["print", "println", "eprint", "eprintln", "dbg"];

/// Checks a file of the `core` or `application` ring.
pub fn check_source(file: &Path, text: &str, ring: Ring) -> Vec<Violation> {
    let mut checker = Checker::new(file, Some(ring), module_depth(file));
    match syn::parse_file(text) {
        Ok(ast) => checker.visit_file(&ast),
        Err(error) => checker.push(Rule::Unparsable, error.to_string()),
    }
    checker.violations
}

/// Checks the `lib.rs` of a domain: it forbids unsafe code, declares the two
/// rings, re-exports from them and holds nothing else.
pub fn check_lib_root(file: &Path, text: &str) -> Vec<Violation> {
    let mut checker = Checker::new(file, None, 0);
    let ast = match syn::parse_file(text) {
        Ok(ast) => ast,
        Err(error) => {
            checker.push(Rule::Unparsable, error.to_string());
            return checker.violations;
        }
    };
    if !ast.attrs.iter().any(forbids_unsafe) {
        checker.push(
            Rule::MissingForbidUnsafe,
            "lib.rs must start with #![forbid(unsafe_code)]".into(),
        );
    }
    for item in &ast.items {
        checker.check_root_item(item);
    }
    checker.visit_file(&ast);
    checker.violations
}

fn forbids_unsafe(attribute: &Attribute) -> bool {
    attribute.path().is_ident("forbid")
        && attribute.meta.require_list().is_ok_and(|l| l.tokens.to_string() == "unsafe_code")
}

/// The name without `r#`: `std::r#fs` is `std::fs`.
fn name(ident: &Ident) -> String {
    ident.unraw().to_string()
}

fn is_named(path: &SynPath, expected: &str) -> bool {
    path.get_ident().is_some_and(|ident| name(ident) == expected)
}

/// How many modules below the crate root a ring file sits: `src/core/mod.rs` is
/// 1, `src/core/file.rs` 2. Without a `src` folder, 1: the shallowest a ring file
/// can be, so `super` is never taken for less than it may reach.
fn module_depth(file: &Path) -> usize {
    if !file.iter().any(|part| part == "src") {
        return 1;
    }
    let below = file.iter().rev().take_while(|part| *part != "src");
    below.filter(|part| *part != "mod.rs").count().max(1)
}

/// Whether the attribute makes a module come from another file.
fn relocates_module(meta: &Meta) -> bool {
    match meta {
        Meta::NameValue(pair) => is_named(&pair.path, "path"),
        Meta::List(list) => is_named(&list.path, "cfg_attr") && names_path(list.tokens.clone()),
        Meta::Path(_) => false,
    }
}

fn names_path(tokens: TokenStream) -> bool {
    tokens.into_iter().any(|tree| match tree {
        TokenTree::Ident(ident) => name(&ident) == "path",
        TokenTree::Group(group) => names_path(group.stream()),
        _ => false,
    })
}

/// What follows a leading `::`.
fn after_path_separator(tokens: &[TokenTree]) -> Option<&[TokenTree]> {
    match tokens {
        [TokenTree::Punct(first), TokenTree::Punct(second), rest @ ..]
            if first.as_char() == ':'
                && first.spacing() == Spacing::Joint
                && second.as_char() == ':' =>
        {
            Some(rest)
        }
        _ => None,
    }
}

struct Checker<'a> {
    file: &'a Path,
    /// `None` for lib.rs, which may re-export from both rings.
    ring: Option<Ring>,
    /// Modules between the code being visited and the crate root.
    depth: usize,
    violations: Vec<Violation>,
}

impl<'a> Checker<'a> {
    fn new(file: &'a Path, ring: Option<Ring>, depth: usize) -> Self {
        Self { file, ring, depth, violations: Vec::new() }
    }

    fn push(&mut self, rule: Rule, detail: String) {
        self.violations.push(Violation { file: self.file.to_path_buf(), rule, detail });
    }

    fn check_root_item(&mut self, item: &Item) {
        match item {
            Item::Mod(module) => {
                let name = name(&module.ident);
                if module.content.is_some() || !["core", "application"].contains(&name.as_str()) {
                    self.push(
                        Rule::RingLayout,
                        format!("lib.rs may only declare `mod core;` and `mod application;`, found `{name}`"),
                    );
                }
            }
            Item::Use(_) | Item::ExternCrate(_) => {}
            _ => self.push(
                Rule::LibRootLogic,
                "lib.rs may only declare the rings and re-export from them".into(),
            ),
        }
    }

    /// The path as seen from the crate root when its `super`s climb that far:
    /// `super::Sealer` in `core/mod.rs` is `crate::Sealer`.
    fn rooted(&self, segments: &[String]) -> Vec<String> {
        let segments = match segments {
            [first, rest @ ..] if first == "self" => rest,
            _ => segments,
        };
        let climbs = segments.iter().take_while(|segment| *segment == "super").count();
        if self.ring.is_none() || climbs == 0 || climbs < self.depth {
            return segments.to_vec();
        }
        std::iter::once("crate".to_owned()).chain(segments.iter().skip(climbs).cloned()).collect()
    }

    /// Judges a path given as its segments, without a leading `::`.
    fn check_segments(&mut self, segments: &[String]) {
        let segments = self.rooted(segments);
        let Some((first, rest)) = segments.split_first() else { return };
        let next = rest.first();
        if first == "std"
            && let Some(module) = next.filter(|module| IMPURE_STD.contains(&module.as_str()))
        {
            self.push(Rule::ImpureStd, format!("`std::{module}` is not allowed in a domain"));
        }
        let Some(ring) = self.ring else { return };
        if first == "crate"
            && let Some(next) = next.filter(|next| !ring.reachable().contains(&next.as_str()))
        {
            self.push(Rule::RingDirection, format!("{ring:?} ring may not reach `crate::{next}`"));
        }
        if ring == Ring::Core && first == "super" && rest.iter().any(|s| s == "application") {
            let detail = "core ring may not reach the application ring".to_owned();
            self.push(Rule::RingDirection, detail);
        }
    }

    /// Judges a path that goes on under another name, or in a way that cannot be
    /// read: from there on the other rules would not recognise it.
    fn check_lost_path(&mut self, segments: &[String]) {
        let segments = self.rooted(segments);
        match segments.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
            ["std"] => self.push(Rule::StdAlias, "`std` must be used by its own name".into()),
            ["crate"] if self.ring.is_some() => {
                self.push(
                    Rule::RingDirection,
                    "the crate root must be used by its own name".into(),
                );
            }
            ["std" | "core", item] => self.check_macro_name(item),
            _ => {}
        }
    }

    fn check_use_tree(&mut self, prefix: &[String], tree: &UseTree) {
        let joined = |ident: &Ident| {
            let last = (ident != "self" || prefix.is_empty()).then(|| name(ident));
            prefix.iter().cloned().chain(last).collect::<Vec<_>>()
        };
        match tree {
            UseTree::Path(path) => self.check_use_tree(&joined(&path.ident), &path.tree),
            UseTree::Name(leaf) => self.check_segments(&joined(&leaf.ident)),
            UseTree::Rename(leaf) => {
                let full = joined(&leaf.ident);
                self.check_lost_path(&full);
                self.check_segments(&full);
            }
            UseTree::Glob(_) => {
                if prefix == ["std"] {
                    self.push(Rule::StdAlias, "glob import of `std`".into());
                }
                // The crate root holds the application ring and its re-exports.
                if self.ring == Some(Ring::Core) && self.rooted(prefix) == ["crate"] {
                    let detail = "core ring may not glob-import the crate root".to_owned();
                    self.push(Rule::RingDirection, detail);
                }
                self.check_segments(prefix);
            }
            UseTree::Group(group) => {
                for item in &group.items {
                    self.check_use_tree(prefix, item);
                }
            }
        }
    }

    /// Macro bodies, attribute arguments and syntax unknown to `syn` arrive as
    /// tokens: finds the paths, macro calls and attributes among them.
    fn check_tokens(&mut self, tokens: TokenStream) {
        let trees: Vec<TokenTree> = tokens.into_iter().collect();
        let mut rest = trees.as_slice();
        while let Some((tree, after)) = rest.split_first() {
            rest = match tree {
                TokenTree::Ident(first) => self.check_token_path(first, after),
                TokenTree::Group(group) => {
                    self.check_tokens(group.stream());
                    after
                }
                TokenTree::Punct(hash) if hash.as_char() == '#' => {
                    self.check_token_attribute(after);
                    after
                }
                _ => after,
            };
        }
    }

    /// Judges the path that starts with `first` and returns what follows it.
    fn check_token_path<'t>(
        &mut self,
        first: &Ident,
        mut rest: &'t [TokenTree],
    ) -> &'t [TokenTree] {
        let mut segments = vec![name(first)];
        let mut unreadable = false;
        while let Some(after) = after_path_separator(rest) {
            let [TokenTree::Ident(next), tail @ ..] = after else {
                unreadable = true;
                break;
            };
            segments.push(name(next));
            rest = tail;
        }
        let renamed = matches!(rest, [TokenTree::Ident(next), ..] if next == "as");
        if unreadable || renamed || segments == ["std"] {
            self.check_lost_path(&segments);
        }
        self.check_segments(&segments);
        if let [TokenTree::Punct(bang), TokenTree::Group(_), ..] = rest
            && bang.as_char() == '!'
            && let Some(called) = segments.last()
        {
            self.check_macro_name(called);
        }
        rest
    }

    fn check_token_attribute(&mut self, after_hash: &[TokenTree]) {
        if let [TokenTree::Group(group), ..] = after_hash
            && group.delimiter() == Delimiter::Bracket
            && let Ok(meta) = syn::parse2::<Meta>(group.stream())
        {
            self.check_relocation(&meta);
        }
    }

    fn check_relocation(&mut self, meta: &Meta) {
        if relocates_module(meta) {
            self.push(Rule::PathAttribute, "#[path] is not allowed in a domain".into());
        }
    }

    fn check_macro_name(&mut self, name: &str) {
        if COMPILE_TIME_IO.contains(&name) {
            let detail = format!("`{name}!` reads outside the source at compile time");
            self.push(Rule::CompileTimeIo, detail);
        }
        if CONSOLE_IO.contains(&name) {
            self.push(Rule::ConsoleIo, format!("`{name}!` writes to the console from a domain"));
        }
    }
}

impl<'ast> Visit<'ast> for Checker<'_> {
    fn visit_use_tree(&mut self, tree: &'ast UseTree) {
        self.check_use_tree(&[], tree);
    }

    fn visit_path(&mut self, path: &'ast SynPath) {
        let segments: Vec<String> = path.segments.iter().map(|s| name(&s.ident)).collect();
        self.check_segments(&segments);
        visit::visit_path(self, path);
    }

    fn visit_macro(&mut self, call: &'ast Macro) {
        if let Some(called) = call.path.segments.last() {
            self.check_macro_name(&name(&called.ident));
        }
        visit::visit_macro(self, call);
    }

    fn visit_token_stream(&mut self, tokens: &'ast TokenStream) {
        self.check_tokens(tokens.clone());
    }

    fn visit_item_mod(&mut self, module: &'ast ItemMod) {
        let outside = self.depth;
        self.depth = outside.saturating_add(1);
        visit::visit_item_mod(self, module);
        self.depth = outside;
    }

    fn visit_item_extern_crate(&mut self, item: &'ast ItemExternCrate) {
        match (name(&item.ident).as_str(), &item.rename) {
            ("std" | "alloc", None) => {}
            ("std", Some(_)) => self.push(Rule::StdAlias, "`extern crate std as ...`".into()),
            (other, _) => {
                self.push(Rule::ExternCrate, format!("`extern crate {other}` is not allowed"));
            }
        }
        visit::visit_item_extern_crate(self, item);
    }

    fn visit_attribute(&mut self, attribute: &'ast Attribute) {
        self.check_relocation(&attribute.meta);
        visit::visit_attribute(self, attribute);
    }
}
