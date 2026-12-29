//! Rules on the source files of a domain.

use std::{
    collections::{HashMap, HashSet},
    path::Path,
};

use proc_macro2::{Delimiter, Ident, Spacing, TokenStream, TokenTree};
use syn::{
    Attribute, Item, ItemExternCrate, ItemMod, Macro, Meta, Path as SynPath, Token, UseTree,
    ext::IdentExt,
    punctuated::Punctuated,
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
const IMPURE_STD: &[&str] =
    &["fs", "net", "io", "process", "env", "thread", "time", "os", "path", "backtrace"];
/// Items of `std::sync` that wait with a timeout, and so read the clock.
const WAITING_SYNC: &[&str] = &["mpsc", "Condvar"];
/// Macros that read files or the environment at compile time.
const COMPILE_TIME_IO: &[&str] = &["include", "include_str", "include_bytes", "env", "option_env"];
/// Macros that write to the console: I/O, and the shortest way to leak a key.
const CONSOLE_IO: &[&str] = &["print", "println", "eprint", "eprintln", "dbg"];

/// Macros of `std` that take expressions: a lone `std` in them is a variable.
const EXPRESSION_MACROS: &[&str] = &[
    "assert",
    "assert_eq",
    "assert_ne",
    "debug_assert",
    "debug_assert_eq",
    "debug_assert_ne",
    "format",
    "format_args",
    "matches",
    "panic",
    "todo",
    "unimplemented",
    "unreachable",
    "vec",
    "write",
    "writeln",
];

/// For each domain a crate depends on, by the name its code calls it: what the
/// core ring may take from it, as told by [`core_names`].
pub(crate) type Siblings = HashMap<String, HashSet<String>>;

/// Checks a file of the `core` or `application` ring of a domain that depends on
/// no other domain.
pub fn check_source(file: &Path, text: &str, ring: Ring) -> Vec<Violation> {
    check_ring_file(file, text, ring, &Siblings::new())
}

/// Checks a file of the `core` or `application` ring.
pub(crate) fn check_ring_file(
    file: &Path,
    text: &str,
    ring: Ring,
    siblings: &Siblings,
) -> Vec<Violation> {
    let mut checker = Checker::new(file, Some(ring), module_depth(file), siblings);
    match syn::parse_file(text) {
        Ok(ast) => checker.visit_file(&ast),
        Err(error) => checker.push(Rule::Unparsable, error.to_string()),
    }
    checker.violations
}

/// Checks the `lib.rs` of a domain: it forbids unsafe code, declares the two
/// rings, re-exports from them and holds nothing else.
pub fn check_lib_root(file: &Path, text: &str) -> Vec<Violation> {
    let no_siblings = Siblings::new();
    let mut checker = Checker::new(file, None, 0, &no_siblings);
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
        && attribute
            .parse_args_with(Punctuated::<Meta, Token![,]>::parse_terminated)
            .is_ok_and(|lints| lints.iter().any(|lint| lint.path().is_ident("unsafe_code")))
}

/// The names a domain re-exports from its core ring and from nowhere else, read
/// from its lib.rs. Names behind a glob are unknown, so they are left out.
pub(crate) fn core_names(lib_root: &str) -> HashSet<String> {
    let items = syn::parse_file(lib_root).map(|ast| ast.items).unwrap_or_default();
    let declares_core =
        items.iter().any(|item| matches!(item, Item::Mod(module) if name(&module.ident) == "core"));
    if !declares_core {
        return HashSet::new();
    }
    let uses = items.iter().filter_map(|item| match item {
        Item::Use(item) => Some(imports(&[], &item.tree)),
        _ => None,
    });
    let (from_core, from_elsewhere): (Vec<_>, Vec<_>) =
        uses.flatten().partition(|import| match import.path.as_slice() {
            [root, ring, ..] if root == "crate" || root == "self" => ring == "core",
            [ring, ..] => ring == "core",
            [] => false,
        });
    let elsewhere: HashSet<String> =
        from_elsewhere.into_iter().filter_map(Import::into_name).collect();
    from_core
        .into_iter()
        .filter_map(Import::into_name)
        .chain(["core".to_owned()])
        .filter(|name| !elsewhere.contains(name))
        .collect()
}

/// One leaf of a `use`: `use a::{b, c as d, e::*}` has three.
struct Import {
    path: Vec<String>,
    binding: Binding,
}

enum Binding {
    /// The last name of the path.
    Same,
    Renamed(String),
    Glob,
}

impl Import {
    /// The name it brings into scope; none for a glob.
    fn into_name(mut self) -> Option<String> {
        match self.binding {
            Binding::Same => self.path.pop(),
            Binding::Renamed(name) => Some(name),
            Binding::Glob => None,
        }
    }
}

fn imports(prefix: &[String], tree: &UseTree) -> Vec<Import> {
    let joined = |ident: &Ident| {
        let last = (ident != "self" || prefix.is_empty()).then(|| name(ident));
        prefix.iter().cloned().chain(last).collect::<Vec<_>>()
    };
    let one = |path, binding| vec![Import { path, binding }];
    match tree {
        UseTree::Path(path) => imports(&joined(&path.ident), &path.tree),
        UseTree::Name(leaf) => one(joined(&leaf.ident), Binding::Same),
        UseTree::Rename(leaf) => one(joined(&leaf.ident), Binding::Renamed(name(&leaf.rename))),
        UseTree::Glob(_) => one(prefix.to_vec(), Binding::Glob),
        UseTree::Group(group) => {
            group.items.iter().flat_map(|item| imports(prefix, item)).collect()
        }
    }
}

/// Why a path that goes on with `rest` after `std` is refused, if it is.
fn impurity(rest: &[String]) -> Option<String> {
    let rest: Vec<&str> = rest.iter().map(String::as_str).collect();
    match rest.as_slice() {
        ["time", ..] => Some(
            "`std::time` is not allowed in a domain: a duration is `::core::time::Duration`".into(),
        ),
        [module, ..] if IMPURE_STD.contains(module) => {
            Some(format!("`std::{module}` is not allowed in a domain"))
        }
        ["sync", item, ..] if WAITING_SYNC.contains(item) => {
            Some(format!("`std::sync::{item}` can wait on the clock"))
        }
        ["sync"] => Some("name what you need from `std::sync`, as in `std::sync::Arc`".into()),
        _ => None,
    }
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
    siblings: &'a Siblings,
    /// Whether the tokens being read are those of an [`EXPRESSION_MACROS`] call.
    in_expressions: bool,
    violations: Vec<Violation>,
}

impl<'a> Checker<'a> {
    fn new(file: &'a Path, ring: Option<Ring>, depth: usize, siblings: &'a Siblings) -> Self {
        Self { file, ring, depth, siblings, in_expressions: false, violations: Vec::new() }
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
            && let Some(detail) = impurity(rest)
        {
            self.push(Rule::ImpureStd, detail);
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
        if ring == Ring::Core
            && let Some(names) = self.siblings.get(first)
            && next.is_none_or(|next| !names.contains(next))
        {
            let taken = next.map_or("*", String::as_str);
            let detail = format!(
                "core ring may only take from `{first}` what its lib.rs re-exports, by name, \
                 from its own core ring: not `{taken}`"
            );
            self.push(Rule::RingDirection, detail);
        }
    }

    /// Judges a path that goes on under another name, or in a way that cannot be
    /// read: from there on the other rules would not recognise it.
    fn check_lost_path(&mut self, segments: &[String]) {
        let segments = self.rooted(segments);
        match segments.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
            ["std"] => {
                self.push(Rule::StdAlias, "`std` must be used in place, by its own name".into())
            }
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

    fn check_import(&mut self, import: &Import) {
        let path = self.rooted(&import.path);
        match import.binding {
            // Under its own name too, `std` gains a new path: `super::std::fs`.
            Binding::Same if path != ["std"] => {}
            Binding::Same | Binding::Renamed(_) => self.check_lost_path(&import.path),
            Binding::Glob if path == ["std"] => {
                self.push(Rule::StdAlias, "glob import of `std`".into());
            }
            // The crate root holds the application ring and its re-exports.
            Binding::Glob if self.ring == Some(Ring::Core) && path == ["crate"] => {
                let detail = "core ring may not glob-import the crate root".to_owned();
                self.push(Rule::RingDirection, detail);
            }
            Binding::Glob => {}
        }
        self.check_segments(&import.path);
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
        let lone_std = segments == ["std"] && !self.in_expressions;
        if unreadable || renamed || lone_std {
            self.check_lost_path(&segments);
        }
        self.check_segments(&segments);
        if let [TokenTree::Punct(bang), TokenTree::Group(body), after @ ..] = rest
            && bang.as_char() == '!'
            && let Some(called) = segments.last()
        {
            self.check_macro_call(called, body.stream());
            return after;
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

    fn check_macro_call(&mut self, called: &str, body: TokenStream) {
        self.check_macro_name(called);
        let outside = self.in_expressions;
        self.in_expressions = EXPRESSION_MACROS.contains(&called);
        self.check_tokens(body);
        self.in_expressions = outside;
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
        for import in imports(&[], tree) {
            self.check_import(&import);
        }
    }

    fn visit_path(&mut self, path: &'ast SynPath) {
        let segments: Vec<String> = path.segments.iter().map(|s| name(&s.ident)).collect();
        self.check_segments(&segments);
        visit::visit_path(self, path);
    }

    fn visit_macro(&mut self, call: &'ast Macro) {
        self.visit_path(&call.path);
        let called = call.path.segments.last().map(|segment| name(&segment.ident));
        self.check_macro_call(&called.unwrap_or_default(), call.tokens.clone());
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
            ("alloc", None) => {}
            // At the crate root it only spells out what is already there.
            ("std", None) if self.ring.is_none() => {}
            ("std", _) => {
                self.push(Rule::StdAlias, "`extern crate std` gives `std` a new path".into())
            }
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
