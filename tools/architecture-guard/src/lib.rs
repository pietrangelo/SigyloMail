//! Static check of the rosette: the shape every crate of this workspace must keep.
//!
//! Each bounded context is a pure **domain** crate with two rings, `core` (values
//! and deterministic rules) inside `application` (use cases and ports). Whatever
//! touches the world lives in separate **adapters** crates, and **shells** only
//! wire. The rules are in `.claude/skills/sigylowire/references/rosette.md`; this
//! tool fails when the code drifts from them.
//!
//! Every workspace member declares its role:
//!
//! ```toml
//! [package.metadata.rosette]
//! role = "domain" # or "adapters", "shell", "tool"
//! ```
//!
//! A crate excluded from the workspace is checked too, and may only be a shell or
//! a tool.
//!
//! # What it does not see
//!
//! - Dev-dependencies, `tests/`, `benches/` and `examples/` are unrestricted: a
//!   domain may be tested with real libraries. A crate reached by path must be
//!   listed in the workspace even then.
//! - It reads source, it does not expand macros or resolve names. A macro that
//!   assembles a forbidden path from fragments, or that comes from an allowed
//!   library, goes unnoticed.
//! - `std` is judged by a list of forbidden modules: what the list does not name,
//!   such as the random state of a `HashMap`, is allowed.
//! - Libraries are judged by name. Where they come from is up to `deny.toml`, and
//!   overrides in `.cargo/config.toml` are not read.
//!
//! # Origin
//!
//! Ported from `tools/architecture-guard` of [Sigylo](https://github.com/pietrangelo/Sigylo),
//! same copyright owner, AGPL-3.0-only.
#![forbid(unsafe_code)]

mod manifest;
mod source;

use std::{
    collections::HashSet,
    fmt, fs, io,
    path::{Path, PathBuf},
};

use toml::{Table, Value};

pub use manifest::{Role, check_manifest};
pub use source::{Ring, check_lib_root, check_source};

/// Libraries a domain may depend on besides other domains: no I/O, no primitives.
pub const DOMAIN_ALLOWED_DEPENDENCIES: &[&str] = &["zeroize", "thiserror", "subtle", "rand_core"];

/// A rule of the rosette, named after the way it is broken.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rule {
    /// A member without a known `[package.metadata.rosette] role`.
    UndeclaredRole,
    /// A domain depends on something outside the allow-list.
    DomainDependency,
    /// A domain has target-specific or build dependencies, or a build script.
    DomainBuildTime,
    /// A domain manifest with targets, source paths or tables the guard does not know.
    DomainManifest,
    /// An adapters crate depends on another adapters crate, a shell or a tool.
    AdapterDependency,
    /// A domain's `lib.rs` lacks `#![forbid(unsafe_code)]`.
    MissingForbidUnsafe,
    /// A domain's `lib.rs` holds something besides its rings and re-exports.
    LibRootLogic,
    /// A domain file sits outside `lib.rs`, `core/` and `application/`.
    RingLayout,
    /// An inner ring reaches outward: core to application, or either to the crate root.
    RingDirection,
    /// I/O, environment, clock or threads from `std` inside a domain.
    ImpureStd,
    /// `std` renamed, glob-imported or passed around, which would hide impure paths.
    StdAlias,
    /// `extern crate`, which can rename a crate or the domain itself.
    ExternCrate,
    /// Compile-time I/O macros (`include!`, `env!`, ...) inside a domain.
    CompileTimeIo,
    /// Console output (`println!`, `dbg!`, ...) inside a domain.
    ConsoleIo,
    /// `#[path]` attributes that could pull files from outside the ring.
    PathAttribute,
    /// A domain or adapters crate excluded from the workspace.
    ExcludedCrate,
    /// A crate reached by path, or by a pattern, that the workspace does not list.
    UnlistedCrate,
    /// A file that does not parse.
    Unparsable,
}

/// One broken rule, and where.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Violation {
    /// The manifest or source file at fault.
    pub file: PathBuf,
    /// The rule it breaks.
    pub rule: Rule,
    /// What was found, for whoever has to fix it.
    pub detail: String,
}

impl fmt::Display for Violation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {:?}: {}", self.file.display(), self.rule, self.detail)
    }
}

/// A crate on disk: its folder and the text of its manifest.
struct Crate {
    dir: PathBuf,
    manifest: String,
}

impl Crate {
    fn read(dir: PathBuf) -> io::Result<Self> {
        let manifest = read(&dir.join("Cargo.toml"))?;
        Ok(Self { dir, manifest })
    }

    fn file(&self) -> PathBuf {
        self.dir.join("Cargo.toml")
    }
}

/// Checks every crate of the workspace rooted at `root`.
///
/// # Errors
///
/// When a file cannot be read or `root` is not a workspace: nothing was proved,
/// which is not the same as a clean result.
pub fn check_workspace(root: &Path) -> io::Result<Vec<Violation>> {
    let root_file = root.join("Cargo.toml");
    let manifest: Table = read(&root_file)?.parse().map_err(invalid_data)?;
    let Some(Value::Table(workspace)) = manifest.get("workspace") else {
        return Err(invalid_data(format!("{}: not a workspace", root_file.display())));
    };

    let (patterns, listed): (Vec<_>, Vec<_>) =
        strings(workspace.get("members")).partition(|member| member.contains(['*', '?', '[']));
    let mut members =
        listed.iter().map(|path| Crate::read(root.join(path))).collect::<io::Result<Vec<_>>>()?;
    if manifest.contains_key("package") {
        members.push(Crate::read(root.to_path_buf())?);
    }
    let excluded = strings(workspace.get("exclude"))
        .map(|path| root.join(path))
        .filter(|dir| dir.join("Cargo.toml").is_file())
        .map(Crate::read)
        .collect::<io::Result<Vec<_>>>()?;

    let mut violations: Vec<Violation> = patterns
        .iter()
        .map(|pattern| Violation {
            file: root_file.clone(),
            rule: Rule::UnlistedCrate,
            detail: format!("list the members one by one instead of `{pattern}`"),
        })
        .collect();

    let no_dependencies = Table::new();
    let shared =
        workspace.get("dependencies").and_then(Value::as_table).unwrap_or(&no_dependencies);
    let roles = manifest::roles(members.iter().chain(&excluded).map(|c| c.manifest.as_str()));
    let judge = |member: &Crate| {
        let has_build_rs = member.dir.join("build.rs").exists();
        check_manifest(&member.file(), &member.manifest, &roles, has_build_rs, shared)
    };
    for member in &members {
        let (role, found) = judge(member);
        violations.extend(found);
        if role == Some(Role::Domain) {
            violations.extend(check_domain_sources(&member.dir.join("src"))?);
        }
    }
    for outsider in &excluded {
        let (role, found) = judge(outsider);
        violations.extend(found);
        if matches!(role, Some(Role::Domain | Role::Adapters)) {
            violations.push(Violation {
                file: outsider.file(),
                rule: Rule::ExcludedCrate,
                detail: "only shells and tools may live outside the workspace".into(),
            });
        }
    }

    let crates: Vec<&Crate> = members.iter().chain(&excluded).collect();
    violations.extend(check_paths(root, &manifest, &crates, shared)?);
    Ok(violations)
}

/// Every crate reached by path must be one of `crates`. Cargo quietly makes it a
/// member of the workspace; here it would escape every other rule.
fn check_paths(
    root: &Path,
    root_manifest: &Table,
    crates: &[&Crate],
    shared: &Table,
) -> io::Result<Vec<Violation>> {
    let known =
        crates.iter().map(|c| c.dir.canonicalize()).collect::<io::Result<HashSet<PathBuf>>>()?;
    let patched =
        manifest::patched_paths(root_manifest).map(|path| (root.to_path_buf(), root.join(path)));
    let mut reached: Vec<(PathBuf, PathBuf)> = patched.collect();
    for member in crates {
        for dependency in manifest::all_dependencies(&member.manifest, shared) {
            let Some(path) = dependency.path else { continue };
            let base = if dependency.inherited { root } else { &member.dir };
            reached.push((member.dir.clone(), base.join(path)));
        }
    }
    Ok(reached
        .into_iter()
        .filter(|(_, path)| !path.canonicalize().is_ok_and(|dir| known.contains(&dir)))
        .map(|(dir, path)| Violation {
            file: dir.join("Cargo.toml"),
            rule: Rule::UnlistedCrate,
            detail: format!("`{}` is not listed in the workspace", path.display()),
        })
        .collect())
}

fn check_domain_sources(src: &Path) -> io::Result<Vec<Violation>> {
    let mut violations = Vec::new();
    for file in rust_files(src)? {
        let relative = file.strip_prefix(src).unwrap_or(&file);
        let top = relative.components().next().and_then(|c| c.as_os_str().to_str());
        let text = read(&file)?;
        violations.extend(match top {
            Some("lib.rs") => check_lib_root(&file, &text),
            Some("core") => check_source(&file, &text, Ring::Core),
            Some("application") => check_source(&file, &text, Ring::Application),
            _ => vec![Violation {
                file,
                rule: Rule::RingLayout,
                detail: "domain code must live in lib.rs, core/ or application/".into(),
            }],
        });
    }
    Ok(violations)
}

fn rust_files(dir: &Path) -> io::Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    for entry in fs::read_dir(dir).map_err(|e| in_file(dir, &e))? {
        let path = entry?.path();
        if path.is_dir() {
            files.extend(rust_files(&path)?);
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            files.push(path);
        }
    }
    files.sort();
    Ok(files)
}

fn strings(list: Option<&Value>) -> impl Iterator<Item = &str> {
    list.and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str)
}

fn read(path: &Path) -> io::Result<String> {
    fs::read_to_string(path).map_err(|e| in_file(path, &e))
}

fn in_file(path: &Path, error: &io::Error) -> io::Error {
    io::Error::new(error.kind(), format!("{}: {error}", path.display()))
}

fn invalid_data(error: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error)
}
