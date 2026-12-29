//! Rules on `Cargo.toml`.

use std::{
    collections::HashMap,
    path::{Path, PathBuf},
};

use toml::{Table, Value};

use crate::{DOMAIN_ALLOWED_DEPENDENCIES, Rule, Violation};

/// What a crate is for, and therefore what it may depend on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// Pure rules and use cases: other domains and a few pure libraries.
    Domain,
    /// Implements the ports of the domains with concrete libraries.
    Adapters,
    /// Wires domains and adapters together.
    Shell,
    /// Serves development and is never shipped.
    Tool,
}

/// Tables whose crates end up in what is built, underscores as in old editions.
const BUILT: &[&str] = &["dependencies", "build-dependencies", "build_dependencies"];
const DEVELOPMENT: &[&str] = &["dev-dependencies", "dev_dependencies"];

/// Tables a domain manifest may have; `build-dependencies` and `target` have
/// their own rule.
const DOMAIN_TABLES: &[&str] = &[
    "package",
    "lints",
    "lib",
    "features",
    "dependencies",
    "dev-dependencies",
    "test",
    "bench",
    "example",
    "build-dependencies",
    "target",
];
/// Keys of `[lib]` that change neither its sources nor its kind.
const DOMAIN_LIB_KEYS: &[&str] = &["test", "doctest", "bench", "doc"];

impl Role {
    fn parse(text: &str) -> Option<Self> {
        match text {
            "domain" => Some(Self::Domain),
            "adapters" => Some(Self::Adapters),
            "shell" => Some(Self::Shell),
            "tool" => Some(Self::Tool),
            _ => None,
        }
    }

    fn declared_in(manifest: &Table) -> Option<Self> {
        let metadata = manifest.get("package")?.get("metadata")?;
        Self::parse(metadata.get("rosette")?.get("role")?.as_str()?)
    }
}

/// Package name and role of every manifest that parses and declares one.
pub(crate) fn roles<'a>(manifests: impl Iterator<Item = &'a str>) -> HashMap<String, Role> {
    manifests
        .filter_map(|text| {
            let manifest: Table = text.parse().ok()?;
            let name = manifest.get("package")?.get("name")?.as_str()?;
            Some((name.to_owned(), Role::declared_in(&manifest)?))
        })
        .collect()
}

pub(crate) struct Dependency {
    /// The real package name, whatever the crate calls it.
    package: String,
    pub(crate) path: Option<PathBuf>,
    /// Declared in `[workspace.dependencies]`, so `path` starts from the root.
    pub(crate) inherited: bool,
}

impl Dependency {
    fn read(key: &str, spec: &Value, shared: &Table) -> Self {
        let inherited = spec.get("workspace").and_then(Value::as_bool) == Some(true);
        let spec = if inherited { shared.get(key).unwrap_or(spec) } else { spec };
        let text = |field| spec.get(field).and_then(Value::as_str);
        Self {
            package: text("package").unwrap_or(key).to_owned(),
            path: text("path").map(PathBuf::from),
            inherited,
        }
    }
}

/// The dependencies in the `kinds` tables of `parent`.
fn dependencies(parent: &Table, kinds: &[&str], shared: &Table) -> Vec<Dependency> {
    kinds
        .iter()
        .filter_map(|kind| parent.get(*kind)?.as_table())
        .flatten()
        .map(|(key, spec)| Dependency::read(key, spec, shared))
        .collect()
}

/// The same, with those under `[target]` too.
fn dependencies_on_any_target(manifest: &Table, kinds: &[&str], shared: &Table) -> Vec<Dependency> {
    let targets = manifest.get("target").and_then(Value::as_table);
    std::iter::once(manifest)
        .chain(targets.into_iter().flat_map(Table::values).filter_map(Value::as_table))
        .flat_map(|parent| dependencies(parent, kinds, shared))
        .collect()
}

/// Everything a manifest depends on, tests included. Empty if it does not parse:
/// [`check_manifest`] reports that.
pub(crate) fn all_dependencies(text: &str, shared: &Table) -> Vec<Dependency> {
    let manifest: Table = text.parse().unwrap_or_default();
    dependencies_on_any_target(&manifest, &[BUILT, DEVELOPMENT].concat(), shared)
}

/// Local folders that `[patch]` and `[replace]` put in place of a library.
pub(crate) fn patched_paths(root: &Table) -> impl Iterator<Item = PathBuf> {
    let patches = root.get("patch").and_then(Value::as_table).into_iter().flat_map(Table::values);
    patches
        .chain(root.get("replace"))
        .filter_map(Value::as_table)
        .flat_map(Table::values)
        .filter_map(|spec| spec.get("path")?.as_str().map(PathBuf::from))
}

/// Checks one manifest. Returns the declared role and the violations found.
pub fn check_manifest(
    file: &Path,
    text: &str,
    roles: &HashMap<String, Role>,
    has_build_rs: bool,
    workspace_dependencies: &Table,
) -> (Option<Role>, Vec<Violation>) {
    let violation = |rule, detail: String| Violation { file: file.to_path_buf(), rule, detail };
    let manifest: Table = match text.parse() {
        Ok(manifest) => manifest,
        Err(error) => return (None, vec![violation(Rule::Unparsable, error.to_string())]),
    };
    let Some(role) = Role::declared_in(&manifest) else {
        let detail = "missing or unknown [package.metadata.rosette] role".to_owned();
        return (None, vec![violation(Rule::UndeclaredRole, detail)]);
    };
    let violations = match role {
        Role::Domain => dependencies(&manifest, &["dependencies"], workspace_dependencies)
            .iter()
            .filter(|dependency| !allowed_in_domain(dependency, roles))
            .map(|d| (Rule::DomainDependency, format!("domain depends on `{}`", d.package)))
            .chain(build_time(&manifest, has_build_rs).map(|d| (Rule::DomainBuildTime, d.into())))
            .chain(unknown_parts(&manifest).into_iter().map(|d| (Rule::DomainManifest, d)))
            .map(|(rule, detail)| violation(rule, detail))
            .collect(),
        Role::Adapters => dependencies_on_any_target(&manifest, BUILT, workspace_dependencies)
            .iter()
            .filter(|d| roles.get(&d.package).is_some_and(|role| *role != Role::Domain))
            .map(|d| format!("adapters crate depends on `{}`", d.package))
            .map(|detail| violation(Rule::AdapterDependency, detail))
            .collect(),
        Role::Shell | Role::Tool => Vec::new(),
    };
    (Some(role), violations)
}

/// A crate of ours must be a domain, and come from this repository: a registry
/// may hold a stranger's crate with the same name.
fn allowed_in_domain(dependency: &Dependency, roles: &HashMap<String, Role>) -> bool {
    match roles.get(&dependency.package) {
        Some(role) => *role == Role::Domain && dependency.path.is_some(),
        None => DOMAIN_ALLOWED_DEPENDENCIES.contains(&dependency.package.as_str()),
    }
}

fn build_time(manifest: &Table, has_build_rs: bool) -> impl Iterator<Item = &'static str> {
    let has_script =
        has_build_rs || manifest.get("package").and_then(|package| package.get("build")).is_some();
    [
        (manifest.contains_key("build-dependencies"), "domain has build-dependencies"),
        (manifest.contains_key("target"), "domain has target-specific dependencies"),
        (has_script, "domain has a build script"),
    ]
    .into_iter()
    .filter_map(|(found, detail)| found.then_some(detail))
}

fn unknown_parts(manifest: &Table) -> Vec<String> {
    let tables = manifest.keys().filter(|key| !DOMAIN_TABLES.contains(&key.as_str()));
    let lib = manifest.get("lib").and_then(Value::as_table).into_iter().flat_map(Table::keys);
    let lib_keys = lib.filter(|key| !DOMAIN_LIB_KEYS.contains(&key.as_str()));
    let mut unknown: Vec<String> = tables
        .map(|key| format!("`{key}` is not allowed in a domain manifest"))
        .chain(lib_keys.map(|key| format!("`lib.{key}` is not allowed in a domain manifest")))
        .collect();
    // Without an edition Cargo picks 2015, where `use application::X` starts from
    // the crate root and names no `crate`.
    let edition = manifest.get("package").and_then(|package| package.get("edition"));
    if edition.is_none_or(|edition| edition.as_str() == Some("2015")) {
        unknown.push("a domain needs an edition later than 2015".to_owned());
    }
    unknown
}
