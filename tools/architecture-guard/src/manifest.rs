//! Rules on `Cargo.toml`.

use std::{
    collections::HashMap,
    path::{Path, PathBuf},
};

use toml::{Table, Value};

use crate::{DOMAIN_ALLOWED_DEPENDENCIES, Rule, Violation, strings};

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

/// The crates of the project and their roles, as in the table of
/// `.claude/skills/sigylowire/references/rosette.md`. A role that a manifest could
/// choose for itself would switch off every rule of the role it leaves.
const CRATES: &[(&str, Role)] = &[
    ("sigylowire-core", Role::Domain),
    ("sigylowire-mix", Role::Domain),
    ("sigylowire-mailbox", Role::Domain),
    ("sigylomail-client", Role::Domain),
    ("sigylowire-crypto", Role::Adapters),
    ("sigylowire-runtime", Role::Adapters),
    ("sigylowire-node", Role::Shell),
    ("sigylomail-cli", Role::Shell),
    ("sigylowire-testkit", Role::Tool),
    ("architecture-guard", Role::Tool),
    ("anonymity-sim", Role::Tool),
];

/// Features that give `rand_core` the generator of the operating system. No
/// published version enables one by default, and from 0.10 none has them.
const SYSTEM_RANDOMNESS: &[&str] = &["os_rng", "getrandom", "std"];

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
            Some((package_name(&manifest)?.to_owned(), Role::declared_in(&manifest)?))
        })
        .collect()
}

fn package_name(manifest: &Table) -> Option<&str> {
    manifest.get("package")?.get("name")?.as_str()
}

/// Whether the manifest is that of `package`.
pub(crate) fn is_package(text: &str, package: &str) -> bool {
    text.parse().is_ok_and(|manifest: Table| package_name(&manifest) == Some(package))
}

/// Compares the role a manifest declares with the one in [`CRATES`].
pub(crate) fn check_known_role(file: &Path, text: &str, declared: Role) -> Option<Violation> {
    let manifest: Table = text.parse().unwrap_or_default();
    let name = package_name(&manifest).unwrap_or_default();
    let known = CRATES.iter().find(|(known, _)| *known == name).map(|(_, role)| *role);
    let (rule, detail) = match known {
        Some(role) if role == declared => return None,
        Some(role) => (
            Rule::RoleMismatch,
            format!("the role of `{name}` is {role:?}, but it declares {declared:?}"),
        ),
        None => (
            Rule::UnknownCrate,
            format!(
                "add `{name}` to the table in .claude/skills/sigylowire/references/rosette.md \
                 and to CRATES in tools/architecture-guard/src/manifest.rs"
            ),
        ),
    };
    Some(Violation { file: file.to_path_buf(), rule, detail })
}

pub(crate) struct Dependency {
    /// What the crate calls it.
    key: String,
    /// The real package name, whatever the crate calls it.
    package: String,
    pub(crate) path: Option<PathBuf>,
    /// Declared in `[workspace.dependencies]`, so `path` starts from the root.
    pub(crate) inherited: bool,
    features: Vec<String>,
}

impl Dependency {
    fn read(key: &str, spec: &Value, shared: &Table) -> Self {
        let inherited = spec.get("workspace").and_then(Value::as_bool) == Some(true);
        let own_features = spec.get("features");
        let spec = if inherited { shared.get(key).unwrap_or(spec) } else { spec };
        let text = |field| spec.get(field).and_then(Value::as_str);
        // The features asked for here are added to the inherited ones.
        let inherited_features = spec.get("features").filter(|_| inherited);
        Self {
            key: key.to_owned(),
            package: text("package").unwrap_or(key).to_owned(),
            path: text("path").map(PathBuf::from),
            inherited,
            features: strings(own_features)
                .chain(strings(inherited_features))
                .map(str::to_owned)
                .collect(),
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

/// The domains a manifest depends on: the name its code calls each one, and the package.
pub(crate) fn sibling_domains(
    text: &str,
    roles: &HashMap<String, Role>,
    shared: &Table,
) -> Vec<(String, String)> {
    let manifest: Table = text.parse().unwrap_or_default();
    dependencies(&manifest, &["dependencies"], shared)
        .into_iter()
        .filter(|dependency| roles.get(&dependency.package) == Some(&Role::Domain))
        .map(|dependency| (dependency.key.replace('-', "_"), dependency.package))
        .collect()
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
            .chain(
                system_randomness(&manifest, workspace_dependencies)
                    .into_iter()
                    .map(|d| (Rule::DomainDependency, d)),
            )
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

/// Features of `rand_core` that would open the generator of the operating system,
/// asked for by the dependency or by a feature of the crate.
fn system_randomness(manifest: &Table, shared: &Table) -> Vec<String> {
    let features = manifest.get("features").and_then(Value::as_table);
    let enabled: Vec<(&str, &str)> = features
        .into_iter()
        .flat_map(Table::values)
        .flat_map(|list| strings(Some(list)))
        .filter_map(|feature| feature.split_once('/'))
        .map(|(key, feature)| (key.trim_end_matches('?'), feature))
        .collect();
    dependencies(manifest, &["dependencies"], shared)
        .iter()
        .filter(|dependency| dependency.package == "rand_core")
        .flat_map(|dependency| {
            let by_the_crate = enabled.iter().filter(|(key, _)| *key == dependency.key);
            let requested = dependency.features.iter().map(String::as_str);
            requested.chain(by_the_crate.map(|(_, feature)| *feature)).collect::<Vec<_>>()
        })
        .filter(|feature| SYSTEM_RANDOMNESS.contains(feature))
        .map(|feature| {
            format!("feature `{feature}` of `rand_core` brings the system random generator")
        })
        .collect()
}

fn build_time(manifest: &Table, has_build_rs: bool) -> impl Iterator<Item = &'static str> {
    let has_script = match manifest.get("package").and_then(|package| package.get("build")) {
        Some(build) => build.as_bool() != Some(false),
        None => has_build_rs,
    };
    let only_for_tests = |target: &Value| {
        target.as_table().is_some_and(|t| t.keys().all(|key| DEVELOPMENT.contains(&key.as_str())))
    };
    let has_target_dependencies = manifest.get("target").is_some_and(|targets| {
        !targets.as_table().is_some_and(|targets| targets.values().all(only_for_tests))
    });
    [
        (manifest.contains_key("build-dependencies"), "domain has build-dependencies"),
        (has_target_dependencies, "domain has target-specific dependencies"),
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
