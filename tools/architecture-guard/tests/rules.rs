//! The rules, one test each; ways around them are in `adversary`.
#![allow(clippy::unwrap_used)]

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use architecture_guard::{Ring, Role, Rule, check_lib_root, check_manifest, check_source};

/// Rules broken by `text` as a file one module inside its ring, like `src/core/envelope.rs`.
fn rules_in(text: &str, ring: Ring) -> Vec<Rule> {
    let file = match ring {
        Ring::Core => "src/core/x.rs",
        Ring::Application => "src/application/x.rs",
    };
    check_source(Path::new(file), text, ring).into_iter().map(|v| v.rule).collect()
}

fn roles() -> HashMap<String, Role> {
    HashMap::from([
        ("sigylowire-core".to_string(), Role::Domain),
        ("sigylowire-mix".to_string(), Role::Domain),
        ("sigylowire-crypto".to_string(), Role::Adapters),
        ("sigylowire-runtime".to_string(), Role::Adapters),
        ("sigylowire-node".to_string(), Role::Shell),
    ])
}

fn manifest_rules(text: &str, has_build_rs: bool) -> Vec<Rule> {
    manifest_rules_with_workspace(text, has_build_rs, "")
}

fn manifest_rules_with_workspace(
    text: &str,
    has_build_rs: bool,
    workspace_deps: &str,
) -> Vec<Rule> {
    let workspace = workspace_deps.parse::<toml::Table>().unwrap();
    check_manifest(Path::new("Cargo.toml"), text, &roles(), has_build_rs, &workspace)
        .1
        .into_iter()
        .map(|v| v.rule)
        .collect()
}

const DOMAIN_HEADER: &str = "[package]\nname = \"sigylowire-mix\"\nedition = \"2024\"\n[package.metadata.rosette]\nrole = \"domain\"\n";

#[test]
fn clean_core_file_passes() {
    let text = "use core::fmt;\nuse super::SealError;\nuse crate::core::Salt;\nuse std::collections::HashMap;\n\
                pub fn f() -> Vec<u8> { vec![1, 2] }";
    assert_eq!(rules_in(text, Ring::Core), vec![]);
}

#[test]
fn application_may_use_core_but_core_may_not_use_application() {
    assert_eq!(rules_in("use crate::core::Envelope;", Ring::Application), vec![]);
    assert_eq!(rules_in("use crate::application::Sealer;", Ring::Core), vec![Rule::RingDirection]);
    assert_eq!(rules_in("use crate::Sealer;", Ring::Core), vec![Rule::RingDirection]);
}

#[test]
fn io_and_clock_are_rejected_in_both_rings() {
    for ring in [Ring::Core, Ring::Application] {
        for module in ["fs", "net", "io", "process", "env", "thread", "time"] {
            assert_eq!(
                rules_in(&format!("use std::{module};"), ring),
                vec![Rule::ImpureStd],
                "{module}"
            );
        }
    }
}

#[test]
fn domain_manifest_allows_zeroize_and_sibling_domains_only() {
    let ok = format!(
        "{DOMAIN_HEADER}[dependencies]\nzeroize = \"1\"\nsigylowire-core = {{ path = \"../sigylowire-core\" }}\n"
    );
    assert_eq!(manifest_rules(&ok, false), vec![]);
    let bad = format!("{DOMAIN_HEADER}[dependencies]\ntokio = \"1\"\n");
    assert_eq!(manifest_rules(&bad, false), vec![Rule::DomainDependency]);
    let adapter =
        format!("{DOMAIN_HEADER}[dependencies]\nsigylowire-crypto = {{ path = \"x\" }}\n");
    assert_eq!(manifest_rules(&adapter, false), vec![Rule::DomainDependency]);
}

#[test]
fn every_member_must_declare_its_role() {
    assert_eq!(manifest_rules("[package]\nname = \"x\"\n", false), vec![Rule::UndeclaredRole]);
}

#[test]
fn adapters_may_not_depend_on_adapters_or_shells() {
    let text = "[package]\nname = \"sigylowire-runtime\"\n[package.metadata.rosette]\nrole = \"adapters\"\n\
                [dependencies]\nsigylowire-mix = \"0\"\nsigylowire-crypto = \"0\"\n";
    assert_eq!(manifest_rules(text, false), vec![Rule::AdapterDependency]);
}

#[test]
fn lib_root_must_forbid_unsafe_and_declare_only_the_rings() {
    let ok =
        "#![forbid(unsafe_code)]\npub mod application;\npub mod core;\npub use crate::core::Salt;";
    assert!(check_lib_root(Path::new("lib.rs"), ok).is_empty());
    let rules: Vec<Rule> = check_lib_root(Path::new("lib.rs"), "pub mod core;\nmod adapters;")
        .into_iter()
        .map(|v| v.rule)
        .collect();
    assert_eq!(rules, vec![Rule::MissingForbidUnsafe, Rule::RingLayout]);
}

#[test]
fn the_real_workspace_is_clean() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let violations = architecture_guard::check_workspace(&root).unwrap().violations;
    assert!(violations.is_empty(), "{violations:#?}");
}

/// Rules broken by a throwaway workspace made of `files`, given as path and content.
fn workspace_rules(files: &[(&str, &str)]) -> Vec<Rule> {
    let root = workspace_on_disk(files);
    let violations = architecture_guard::check_workspace(&root).unwrap().violations;
    std::fs::remove_dir_all(&root).unwrap();
    violations.into_iter().map(|v| v.rule).collect()
}

fn workspace_on_disk(files: &[(&str, &str)]) -> PathBuf {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let n = NEXT.fetch_add(1, Ordering::SeqCst);
    let root = std::env::temp_dir().join(format!("sigylowire-guard-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    for (path, content) in files {
        let file = root.join(path);
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(file, content).unwrap();
    }
    root
}

/// A workspace that keeps `app` out of itself.
fn workspace_with_excluded_app(app_manifest: Option<&str>) -> Vec<Rule> {
    let root = ("Cargo.toml", "[workspace]\nmembers = []\nexclude = [\"app\"]\n");
    match app_manifest {
        Some(manifest) => workspace_rules(&[root, ("app/Cargo.toml", manifest)]),
        None => workspace_rules(&[root, ("app/README", "")]),
    }
}

fn crate_manifest(name: &str, role: &str, rest: &str) -> String {
    format!(
        "[package]\nname = \"{name}\"\nedition = \"2024\"\n[package.metadata.rosette]\nrole = \"{role}\"\n{rest}"
    )
}

fn app_with_role(role: &str) -> String {
    let name = match role {
        "domain" => "sigylowire-mix",
        "adapters" => "sigylowire-crypto",
        _ => "sigylomail-cli",
    };
    crate_manifest(name, role, "")
}

#[test]
fn pure_libraries_and_the_upcoming_crates_are_accepted() {
    let mix = crate_manifest(
        "sigylowire-mix",
        "domain",
        "[dependencies]\nsigylowire-core = { path = \"../sigylowire-core\" }\nzeroize = \"1\"\n\
         thiserror = \"2\"\nsubtle = \"2\"\nrand_core = \"0.10\"\n\
         [dev-dependencies]\nchacha20 = \"0.10\"\nsigylowire-crypto = { path = \"../x\" }\n\
         [features]\nx = []\n[lints]\nworkspace = true\n[lib]\ndoctest = false\n",
    );
    assert_eq!(manifest_rules(&mix, false), vec![]);
    let crypto = crate_manifest(
        "sigylowire-crypto",
        "adapters",
        "[dependencies]\nsigylowire-core = \"0\"\nsigylowire-mix = \"0\"\nchacha20 = \"0.10\"\n",
    );
    assert_eq!(manifest_rules(&crypto, false), vec![]);
}

#[test]
fn a_duration_from_core_is_a_pure_value_in_every_ring() {
    let text = "use ::core::time::Duration;\npub fn f() -> ::core::time::Duration { \
                core::time::Duration::ZERO }\nmacro_rules! d { () => { ::core::time::Duration::ZERO } }";
    for ring in [Ring::Core, Ring::Application] {
        assert_eq!(rules_in(text, ring), vec![]);
        assert_eq!(rules_in("use std::time::Duration;", ring), vec![Rule::ImpureStd]);
    }
    // The ring has the same name as the crate, but its paths start elsewhere.
    assert_eq!(rules_in("use crate::core::time::HopDelay;", Ring::Core), vec![]);
}

#[test]
fn lib_root_holds_no_logic() {
    let root = |item: &str| -> Vec<Rule> {
        let text = format!("#![forbid(unsafe_code)]\nmod application;\nmod core;\n{item}");
        check_lib_root(Path::new("lib.rs"), &text).into_iter().map(|v| v.rule).collect()
    };
    for item in [
        "pub fn f() {}",
        "pub struct S;",
        "impl crate::core::S {}",
        "pub const X: u8 = 1;",
        "macro_rules! m { () => {} }",
        "pub trait T {}",
    ] {
        assert_eq!(root(item), vec![Rule::LibRootLogic], "{item}");
    }
    assert_eq!(
        root("pub use self::core::Salt;\npub use application::*;\nextern crate alloc;"),
        vec![]
    );
}

#[test]
fn a_crate_outside_the_workspace_may_be_a_shell() {
    assert_eq!(workspace_with_excluded_app(Some(&app_with_role("shell"))), vec![]);
    assert_eq!(
        workspace_with_excluded_app(None),
        vec![],
        "an excluded folder without a crate holds no code"
    );
}

#[test]
fn legitimate_forms_are_accepted() {
    let lib = "#![forbid(unsafe_code, missing_docs)]\nmod application;\nmod core;";
    assert_eq!(check_lib_root(Path::new("lib.rs"), lib), vec![]);

    let without_script =
        DOMAIN_HEADER.replace("edition = \"2024\"\n", "edition = \"2024\"\nbuild = false\n");
    for has_build_rs in [false, true] {
        assert_eq!(manifest_rules(&without_script, has_build_rs), vec![]);
    }
    let tested_on_unix =
        format!("{DOMAIN_HEADER}[target.'cfg(unix)'.dev-dependencies]\nlibc = \"0.2\"\n");
    assert_eq!(manifest_rules(&tested_on_unix, false), vec![]);

    // `std` is also what a standard deviation is called.
    for call in ["assert!(std < 2.0)", "assert_eq!((std), 2.0)", "format!(\"{}\", std)"] {
        let text = format!("pub fn f(std: f64) {{ {call}; }}");
        assert_eq!(rules_in(&text, Ring::Core), vec![], "{call}");
    }
    assert_eq!(rules_in("use std::sync::{Arc, Mutex};", Ring::Core), vec![]);
}

#[test]
fn a_refused_duration_is_told_where_to_go() {
    let found = check_source(Path::new("x.rs"), "use std::time::Duration;", Ring::Core);
    assert!(found.iter().any(|v| v.detail.contains("::core::time::Duration")), "{found:?}");
}

/// What the binary prints and its exit code for a workspace made of `files`.
fn run_on(files: &[(&str, &str)]) -> (String, Option<i32>) {
    let root = workspace_on_disk(files);
    let guard = env!("CARGO_BIN_EXE_architecture-guard");
    let output = std::process::Command::new(guard).arg(&root).output().unwrap();
    std::fs::remove_dir_all(&root).unwrap();
    let printed = [output.stdout, output.stderr].concat();
    (String::from_utf8(printed).unwrap(), output.status.code())
}

/// A workspace holding a `sigylowire-core` whose lib.rs is `lib` and a
/// `sigylowire-mix` that depends on it with `dependency` and has `file` in core.
fn mix_beside_core(lib: &str, dependency: &str, file: &str) -> Vec<Rule> {
    let mix =
        crate_manifest("sigylowire-mix", "domain", &format!("[dependencies]\n{dependency}\n"));
    workspace_rules(&[
        ("Cargo.toml", "[workspace]\nmembers = [\"crates/core\", \"crates/mix\"]\n"),
        ("crates/core/Cargo.toml", &crate_manifest("sigylowire-core", "domain", "")),
        ("crates/core/src/lib.rs", lib),
        ("crates/mix/Cargo.toml", &mix),
        ("crates/mix/src/lib.rs", "#![forbid(unsafe_code)]\nmod application;\nmod core;\n"),
        ("crates/mix/src/core/hop.rs", file),
        ("crates/mix/src/application/hop.rs", "use sigylowire_core::{Frame, NodeIngress};"),
    ])
}

const SIBLING_LIB: &str = "#![forbid(unsafe_code)]\nmod application;\npub mod core;\n\
    pub use crate::core::{Epoch, Frame as WireFrame, Frame, Twice};\n\
    pub use application::{NodeIngress, FrameOpener as Opener, Twice};\n";
const SIBLING: &str = "sigylowire-core = { path = \"../core\" }";

#[test]
fn core_may_use_the_core_ring_of_a_sibling_domain() {
    for file in [
        "use sigylowire_core::{Epoch, WireFrame};\npub fn f(_: ::sigylowire_core::Frame) {}",
        "use sigylowire_core::core::Epoch;",
    ] {
        assert_eq!(mix_beside_core(SIBLING_LIB, SIBLING, file), vec![], "{file}");
    }
}

mod adversary {
    use super::*;

    #[test]
    fn domains_and_adapters_cannot_escape_the_guard_by_leaving_the_workspace() {
        assert_eq!(
            workspace_with_excluded_app(Some(&app_with_role("domain"))),
            vec![Rule::ExcludedCrate]
        );
        assert_eq!(
            workspace_with_excluded_app(Some(&app_with_role("adapters"))),
            vec![Rule::ExcludedCrate]
        );
        assert_eq!(
            workspace_with_excluded_app(Some("[package]\nname = \"sigylomail-cli\"\n")),
            vec![Rule::UndeclaredRole]
        );
        assert_eq!(workspace_with_excluded_app(Some("[package")), vec![Rule::Unparsable]);
    }

    #[test]
    fn grouped_and_nested_imports_are_seen() {
        assert_eq!(
            rules_in("use std::{collections::HashMap, fs::File};", Ring::Core),
            vec![Rule::ImpureStd]
        );
        assert_eq!(
            rules_in("use std::{io::{self, Read}};", Ring::Core).first(),
            Some(&Rule::ImpureStd)
        );
    }

    #[test]
    fn fully_qualified_paths_in_expressions_are_seen() {
        let text = "pub fn f() { let _ = ::std::fs::read(\"/etc/passwd\"); }";
        assert_eq!(rules_in(text, Ring::Core), vec![Rule::ImpureStd]);
        let clock =
            "pub fn now() -> u64 { std::time::SystemTime::now().elapsed().unwrap().as_secs() }";
        assert_eq!(rules_in(clock, Ring::Application), vec![Rule::ImpureStd]);
    }

    #[test]
    fn renaming_or_globbing_std_is_rejected() {
        assert!(
            rules_in("use std as s;\npub fn f() { s::fs::read(\"x\"); }", Ring::Core)
                .contains(&Rule::StdAlias)
        );
        assert!(rules_in("use std::{self as s};", Ring::Core).contains(&Rule::StdAlias));
        assert!(rules_in("use std::*;", Ring::Core).contains(&Rule::StdAlias));
        assert!(rules_in("extern crate std as s;", Ring::Core).contains(&Rule::StdAlias));
    }

    #[test]
    fn macros_cannot_smuggle_impure_paths() {
        let text = "macro_rules! sneaky { () => { std::net::TcpStream::connect(\"evil:1\") } }";
        assert_eq!(rules_in(text, Ring::Core), vec![Rule::ImpureStd]);
        let inside = "pub fn f() -> String { format!(\"{:?}\", std::env::var(\"KEY\")) }";
        assert_eq!(rules_in(inside, Ring::Core), vec![Rule::ImpureStd]);
        let ring = "macro_rules! up { () => { crate::application::Sealer::new } }";
        assert_eq!(rules_in(ring, Ring::Core), vec![Rule::RingDirection]);
    }

    #[test]
    fn compile_time_io_macros_are_rejected() {
        for mac in [
            "include_str!(\"/etc/hosts\")",
            "include_bytes!(\"k\")",
            "env!(\"HOME\")",
            "option_env!(\"X\")",
        ] {
            let text = format!("pub const X: &str = {mac};");
            assert_eq!(rules_in(&text, Ring::Core), vec![Rule::CompileTimeIo], "{mac}");
        }
        assert_eq!(
            rules_in("include!(\"../../outside.rs\");", Ring::Core),
            vec![Rule::CompileTimeIo]
        );
    }

    #[test]
    fn console_output_is_rejected() {
        // Printing is I/O, and the easiest way to leak a key: `dbg!(key.expose())`.
        for mac in [
            "println!(\"{x:?}\")",
            "eprintln!(\"x\")",
            "print!(\"x\")",
            "eprint!(\"x\")",
            "dbg!(x)",
        ] {
            let text = format!("pub fn f(x: u8) {{ {mac}; }}");
            assert_eq!(rules_in(&text, Ring::Core), vec![Rule::ConsoleIo], "{mac}");
        }
        assert_eq!(
            rules_in("pub fn f(k: &[u8]) { std::dbg!(k); }", Ring::Application),
            vec![Rule::ConsoleIo]
        );
        assert_eq!(rules_in("pub fn f() -> String { format!(\"ok\") }", Ring::Core), vec![]);
    }

    #[test]
    fn path_attributes_are_rejected_even_behind_cfg_attr() {
        assert_eq!(
            rules_in("#[path = \"../../adapters/x.rs\"] mod x;", Ring::Core),
            vec![Rule::PathAttribute]
        );
        assert_eq!(
            rules_in("#[cfg_attr(test, path = \"y.rs\")] mod y;", Ring::Core),
            vec![Rule::PathAttribute]
        );
    }

    #[test]
    fn path_attributes_are_rejected_when_nested_or_written_by_a_macro() {
        for text in [
            "#[cfg_attr(all(), cfg_attr(all(), path = \"x.rs\"))] mod x;",
            "macro_rules! m { () => { #[path = \"x.rs\"] mod x; } }",
        ] {
            assert_eq!(rules_in(text, Ring::Core), vec![Rule::PathAttribute], "{text}");
        }
        let fine = "#[error(\"{path}\", path = self.path)] pub struct S;";
        assert_eq!(rules_in(fine, Ring::Core), vec![]);
    }

    #[test]
    fn reaching_application_through_super_is_rejected() {
        let text = "use super::super::application::ports::Aead;";
        assert_eq!(rules_in(text, Ring::Core), vec![Rule::RingDirection]);
        let nested = "mod inner { pub fn f() { crate::application::Sealer::touch(); } }";
        assert_eq!(rules_in(nested, Ring::Core), vec![Rule::RingDirection]);
    }

    #[test]
    fn macros_inside_macros_are_seen() {
        let env = "pub const X: &str = concat!(env!(\"HOME\"), \"/k\");";
        assert_eq!(rules_in(env, Ring::Core), vec![Rule::CompileTimeIo]);
        let dbg = "pub fn f(key: u8) { assert!(dbg!(key) > 0); }";
        assert_eq!(rules_in(dbg, Ring::Application), vec![Rule::ConsoleIo]);
        let deep =
            "pub fn f(k: u8) -> String { format!(\"{}\", vec![std::println!(\"{k}\")].len()) }";
        assert_eq!(rules_in(deep, Ring::Core), vec![Rule::ConsoleIo]);
        // `!=` is not a macro call.
        assert_eq!(
            rules_in("pub fn f(env: u8, dbg: u8) { assert!(env != dbg); }", Ring::Core),
            vec![]
        );
    }

    #[test]
    fn the_crate_root_cannot_be_reached_from_core_through_super_or_a_glob() {
        let at = |file: &str, text: &str| -> Vec<Rule> {
            check_source(Path::new(file), text, Ring::Core).into_iter().map(|v| v.rule).collect()
        };
        // In core/mod.rs, `super` is the crate root: its globs bring in the
        // application ring and whatever lib.rs re-exports from it.
        for text in [
            "use super::*;\npub fn f() { application::Sealer::touch(); }",
            "use super::Sealer;",
            "pub fn f() { super::Sealer::touch(); }",
            "use crate::*;",
        ] {
            assert!(
                at("crates/sigylowire-core/src/core/mod.rs", text).contains(&Rule::RingDirection),
                "{text}"
            );
        }
        assert!(
            at("crates/sigylowire-core/src/core/file.rs", "use super::super::*;")
                .contains(&Rule::RingDirection)
        );
        assert!(
            at(
                "crates/sigylowire-core/src/core/file.rs",
                "mod tests { use super::super::super::Sealer; }"
            )
            .contains(&Rule::RingDirection)
        );
        // One level down, `super` is still core: test modules keep their globs.
        assert_eq!(
            at("crates/sigylowire-core/src/core/file.rs", "use super::{FileKey, Plaintext};"),
            vec![]
        );
        assert_eq!(
            at("crates/sigylowire-core/src/core/file.rs", "mod tests { use super::*; }"),
            vec![]
        );
        assert_eq!(
            at("crates/sigylowire-core/src/core/mod.rs", "mod tests { use super::*; }"),
            vec![]
        );
        assert_eq!(
            at("crates/sigylowire-core/src/core/mod.rs", "mod file;\npub use file::FileKey;"),
            vec![]
        );
        // The application ring may reach both rings anyway.
        let app = check_source(
            Path::new("crates/sigylowire-core/src/application/mod.rs"),
            "use super::*;",
            Ring::Application,
        );
        assert!(app.is_empty());
    }

    #[test]
    fn renamed_dependencies_are_judged_by_their_real_package() {
        let disguised = format!(
            "{DOMAIN_HEADER}[dependencies]\nzeroize = {{ package = \"getrandom\", version = \"0.4\" }}\n"
        );
        assert_eq!(manifest_rules(&disguised, false), vec![Rule::DomainDependency]);
        let via_workspace = format!("{DOMAIN_HEADER}[dependencies]\nzeroize.workspace = true\n");
        assert_eq!(
            manifest_rules_with_workspace(
                &via_workspace,
                false,
                "zeroize = { package = \"reqwest\", version = \"0\" }"
            ),
            vec![Rule::DomainDependency]
        );
        assert_eq!(manifest_rules_with_workspace(&via_workspace, false, "zeroize = \"1\""), vec![]);
    }

    #[test]
    fn build_time_escape_hatches_are_rejected() {
        let target = format!("{DOMAIN_HEADER}[target.'cfg(unix)'.dependencies]\nlibc = \"0.2\"\n");
        assert_eq!(manifest_rules(&target, false), vec![Rule::DomainBuildTime]);
        let build_deps = format!("{DOMAIN_HEADER}[build-dependencies]\ncc = \"1\"\n");
        assert_eq!(manifest_rules(&build_deps, false), vec![Rule::DomainBuildTime]);
        assert_eq!(manifest_rules(DOMAIN_HEADER, true), vec![Rule::DomainBuildTime]);
        let custom = DOMAIN_HEADER
            .replace("name = \"sigylowire-mix\"", "name = \"sigylowire-mix\"\nbuild = \"gen.rs\"");
        assert_eq!(manifest_rules(&custom, false), vec![Rule::DomainBuildTime]);
    }

    #[test]
    fn unparsable_files_fail_closed() {
        assert_eq!(rules_in("fn broken( {", Ring::Core), vec![Rule::Unparsable]);
        assert_eq!(manifest_rules("[package", false), vec![Rule::Unparsable]);
    }

    #[test]
    fn a_path_dependency_cannot_bring_in_a_crate_the_guard_never_sees() {
        // Cargo makes `hidden` a member even though `members` does not list it.
        let hidden = "hidden = { path = \"../hidden\" }\n";
        for table in [
            format!("[dependencies]\n{hidden}"),
            format!("[dev-dependencies]\n{hidden}"),
            format!("[build-dependencies]\n{hidden}"),
            format!("[target.'cfg(unix)'.dependencies]\n{hidden}"),
            "[dependencies]\nhidden.workspace = true\n".to_owned(),
        ] {
            let node = crate_manifest("sigylowire-node", "shell", &table);
            let files = |members: &str| {
                format!(
                    "[workspace]\nmembers = [{members}]\n\
                     [workspace.dependencies]\nhidden = {{ path = \"hidden\" }}\n"
                )
            };
            let rules = |members: &str| {
                workspace_rules(&[
                    ("Cargo.toml", &files(members)),
                    ("node/Cargo.toml", &node),
                    ("hidden/Cargo.toml", &crate_manifest("sigylowire-testkit", "tool", "")),
                ])
            };
            assert!(rules("\"node\"").contains(&Rule::UnlistedCrate), "{table}");
            assert_eq!(rules("\"node\", \"hidden\""), vec![], "{table}");
        }
    }

    #[test]
    fn a_patch_cannot_replace_a_library_with_an_unseen_crate() {
        let patched = "[workspace]\nmembers = []\n\
                       [patch.crates-io]\nzeroize = { path = \"vendor/zeroize\" }\n";
        assert_eq!(workspace_rules(&[("Cargo.toml", patched)]), vec![Rule::UnlistedCrate]);
    }

    #[test]
    fn a_member_pattern_is_refused_instead_of_expanded() {
        for pattern in ["crates/*", "crate?", "crates/[ab]"] {
            let root = format!("[workspace]\nmembers = [\"{pattern}\"]\n");
            assert_eq!(workspace_rules(&[("Cargo.toml", &root)]), vec![Rule::UnlistedCrate]);
        }
    }

    #[test]
    fn the_package_at_the_root_of_the_workspace_is_a_member_too() {
        let root = "[workspace]\nmembers = []\n[package]\nname = \"sigylomail\"\n";
        assert_eq!(workspace_rules(&[("Cargo.toml", root)]), vec![Rule::UndeclaredRole]);
    }

    #[test]
    fn a_folder_that_is_not_a_workspace_is_an_error_not_a_clean_result() {
        let root = workspace_on_disk(&[("Cargo.toml", "[package]\nname = \"x\"\n")]);
        assert!(architecture_guard::check_workspace(&root).is_err());
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn nothing_inside_the_shells_can_be_pulled_back_in() {
        let roles = HashMap::from([
            ("sigylowire-node".to_owned(), Role::Shell),
            ("sigylowire-testkit".to_owned(), Role::Tool),
        ]);
        let rules = |role: &str, table: &str, dependency: &str| -> Vec<Rule> {
            let text = crate_manifest("x", role, &format!("[{table}]\n{dependency} = \"0\"\n"));
            check_manifest(Path::new("Cargo.toml"), &text, &roles, false, &toml::Table::new())
                .1
                .into_iter()
                .map(|v| v.rule)
                .collect()
        };
        for dependency in ["sigylowire-node", "sigylowire-testkit"] {
            let (domain, adapters) = (Rule::DomainDependency, Rule::AdapterDependency);
            assert_eq!(rules("domain", "dependencies", dependency), vec![domain]);
            for table in ["dependencies", "build-dependencies", "target.'cfg(unix)'.dependencies"] {
                assert_eq!(rules("adapters", table, dependency), vec![adapters], "{table}");
            }
            assert_eq!(rules("adapters", "dev-dependencies", dependency), vec![]);
        }
    }

    #[test]
    fn a_name_is_not_enough_to_pass_for_a_domain_or_a_pure_library() {
        // From a registry, `sigylowire-core` is whatever a stranger published.
        let squatted = format!("{DOMAIN_HEADER}[dependencies]\nsigylowire-core = \"0\"\n");
        assert_eq!(manifest_rules(&squatted, false), vec![Rule::DomainDependency]);
        // A crate of ours called `zeroize` is judged by its role.
        let roles = HashMap::from([("zeroize".to_owned(), Role::Tool)]);
        let text = format!("{DOMAIN_HEADER}[dependencies]\nzeroize = {{ path = \"../z\" }}\n");
        let (_, violations) =
            check_manifest(Path::new("Cargo.toml"), &text, &roles, false, &toml::Table::new());
        assert_eq!(violations.first().map(|v| v.rule), Some(Rule::DomainDependency));
    }

    #[test]
    fn a_domain_manifest_cannot_move_its_sources_or_add_targets() {
        for rest in [
            "[lib]\npath = \"elsewhere/lib.rs\"\n",
            "[lib]\nproc-macro = true\n",
            "[[bin]]\nname = \"x\"\npath = \"x.rs\"\n",
            "[some-future-table]\nx = 1\n",
        ] {
            let text = format!("{DOMAIN_HEADER}{rest}");
            assert_eq!(manifest_rules(&text, false), vec![Rule::DomainManifest], "{rest}");
        }
        // In the 2015 edition `use application::X` starts from the crate root.
        for edition in ["edition = \"2015\"\n", ""] {
            let old = DOMAIN_HEADER.replace("edition = \"2024\"\n", edition);
            assert_eq!(manifest_rules(&old, false), vec![Rule::DomainManifest], "{edition}");
        }
    }

    #[test]
    fn extern_crate_cannot_open_a_side_door() {
        let own = "extern crate self as me;\npub fn f() { me::application::Sealer::touch(); }";
        assert_eq!(rules_in(own, Ring::Core), vec![Rule::ExternCrate]);
        assert_eq!(rules_in("extern crate tokio;", Ring::Core), vec![Rule::ExternCrate]);
        assert_eq!(rules_in("extern crate alloc;", Ring::Core), vec![]);
        let lib = "#![forbid(unsafe_code)]\nextern crate self as me;";
        let rules: Vec<Rule> =
            check_lib_root(Path::new("lib.rs"), lib).into_iter().map(|v| v.rule).collect();
        assert_eq!(rules, vec![Rule::ExternCrate]);
    }

    #[test]
    fn the_crate_root_cannot_be_renamed() {
        for text in ["use crate as me;", "use crate::{self as me};", "use super::super as up;"] {
            assert_eq!(rules_in(text, Ring::Core), vec![Rule::RingDirection], "{text}");
        }
        assert_eq!(rules_in("use super as here;", Ring::Core), vec![]);
    }

    #[test]
    fn self_before_super_does_not_hide_the_climb() {
        let text = "use self::super::super::Sealer;";
        assert_eq!(rules_in(text, Ring::Core), vec![Rule::RingDirection]);
    }

    #[test]
    fn raw_identifiers_are_the_same_names() {
        assert_eq!(rules_in("use std::r#fs;", Ring::Core), vec![Rule::ImpureStd]);
        assert_eq!(rules_in("use crate::r#application::X;", Ring::Core), vec![Rule::RingDirection]);
        let print = "pub fn f() { r#println!(\"x\"); }";
        assert_eq!(rules_in(print, Ring::Core), vec![Rule::ConsoleIo]);
        let in_macro = "macro_rules! m { () => { std::r#fs::read(\"x\") } }";
        assert_eq!(rules_in(in_macro, Ring::Core), vec![Rule::ImpureStd]);
        assert_eq!(rules_in("#[r#path = \"x.rs\"] mod x;", Ring::Core), vec![Rule::PathAttribute]);
    }

    #[test]
    fn a_renamed_macro_is_still_the_same_macro() {
        assert_eq!(rules_in("use std::println as say;", Ring::Core), vec![Rule::ConsoleIo]);
        let include = "use core::{include_str as text};";
        assert_eq!(rules_in(include, Ring::Core), vec![Rule::CompileTimeIo]);
    }

    #[test]
    fn a_path_the_guard_cannot_follow_inside_a_macro_is_rejected() {
        for body in [
            "use std as s;",
            "use std::{fs, net};",
            "use std::*;",
            "std::$module::read(\"x\")",
            "helper!(std, fs)",
        ] {
            let text = format!("macro_rules! m {{ ($module:ident) => {{ {body} }} }}");
            assert_eq!(rules_in(&text, Ring::Core), vec![Rule::StdAlias], "{body}");
        }
        for body in [
            "use crate as me;",
            "use crate::{application::X};",
            "crate::$module::X",
            "use super::super::Sealer;",
        ] {
            let text = format!("macro_rules! m {{ ($module:ident) => {{ {body} }} }}");
            assert_eq!(rules_in(&text, Ring::Core), vec![Rule::RingDirection], "{body}");
        }
        let fine = "macro_rules! m { () => { pub(crate) fn f() -> $crate::core::X { \
                    std::fmt::Error as u8; } } }";
        assert_eq!(rules_in(fine, Ring::Core), vec![]);
    }

    #[test]
    fn attributes_cannot_smuggle_macros_or_paths() {
        let doc = "#[cfg_attr(all(), doc = include_str!(\"/etc/hosts\"))] pub struct S;";
        assert_eq!(rules_in(doc, Ring::Core), vec![Rule::CompileTimeIo]);
        let error = "#[error(\"{}\", std::process::id())] pub struct S;";
        assert_eq!(rules_in(error, Ring::Core), vec![Rule::ImpureStd]);
    }

    #[test]
    fn syntax_the_parser_only_carries_along_is_scanned_as_tokens() {
        let text = "pub fn f() { builtin # wrap(std::fs::read(\"x\")); }";
        assert_eq!(rules_in(text, Ring::Core), vec![Rule::ImpureStd]);
    }

    #[test]
    fn an_allowed_library_cannot_bring_the_system_random_generator() {
        let rules = |rest: &str, shared: &str| {
            manifest_rules_with_workspace(&format!("{DOMAIN_HEADER}{rest}"), false, shared)
        };
        let refused = vec![Rule::DomainDependency];
        for feature in ["os_rng", "getrandom", "std"] {
            let spec = format!("{{ version = \"0.9\", features = [\"{feature}\"] }}");
            let direct = format!("[dependencies]\nrand_core = {spec}\n");
            assert_eq!(rules(&direct, ""), refused, "{direct}");

            let inherited = "[dependencies]\nrand_core.workspace = true\n";
            assert_eq!(rules(inherited, &format!("rand_core = {spec}")), refused, "{spec}");

            let added = format!(
                "[dependencies]\nrand_core = {{ workspace = true, features = [\"{feature}\"] }}\n"
            );
            assert_eq!(rules(&added, "rand_core = \"0.9\""), refused, "{added}");

            for separator in ["/", "?/"] {
                let enabled = format!(
                    "[dependencies]\nrng = {{ package = \"rand_core\", version = \"0.9\" }}\n\
                     [features]\nsystem = [\"rng{separator}{feature}\"]\n"
                );
                assert_eq!(rules(&enabled, ""), refused, "{enabled}");
            }
        }
        let fine = "[dependencies]\nrand_core = { version = \"0.9\", features = [\"serde\"] }\n\
                    thiserror = { version = \"2\", features = [\"std\"] }\n\
                    [features]\nstd = [\"thiserror/std\"]\n\
                    [dev-dependencies]\nrand_core = { version = \"0.9\", features = [\"os_rng\"] }\n";
        assert_eq!(rules(fine, ""), vec![]);
    }

    #[test]
    fn a_known_crate_cannot_change_its_role() {
        let rules = |name: &str, role: &str| {
            workspace_rules(&[
                ("Cargo.toml", "[workspace]\nmembers = [\"it\"]\n"),
                ("it/Cargo.toml", &crate_manifest(name, role, "")),
                ("it/src/lib.rs", "#![forbid(unsafe_code)]\n"),
            ])
        };
        for (name, role) in [
            ("sigylowire-core", "domain"),
            ("sigylowire-mix", "domain"),
            ("sigylowire-mailbox", "domain"),
            ("sigylomail-client", "domain"),
            ("sigylowire-crypto", "adapters"),
            ("sigylowire-runtime", "adapters"),
            ("sigylowire-node", "shell"),
            ("sigylomail-cli", "shell"),
            ("sigylowire-testkit", "tool"),
            ("architecture-guard", "tool"),
        ] {
            for declared in ["domain", "adapters", "shell", "tool"] {
                let expected = if declared == role { vec![] } else { vec![Rule::RoleMismatch] };
                assert_eq!(rules(name, declared), expected, "{name} as {declared}");
            }
        }
        for stranger in ["sigylowire-extra", "sigylowire_core"] {
            assert_eq!(rules(stranger, "tool"), vec![Rule::UnknownCrate], "{stranger}");
        }
    }

    #[test]
    fn core_may_not_use_the_application_ring_of_a_sibling_domain() {
        let refused = vec![Rule::RingDirection];
        for file in [
            "use sigylowire_core::NodeIngress;",
            "use sigylowire_core::{Epoch, Opener};",
            "pub fn f() { ::sigylowire_core::NodeIngress::touch(); }",
            "macro_rules! m { () => { sigylowire_core::NodeIngress } }",
            // One name, two namespaces: it may be the one from application.
            "use sigylowire_core::Twice;",
            // From here on the names could not be followed.
            "use sigylowire_core::*;",
            "use sigylowire_core as wire;",
            "use sigylowire_core::{self as wire};",
            "pub use sigylowire_core;",
            "macro_rules! m { ($x:ident) => { sigylowire_core::$x } }",
        ] {
            assert_eq!(mix_beside_core(SIBLING_LIB, SIBLING, file), refused, "{file}");
        }

        let renamed = "wire-rules = { package = \"sigylowire-core\", path = \"../core\" }";
        let through = "use wire_rules::NodeIngress;";
        assert_eq!(mix_beside_core(SIBLING_LIB, renamed, through), refused);

        let taken = "use sigylowire_core::NodeIngress;";
        for exports in [
            "mod core;\npub use application::*;",
            "mod core;\nuse application::NodeIngress as Inner;\npub use Inner as NodeIngress;",
            "use crate::application as core;\npub use crate::core::NodeIngress;",
        ] {
            let lib = format!("#![forbid(unsafe_code)]\nmod application;\n{exports}");
            assert_eq!(mix_beside_core(&lib, SIBLING, taken), refused, "{exports}");
        }
    }

    #[test]
    fn std_cannot_be_re_exported_under_its_own_name() {
        for text in ["pub use std;", "use ::std;", "use std::{self};", "extern crate std;"] {
            for ring in [Ring::Core, Ring::Application] {
                assert_eq!(rules_in(text, ring), vec![Rule::StdAlias], "{text}");
            }
        }
        let lib = "#![forbid(unsafe_code)]\npub use std;";
        let found = check_lib_root(Path::new("lib.rs"), lib);
        assert_eq!(found.first().map(|v| v.rule), Some(Rule::StdAlias));
    }

    #[test]
    fn waiting_and_backtraces_are_rejected() {
        for text in [
            "use std::sync::mpsc;",
            "use std::sync::{Arc, Condvar};",
            "pub fn f() { std::sync::mpsc::channel::<u8>(); }",
            "use std::backtrace::Backtrace;",
            "macro_rules! m { () => { std::sync::Condvar::new() } }",
            // Past these, `sync::Condvar` would not be recognised.
            "use std::sync;",
            "use std::sync::*;",
            "use std::sync as s;",
        ] {
            assert_eq!(rules_in(text, Ring::Application), vec![Rule::ImpureStd], "{text}");
        }
    }

    #[test]
    fn a_lone_std_is_a_variable_only_where_a_macro_takes_expressions() {
        for call in ["helper!(std, fs)", "assert!(helper!(std, fs))"] {
            let text = format!("pub fn f() {{ {call}; }}");
            assert_eq!(rules_in(&text, Ring::Core), vec![Rule::StdAlias], "{call}");
        }
        let used = "pub fn f() { assert!(std::fs::exists(\"x\")); }";
        assert_eq!(rules_in(used, Ring::Core), vec![Rule::ImpureStd]);
    }

    #[test]
    fn target_tables_cannot_hide_behind_dev_dependencies() {
        let text = format!(
            "{DOMAIN_HEADER}[target.'cfg(unix)'.dev-dependencies]\nlibc = \"0.2\"\n\
             [target.'cfg(unix)'.dependencies]\nlibc = \"0.2\"\n"
        );
        assert_eq!(manifest_rules(&text, false), vec![Rule::DomainBuildTime]);
    }

    #[test]
    fn a_crate_on_disk_that_nobody_lists_is_reported() {
        let testkit = crate_manifest("sigylowire-testkit", "tool", "");
        let rules = |lists: &str, path: &str| {
            workspace_rules(&[("Cargo.toml", &format!("[workspace]\n{lists}\n")), (path, &testkit)])
        };
        for path in ["crates/kit/Cargo.toml", "tools/kit/Cargo.toml", "crates/a/b/kit/Cargo.toml"] {
            let dir = path.trim_end_matches("/Cargo.toml");
            assert_eq!(rules("members = []", path), vec![Rule::UnlistedCrate], "{path}");
            assert_eq!(rules(&format!("members = [\"{dir}\"]"), path), vec![], "{path}");
            assert_eq!(rules(&format!("exclude = [\"{dir}\"]"), path), vec![], "{path}");
        }
        // Excluding the folder above would hide every crate in it.
        assert_eq!(
            rules("exclude = [\"crates\"]", "crates/kit/Cargo.toml"),
            vec![Rule::UnlistedCrate]
        );
    }

    #[test]
    fn a_run_that_checks_no_domain_is_not_a_success() {
        let empty = [("Cargo.toml", "[workspace]\nmembers = []\n")];
        let (printed, code) = run_on(&empty);
        assert_eq!(code, Some(2), "{printed}");
        assert!(printed.contains("domains checked: 0"), "{printed}");

        let (printed, code) = run_on(&[
            ("Cargo.toml", "[workspace]\nmembers = [\"mix\"]\n"),
            ("mix/Cargo.toml", &crate_manifest("sigylowire-mix", "domain", "")),
            ("mix/src/lib.rs", "#![forbid(unsafe_code)]"),
        ]);
        assert_eq!(code, Some(0), "{printed}");
        assert!(printed.contains("domains checked: 1"), "{printed}");
    }
}
