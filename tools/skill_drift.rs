//! Anti-drift: the project instructions and `.claude/skills/` stay short, navigable and
//! consistent. Both are encrypted in git: here they are read in clear.
//! Only `std`: run it with `sh tools/check-skills.sh`, from the repository root.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

const INSTRUCTIONS: &str = ".claude/private/CLAUDE.md";
const SKILLS: &str = ".claude/skills";
const TRAPS: &str = ".claude/skills/sigylowire/references/traps.md";
/// Documents that define `SW-nnn` requirements.
const SPECS: [&str; 2] = ["rfcs/0001-sigylowire-v0.1.md", "rfcs/0003-e2e-session.md"];

/// Limit in bytes. Out of space? Cut or move to `references/`, do not raise the limit.
/// The session hook stops passing the instructions on by itself above 9000 bytes.
fn budget(page: &Path) -> usize {
    if page.ends_with("SKILL.md") || page == Path::new(INSTRUCTIONS) {
        8 * 1024
    } else {
        16 * 1024
    }
}

fn read(path: &Path) -> String {
    fs::read_to_string(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn files(dir: &Path, extension: &str) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for entry in fs::read_dir(dir).unwrap_or_else(|e| panic!("{}: {e}", dir.display())) {
        let path = entry.unwrap().path();
        if path.is_dir() {
            found.extend(files(&path, extension));
        } else if path.extension().is_some_and(|e| e == extension) {
            found.push(path);
        }
    }
    found
}

fn pages() -> Vec<PathBuf> {
    let mut pages = files(Path::new(SKILLS), "md");
    pages.push(INSTRUCTIONS.into());
    pages
}

fn skill_dirs() -> Vec<PathBuf> {
    fs::read_dir(SKILLS)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.is_dir())
        .collect()
}

/// Targets of the Markdown links `[text](target)`.
fn links(text: &str) -> Vec<&str> {
    text.split("](")
        .skip(1)
        .filter_map(|rest| rest.split(')').next())
        .collect()
}

fn is_trap_id(word: &str) -> bool {
    let bytes = word.as_bytes();
    bytes.len() == 3 && b"MDAR".contains(&bytes[0]) && bytes[1..].iter().all(u8::is_ascii_digit)
}

fn is_trap_word(word: &str) -> bool {
    word.eq_ignore_ascii_case("trap") || word.eq_ignore_ascii_case("traps")
}

fn words(text: &str) -> impl Iterator<Item = &str> {
    text.split(|c: char| !c.is_ascii_alphanumeric())
}

fn trap_ids(text: &str) -> Vec<&str> {
    words(text).filter(|w| is_trap_id(w)).collect()
}

/// Trap ids on the lines of a source that cite a trap.
fn cited_traps(text: &str) -> Vec<&str> {
    text.lines()
        .filter(|l| words(l).any(is_trap_word))
        .flat_map(trap_ids)
        .collect()
}

#[test]
fn a_trap_citation_is_seen_in_any_case_and_in_the_plural() {
    let source =
        "/// Trap A02.\n/// SW-040 (trap D01).\n/// SW-036, traps D07 and M09.\nlet a = R01;";
    assert_eq!(cited_traps(source), ["A02", "D01", "D07", "M09"]);
}

#[test]
fn a_word_that_only_contains_trap_is_not_a_citation() {
    assert!(cited_traps("bootstrap M02 keys").is_empty());
}

#[test]
fn every_skill_declares_its_own_name_and_when_to_use_it() {
    for dir in skill_dirs() {
        let text = read(&dir.join("SKILL.md"));
        let header = text
            .strip_prefix("---\n")
            .and_then(|t| t.split("\n---\n").next())
            .expect("frontmatter");
        let field = |key: &str| {
            header
                .lines()
                .find_map(|l| l.strip_prefix(key))
                .unwrap_or("")
                .trim()
        };
        assert_eq!(field("name:"), dir.file_name().unwrap().to_str().unwrap());
        let description = field("description:");
        assert!(
            description.contains("Use it"),
            "{}: does not say when to use it",
            dir.display()
        );
        assert!(
            description.chars().count() <= 1024,
            "{}: description too long",
            dir.display()
        );
    }
}

#[test]
fn every_page_stays_within_its_budget() {
    for page in pages() {
        let size = read(&page).len();
        assert!(size <= budget(&page), "{}: {size} bytes", page.display());
    }
}

#[test]
fn every_relative_link_leads_somewhere() {
    for page in pages() {
        let text = read(&page);
        for link in links(&text)
            .into_iter()
            .filter(|l| !l.starts_with("http") && !l.starts_with('#'))
        {
            let target = page.parent().unwrap().join(link.split('#').next().unwrap());
            assert!(target.exists(), "{}: broken link {link}", page.display());
        }
    }
}

#[test]
fn the_instructions_route_to_every_skill() {
    let page = Path::new(INSTRUCTIONS);
    let text = read(page);
    let routes: Vec<PathBuf> = links(&text)
        .iter()
        .filter_map(|l| page.parent().unwrap().join(l).canonicalize().ok())
        .collect();
    for dir in skill_dirs() {
        let skill = dir.join("SKILL.md");
        assert!(
            routes.contains(&skill.canonicalize().unwrap()),
            "missing {}",
            skill.display()
        );
    }
}

/// `SW-nnn` requirements cited in a text.
fn requirements(text: &str) -> BTreeSet<&str> {
    text.match_indices("SW-")
        .filter_map(|(at, _)| text.get(at..at + 6))
        .filter(|id| id[3..].bytes().all(|b| b.is_ascii_digit()))
        .collect()
}

#[test]
fn every_cited_requirement_exists_in_the_spec() {
    let specs = SPECS.map(|spec| read(Path::new(spec)));
    let known: BTreeSet<&str> = specs.iter().flat_map(|spec| requirements(spec)).collect();
    for page in pages() {
        for id in requirements(&read(&page)) {
            assert!(
                known.contains(id),
                "{}: unknown requirement {id}",
                page.display()
            );
        }
    }
}

#[test]
fn trap_ids_are_unique_and_every_cited_trap_exists() {
    let traps = read(Path::new(TRAPS));
    let rows: Vec<&str> = traps
        .lines()
        .filter_map(|l| l.strip_prefix("| ")?.get(..3))
        .filter(|id| is_trap_id(id))
        .collect();
    let known: BTreeSet<&str> = rows.iter().copied().collect();
    assert!(!known.is_empty());
    assert_eq!(rows.len(), known.len(), "duplicate ID");

    let mut sources = files(Path::new(SKILLS), "rs");
    if Path::new("crates").is_dir() {
        sources.extend(files(Path::new("crates"), "rs"));
    }
    for source in sources {
        let text = read(&source);
        for id in cited_traps(&text) {
            assert!(
                known.contains(id),
                "{}: unknown trap {id}",
                source.display()
            );
        }
    }
}
