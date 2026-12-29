//! The command line and its tables.
#![allow(clippy::unwrap_used)]

use std::process::{Command, Output};

use anonymity_sim::{known::KnownAnswer, report::validation};

fn simulator(arguments: &str) -> Output {
    Command::new(env!("CARGO_BIN_EXE_anonymity-sim"))
        .args(arguments.split_whitespace())
        .output()
        .unwrap()
}

const SMALL: &str = "run --scenario current --users 20 --days 1 --trials 20 --seed";

#[test]
fn a_run_prints_a_markdown_table_that_only_the_seed_changes() {
    let first = simulator(&format!("{SMALL} 1"));
    assert!(first.status.success());
    let text = String::from_utf8(first.stdout.clone()).unwrap();
    assert!(text.contains("current") && text.contains("|---"), "no table: {text:?}");
    assert_eq!(first.stdout, simulator(&format!("{SMALL} 1")).stdout);
    assert_ne!(first.stdout, simulator(&format!("{SMALL} 2")).stdout);
}

#[test]
fn a_wrong_command_fails_and_leaves_the_output_empty() {
    for arguments in [
        "",
        "guess",
        "run --seed 1",
        "run --scenario current",
        "run --scenario nothing --seed 1",
        "run --scenario current --seed one",
        "run --scenario current --seed 1 --colour red",
    ] {
        let output = simulator(arguments);
        assert!(!output.status.success(), "`{arguments}` succeeded");
        assert!(output.stdout.is_empty());
        assert!(!output.stderr.is_empty(), "`{arguments}` failed without a word");
    }
}

#[test]
fn the_validation_table_shows_a_failure_as_a_failure() {
    let answer = |name: &str, pass| KnownAnswer {
        name: name.to_owned(),
        expected: "10 ± 1".to_owned(),
        measured: "12".to_owned(),
        pass,
    };
    let row = |text: &str, name: &str| {
        text.lines().find(|line| line.contains(name)).unwrap_or_default().to_owned()
    };
    let text = validation(&[answer("good", true), answer("bad", false)]);
    assert!(row(&text, "good").contains("| pass |"), "{text:?}");
    assert!(row(&text, "bad").contains("| FAIL |"), "{text:?}");
    assert!(row(&text, "bad").contains("10 ± 1") && row(&text, "bad").contains("12"));
}

/// The value of a parameter in the header of a run.
fn parameter(text: &str, name: &str) -> String {
    let start = format!("| {name} | ");
    let line = text.lines().find_map(|line| line.strip_prefix(&start)).unwrap_or_default();
    line.trim_end_matches(" |").to_owned()
}

fn printed(arguments: &str) -> String {
    let output = simulator(arguments);
    assert!(output.status.success(), "{arguments}: {}", String::from_utf8_lossy(&output.stderr));
    String::from_utf8(output.stdout).unwrap()
}

#[test]
fn every_scenario_of_the_model_runs() {
    for (name, traffic, flows, hop) in [
        ("current", "480, 2160", "32", "60 s, 540 s"),
        ("half", "240, 1080", "32", "60 s, 540 s"),
        ("quarter", "120, 540", "32", "60 s, 540 s"),
        ("half-slow", "240, 1080", "16", "120 s, 1080 s"),
        ("quarter-slow", "120, 540", "16", "240 s, 2160 s"),
        ("few-flows", "480, 2160", "16", "60 s, 540 s"),
        ("quick-mix", "480, 2160", "32", "20 s, 180 s"),
        ("mixnet-no-cover", "480, 2160", "32", "60 s, 540 s"),
        ("tor-like", "480, 2160", "32", "0.1 s, 0.9 s"),
        ("no-protection", "480, 2160", "32", "1 s, 9 s"),
    ] {
        let options = "--seed 1 --users 10 --days 1 --trials 5 --level links --linkage slot";
        let text = printed(&format!("run --scenario {name} {options}"));
        let of = |what: &str| parameter(&text, &format!("{name}: {what}"));
        assert_eq!(of("deposits, reads per day"), traffic);
        assert_eq!(of("flows"), flows);
        assert_eq!(of("mean hop, route cap"), hop);
        let bare = ["mixnet-no-cover", "tor-like", "no-protection"].contains(&name);
        assert_eq!(of("cover"), if bare { "no" } else { "yes" });
    }
}

#[test]
fn the_header_shows_the_values_given_instead_of_those_of_the_scenario() {
    let text = printed(&format!(
        "{SMALL} 1 --deposits 100 --reads 300 --flows 8 --hop-delay 30 --route-cap 6 --hold 10 \
         --hold-cap 40 --up-frame 1000 --down-frame 2000 --down-factor 1.5 --contacts 3 \
         --messages 4 --online-fraction 0.5 --mean-online 3600 --worlds 2 --level edges"
    ));
    for (name, value) in [
        ("contacts of each client", "3"),
        ("messages per day and real flow", "4"),
        ("online", "0.5 of the time, 3600 s on average"),
        ("worlds", "2"),
        ("current: deposits, reads per day", "100, 300"),
        ("current: flows", "8"),
        ("current: mean hop, route cap", "30 s, 180 s"),
        ("current: hold, cap", "10 s, 40 s"),
        ("current: frame up, down", "1000 B, 2000 B × 1.5"),
        ("current: MB per day online, up", "0.40"),
        ("current: MB per day online, down", "1.20"),
    ] {
        assert_eq!(parameter(&text, name), value, "{name}");
    }
    assert!(text.contains("| all edges | slot | 1 | 40 |"), "two worlds of 20 trials: {text}");
    assert!(!text.contains("| one pair |"));
}

#[test]
fn a_split_population_shows_both_profiles_and_changes_the_world() {
    let whole = printed(&format!("{SMALL} 1"));
    let split = printed(&format!("{SMALL} 1 --split quarter-slow"));
    assert_eq!(parameter(&split, "current: flows"), "32");
    assert_eq!(parameter(&split, "quarter-slow: flows"), "16");
    let latency = |text: &str| text.split("## ").nth(1).unwrap_or_default().to_owned();
    assert_ne!(latency(&whole), latency(&split));
}
