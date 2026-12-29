//! The command line and its tables.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

use std::process::{Command, Output};

use anonymity_sim::{
    known::KnownAnswer,
    report::{Latency, validation},
    world::{DAY_S, FlowId, Message},
};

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
        let options =
            "--seed 1 --users 10 --days 1 --trials 5 --worlds 1 --level links --linkage slot";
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

/// The cells of the rows of a section, by the name of their column.
fn cells(text: &str, section: &str, column: &str) -> Vec<String> {
    let body = text.split("\n## ").find(|part| part.starts_with(section)).unwrap_or_default();
    let split = |line: &str| -> Vec<String> {
        line.trim_matches('|').split('|').map(|cell| cell.trim().to_owned()).collect()
    };
    let mut rows = body.lines().filter(|line| line.starts_with('|')).map(split);
    let header = rows.next().unwrap_or_default();
    let place = header.iter().position(|name| name == column);
    let place = place.unwrap_or_else(|| panic!("no column {column} in {body}"));
    rows.skip(1).map(|row| row[place].clone()).collect()
}

const FAST: &str = "run --scenario no-protection --users 20 --days 2 --seed 1 --trials 20 \
                    --level links --linkage slot";

#[test]
fn the_headline_is_the_larger_of_the_two_statistics_and_both_are_printed() {
    let text = printed(&format!("{FAST} --worlds 3"));
    let numbers = |column| -> Vec<f64> {
        cells(&text, "M2", column).iter().map(|cell| cell.parse().unwrap()).collect()
    };
    let (score, ratio) = (numbers("Log score"), numbers("Likelihood ratio"));
    assert_eq!(score.len(), 2, "one row after each of 1 and 2 days");
    let larger: Vec<f64> = score.iter().zip(&ratio).map(|(a, b)| a.max(*b)).collect();
    assert_eq!(numbers("Headline"), larger);
    assert_ne!(score, ratio);
    assert_eq!(cells(&text, "M3", "Statistic"), ["log score", "likelihood ratio"]);
}

#[test]
fn an_interval_needs_more_than_one_world() {
    let one = printed(&format!("{FAST} --worlds 1"));
    assert_eq!(cells(&one, "M2", "95% interval"), ["-", "-"]);
    let three = printed(&format!("{FAST} --worlds 3"));
    for (interval, headline) in
        cells(&three, "M2", "95% interval").iter().zip(cells(&three, "M2", "Headline"))
    {
        let (low, high) = interval.split_once(" to ").unwrap();
        let [low, high, middle] = [low, high, &headline].map(|x| x.parse::<f64>().unwrap());
        assert!(low <= middle && middle <= high, "{middle} is not in {interval}");
    }
}

#[test]
fn a_run_has_six_worlds_unless_told_otherwise() {
    assert_eq!(parameter(&printed(FAST), "worlds"), "6");
}

#[test]
fn a_world_gives_at_most_half_as_many_trials_as_it_has_pairs_of_contacts() {
    // 20 clients write to 5 contacts each: 100 pairs.
    let text = printed(&format!("{FAST} --worlds 2 --trials 1000"));
    assert_eq!(cells(&text, "M2", "Trials"), ["100", "100"]);
    assert_eq!(cells(&text, "M3", "Trials"), ["100", "100"]);
}

#[test]
fn clients_almost_never_online_do_not_stop_the_simulator() {
    let text = printed(
        "run --scenario current --users 40 --days 10 --trials 5 --level links --linkage slot \
         --seed 1 --online-fraction 0.1 --worlds 1",
    );
    let delivered: f64 = cells(&text, "Latency", "Delivered")[0].parse().unwrap();
    assert!(delivered > 0.0 && delivered < 1.0, "{delivered}");
}

/// `count` messages written on a day, of which the first `delivered` arrive after 100 s.
fn messages(day: f64, count: usize, delivered: usize) -> Vec<Message> {
    let written = day * DAY_S;
    let message = |index| Message {
        flow: FlowId(0),
        written,
        delivered: (index < delivered).then_some(written + 100.0),
        deliveries: u32::from(index < delivered),
    };
    (0..count).map(message).collect()
}

#[test]
fn a_message_never_delivered_has_an_infinite_latency() {
    for (delivered, median, p90) in [
        (100, 100.0, 100.0),
        (95, 100.0, 100.0),
        (80, 100.0, f64::INFINITY),
        (40, f64::INFINITY, f64::INFINITY),
    ] {
        let latency = Latency::of(&messages(0.5, 100, delivered), 10);
        assert_eq!(latency.messages, 100);
        assert!((latency.delivered - delivered as f64 / 100.0).abs() < 1e-12);
        assert!((latency.median_s - median).abs() < 1e-6 || latency.median_s == median);
        assert!((latency.p90_s - p90).abs() < 1e-6 || latency.p90_s == p90);
    }
}

#[test]
fn messages_written_too_late_to_arrive_do_not_count_in_the_latency() {
    // Half of a short run; all but three days of a long one.
    for (days, counted, ignored) in [(4, 1.9, 2.1), (10, 6.9, 7.1)] {
        let mut all = messages(counted, 10, 10);
        all.extend(messages(ignored, 30, 0));
        let latency = Latency::of(&all, days);
        assert_eq!((latency.messages, latency.delivered), (10, 1.0), "{days} days");
    }
    assert_eq!(Latency::of(&[], 4).messages, 0);
}
