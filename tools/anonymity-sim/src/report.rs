//! Markdown tables.

use std::fmt::{self, Write};

use crate::{
    adversary::{Advantage, Level, Linking, RankedUnit, play, rank_contacts, rivals},
    attack::{Attack, Plan, Strangers},
    clients::{Population, World},
    known::KnownAnswer,
    profile::Profile,
    random::derive,
    world::{ConfigError, Gateway, MailboxId, Online, WorldConfig, latencies},
};

/// A run asked for on the command line.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Run {
    /// The scenario: a named profile.
    pub profile: Profile,
    /// Number of clients.
    pub clients: usize,
    /// Days simulated.
    pub days: u32,
    /// Trials of each metric.
    pub trials: u32,
    /// The only source of randomness.
    pub seed: u64,
}

/// A run with everything that has a usual value.
#[derive(Debug, Clone, PartialEq)]
pub struct Study {
    /// The clients and their world.
    pub config: WorldConfig,
    /// The profile of half of the clients, if not all have the same.
    pub split: Option<Profile>,
    /// Independent worlds. The trials in one world are correlated.
    pub worlds: u32,
    /// Trials of each metric in each world.
    pub trials: u32,
    /// Days after which the adversary guesses. Those after the end are ignored.
    pub after_days: Vec<u32>,
    /// Who watches.
    pub levels: Vec<Level>,
    /// What it can link.
    pub linkings: Vec<Linking>,
    /// The only source of randomness.
    pub seed: u64,
}

/// One mailbox and one gateway: all are alike, so the choice does not matter.
pub const ONE_PAIR: Level = Level::OnePair { mailbox: MailboxId(0), gateway: Gateway(0) };

impl From<Run> for Study {
    fn from(run: Run) -> Self {
        Self {
            config: WorldConfig {
                profile: run.profile,
                clients: run.clients,
                contacts: 5,
                messages_per_day: 2.0,
                days: run.days,
                online: Online::Always,
            },
            split: None,
            worlds: 1,
            trials: run.trials,
            after_days: vec![1, 7, 30],
            levels: vec![Level::LinksAndMailboxes, Level::AllEdges, ONE_PAIR],
            linkings: vec![Linking::Slot, Linking::FlowDay],
            seed: run.seed,
        }
    }
}

/// Runs a scenario and gives bytes per day, latency and the metrics as Markdown.
/// The same run gives the same bytes.
///
/// # Errors
///
/// If no world has these parameters.
pub fn run(run: &Run) -> Result<String, ConfigError> {
    study(&Study::from(*run))
}

/// What one adversary finds in all the worlds.
struct Outcome {
    level: Level,
    linking: Linking,
    units: Vec<RankedUnit>,
    /// For each checkpoint.
    advantages: Vec<Advantage>,
    contact_ranks: Vec<f64>,
}

/// Runs a scenario with all its options. It keeps in memory only the days whose
/// slots are still in use.
///
/// # Errors
///
/// If no world has these parameters.
pub fn study(study: &Study) -> Result<String, ConfigError> {
    let days = study.config.days;
    let mut after_days: Vec<u32> =
        study.after_days.iter().copied().filter(|day| (1..days).contains(day)).collect();
    after_days.push(days);
    after_days.sort_unstable();
    after_days.dedup();

    let mut latency = Vec::new();
    let mut outcomes = Vec::new();
    for &level in &study.levels {
        for &linking in &study.linkings {
            let mut outcome = Outcome {
                level,
                linking,
                units: Vec::new(),
                advantages: Vec::new(),
                contact_ranks: Vec::new(),
            };
            // The same worlds for all: they cost much less than the attack.
            for world in 0..study.worlds {
                let seen = outcome.add_world(study, &after_days, u64::from(world))?;
                if outcomes.is_empty() {
                    latency.extend(seen);
                }
            }
            outcomes.push(outcome);
        }
    }
    latency.sort_by(f64::total_cmp);
    let mut text = String::new();
    // Writing to a String does not fail.
    let _ = write_study(&mut text, study, &latency, &outcomes);
    Ok(text)
}

impl Outcome {
    /// Attacks one world and gives its latencies.
    fn add_world(
        &mut self,
        study: &Study,
        after_days: &[u32],
        index: u64,
    ) -> Result<Vec<f64>, ConfigError> {
        let population = Population { config: study.config, other: study.split };
        let (world_seed, seed) = (derive(study.seed, 0, index), derive(study.seed, 1, index));
        let mut world = World::new(&population, world_seed)?;
        let flows = world.flows().to_vec();
        let strangers = Strangers::new(study.config.clients, &flows, seed);
        let trials = strangers.trials(study.trials, false, seed);
        let compared = trials.iter().map(|trial| (trial.writer, trial.stranger));
        let plan = Plan {
            level: self.level,
            linking: self.linking,
            days: study.config.days,
            profiles: 1 + usize::from(study.split.is_some()),
            after_days: after_days.to_vec(),
            pairs: trials
                .iter()
                .flat_map(|trial| rivals(&strangers, trial))
                .chain(compared)
                .collect(),
            ranked_units: study.trials as usize,
            seed,
        };
        let mut attack = Attack::new(plan, population.laws(), &flows);
        while world.next_day() {
            attack.watch(world.requests());
            attack.settle(world.known_until(), world.oldest_open_day());
        }
        let findings = attack.finish();

        let last = after_days.len().saturating_sub(1);
        self.contact_ranks.extend(rank_contacts(&findings, &strangers, &trials, last));
        let advantages = play(&findings, &trials, after_days, seed);
        if self.advantages.is_empty() {
            self.advantages = advantages;
        } else {
            for (sum, more) in self.advantages.iter_mut().zip(advantages) {
                sum.trials += more.trials;
                sum.right += more.right;
            }
        }
        self.units.extend(findings.ranked);
        Ok(latencies(world.messages()))
    }

    fn label(&self) -> String {
        let level = match self.level {
            Level::LinksAndMailboxes => "links and mailboxes",
            Level::AllEdges => "all edges",
            Level::OnePair { .. } => "one pair",
        };
        let linking = match self.linking {
            Linking::Slot => "slot",
            Linking::FlowDay => "flow day",
        };
        format!("| {level} | {linking} |")
    }
}

/// The value below which a share of the sorted values lies.
fn quantile(sorted: &[f64], share: f64) -> f64 {
    let index = (sorted.len() as f64 * share) as usize;
    sorted.get(index.min(sorted.len().saturating_sub(1))).copied().unwrap_or(f64::NAN)
}

/// Count, median and share of first places.
fn describe(mut ranks: Vec<f64>) -> String {
    ranks.sort_by(f64::total_cmp);
    let first = ranks.iter().filter(|rank| **rank == 1.0).count();
    let share = first as f64 / ranks.len().max(1) as f64;
    if ranks.is_empty() {
        return "0 | - | - |".to_owned();
    }
    format!("{} | {} | {share:.3} |", ranks.len(), quantile(&ranks, 0.5))
}

fn write_study(
    text: &mut String,
    study: &Study,
    latency: &[f64],
    outcomes: &[Outcome],
) -> fmt::Result {
    let config = &study.config;
    writeln!(text, "# {}\n", config.profile.name)?;
    writeln!(text, "| Parameter | Value |\n|---|---|")?;
    writeln!(text, "| seed | {} |", study.seed)?;
    writeln!(text, "| clients | {} |", config.clients)?;
    writeln!(text, "| days | {} |", config.days)?;
    writeln!(text, "| contacts of each client | {} |", config.contacts)?;
    writeln!(text, "| messages per day and real flow | {} |", config.messages_per_day)?;
    match config.online {
        Online::Always => writeln!(text, "| online | always |")?,
        Online::Sessions { online_fraction, mean_online_s } => writeln!(
            text,
            "| online | {online_fraction} of the time, {mean_online_s} s on average |"
        )?,
    }
    writeln!(text, "| worlds | {} |", study.worlds)?;
    writeln!(text, "| trials per world, correlated | {} |", study.trials)?;
    write_profile(text, config, &config.profile)?;
    if let Some(other) = &study.split {
        write_profile(text, config, other)?;
    }

    writeln!(text, "\n## Latency\n")?;
    writeln!(text, "| Messages received | Median, s | p90, s |\n|---|---|---|")?;
    let (median, p90) = (quantile(latency, 0.5), quantile(latency, 0.9));
    writeln!(text, "| {} | {median:.0} | {p90:.0} |", latency.len())?;

    writeln!(text, "\n## M1: rank of the reader of a unit among all clients\n")?;
    writeln!(text, "| Adversary | Linking | Reads | Units | Median rank | First |")?;
    writeln!(text, "|---|---|---|---|---|---|")?;
    for outcome in outcomes {
        for (name, from, to) in [
            ("all", 1, usize::MAX),
            ("1", 1, 1),
            ("2-4", 2, 4),
            ("5-9", 5, 9),
            ("10-19", 10, 19),
            ("20-49", 20, 49),
            ("50 or more", 50, usize::MAX),
        ] {
            let units = outcome.units.iter().filter(|unit| (from..=to).contains(&unit.reads));
            let ranks: Vec<f64> = units.map(|unit| unit.rank).collect();
            if name == "all" || !ranks.is_empty() {
                writeln!(text, "{} {name} | {}", outcome.label(), describe(ranks))?;
            }
        }
    }

    writeln!(text, "\n## M2: telling a contact from a stranger\n")?;
    writeln!(text, "| Adversary | Linking | Days | Trials | Advantage | 95% interval |")?;
    writeln!(text, "|---|---|---|---|---|---|")?;
    for outcome in outcomes {
        for advantage in &outcome.advantages {
            let (low, high) = advantage.interval();
            writeln!(
                text,
                "{} {} | {} | {:.3} | {low:.3} to {high:.3} |",
                outcome.label(),
                advantage.days,
                advantage.trials,
                advantage.value()
            )?;
        }
    }

    writeln!(text, "\n## M3: rank of a contact among at most 200 strangers\n")?;
    writeln!(text, "| Adversary | Linking | Trials | Median rank | First |")?;
    writeln!(text, "|---|---|---|---|---|")?;
    for outcome in outcomes {
        writeln!(text, "{} {}", outcome.label(), describe(outcome.contact_ranks.clone()))?;
    }
    Ok(())
}

fn write_profile(text: &mut String, config: &WorldConfig, profile: &Profile) -> fmt::Result {
    let name = profile.name;
    writeln!(
        text,
        "| {name}: deposits, reads per day | {}, {} |",
        profile.deposits_per_day, profile.reads_per_day
    )?;
    writeln!(text, "| {name}: flows | {} |", profile.flows)?;
    writeln!(
        text,
        "| {name}: mean hop, route cap | {} s, {} s |",
        profile.hop_delay_s,
        profile.route_cap_hops * profile.hop_delay_s
    )?;
    writeln!(text, "| {name}: hold, cap | {} s, {} s |", profile.hold_mean_s, profile.hold_cap_s)?;
    writeln!(
        text,
        "| {name}: frame up, down | {} B, {} B × {} |",
        profile.up_frame_bytes, profile.down_frame_bytes, profile.down_factor
    )?;
    writeln!(text, "| {name}: cover | {} |", if profile.cover { "yes" } else { "no" })?;
    let (up, down) = bytes_per_day(config, profile);
    writeln!(text, "| {name}: MB per day online, up | {:.2} |", up / 1e6)?;
    writeln!(text, "| {name}: MB per day online, down | {:.2} |", down / 1e6)
}

/// Bytes up and down of a client always online. Without cover only the real flows
/// make traffic: two replicas for each message, and their share of the reads.
fn bytes_per_day(config: &WorldConfig, profile: &Profile) -> (f64, f64) {
    if profile.cover {
        return (profile.up_bytes_per_day(), profile.down_bytes_per_day());
    }
    let contacts = config.contacts as f64;
    let deposits = 2.0 * contacts * config.messages_per_day;
    let requests = deposits + profile.reads_per_day * contacts / profile.flows as f64;
    (profile.up_bytes(requests), profile.down_bytes(requests))
}

/// The known answers as Markdown: known answer, measured, pass.
pub fn validation(answers: &[KnownAnswer]) -> String {
    let mut text =
        String::from("| Check | Known answer | Measured | Result |\n|---|---|---|---|\n");
    for KnownAnswer { name, expected, measured, pass } in answers {
        let result = if *pass { "pass" } else { "FAIL" };
        let _ = writeln!(text, "| {name} | {expected} | {measured} | {result} |");
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{attack::Findings, world::simulate};

    /// Totals and reader ranks.
    fn summary(findings: &Findings, plan: &Plan) -> (Vec<f64>, Vec<RankedUnit>) {
        let checkpoints = 0..plan.after_days.len();
        let totals = checkpoints
            .flat_map(|day| plan.pairs.iter().map(move |pair| findings.total(day, *pair)));
        (totals.collect(), findings.ranked.clone())
    }

    #[test]
    fn day_by_day_the_attack_finds_what_it_finds_on_the_whole_trace() -> Result<(), ConfigError> {
        let sessions = Online::Sessions { online_fraction: 0.4, mean_online_s: 7200.0 };
        for (name, online) in
            [("current", Online::Always), ("half-slow", sessions), ("no-protection", sessions)]
        {
            let config = WorldConfig {
                profile: Profile::named(name).unwrap_or(Profile::CURRENT),
                clients: 20,
                contacts: 5,
                messages_per_day: 2.0,
                days: 4,
                online,
            };
            let population = Population { config, other: None };
            for level in [Level::AllEdges, ONE_PAIR] {
                for linking in [Linking::Slot, Linking::FlowDay] {
                    let whole = simulate(&config, 5)?;
                    let flows = &whole.truth.flows;
                    let trials = Strangers::new(20, flows, 6).trials(20, false, 6);
                    assert_eq!(trials.len(), 20);
                    let plan = Plan {
                        level,
                        linking,
                        days: 4,
                        profiles: 1,
                        after_days: vec![1, 3, 4],
                        pairs: trials.iter().map(|t| (t.writer, t.candidate)).collect(),
                        ranked_units: 40,
                        seed: 7,
                    };
                    let attack = || Attack::new(plan.clone(), population.laws(), flows);

                    let mut at_once = attack();
                    at_once.watch(whole.requests());
                    let at_once = summary(&at_once.finish(), &plan);

                    let mut by_day = attack();
                    let mut settled_early = false;
                    let mut world = World::new(&population, 5)?;
                    for day in 1.. {
                        if !world.next_day() {
                            break;
                        }
                        by_day.watch(world.requests());
                        by_day.settle(world.known_until(), world.oldest_open_day());
                        settled_early |= by_day.open_days() < day;
                    }
                    let by_day = summary(&by_day.finish(), &plan);

                    assert!(settled_early, "nothing was forgotten");
                    assert_eq!(by_day.1, at_once.1);
                    for (one, other) in by_day.0.iter().zip(&at_once.0) {
                        assert!((one - other).abs() <= 1e-6 * (1.0 + one.abs()), "{one} {other}");
                    }
                }
            }
        }
        Ok(())
    }
}
