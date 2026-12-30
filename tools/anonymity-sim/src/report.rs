//! Markdown tables.

use std::{
    collections::BTreeMap,
    fmt::{self, Write},
};

use crate::{
    adversary::{
        Advantage, Both, Chain, Level, Linking, Mailboxes, RankedUnit, play, rank_contacts, rivals,
        student_interval,
    },
    attack::{Attack, CANDIDATES, Plan, STRANGERS, Strangers},
    chain::{self, Tally},
    clients::{Population, World},
    known::KnownAnswer,
    parallel,
    profile::{CoverShape, Profile},
    random::derive,
    shapes::Learned,
    world::{
        Command, ConfigError, DAY_S, FlowId, Gateway, MailboxId, Message, Online, WorldConfig,
    },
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
    /// Trials of each metric in each world, but at most half of its pairs of contacts.
    pub trials: u32,
    /// Worlds to run at the same time; if not given, as many as the memory allows.
    /// It does not change the output.
    pub jobs: Option<usize>,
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
            worlds: 6,
            trials: run.trials,
            jobs: None,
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

/// How long real messages take, with those that never arrive.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Latency {
    /// Messages counted.
    pub messages: usize,
    /// Share of them that arrived.
    pub delivered: f64,
    /// Median, in seconds; infinite if half never arrived.
    pub median_s: f64,
    /// 90th percentile, in seconds; infinite if a tenth never arrived.
    pub p90_s: f64,
    /// Share of the messages counted whose first replica left more than 6 h after
    /// they were written, or never.
    pub first_replica_over_6h: f64,
}

impl Latency {
    /// Of the real messages written in the first half of a run of `days`, or until 3
    /// days before its end if that is later: the others may not have had the time.
    pub fn of(messages: &[Message], days: u32) -> Self {
        const LATE_S: f64 = 6.0 * 3600.0;
        let days = f64::from(days);
        let until = (days / 2.0).max(days - 3.0) * DAY_S;
        let counted = || messages.iter().filter(|m| !m.filler && m.written < until);
        let late = counted()
            .filter(|m| m.first_replica.is_none_or(|sent| sent - m.written > LATE_S))
            .count();
        let mut seconds: Vec<f64> =
            counted().map(|m| m.delivered.map_or(f64::INFINITY, |time| time - m.written)).collect();
        seconds.sort_by(f64::total_cmp);
        let arrived = seconds.iter().filter(|time| time.is_finite()).count();
        Self {
            messages: seconds.len(),
            delivered: arrived as f64 / seconds.len().max(1) as f64,
            median_s: quantile(&seconds, 0.5),
            p90_s: quantile(&seconds, 0.9),
            first_replica_over_6h: late as f64 / seconds.len().max(1) as f64,
        }
    }
}

/// What one adversary finds in one world.
pub(crate) struct Found {
    units: Vec<RankedUnit>,
    /// For each checkpoint.
    pub advantages: Vec<Both<Advantage>>,
    pub contact_ranks: Both<Vec<f64>>,
    messages: Vec<Message>,
    slog_cut: usize,
    /// The chains, if the units are chains, and how good their links are.
    pub chain: Option<(Chain, Tally)>,
    /// Deposits of each flow day of a real flow, and of a dummy one: the truth.
    deposits: [Vec<u32>; 2],
}

/// What one adversary finds in all the worlds.
struct Outcome {
    level: Level,
    linking: Linking,
    worlds: Vec<Found>,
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

    let adversaries: Vec<(Level, Linking)> = study
        .levels
        .iter()
        .flat_map(|level| study.linkings.iter().map(|linking| (*level, *linking)))
        .collect();
    let population = Population { config: study.config, other: study.split };
    // Every adversary meets the same worlds: they cost much less than the attack.
    let worlds = study.worlds as usize;
    let jobs = study.jobs.unwrap_or_else(|| jobs_in_memory(&population));
    let mut found = parallel::map_at_most(jobs, adversaries.len() * worlds, |index| {
        let ((level, linking), world) = (adversaries[index / worlds], (index % worlds) as u64);
        // The window and lookahead of chains, on the world the shapes come from.
        let linking = match linking {
            Linking::Chain(chain) => Linking::Chain(chain::learn(
                &population,
                chain.mailboxes,
                derive(study.seed, 2, world),
            )?),
            other => other,
        };
        let plan = Plan {
            level,
            linking,
            days,
            after_days: after_days.clone(),
            pairs: Vec::new(),
            ranked_units: study.trials as usize,
            // Learned again for each world, so that the worlds are independent.
            shapes: Learned::new(&population, level, linking, derive(study.seed, 2, world))?,
            seed: derive(study.seed, 1, world),
        };
        let mut found =
            attack_world(&population, derive(study.seed, 0, world), plan, study.trials)?;
        if index >= worlds {
            // The same as those of the first adversary.
            found.messages = Vec::new();
            found.deposits = [Vec::new(), Vec::new()];
        }
        Ok(found)
    })
    .into_iter();
    let mut outcomes = Vec::new();
    for (level, linking) in adversaries {
        let worlds = found.by_ref().take(worlds).collect::<Result<_, _>>()?;
        outcomes.push(Outcome { level, linking, worlds });
    }

    let messages: Vec<Message> = outcomes
        .first()
        .map(|outcome| outcome.worlds.iter().flat_map(|world| world.messages.clone()).collect())
        .unwrap_or_default();
    let mut text = String::new();
    // Writing to a String does not fail.
    let _ = write_study(&mut text, study, &Latency::of(&messages, days), &outcomes);
    Ok(text)
}

/// Runs a world and attacks it, on at most `trials` pairs that it adds to the plan.
pub(crate) fn attack_world(
    population: &Population,
    world_seed: u64,
    plan: Plan,
    trials: u32,
) -> Result<Found, ConfigError> {
    let mut world = World::new(population, world_seed)?;
    let flows = world.flows().to_vec();
    let strangers = Strangers::new(population.config.clients, &flows, plan.seed);
    let trials = strangers.trials(trials, false, plan.seed);
    let pairs = trials.iter().flat_map(|trial| rivals(&strangers, trial)).collect();
    let (after_days, seed) = (plan.after_days.clone(), plan.seed);
    let slog_cut = plan.shapes.all.slog_cut();
    let chain = match plan.linking {
        Linking::Chain(chain) => Some(chain),
        _ => None,
    };
    let mut attack = Attack::new(Plan { pairs, ..plan }, population.laws(), &flows);
    let mut flow_days: BTreeMap<(u32, FlowId), u32> = BTreeMap::new();
    while world.next_day() {
        for request in world.requests().filter(|request| request.seen.command == Command::Deposit) {
            *flow_days.entry((request.truth.day, request.truth.flow)).or_default() += 1;
        }
        attack.watch(world.requests());
        attack.settle(world.known_until(), world.oldest_open_day());
    }
    let mut deposits = [Vec::new(), Vec::new()];
    for ((_, flow), count) in flow_days {
        deposits[usize::from(flows[flow.0 as usize].real)].push(count);
    }
    let findings = attack.finish();
    let last = after_days.len().saturating_sub(1);
    Ok(Found {
        advantages: play(&findings, &trials, &after_days, seed),
        contact_ranks: rank_contacts(&findings, &strangers, &trials, last),
        units: findings.ranked,
        messages: world.into_mail(),
        slog_cut,
        chain: chain.map(|chain| (chain, findings.links)),
        deposits,
    })
}

/// How many worlds fit in the memory that is free now, with some margin.
fn jobs_in_memory(population: &Population) -> usize {
    /// Measured: requests of about three days, in all the forms they take.
    const BYTES_PER_DAILY_FRAME: f64 = 400.0;
    const BYTES_PER_WORLD: f64 = 1e8;
    let clients = population.config.clients;
    let frames: f64 = (0..clients.min(2))
        .map(|client| population.profile(client))
        .map(|profile| profile.deposits_per_day + profile.reads_per_day)
        .fold(0.0, f64::max);
    let world = BYTES_PER_WORLD + frames * clients as f64 * BYTES_PER_DAILY_FRAME;
    let free = std::fs::read_to_string("/proc/meminfo").ok().and_then(|text| {
        let line = text.lines().find_map(|line| line.strip_prefix("MemAvailable:"))?;
        line.split_whitespace().next()?.parse::<f64>().ok()
    });
    // In kB; one world at a time where nobody says.
    let fit = free.unwrap_or_default() * 1024.0 * 0.8 / world;
    (fit as usize).clamp(1, parallel::cores())
}

impl Outcome {
    /// The advantages in all the worlds at a checkpoint, and the interval of the
    /// largest across the worlds.
    fn advantage(&self, checkpoint: usize) -> (Both<Advantage>, Option<(f64, f64)>) {
        let of = |statistic: fn(&Both<Advantage>) -> Advantage| {
            let worlds: Vec<Advantage> =
                self.worlds.iter().map(|world| statistic(&world.advantages[checkpoint])).collect();
            let total = Advantage {
                days: worlds.first().map_or(0, |world| world.days),
                trials: worlds.iter().map(|world| world.trials).sum(),
                right: worlds.iter().map(|world| world.right).sum(),
            };
            let values: Vec<f64> = worlds.iter().map(Advantage::value).collect();
            (total, student_interval(&values))
        };
        let (score, ratio, slog) =
            (of(|both| both.log_score), of(|both| both.likelihood_ratio), of(|both| both.slog));
        let both = Both { log_score: score.0, likelihood_ratio: ratio.0, slog: slog.0 };
        // That of the statistic that `headline` chooses.
        let mut best = score;
        for other in [ratio, slog] {
            if other.0.value() > best.0.value() {
                best = other;
            }
        }
        (both, best.1)
    }

    /// The cut of Slog of one world; of several, the most common one, the smallest of
    /// those tied, and the cut of each world.
    fn slog_cuts(&self) -> String {
        let cuts: Vec<usize> = self.worlds.iter().map(|world| world.slog_cut).collect();
        if let [cut] = cuts.as_slice() {
            return cut.to_string();
        }
        let times = |cut: &usize| cuts.iter().filter(|other| *other == cut).count();
        let most = cuts.iter().map(times).max().unwrap_or_default();
        let common = cuts.iter().copied().filter(|cut| times(cut) == most).min();
        let each: Vec<String> = cuts.iter().map(usize::to_string).collect();
        format!("per world (most common {}): {}", common.unwrap_or_default(), each.join(", "))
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
            Linking::Chain(_) => "chain",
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
    format!("{} | {:.0} | {share:.3} |", ranks.len(), quantile(&ranks, 0.5))
}

fn write_study(
    text: &mut String,
    study: &Study,
    latency: &Latency,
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
    writeln!(text, "| trials per world, correlated, at most | {} |", study.trials)?;
    write_profile(text, config, &config.profile)?;
    if let Some(other) = &study.split {
        write_profile(text, config, other)?;
    }

    writeln!(text, "\n## Latency\n")?;
    writeln!(text, "Messages written early enough to arrive before the end.\n")?;
    writeln!(
        text,
        "| Messages | Delivered | Median, s | p90, s | First replica after 6 h |\n\
         |---|---|---|---|---|"
    )?;
    let seconds = |time: f64| match time {
        _ if time.is_infinite() => "never".to_owned(),
        _ if time.is_nan() => "-".to_owned(),
        _ => format!("{time:.0}"),
    };
    let Latency { messages, delivered, median_s, p90_s, first_replica_over_6h } = *latency;
    let (median, p90) = (seconds(median_s), seconds(p90_s));
    // Only a uniform cover makes a replica wait for its flow.
    let uniform = [Some(&config.profile), study.split.as_ref()]
        .into_iter()
        .flatten()
        .any(|profile| profile.cover && profile.cover_shape == CoverShape::Uniform);
    let late = if uniform { format!("{first_replica_over_6h:.4}") } else { "-".to_owned() };
    writeln!(text, "| {messages} | {delivered:.4} | {median} | {p90} | {late} |")?;

    writeln!(text, "\n## Deposits per unit\n")?;
    writeln!(
        text,
        "Flow days with a deposit, in all the mailboxes: the truth, not given to the attack.\n"
    )?;
    writeln!(text, "| Flows | Units | Mean | p10 | p50 | p90 |\n|---|---|---|---|---|---|")?;
    let worlds = outcomes.first().map(|outcome| outcome.worlds.as_slice()).unwrap_or_default();
    for (name, real) in [("real", true), ("dummy", false)] {
        let mut counts: Vec<f64> = worlds
            .iter()
            .flat_map(|world| &world.deposits[usize::from(real)])
            .map(|count| f64::from(*count))
            .collect();
        counts.sort_by(f64::total_cmp);
        let mean = counts.iter().sum::<f64>() / counts.len().max(1) as f64;
        if counts.is_empty() {
            writeln!(text, "| {name} | 0 | - | - | - | - |")?;
            continue;
        }
        let [p10, p50, p90] = [0.1, 0.5, 0.9].map(|share| quantile(&counts, share));
        writeln!(text, "| {name} | {} | {mean:.2} | {p10} | {p50} | {p90} |", counts.len())?;
    }

    let chained: Vec<&Outcome> =
        outcomes.iter().filter(|o| matches!(o.linking, Linking::Chain(_))).collect();
    if !chained.is_empty() {
        write_linking(text, &chained)?;
    }

    writeln!(text, "\n## M1: rank of the reader of a unit among all clients\n")?;
    if config.clients > CANDIDATES {
        writeln!(
            text,
            "On a sample of units, each against {CANDIDATES} clients, with the rank scaled to all."
        )?;
        writeln!(text, "First: among those {CANDIDATES}.\n")?;
    } else {
        writeln!(text, "On a sample of units.\n")?;
    }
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
            let units = outcome
                .worlds
                .iter()
                .flat_map(|world| &world.units)
                .filter(|unit| (from..=to).contains(&unit.reads));
            let ranks: Vec<f64> = units.map(|unit| unit.rank).collect();
            if name == "all" || !ranks.is_empty() {
                writeln!(text, "{} {name} | {}", outcome.label(), describe(ranks))?;
            }
        }
    }

    writeln!(text, "\n## M2: telling a contact from a stranger\n")?;
    writeln!(
        text,
        "The headline is the best of the three, chosen on these same trials: it is slightly \
         biased upwards. Its interval is across worlds."
    )?;
    writeln!(
        text,
        "Slog keeps the units with at most \"Slog cut\" deposits. Each world uses its own cut, \
         learned with its shapes; with several worlds the table gives the most common one and \
         the cut of each world, in their order.\n"
    )?;
    writeln!(
        text,
        "| Adversary | Linking | Days | Trials | Log score | Likelihood ratio | Slog | Slog cut \
         | Headline | 95% interval |"
    )?;
    writeln!(text, "|---|---|---|---|---|---|---|---|---|---|")?;
    for outcome in outcomes {
        let checkpoints = outcome.worlds.first().map_or(0, |world| world.advantages.len());
        let cut = outcome.slog_cuts();
        for (both, interval) in (0..checkpoints).map(|checkpoint| outcome.advantage(checkpoint)) {
            let headline = both.headline();
            let interval = interval
                .map_or_else(|| "-".to_owned(), |(low, high)| format!("{low:.3} to {high:.3}"));
            writeln!(
                text,
                "{} {} | {} | {:.3} | {:.3} | {:.3} | {cut} | {:.3} | {interval} |",
                outcome.label(),
                headline.days,
                headline.trials,
                both.log_score.value(),
                both.likelihood_ratio.value(),
                both.slog.value(),
                headline.value()
            )?;
        }
    }

    writeln!(text, "\n## M3: rank of a contact among at most {STRANGERS} strangers\n")?;
    writeln!(text, "| Adversary | Linking | Statistic | Trials | Median rank | First |")?;
    writeln!(text, "|---|---|---|---|---|---|")?;
    for outcome in outcomes {
        let ranks = |statistic: fn(&Both<Vec<f64>>) -> &Vec<f64>| -> Vec<f64> {
            let worlds = outcome.worlds.iter();
            worlds.flat_map(|world| statistic(&world.contact_ranks)).copied().collect()
        };
        for (name, ranks) in [
            ("log score", ranks(|both| &both.log_score)),
            ("likelihood ratio", ranks(|both| &both.likelihood_ratio)),
            ("slog", ranks(|both| &both.slog)),
        ] {
            writeln!(text, "{} {name} | {}", outcome.label(), describe(ranks))?;
        }
    }
    Ok(())
}

/// A share, with its first digits even if it is small.
fn small(share: f64) -> String {
    if share > 0.0 && share < 1e-3 { format!("{share:.2e}") } else { format!("{share:.4}") }
}

/// How good the links of chains are, against the truth, over all the worlds.
fn write_linking(text: &mut String, outcomes: &[&Outcome]) -> fmt::Result {
    writeln!(text, "\n## Linking\n")?;
    writeln!(
        text,
        "Chains made from the mailbox events alone, judged against the truth. A link is \
         correct if it goes to a slot of the next counter of the same flow day. The window \
         and the lookahead are learned in each world: one value if all agree, else one per world.\n"
    )?;
    writeln!(
        text,
        "| Adversary | Mailboxes | Window, min | Lookahead, min | Links | Precision | Recall \
         | Mean chain length | Mixed chains |"
    )?;
    writeln!(text, "|---|---|---|---|---|---|---|---|---|")?;
    for outcome in outcomes {
        let chains: Vec<(Chain, Tally)> = outcome.worlds.iter().filter_map(|w| w.chain).collect();
        let mut tally = Tally::default();
        chains.iter().for_each(|(_, own)| tally.add(own));
        let quality = tally.quality();
        let minutes = |of: fn(&Chain) -> u32| {
            let each: Vec<String> =
                chains.iter().map(|(chain, _)| (of(chain) / 60).to_string()).collect();
            if each.windows(2).all(|pair| pair[0] == pair[1]) {
                each.first().cloned().unwrap_or_default()
            } else {
                each.join(", ")
            }
        };
        let mailboxes = match chains.first().map(|(chain, _)| chain.mailboxes) {
            Some(Mailboxes::One) => "one",
            _ => "all",
        };
        let level = outcome.label();
        let level = level.trim_start_matches("| ").split(" |").next().unwrap_or_default();
        writeln!(
            text,
            "| {level} | {mailboxes} | {} | {} | {} | {} | {} | {:.3} | {:.4} |",
            minutes(|chain| chain.window_s),
            minutes(|chain| chain.lookahead_s),
            quality.links,
            small(quality.precision()),
            small(quality.recall()),
            quality.mean_chain_length,
            quality.mixed_chains,
        )?;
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
    let shape = match profile.cover_shape {
        CoverShape::Legacy => "legacy",
        CoverShape::Uniform => "uniform",
    };
    writeln!(text, "| {name}: cover shape | {shape} |")?;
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
            .flat_map(|day| plan.pairs.iter().map(move |pair| findings.statistics(day, *pair)));
        let both = totals.flat_map(|both| [both.log_score, both.likelihood_ratio]);
        (both.collect(), findings.ranked.clone())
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
                        shapes: Learned::new(&population, level, linking, 8)?,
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
