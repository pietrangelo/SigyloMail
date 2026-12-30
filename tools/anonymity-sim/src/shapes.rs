//! How many deposits and reads a unit has: it tells real flows from dummy ones.

use std::collections::{BTreeMap, HashMap};

use crate::{
    adversary::{Level, Linking, rivals},
    attack::{Attack, Plan, Strangers, rank},
    chain::{Read, chain_units},
    clients::{Population, World},
    random::derive,
    world::{Command, ConfigError, MailboxId, Request, WorldConfig},
};

/// The cuts among which Slog chooses: units with more deposits are left out.
pub const SLOG_CUTS: [usize; 13] = [2, 3, 4, 5, 6, 8, 10, 12, 16, 20, 30, 40, 1000];

/// Shapes a unit can have.
pub const SHAPES: usize = 100;
/// The world to learn from is large enough with these.
const CLIENTS: usize = 100;
const DAYS: u32 = 7;

/// The shape of a unit: `10 * b(deposits) + b(reads)`, with `b(0) = 0` and
/// `b(n) = min(1 + floor(log2 n), 9)`.
pub fn shape(deposits: usize, reads: usize) -> usize {
    let bits = |count: usize| count.checked_ilog2().map_or(0, |log| (log as usize + 1).min(9));
    10 * bits(deposits) + bits(reads)
}

/// The label of the unit of a request. That of a flow day is unique with the day.
pub fn unit(request: &Request, linking: Linking) -> u64 {
    match linking {
        Linking::Slot | Linking::Chain(_) => request.seen.slot.0,
        Linking::FlowDay => u64::from(request.truth.flow.0) << 32 | u64::from(request.truth.day),
    }
}

/// How often the units of real and of dummy flows have each shape.
#[derive(Debug, Clone, PartialEq)]
pub struct Shapes {
    real: Vec<f64>,
    dummy: Vec<f64>,
    /// The advantage of Slog with each cut on the world they come from.
    slog: Vec<(usize, f64)>,
}

/// The shapes in a population.
#[derive(Debug, Clone, PartialEq)]
pub struct Learned {
    /// Of all flows.
    pub all: Shapes,
    /// Of those that the clients of each profile read.
    pub of_readers: Vec<Shapes>,
}

impl Shapes {
    /// Learns them, as `level` sees them, from a world of its own with at most 100
    /// clients and 7 days: the profile is public, so the adversary can run it.
    /// `seed` must not be that of the world under attack.
    ///
    /// # Errors
    ///
    /// If no world has these parameters.
    pub fn learn(
        config: &WorldConfig,
        level: Level,
        linking: Linking,
        seed: u64,
    ) -> Result<Self, ConfigError> {
        let population = Population { config: *config, other: None };
        Learned::new(&population, level, linking, seed).map(|learned| learned.all)
    }

    /// The share of the units with a deposit, of real or of dummy flows, that have a
    /// shape. One unit of each shape is added to those counted.
    pub fn share(&self, real: bool, shape: usize) -> f64 {
        if real { self.real[shape] } else { self.dummy[shape] }
    }

    /// The cut of [`SLOG_CUTS`] for which Slog had the largest advantage on the
    /// world the shapes were learned from, the smallest of those tied; without that
    /// world, the largest cut.
    pub fn slog_cut(&self) -> usize {
        let best =
            self.slog.iter().map(|(_, advantage)| *advantage).fold(f64::NEG_INFINITY, f64::max);
        let first = self.slog.iter().find(|(_, advantage)| *advantage == best);
        first.map_or(SLOG_CUTS[SLOG_CUTS.len() - 1], |(cut, _)| *cut)
    }

    /// The advantage of Slog for each of [`SLOG_CUTS`] on that world, in their order.
    pub fn slog_advantages(&self) -> Vec<(usize, f64)> {
        self.slog.clone()
    }

    /// All shapes alike.
    pub(crate) fn unknown() -> Self {
        Self::of(&[[0; SHAPES]; 2])
    }

    fn of(counts: &[[usize; SHAPES]; 2]) -> Self {
        let shares = |counts: &[usize; SHAPES]| {
            let total = (counts.iter().sum::<usize>() + SHAPES) as f64;
            counts.iter().map(|count| (count + 1) as f64 / total).collect()
        };
        Self { dummy: shares(&counts[0]), real: shares(&counts[1]), slog: Vec::new() }
    }
}

impl Learned {
    /// See [`Shapes::learn`].
    pub fn new(
        population: &Population,
        level: Level,
        linking: Linking,
        seed: u64,
    ) -> Result<Self, ConfigError> {
        Self::learn(population, level, linking, seed, true)
    }

    /// The same without the cut of Slog, which is then the largest: quicker.
    pub(crate) fn without_slog(
        population: &Population,
        level: Level,
        linking: Linking,
        seed: u64,
    ) -> Result<Self, ConfigError> {
        Self::learn(population, level, linking, seed, false)
    }

    fn learn(
        population: &Population,
        level: Level,
        linking: Linking,
        seed: u64,
        slog: bool,
    ) -> Result<Self, ConfigError> {
        let mut population = *population;
        let config = &mut population.config;
        // Many contacts need more clients.
        config.clients = config.clients.min(CLIENTS.max(config.contacts + 1));
        config.days = config.days.min(DAYS);

        let mut world = World::new(&population, seed)?;
        let flows = world.flows().to_vec();
        // Slog on the contacts of this world, with every cut.
        let referee = derive(seed, 0, 5);
        let strangers = Strangers::new(population.config.clients, &flows, referee);
        let trials = if slog { strangers.trials(u32::MAX, false, referee) } else { Vec::new() };
        let plan = Plan {
            level,
            linking,
            days: population.config.days,
            after_days: vec![population.config.days],
            pairs: trials.iter().flat_map(|trial| rivals(&strangers, trial)).collect(),
            ranked_units: 0,
            shapes: Learned::uniform(&Shapes::unknown()),
            seed: referee,
        };
        let mut attack = Attack::new(plan, population.laws(), &flows).only_slog();
        let mut events = Vec::new();
        let mut reads: BTreeMap<(u32, MailboxId), Vec<Read>> = BTreeMap::new();
        while world.next_day() {
            if slog {
                attack.watch(world.requests());
                attack.settle(world.known_until(), world.oldest_open_day());
            }
            let seen = world.requests().filter(|r| level.sees_mailbox(r.seen.mailbox));
            for request in seen {
                events.push((unit(&request, linking), request.truth.flow, request.seen.command));
                let seen = request.seen;
                if seen.command == Command::Fetch {
                    let read = Read { slot: seen.slot.0, arrived: seen.arrived, full: seen.full };
                    reads.entry((seen.day, seen.mailbox)).or_default().push(read);
                }
            }
        }
        // Chains are made on each slot day, from the mailboxes they pool.
        if let Linking::Chain(chain) = linking {
            let mut days: BTreeMap<u32, Vec<Read>> = BTreeMap::new();
            for ((day, mailbox), own) in reads {
                if chain.mailboxes.pools(mailbox) {
                    days.entry(day).or_default().extend(own);
                }
            }
            let mut labels = HashMap::new();
            for (_, reads) in days {
                labels.extend(chain_units(reads, chain).0);
            }
            for event in &mut events {
                event.0 = labels.get(&event.0).copied().unwrap_or(event.0);
            }
        }
        let findings = attack.finish();
        let mut advantages = [0.0; SLOG_CUTS.len()];
        for trial in &trials {
            let pairs = rivals(&strangers, trial);
            let totals: Vec<[f64; SLOG_CUTS.len()]> =
                pairs.iter().map(|pair| findings.slog_by_cut(0, *pair)).collect();
            let others = (pairs.len() - 1).max(1) as f64;
            for (cut, advantage) in advantages.iter_mut().enumerate() {
                let slog: Vec<f64> = totals.iter().map(|total| total[cut]).collect();
                *advantage += 1.0 - 2.0 * (rank(&slog, 0) - 1.0) / others;
            }
        }
        let count = trials.len().max(1) as f64;
        let slog: Vec<(usize, f64)> = if slog {
            SLOG_CUTS.iter().zip(advantages).map(|(cut, sum)| (*cut, sum / count)).collect()
        } else {
            Vec::new()
        };
        events.sort_unstable();
        let mut counts = vec![[[0; SHAPES]; 2]; population.profiles()];
        for unit in events.chunk_by(|a, b| a.0 == b.0) {
            let deposits = unit.iter().filter(|event| event.2 == Command::Deposit).count();
            if deposits > 0 {
                let flow = world.flows()[unit[0].1.0 as usize];
                let of_profile = &mut counts[flow.reader.0 as usize % population.profiles()];
                of_profile[usize::from(flow.real)][shape(deposits, unit.len() - deposits)] += 1;
            }
        }
        let mut all = [[0; SHAPES]; 2];
        for (all, count) in all.as_flattened_mut().iter_mut().zip(
            // Position by position over the profiles.
            (0..2 * SHAPES).map(|at| counts.iter().map(|c| c.as_flattened()[at]).sum::<usize>()),
        ) {
            *all = count;
        }
        let learned = |counts| Shapes { slog: slog.clone(), ..Shapes::of(counts) };
        Ok(Self { all: learned(&all), of_readers: counts.iter().map(learned).collect() })
    }

    /// For a population with one profile.
    pub fn uniform(shapes: &Shapes) -> Self {
        Self { all: shapes.clone(), of_readers: vec![shapes.clone()] }
    }
}
