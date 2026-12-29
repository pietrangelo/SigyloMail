//! How many deposits and reads a unit has: it tells real flows from dummy ones.

use crate::{
    adversary::{Level, Linking},
    clients::{Population, World},
    world::{Command, ConfigError, Request, WorldConfig},
};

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
        Linking::Slot => request.seen.slot.0,
        Linking::FlowDay => u64::from(request.truth.flow.0) << 32 | u64::from(request.truth.day),
    }
}

/// How often the units of real and of dummy flows have each shape.
#[derive(Debug, Clone, PartialEq)]
pub struct Shapes {
    real: Vec<f64>,
    dummy: Vec<f64>,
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

    /// All shapes alike.
    pub(crate) fn unknown() -> Self {
        Self::of(&[[0; SHAPES]; 2])
    }

    fn of(counts: &[[usize; SHAPES]; 2]) -> Self {
        let shares = |counts: &[usize; SHAPES]| {
            let total = (counts.iter().sum::<usize>() + SHAPES) as f64;
            counts.iter().map(|count| (count + 1) as f64 / total).collect()
        };
        Self { dummy: shares(&counts[0]), real: shares(&counts[1]) }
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
        let mut population = *population;
        let config = &mut population.config;
        // Many contacts need more clients.
        config.clients = config.clients.min(CLIENTS.max(config.contacts + 1));
        config.days = config.days.min(DAYS);

        let mut world = World::new(&population, seed)?;
        let mut events = Vec::new();
        while world.next_day() {
            let seen = world.requests().filter(|r| level.sees_mailbox(r.seen.mailbox));
            events.extend(seen.map(|r| (unit(&r, linking), r.truth.flow, r.seen.command)));
        }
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
        Ok(Self { all: Shapes::of(&all), of_readers: counts.iter().map(Shapes::of).collect() })
    }

    /// For a population with one profile.
    pub fn uniform(shapes: &Shapes) -> Self {
        Self { all: shapes.clone(), of_readers: vec![shapes.clone()] }
    }
}
