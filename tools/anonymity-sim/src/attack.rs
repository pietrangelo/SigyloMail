//! The attack while the world runs. It keeps the frames and the events of the slot
//! days still open, scores each day once it is closed, and forgets it.
//!
//! The metrics on a whole trace use it too, as one long day: the two cannot differ.

use std::collections::{BTreeMap, BTreeSet};

use rand::{RngExt, seq::SliceRandom};

use crate::{
    adversary::{Level, Linking, RATIO_FLOOR, RankedUnit},
    delay::RouteDelay,
    parallel,
    random::stream,
    sums::{Curve, Moment, Paths, Way},
    world::{ClientId, Command, DAY_S, Flow, FlowId, Request},
};

/// Units scored together, so that their scores stay in the fast memory.
const BLOCK: usize = 256;
/// Units summed together; a block is a multiple of it.
const GROUP: usize = 32;
/// Parts in which the units of a day are summed, whatever the number of threads.
const PARTS: usize = 32;
/// The logarithm of a likelihood ratio stops here, far from the end of `f64`.
const LN_LIMIT: f32 = 300.0;

/// What to measure.
#[derive(Debug, Clone)]
pub struct Plan {
    /// Who watches.
    pub level: Level,
    /// What it can link.
    pub linking: Linking,
    /// Days of the world.
    pub days: u32,
    /// Profiles in the population: client `k` has the one of number `k % profiles`.
    /// It is public, because it shows in the traffic.
    pub profiles: usize,
    /// Days after which to give the totals, increasing.
    pub after_days: Vec<u32>,
    /// Writer and reader of each flow whose existence to score. Repetitions cost nothing.
    pub pairs: Vec<(ClientId, ClientId)>,
    /// Units for the rank of the reader.
    pub ranked_units: usize,
    /// Chooses the units.
    pub seed: u64,
}

/// An event of a slot day, with the label of its unit.
#[derive(Debug, Clone, Copy)]
struct Linked {
    unit: u64,
    arrived: f64,
    answered: f64,
    command: Command,
    /// Only to choose the units to rank and to count the shares.
    flow: FlowId,
}

/// The attack in progress.
pub struct Attack<'a> {
    plan: Plan,
    flows: &'a [Flow],
    cap_s: f64,
    paths: Paths,
    open: BTreeMap<u32, Vec<Linked>>,
    pairs: Pairs,
    /// For each of `after_days` and each of `pairs`.
    totals: Vec<Vec<f64>>,
    ranked: Vec<RankedUnit>,
}

/// The distinct pairs, with their clients numbered.
struct Pairs {
    clients: Vec<usize>,
    /// Positions of writer and reader in `clients`, sorted by writer.
    places: Vec<(usize, usize)>,
    keys: Vec<(ClientId, ClientId)>,
}

impl Pairs {
    fn new(pairs: &[(ClientId, ClientId)]) -> Self {
        let keys: BTreeSet<_> = pairs.iter().copied().collect();
        let clients: BTreeSet<_> = keys.iter().flat_map(|(a, b)| [a.0, b.0]).collect();
        let clients: Vec<usize> = clients.into_iter().map(|client| client as usize).collect();
        let place = |id: ClientId| clients.partition_point(|other| *other < id.0 as usize);
        let places = keys.iter().map(|(a, b)| (place(*a), place(*b))).collect();
        Self { places, keys: keys.into_iter().collect(), clients }
    }
}

impl<'a> Attack<'a> {
    /// Nothing seen yet. One law for each client.
    pub fn new(plan: Plan, laws: Vec<RouteDelay>, flows: &'a [Flow]) -> Self {
        let pairs = Pairs::new(&plan.pairs);
        Self {
            cap_s: laws.iter().map(RouteDelay::cap_s).fold(0.0, f64::max),
            paths: Paths::new(laws, plan.level.sees_returns()),
            flows,
            open: BTreeMap::new(),
            totals: vec![vec![0.0; pairs.keys.len()]; plan.after_days.len()],
            pairs,
            ranked: Vec::new(),
            plan,
        }
    }

    /// Records what the level sees of these requests.
    pub fn watch(&mut self, requests: impl Iterator<Item = Request>) {
        for Request { seen, truth } in requests {
            self.paths.watch(&truth, self.plan.level);
            if self.plan.level.sees_mailbox(seen.mailbox) {
                let unit = match self.plan.linking {
                    Linking::Slot => seen.slot.0,
                    Linking::FlowDay => u64::from(truth.flow.0),
                };
                self.open.entry(truth.day).or_default().push(Linked {
                    unit,
                    arrived: seen.arrived,
                    answered: seen.answered,
                    command: seen.command,
                    flow: truth.flow,
                });
            }
        }
        self.paths.sort();
    }

    /// Scores the slot days that are complete: before `oldest_open_day`, and with
    /// all the frames that can explain their events sent before `known_until`.
    pub fn settle(&mut self, known_until: f64, oldest_open_day: u32) {
        while let Some(entry) = self.open.first_entry() {
            let last = entry.get().iter().map(|event| event.answered).fold(0.0, f64::max);
            if *entry.key() >= oldest_open_day || last + self.cap_s > known_until {
                break;
            }
            let (day, events) = entry.remove_entry();
            self.score_day(day, events);
        }
        let oldest = self.open.keys().next().copied().unwrap_or(oldest_open_day);
        self.paths.forget_before(f64::from(oldest) * DAY_S);
    }

    /// Slot days in memory.
    #[cfg(test)]
    pub fn open_days(&self) -> usize {
        self.open.len()
    }

    /// Scores what is left, at the end of the world.
    pub fn finish(mut self) -> Findings {
        self.settle(f64::INFINITY, u32::MAX);
        Findings { pairs: self.pairs.keys, totals: self.totals, ranked: self.ranked }
    }

    fn score_day(&mut self, day: u32, mut events: Vec<Linked>) {
        events.sort_unstable_by(|a, b| a.unit.cmp(&b.unit).then(a.arrived.total_cmp(&b.arrived)));
        self.rank_readers(day, &events);

        // Checkpoints after the last event all see the same.
        let last = events.iter().map(|event| event.arrived).fold(0.0, f64::max);
        let mut seen: Option<(f64, Vec<f64>)> = None;
        for (index, after) in self.plan.after_days.iter().enumerate() {
            let until = (f64::from(*after) * DAY_S).min(last.next_up());
            if *after <= day {
                continue;
            }
            if seen.as_ref().is_none_or(|(other, _)| *other != until) {
                seen = Some((until, self.score_pairs(&events, until)));
            }
            if let Some((_, scores)) = &seen {
                self.totals[index].iter_mut().zip(scores).for_each(|(total, s)| *total += s);
            }
        }
    }

    /// M1 on a share of the units of this day.
    fn rank_readers(&mut self, day: u32, events: &[Linked]) {
        let mut units: Vec<&[Linked]> = events
            .chunk_by(|a, b| a.unit == b.unit)
            .filter(|unit| self.flow(&unit[0]).real && unit.iter().any(Linked::is_read))
            .collect();
        let upto = |day: u32| self.plan.ranked_units * day as usize / self.plan.days as usize;
        let sample = (upto(day + 1) - upto(day)).min(units.len());
        let mut rng = stream(self.plan.seed, u64::from(day), 0);
        let (chosen, _) = units.partial_shuffle(&mut rng, sample);
        let chosen: &[&[Linked]] = chosen;
        self.ranked.extend(parallel::map(sample, |index| {
            let unit = chosen[index];
            let reads = || unit.iter().filter(|event| event.is_read());
            let scores = self.paths.scores(reads().map(|event| (event.arrived, event.answered)));
            let reader = self.flow(&unit[0]).reader.0 as usize;
            RankedUnit { reads: reads().count(), rank: rank(&scores, reader) }
        }));
    }

    fn flow(&self, event: &Linked) -> &'a Flow {
        &self.flows[event.flow.0 as usize]
    }

    /// The part of `T_X` that comes from the units of one day, for each pair, with
    /// the events that arrived before `until`.
    fn score_pairs(&self, events: &[Linked], until: f64) -> Vec<f64> {
        let mut units = Moments::default();
        let mut reads = Moments::default();
        let mut real = 0;
        let mut dummies = vec![0; self.plan.profiles];
        // In the order of time, the units of a block read the same part of a curve.
        let mut by_time: Vec<&[Linked]> = events.chunk_by(|a, b| a.unit == b.unit).collect();
        by_time.sort_by(|a, b| a[0].arrived.total_cmp(&b[0].arrived));
        for unit in by_time {
            let seen = || unit.iter().filter(|event| event.arrived < until);
            if seen().any(|event| !event.is_read()) {
                units.push(seen().filter(|event| !event.is_read()));
                reads.push(seen().filter(|event| event.is_read()));
                let flow = self.flow(&unit[0]);
                if flow.real {
                    real += 1;
                } else {
                    dummies[flow.reader.0 as usize % self.plan.profiles] += 1;
                }
            }
        }
        if real == 0 {
            return vec![0.0; self.pairs.keys.len()];
        }
        let count = units.ends.len();
        let shares = Shares::new(self.flows, self.paths.clients(), count, real, &dummies);

        let clients = &self.pairs.clients;
        let writing = units.curves(&self.paths, clients);
        let reading = reads.curves(&self.paths, clients);
        let parts = parallel::map(PARTS, |part| {
            let mut sums = vec![0.0; self.pairs.keys.len()];
            let range = count * part / PARTS..count * (part + 1) / PARTS;
            for from in range.clone().step_by(BLOCK) {
                let block = from..(from + BLOCK).min(range.end);
                let score = |(place, client): (usize, &usize)| {
                    let written = writing.ratios(place, &units, block.clone());
                    let read = reading.ratios(place, &reads, block.clone());
                    Scores::new(&shares, *client, written, read)
                };
                let scores: Vec<Scores> = clients.iter().enumerate().map(score).collect();
                for (sum, &(writer, reader)) in sums.iter_mut().zip(&self.pairs.places) {
                    *sum += sum_ln_ratios(shares.flow, &scores[writer], &scores[reader]);
                }
            }
            sums
        });
        let mut totals = vec![0.0; self.pairs.keys.len()];
        for part in parts {
            totals.iter_mut().zip(part).for_each(|(total, sum)| *total += sum);
        }
        totals
    }
}

impl Linked {
    fn is_read(&self) -> bool {
        self.command != Command::Deposit
    }
}

/// The events of many units, on both ways.
#[derive(Default)]
struct Moments {
    forward: Vec<Moment>,
    backward: Vec<Moment>,
    /// Where each unit ends in the lists.
    ends: Vec<usize>,
}

/// The curves of some clients, on both ways.
struct Curves<'a> {
    forward: Vec<Curve<'a>>,
    backward: Vec<Curve<'a>>,
}

impl Moments {
    fn push<'a>(&mut self, unit: impl Iterator<Item = &'a Linked>) {
        for event in unit {
            self.forward.push(Moment::at(Way::Forward.moment(event.arrived)));
            self.backward.push(Moment::at(Way::Backward.moment(event.answered)));
        }
        self.ends.push(self.forward.len());
    }

    fn curves<'a>(&mut self, paths: &'a Paths, clients: &[usize]) -> Curves<'a> {
        Curves {
            forward: paths.curves(Way::Forward, clients, &mut self.forward),
            backward: paths.curves(Way::Backward, clients, &mut self.backward),
        }
    }
}

impl Curves<'_> {
    /// The likelihood ratio of each unit of a block for the client at `place`, with
    /// ones, which say nothing, up to a multiple of [`GROUP`].
    fn ratios(&self, place: usize, moments: &Moments, units: std::ops::Range<usize>) -> Vec<f64> {
        let start = |unit: usize| if unit == 0 { 0 } else { moments.ends[unit - 1] };
        let sum = |curve: Option<&Curve<'_>>, moments: &[Moment]| {
            curve.map_or(0.0, |curve| curve.ln_ratios(moments))
        };
        let (forward, backward) = (self.forward.get(place), self.backward.get(place));
        let of_unit = |unit: usize| {
            let events = start(unit)..moments.ends[unit];
            let ln = sum(forward, &moments.forward[events.clone()])
                + sum(backward, &moments.backward[events]);
            f64::from(ln.clamp(-LN_LIMIT, LN_LIMIT)).exp()
        };
        let padding = units.len().next_multiple_of(GROUP) - units.len();
        units.map(of_unit).chain(std::iter::repeat_n(1.0, padding)).collect()
    }
}

/// The parts of the units with a deposit, given to the adversary as numbers.
struct Shares {
    /// One real flow: rho.
    flow: f64,
    /// The other real flows into a client, or out of it.
    others: f64,
    /// The dummies of one client, for each profile.
    dummies: Vec<f64>,
}

impl Shares {
    fn new(flows: &[Flow], clients: usize, count: usize, real: usize, dummies: &[usize]) -> Self {
        let real_flows = flows.iter().filter(|flow| flow.real).count() as f64;
        let contacts = real_flows / clients as f64;
        let flow = real as f64 / real_flows / count as f64;
        let of_profile = |(profile, units): (usize, &usize)| {
            let alike = (profile..clients).step_by(dummies.len()).count().max(1);
            *units as f64 / alike as f64 / count as f64
        };
        let dummies = dummies.iter().enumerate().map(of_profile).collect();
        Self { flow, others: (contacts - 1.0) * flow, dummies }
    }
}

/// What the units of a block say of one client, as the writer A or the reader X.
///
/// Without the flow A->X a unit has the likelihood ratio
/// `p0 + p_in V_X + p_out W_A + p_dum (W_X V_X + W_A V_A)`, where `p0` is what the
/// other shares leave of 1: a part that depends only on A and one only on X.
struct Scores {
    written: Vec<f64>,
    read: Vec<f64>,
    as_writer: Vec<f64>,
    as_reader: Vec<f64>,
}

impl Scores {
    fn new(shares: &Shares, client: usize, written: Vec<f64>, read: Vec<f64>) -> Self {
        let dummies = shares.dummies[client % shares.dummies.len()];
        // Each of the two brings half of the 1 from which `p0` is taken.
        let rest = 0.5 - shares.others - dummies;
        let part = |(own, other): (&f64, &f64)| rest + own * (shares.others + dummies * other);
        Self {
            as_writer: written.iter().zip(&read).map(part).collect(),
            as_reader: read.iter().zip(&written).map(part).collect(),
            written,
            read,
        }
    }
}

/// The sum over the units of a block of the logarithm of the likelihood ratio
/// between "the flow A->X exists" and "it does not".
fn sum_ln_ratios(flow: f64, writer: &Scores, reader: &Scores) -> f64 {
    /// Up to here two terms of the series give seven digits.
    const SMALL: f64 = 1e-3;
    const LANES: usize = 4;
    let (written, _) = writer.written.as_chunks::<LANES>();
    let (read, _) = reader.read.as_chunks::<LANES>();
    let (as_writer, _) = writer.as_writer.as_chunks::<LANES>();
    let (as_reader, _) = reader.as_reader.as_chunks::<LANES>();
    let mut total = 0.0;
    for from in (0..written.len()).step_by(GROUP / LANES) {
        let group = from..from + GROUP / LANES;
        let lanes = written[group.clone()]
            .iter()
            .zip(&read[group.clone()])
            .zip(as_writer[group.clone()].iter().zip(&as_reader[group]));
        // Independent sums and no branch: the compiler does several units at a time.
        let (mut sums, mut squares) = ([0.0; LANES], [0.0; LANES]);
        let mut gains = [[0.0; LANES]; GROUP / LANES];
        for (gain, ((w, v), (a, x))) in gains.iter_mut().zip(lanes) {
            for lane in 0..LANES {
                gain[lane] = flow * (w[lane] * v[lane] - 1.0) / (a[lane] + x[lane]);
                sums[lane] += gain[lane];
                squares[lane] += gain[lane] * gain[lane];
            }
        }
        // The sum of the squares is above that of the largest unit.
        let square = squares.iter().sum::<f64>();
        total += if square <= SMALL * SMALL {
            sums.iter().sum::<f64>() - square / 2.0
        } else {
            gains.as_flattened().iter().map(|gain| (1.0 + gain).max(RATIO_FLOOR).ln()).sum()
        };
    }
    total
}

/// The place of `who`: 1 is the best score; ties share the mean of their places.
pub fn rank(scores: &[f64], who: usize) -> f64 {
    let own = scores[who];
    let better = scores.iter().filter(|score| **score > own).count();
    let equal = scores.iter().filter(|score| **score == own).count();
    better as f64 + (equal as f64 + 1.0) / 2.0
}

/// What the attack gives.
pub struct Findings {
    pairs: Vec<(ClientId, ClientId)>,
    totals: Vec<Vec<f64>>,
    /// M1.
    pub ranked: Vec<RankedUnit>,
}

impl Findings {
    /// `T_X` of a pair of the plan at the checkpoint of this index.
    pub fn total(&self, checkpoint: usize, pair: (ClientId, ClientId)) -> f64 {
        self.pairs.binary_search(&pair).map_or(0.0, |index| self.totals[checkpoint][index])
    }
}

/// A writer A, and two clients of which the adversary must find the contact.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Trial {
    /// A.
    pub writer: ClientId,
    /// B: a contact of A, unless the game is the null one.
    pub candidate: ClientId,
    /// C: never a contact of A.
    pub stranger: ClientId,
}

/// The strangers of each client, in an order common to all: those chosen for two
/// writers are nearly the same, and their likelihood is computed once.
pub struct Strangers {
    order: Vec<ClientId>,
    contacts: BTreeSet<(ClientId, ClientId)>,
}

impl Strangers {
    /// From the truth: this is the referee, not the adversary.
    pub fn new(clients: usize, flows: &[Flow], seed: u64) -> Self {
        let mut order: Vec<ClientId> = (0..clients as u32).map(ClientId).collect();
        order.shuffle(&mut stream(seed, 0, 1));
        let real = flows.iter().filter(|flow| flow.real);
        Self { order, contacts: real.map(|flow| (flow.writer, flow.reader)).collect() }
    }

    /// Clients that `writer` does not write to, except itself.
    pub fn of(&self, writer: ClientId) -> impl Iterator<Item = ClientId> {
        let stranger =
            move |other: &ClientId| *other != writer && !self.contacts.contains(&(writer, *other));
        self.order.iter().copied().filter(stranger)
    }

    /// `count` trials; none if the world has no contacts or not enough strangers.
    pub fn trials(&self, count: u32, null: bool, seed: u64) -> Vec<Trial> {
        let mut rng = stream(seed, 0, 2);
        let contacts: Vec<_> = self.contacts.iter().copied().collect();
        let trial = |_| {
            // All clients have as many contacts: a uniform contact has a uniform writer.
            let &(writer, contact) = contacts.get(rng.random_range(0..contacts.len().max(1)))?;
            let mut strangers: Vec<ClientId> = self.of(writer).collect();
            let (chosen, _) = strangers.partial_shuffle(&mut rng, 2);
            let candidate = if null { *chosen.get(1)? } else { contact };
            Some(Trial { writer, candidate, stranger: *chosen.first()? })
        };
        (0..count).map_while(trial).collect()
    }
}
