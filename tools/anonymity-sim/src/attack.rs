//! The attack while the world runs. It keeps the frames and the events of the slot
//! days still open, scores each day once it is closed, and forgets it.
//!
//! The metrics on a whole trace use it too, as one long day: the two cannot differ.

use std::collections::{BTreeMap, BTreeSet};

use rand::seq::SliceRandom;

use crate::{
    adversary::{Both, Chain, Level, Linking, RATIO_FLOOR, RankedUnit},
    chain::{Read, Tally, chain_units},
    delay::RouteDelay,
    parallel,
    random::stream,
    shapes::{Learned, SLOG_CUTS, shape, unit},
    sums::{Curve, Moment, Paths, Way},
    world::{ClientId, Command, DAY_S, Flow, FlowId, MailboxId, Request},
};

/// Units scored together, so that their scores stay in the fast memory.
const BLOCK: usize = 256;
/// Units summed together; a block is a multiple of it.
const GROUP: usize = 32;
/// Parts in which the units of a day are summed, whatever the number of threads.
const PARTS: usize = 32;
/// Clients among which M1 ranks a reader, at most.
pub const CANDIDATES: usize = 500;
/// The logarithm of a likelihood ratio stops here, far from the end of `f64`.
const LN_LIMIT: f64 = 300.0;
/// Number of cuts of Slog.
const CUTS: usize = SLOG_CUTS.len();

/// The place in [`SLOG_CUTS`] of the smallest cut that keeps a unit with `deposits`.
fn slog_bucket(deposits: usize) -> usize {
    SLOG_CUTS.partition_point(|cut| *cut < deposits)
}

/// What to measure.
#[derive(Debug, Clone)]
pub struct Plan {
    /// Who watches.
    pub level: Level,
    /// What it can link.
    pub linking: Linking,
    /// Days of the world.
    pub days: u32,
    /// Days after which to give the totals, increasing.
    pub after_days: Vec<u32>,
    /// Writer and reader of each flow whose existence to score. Repetitions cost nothing.
    pub pairs: Vec<(ClientId, ClientId)>,
    /// Units for the rank of the reader.
    pub ranked_units: usize,
    /// What units look like: learned elsewhere, one for each profile.
    pub shapes: Learned,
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
    mailbox: MailboxId,
    /// For a FETCH, whether the slot was full.
    full: bool,
    /// Only to choose the units to rank, to count the shares and to judge the links.
    flow: FlowId,
    counter: u32,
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
    totals: Vec<Vec<Evidence>>,
    ranked: Vec<RankedUnit>,
    /// The clients that only Slog needs, to find the reader and the mean of a unit.
    others: Vec<usize>,
    /// The place in [`SLOG_CUTS`] of the cut of Slog.
    cut: usize,
    /// Whether only Slog is wanted: S and T cost most with many pairs.
    only_slog: bool,
    /// How good the chains are, if the units are chains.
    links: Tally,
}

/// The sums over the units, for one pair of a writer A and a reader X.
#[derive(Debug, Clone, Copy, Default)]
struct Evidence {
    /// Of `P_X (ln W_A - n m_A)`.
    score: f64,
    /// Of `P_X² n`.
    variance: f64,
    /// T.
    likelihood_ratio: f64,
    /// Slog on the units whose deposits need each cut of [`SLOG_CUTS`], and no smaller.
    slog: [f64; CUTS],
}

impl Evidence {
    fn add(&mut self, other: &Self) {
        self.score += other.score;
        self.variance += other.variance;
        self.likelihood_ratio += other.likelihood_ratio;
        self.slog.iter_mut().zip(other.slog).for_each(|(sum, more)| *sum += more);
    }

    /// Slog with each cut.
    fn slog_by_cut(&self) -> [f64; CUTS] {
        let mut total = 0.0;
        self.slog.map(|part| {
            total += part;
            total
        })
    }

    fn statistics(&self, cut: usize) -> Both<f64> {
        let deviation = self.variance.sqrt();
        Both {
            log_score: if deviation > 0.0 { self.score / deviation } else { 0.0 },
            likelihood_ratio: self.likelihood_ratio,
            slog: self.slog_by_cut()[cut],
        }
    }
}

/// The distinct pairs, with their clients numbered.
struct Pairs {
    clients: Vec<usize>,
    /// Positions of writer and reader in `clients`, sorted by writer.
    places: Vec<(usize, usize)>,
    /// For each position in `clients`, the pairs of which it is the reader.
    of_reader: Vec<Vec<usize>>,
    keys: Vec<(ClientId, ClientId)>,
}

impl Pairs {
    fn new(pairs: &[(ClientId, ClientId)]) -> Self {
        let keys: BTreeSet<_> = pairs.iter().copied().collect();
        let clients: BTreeSet<_> = keys.iter().flat_map(|(a, b)| [a.0, b.0]).collect();
        let clients: Vec<usize> = clients.into_iter().map(|client| client as usize).collect();
        let place = |id: ClientId| clients.partition_point(|other| *other < id.0 as usize);
        let places: Vec<(usize, usize)> =
            keys.iter().map(|(a, b)| (place(*a), place(*b))).collect();
        let mut of_reader = vec![Vec::new(); clients.len()];
        for (pair, (_, reader)) in places.iter().enumerate() {
            of_reader[*reader].push(pair);
        }
        Self { places, of_reader, keys: keys.into_iter().collect(), clients }
    }
}

impl<'a> Attack<'a> {
    /// Nothing seen yet. One law for each client.
    pub fn new(plan: Plan, laws: Vec<RouteDelay>, flows: &'a [Flow]) -> Self {
        let pairs = Pairs::new(&plan.pairs);
        // Slog asks the mean of all the clients; above [`CANDIDATES`], of as many.
        let mut others: Vec<usize> = (0..laws.len()).collect();
        if laws.len() > CANDIDATES {
            others.shuffle(&mut stream(plan.seed, 0, 4));
        }
        let wanted = if pairs.keys.is_empty() { 0 } else { CANDIDATES.max(pairs.clients.len()) };
        let others =
            others.into_iter().filter(|client| pairs.clients.binary_search(client).is_err());
        let mut others: Vec<usize> =
            others.take(wanted - pairs.clients.len().min(wanted)).collect();
        others.sort_unstable();
        let cut = plan.shapes.all.slog_cut();
        Self {
            others,
            only_slog: false,
            links: Tally::default(),
            cut: SLOG_CUTS.iter().position(|other| *other == cut).unwrap_or(CUTS - 1),
            cap_s: laws.iter().map(RouteDelay::cap_s).fold(0.0, f64::max),
            paths: Paths::new(laws, plan.level.sees_returns(), plan.level.frames_seen()),
            flows,
            open: BTreeMap::new(),
            totals: vec![vec![Evidence::default(); pairs.keys.len()]; plan.after_days.len()],
            pairs,
            ranked: Vec::new(),
            plan,
        }
    }

    /// The same attack that measures only Slog, with every cut.
    pub fn only_slog(self) -> Self {
        Self { only_slog: true, cut: CUTS - 1, ..self }
    }

    /// Records what the level sees of these requests.
    pub fn watch(&mut self, requests: impl Iterator<Item = Request>) {
        for request in requests {
            let Request { seen, truth } = &request;
            self.paths.watch(truth, self.plan.level);
            if self.plan.level.sees_mailbox(seen.mailbox) {
                self.open.entry(truth.day).or_default().push(Linked {
                    unit: unit(&request, self.plan.linking),
                    arrived: seen.arrived,
                    answered: seen.answered,
                    command: seen.command,
                    mailbox: seen.mailbox,
                    full: seen.full,
                    flow: truth.flow,
                    counter: truth.counter,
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
        Findings {
            pairs: self.pairs.keys,
            totals: self.totals,
            ranked: self.ranked,
            cut: self.cut,
            links: self.links,
        }
    }

    fn score_day(&mut self, day: u32, mut events: Vec<Linked>) {
        if let Linking::Chain(chain) = self.plan.linking {
            self.chain(day, &mut events, chain);
        }
        events.sort_unstable_by(|a, b| a.unit.cmp(&b.unit).then(a.arrived.total_cmp(&b.arrived)));
        self.rank_readers(day, &events);

        // Checkpoints after the last event all see the same. The last one, at the end
        // of the world, sees also what arrives later.
        let last = events.iter().map(|event| event.arrived).fold(0.0, f64::max).next_up();
        let mut seen: Option<(f64, Vec<Evidence>)> = None;
        for (index, after) in self.plan.after_days.iter().enumerate() {
            if *after <= day {
                continue;
            }
            let end = *after >= self.plan.days;
            let until = if end { last } else { last.min(f64::from(*after) * DAY_S) };
            if seen.as_ref().is_none_or(|(other, _)| *other != until) {
                seen = Some((until, self.score_pairs(&events, until)));
            }
            if let Some((_, scores)) = &seen {
                self.totals[index].iter_mut().zip(scores).for_each(|(total, s)| total.add(s));
            }
        }
    }

    /// Gives the events of the slots it chains the label of their chain, and judges
    /// the links against the truth.
    fn chain(&mut self, day: u32, events: &mut [Linked], chain: Chain) {
        let pooled = |event: &&Linked| chain.mailboxes.pools(event.mailbox);
        let reads = events
            .iter()
            .filter(pooled)
            .filter(|event| event.command == Command::Fetch)
            .map(|event| Read { slot: event.unit, arrived: event.arrived, full: event.full })
            .collect();
        let (labels, links) = chain_units(reads, chain);
        let chain_of = |slot: u64| labels.get(&slot).copied().unwrap_or(slot);
        // Before the slots get the label of their chain, the referee judges the links.
        self.links.add(&Tally::of(
            events.iter().filter(pooled).map(|event| {
                let place = (event.flow.0, day, event.counter);
                let fetch = event.command == Command::Fetch;
                (event.unit, place, chain_of(event.unit), fetch, event.full)
            }),
            &links,
        ));
        for event in events.iter_mut() {
            event.unit = chain_of(event.unit);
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
        let clients = self.paths.clients();
        let mut others: Vec<usize> = (0..clients).collect();
        if clients > CANDIDATES {
            others.shuffle(&mut rng);
        }
        self.ranked.extend(parallel::map(sample, |index| {
            let unit = chosen[index];
            let reads = || unit.iter().filter(|event| event.is_read());
            let reader = self.flow(&unit[0]).reader.0 as usize;
            let rivals = others.iter().copied().filter(|other| *other != reader);
            let candidates: Vec<usize> =
                std::iter::once(reader).chain(rivals).take(CANDIDATES).collect();
            let times = reads().map(|event| (event.arrived, event.answered));
            let place = rank(&self.paths.scores(&candidates, times), 0);
            // Each candidate stands for as many clients.
            let scale = (clients - 1) as f64 / (candidates.len() - 1).max(1) as f64;
            RankedUnit { reads: reads().count(), rank: 1.0 + (place - 1.0) * scale }
        }));
    }

    fn flow(&self, event: &Linked) -> &'a Flow {
        &self.flows[event.flow.0 as usize]
    }

    /// What the units of one day say of each pair, with the events that arrived
    /// before `until`.
    fn score_pairs(&self, events: &[Linked], until: f64) -> Vec<Evidence> {
        let profiles = self.plan.shapes.of_readers.len();
        let mut units = Units::default();
        let mut real = 0;
        let mut dummies = vec![0; profiles];
        // In the order of time, the units of a block read the same part of a curve.
        let mut by_time: Vec<&[Linked]> = events.chunk_by(|a, b| a.unit == b.unit).collect();
        by_time.sort_by(|a, b| a[0].arrived.total_cmp(&b[0].arrived));
        for unit in by_time {
            let seen = || unit.iter().filter(|event| event.arrived < until);
            let deposits = seen().filter(|event| !event.is_read()).count();
            if deposits > 0 {
                units.events.push(seen());
                units.deposits.push(deposits as f64);
                units.shapes.push(shape(deposits, seen().count() - deposits));
                let flow = self.flow(&unit[0]);
                if flow.real {
                    real += 1;
                } else {
                    dummies[flow.reader.0 as usize % profiles] += 1;
                }
            }
        }
        let count = units.deposits.len();
        if count == 0 {
            return vec![Evidence::default(); self.pairs.keys.len()];
        }
        let shares = Shares::new(self.flows, self.paths.clients(), count, real, &dummies);

        let clients = &self.pairs.clients;
        let everyone: Vec<usize> = clients.iter().chain(&self.others).copied().collect();
        let curves = units.events.curves(&self.paths, &everyone);
        let parts = parallel::map(PARTS, |part| {
            let mut sums = Sums::new(clients.len(), self.pairs.keys.len());
            let range = count * part / PARTS..count * (part + 1) / PARTS;
            for from in range.clone().step_by(BLOCK) {
                let block = from..(from + BLOCK).min(range.end);
                let score = |(place, client): (usize, &usize)| {
                    let (written, read) = curves.ln_ratios(place, &units.events, block.clone());
                    let own = Client {
                        dummies: shares.dummies[client % profiles],
                        shares: &shares,
                        shapes: &self.plan.shapes,
                        profile: client % profiles,
                    };
                    own.scores(&units, block.clone(), written, read)
                };
                let scores: Vec<Scores> = clients.iter().enumerate().map(score).collect();
                if !self.only_slog {
                    sums.add_block(&scores, &units.deposits[block.clone()], &self.pairs.places);
                }
                self.add_slog(&mut sums, &scores, &curves, &units, block);
            }
            sums
        });
        let mut total = Sums::new(clients.len(), self.pairs.keys.len());
        parts.iter().for_each(|part| total.add(part));

        let deposits: f64 = units.deposits.iter().sum();
        let evidence = |((&(writer, reader), &[score, likelihood_ratio]), slog): (
            (&(_, _), &[f64; 2]),
            &[f64; CUTS],
        )| {
            let [written, ..]: [f64; 3] = total.clients[writer];
            let [_, weight, variance]: [f64; 3] = total.clients[reader];
            let usual = written / deposits;
            Evidence { score: score - usual * weight, variance, likelihood_ratio, slog: *slog }
        };
        let pairs = self.pairs.places.iter().zip(&total.pairs);
        pairs.zip(&total.slog).map(evidence).collect()
    }

    /// Slog of the units of a block with few enough deposits: each goes to the pairs
    /// whose reader is the client most likely to read it, ties to the lowest number.
    fn add_slog(
        &self,
        sums: &mut Sums,
        scores: &[Scores],
        curves: &Curves<'_>,
        units: &Units,
        block: std::ops::Range<usize>,
    ) {
        let cut = SLOG_CUTS[self.cut];
        let clients = &self.pairs.clients;
        let everyone = (clients.len() + self.others.len()) as f64;
        for (row, unit) in block.enumerate() {
            let deposits = units.deposits[unit] as usize;
            if deposits > cut {
                continue;
            }
            // The most likely reader: its read score, its number, its place if in a pair.
            let mut best = (f64::NEG_INFINITY, usize::MAX, None);
            let mut better = |read: f64, client: usize, place: Option<usize>| {
                if read > best.0 || (read == best.0 && client < best.1) {
                    best = (read, client, place);
                }
            };
            let mut written = 0.0;
            for (place, own) in scores.iter().enumerate() {
                better(own.ln_read[row], clients[place], Some(place));
                written += own.ln_written[row];
            }
            for (index, client) in self.others.iter().enumerate() {
                let (write, read) = curves.ln_ratios_of(clients.len() + index, &units.events, unit);
                better(read, *client, None);
                written += write;
            }
            let (_, _, Some(reader)) = best else { continue };
            let mean = written / everyone;
            let bucket = slog_bucket(deposits);
            for &pair in &self.pairs.of_reader[reader] {
                let writer = self.pairs.places[pair].0;
                sums.slog[pair][bucket] += scores[writer].ln_written[row] - mean;
            }
        }
    }
}

impl Linked {
    fn is_read(&self) -> bool {
        self.command != Command::Deposit
    }
}

/// The units of a day that have a deposit.
#[derive(Default)]
struct Units {
    events: Moments,
    deposits: Vec<f64>,
    shapes: Vec<usize>,
}

/// The events of many units, on both ways.
#[derive(Default)]
struct Moments {
    forward: Vec<Moment>,
    backward: Vec<Moment>,
    /// Where the reads of each unit start and end in the lists, after its deposits.
    reads: Vec<(usize, usize)>,
}

/// The curves of some clients, on both ways.
struct Curves<'a> {
    forward: Vec<Curve<'a>>,
    backward: Vec<Curve<'a>>,
}

impl Moments {
    fn push<'a>(&mut self, unit: impl Iterator<Item = &'a Linked> + Clone) {
        let mut add = |reads: bool| {
            for event in unit.clone().filter(|event| event.is_read() == reads) {
                self.forward.push(Moment::at(Way::Forward.moment(event.arrived)));
                self.backward.push(Moment::at(Way::Backward.moment(event.answered)));
            }
            self.forward.len()
        };
        let reads = (add(false), add(true));
        self.reads.push(reads);
    }

    fn curves<'a>(&mut self, paths: &'a Paths, clients: &[usize]) -> Curves<'a> {
        Curves {
            forward: paths.curves(Way::Forward, clients, &mut self.forward),
            backward: paths.curves(Way::Backward, clients, &mut self.backward),
        }
    }
}

impl Curves<'_> {
    /// `ln W` and `ln V` of each unit of a block for the client at `place`.
    fn ln_ratios(
        &self,
        place: usize,
        moments: &Moments,
        units: std::ops::Range<usize>,
    ) -> (Vec<f64>, Vec<f64>) {
        units.map(|unit| self.ln_ratios_of(place, moments, unit)).unzip()
    }

    /// `ln W` and `ln V` of one unit for the client at `place`.
    fn ln_ratios_of(&self, place: usize, moments: &Moments, unit: usize) -> (f64, f64) {
        let sum = |curves: &[Curve<'_>], moments: &[Moment]| {
            curves.get(place).map_or(0.0, |curve| f64::from(curve.ln_ratios(moments)))
        };
        let of = |events: std::ops::Range<usize>| {
            sum(&self.forward, &moments.forward[events.clone()])
                + sum(&self.backward, &moments.backward[events])
        };
        let start = if unit == 0 { 0 } else { moments.reads[unit - 1].1 };
        let (reads, end) = moments.reads[unit];
        (of(start..reads), of(reads..end))
    }
}

/// The parts of the units with a deposit, given to the adversary as numbers.
struct Shares {
    /// One real flow: rho.
    flow: f64,
    /// The real flows into a client, or out of it.
    contacts: f64,
    /// All the dummies.
    all_dummies: f64,
    /// The dummies of one client, for each profile.
    dummies: Vec<f64>,
    /// All the real flows.
    real: f64,
}

/// No hypothesis is impossible.
const SMALLEST_SHARE: f64 = 1e-9;

impl Shares {
    fn new(flows: &[Flow], clients: usize, count: usize, real: usize, dummies: &[usize]) -> Self {
        let real_flows = flows.iter().filter(|flow| flow.real).count().max(1) as f64;
        let share = |units: usize| units as f64 / count as f64;
        let of_profile = |(profile, units): (usize, &usize)| {
            let alike = (profile..clients).step_by(dummies.len()).count().max(1);
            share(*units) / alike as f64
        };
        Self {
            flow: share(real) / real_flows,
            contacts: share(real) / clients as f64,
            all_dummies: share(dummies.iter().sum()),
            dummies: dummies.iter().enumerate().map(of_profile).collect(),
            real: share(real),
        }
    }
}

/// What the adversary knows of one client.
struct Client<'a> {
    shares: &'a Shares,
    shapes: &'a Learned,
    profile: usize,
    dummies: f64,
}

/// What the units of a block say of one client, as the writer A or the reader X.
///
/// Without the flow A->X a unit has the likelihood `D`: a part that depends only on
/// A and one only on X. The lists are filled up to a multiple of [`GROUP`] with units
/// that say nothing.
struct Scores {
    /// `ln W_A`.
    ln_written: Vec<f64>,
    /// `ln V_X`.
    ln_read: Vec<f64>,
    /// `W_A - 1`.
    written: Vec<f64>,
    /// The part of `D` of A.
    as_writer: Vec<f64>,
    /// `P_X`: the probability that X reads the unit from a contact.
    reads: Vec<f64>,
    /// `rho L_R (V_X - 1)`.
    read: Vec<f64>,
    /// The part of `D` of X.
    as_reader: Vec<f64>,
}

impl Client<'_> {
    fn scores(
        &self,
        units: &Units,
        block: std::ops::Range<usize>,
        ln_written: Vec<f64>,
        ln_read: Vec<f64>,
    ) -> Scores {
        let Self { shares, shapes: Learned { all, of_readers }, profile, dummies } = self;
        let rest_real = (shares.real - 2.0 * shares.contacts).max(SMALLEST_SHARE);
        let rest_dummy = (shares.all_dummies - 2.0 * dummies).max(SMALLEST_SHARE);
        let own = &of_readers[*profile];
        let size = block.len().next_multiple_of(GROUP);
        let mut scores = Scores {
            written: Vec::with_capacity(size),
            as_writer: Vec::with_capacity(size),
            reads: Vec::with_capacity(size),
            read: Vec::with_capacity(size),
            as_reader: Vec::with_capacity(size),
            ln_written,
            ln_read,
        };
        for ((shape, ln_w), ln_v) in
            units.shapes[block].iter().zip(&scores.ln_written).zip(&scores.ln_read)
        {
            let w = ln_w.clamp(-LN_LIMIT, LN_LIMIT).exp();
            let v = ln_v.clamp(-LN_LIMIT, LN_LIMIT).exp();
            let real = own.share(true, *shape);
            // Somebody else's unit; half of it goes to each part of D.
            let rest = all.share(true, *shape) * rest_real + all.share(false, *shape) * rest_dummy;
            let from_contact = real * shares.contacts * v;
            let dummy = own.share(false, *shape) * dummies * w * v;
            scores.reads.push(from_contact / (rest + from_contact + dummy));
            scores.as_reader.push(rest / 2.0 + from_contact + dummy);
            scores.read.push(shares.flow * real * (v - 1.0));
            let to_contact = all.share(true, *shape) * shares.contacts * w;
            scores.as_writer.push(rest / 2.0 + to_contact + dummy);
            scores.written.push(w - 1.0);
        }
        for list in
            [&mut scores.ln_written, &mut scores.written, &mut scores.reads, &mut scores.read]
        {
            list.resize(size, 0.0);
        }
        scores.as_writer.resize(size, 1.0);
        scores.as_reader.resize(size, 1.0);
        scores
    }
}

/// Sums over some units of a day.
struct Sums {
    /// For each client those of `ln W`, `P n` and `P² n`.
    clients: Vec<[f64; 3]>,
    /// For each pair those of `P_X ln W_A` and of T.
    pairs: Vec<[f64; 2]>,
    /// For each pair Slog, by the cut that the units need.
    slog: Vec<[f64; CUTS]>,
}

impl Sums {
    fn new(clients: usize, pairs: usize) -> Self {
        Self {
            clients: vec![[0.0; 3]; clients],
            pairs: vec![[0.0; 2]; pairs],
            slog: vec![[0.0; CUTS]; pairs],
        }
    }

    fn add_block(&mut self, scores: &[Scores], deposits: &[f64], places: &[(usize, usize)]) {
        for (sums, client) in self.clients.iter_mut().zip(scores) {
            sums[0] += client.ln_written.iter().sum::<f64>();
            for (reads, deposits) in client.reads.iter().zip(deposits) {
                sums[1] += reads * deposits;
                sums[2] += reads * reads * deposits;
            }
        }
        for (sums, &(writer, reader)) in self.pairs.iter_mut().zip(places) {
            let [score, ratio] = compare(&scores[writer], &scores[reader]);
            sums[0] += score;
            sums[1] += ratio;
        }
    }

    fn add(&mut self, other: &Self) {
        let clients = self.clients.as_flattened_mut().iter_mut();
        clients.zip(other.clients.as_flattened()).for_each(|(sum, more)| *sum += more);
        let pairs = self.pairs.as_flattened_mut().iter_mut();
        pairs.zip(other.pairs.as_flattened()).for_each(|(sum, more)| *sum += more);
        let slog = self.slog.as_flattened_mut().iter_mut();
        slog.zip(other.slog.as_flattened()).for_each(|(sum, more)| *sum += more);
    }
}

/// The sums over the units of a block of `P_X ln W_A`, and of the logarithm of the
/// likelihood ratio between "the flow A->X exists" and "it does not".
fn compare(writer: &Scores, reader: &Scores) -> [f64; 2] {
    /// Up to here two terms of the series give seven digits.
    const SMALL: f64 = 1e-3;
    const LANES: usize = 4;
    let lanes = |list: &'_ [f64], from: usize| -> [[f64; LANES]; GROUP / LANES] {
        let mut lanes = [[0.0; LANES]; GROUP / LANES];
        lanes.as_flattened_mut().copy_from_slice(&list[from..from + GROUP]);
        lanes
    };
    let mut total = [0.0; 2];
    for from in (0..writer.written.len()).step_by(GROUP) {
        let (ln_w, p) = (lanes(&writer.ln_written, from), lanes(&reader.reads, from));
        let (w, v) = (lanes(&writer.written, from), lanes(&reader.read, from));
        let (a, x) = (lanes(&writer.as_writer, from), lanes(&reader.as_reader, from));
        // Independent sums and no branch: the compiler does several units at a time.
        let (mut scores, mut sums, mut squares) = ([0.0; LANES], [0.0; LANES], [0.0; LANES]);
        let mut gains = [[0.0; LANES]; GROUP / LANES];
        for row in 0..GROUP / LANES {
            for lane in 0..LANES {
                let gain = w[row][lane] * v[row][lane] / (a[row][lane] + x[row][lane]);
                gains[row][lane] = gain;
                scores[lane] += ln_w[row][lane] * p[row][lane];
                sums[lane] += gain;
                squares[lane] += gain * gain;
            }
        }
        total[0] += scores.iter().sum::<f64>();
        // The sum of the squares is above that of the largest unit.
        let square = squares.iter().sum::<f64>();
        total[1] += if square <= SMALL * SMALL {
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
    totals: Vec<Vec<Evidence>>,
    /// M1.
    pub ranked: Vec<RankedUnit>,
    /// The place of the cut of Slog in [`SLOG_CUTS`].
    cut: usize,
    /// How good the chains are, if the units are chains: for the referee.
    pub(crate) links: Tally,
}

impl Findings {
    /// The statistics of a pair of the plan at the checkpoint of this index.
    pub fn statistics(&self, checkpoint: usize, pair: (ClientId, ClientId)) -> Both<f64> {
        let index = self.pairs.binary_search(&pair).ok();
        index
            .map_or_else(Both::default, |index| self.totals[checkpoint][index].statistics(self.cut))
    }

    /// Slog of a pair with each of [`SLOG_CUTS`], in their order.
    pub(crate) fn slog_by_cut(&self, checkpoint: usize, pair: (ClientId, ClientId)) -> [f64; CUTS] {
        let index = self.pairs.binary_search(&pair).ok();
        index.map_or([0.0; CUTS], |index| self.totals[checkpoint][index].slog_by_cut())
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

/// Strangers for each writer, at most.
pub const STRANGERS: usize = 50;

/// The strangers of each client, in an order common to all: those of two writers are
/// nearly the same, and their likelihood is computed once.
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

    /// At most [`STRANGERS`] clients that `writer` does not write to, except itself.
    pub fn of(&self, writer: ClientId) -> impl Iterator<Item = ClientId> {
        let stranger =
            move |other: &ClientId| *other != writer && !self.contacts.contains(&(writer, *other));
        self.order.iter().copied().filter(stranger).take(STRANGERS)
    }

    /// At most `count` trials, on different pairs of a writer and its contact, but no
    /// more than half of those pairs. None if a writer has not enough strangers.
    pub fn trials(&self, count: u32, null: bool, seed: u64) -> Vec<Trial> {
        let mut rng = stream(seed, 0, 2);
        let mut contacts: Vec<_> = self.contacts.iter().copied().collect();
        contacts.shuffle(&mut rng);
        contacts.truncate((contacts.len() / 2).min(count as usize));
        let trial = |(writer, contact)| {
            let mut strangers: Vec<ClientId> = self.of(writer).collect();
            let (chosen, _) = strangers.partial_shuffle(&mut rng, 2);
            let candidate = if null { *chosen.get(1)? } else { contact };
            Some(Trial { writer, candidate, stranger: *chosen.first()? })
        };
        contacts.into_iter().map_while(trial).collect()
    }
}
