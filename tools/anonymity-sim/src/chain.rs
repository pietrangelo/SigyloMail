//! Linkage by chaining reads (model v5): slots of one slot day that a reader seems
//! to read one after the other, from what the mailboxes record and nothing else.

use std::{
    cmp::Reverse,
    collections::{BinaryHeap, HashMap, HashSet},
};

use crate::{
    adversary::{CHAIN_LOOKAHEADS_S, CHAIN_WINDOWS_S, Chain, Chains, LinkQuality, Mailboxes},
    clients::{Population, World},
    parallel,
    world::{Command, ConfigError, MailboxId, Simulation, SlotId, Trace, Units, WorldConfig},
};

/// The world to learn from is large enough with these.
const CLIENTS: usize = 100;
const DAYS: u32 = 7;

impl Mailboxes {
    /// Whether the events of `mailbox` are pooled.
    pub(crate) fn pools(self, mailbox: MailboxId) -> bool {
        self == Self::All || mailbox == MailboxId(0)
    }
}

/// A FETCH that a pooled mailbox recorded.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Read {
    pub slot: u64,
    pub arrived: f64,
    /// Whether the slot was full.
    pub full: bool,
}

/// A pair waiting to be linked, the smallest gap first; ties go to the earlier
/// opening, then to the earlier slot. Nothing depends on the labels.
#[derive(Debug, Clone, Copy, PartialEq)]
struct Candidate {
    gap: f64,
    opened: f64,
    from: usize,
    /// The next read to look at.
    at: usize,
}

impl Eq for Candidate {}

impl PartialOrd for Candidate {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Candidate {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        let key = |c: &Self| (c.gap, c.opened, c.from);
        let (one, two) = (key(self), key(other));
        one.0.total_cmp(&two.0).then(one.1.total_cmp(&two.1)).then(one.2.cmp(&two.2))
    }
}

fn root(parent: &mut [usize], mut slot: usize) -> usize {
    while parent[slot] != slot {
        parent[slot] = parent[parent[slot]];
        slot = parent[slot];
    }
    slot
}

/// The links among the slots of one slot day, from its pooled FETCH: b follows a if b
/// has a FETCH within the window after a was opened and none earlier than the
/// lookahead before that opening. The smallest gap first; a has one successor, b one
/// predecessor, and no link closes a cycle.
pub(crate) fn chain_day(reads: &mut [Read], chain: Chain) -> Vec<(u64, u64)> {
    reads.sort_by(|a, b| a.arrived.total_cmp(&b.arrived).then(b.full.cmp(&a.full)));
    // Slots numbered in the order of their first read.
    let mut number: HashMap<u64, usize> = HashMap::new();
    let mut labels = Vec::new();
    let mut first = Vec::new();
    let mut opened: Vec<Option<f64>> = Vec::new();
    let mut order = Vec::with_capacity(reads.len());
    for read in reads.iter() {
        let slot = *number.entry(read.slot).or_insert_with(|| {
            labels.push(read.slot);
            first.push(read.arrived);
            opened.push(None);
            labels.len() - 1
        });
        if read.full && opened[slot].is_none() {
            opened[slot] = Some(read.arrived);
        }
        order.push(slot);
    }
    let (window, lookahead) = (f64::from(chain.window_s), f64::from(chain.lookahead_s));
    let next = |from: usize, opened: f64, at: usize| {
        let read = reads.get(at)?;
        let gap = read.arrived - opened;
        (gap <= window).then_some(Candidate { gap, opened, from, at })
    };
    let mut waiting = BinaryHeap::new();
    for (from, time) in opened.iter().enumerate() {
        if let Some(time) = *time {
            let at = reads.partition_point(|read| read.arrived <= time);
            waiting.extend(next(from, time, at).map(Reverse));
        }
    }
    let mut parent: Vec<usize> = (0..labels.len()).collect();
    let mut linked = vec![false; labels.len()];
    let mut links = Vec::new();
    while let Some(Reverse(candidate)) = waiting.pop() {
        let Candidate { opened, from, at, .. } = candidate;
        let to = order[at];
        let free = to != from && !linked[to] && first[to] >= opened - lookahead;
        let (a, b) = (root(&mut parent, from), root(&mut parent, to));
        if free && a != b {
            linked[to] = true;
            parent[b] = a;
            links.push((labels[from], labels[to]));
        } else {
            waiting.extend(next(from, opened, at + 1).map(Reverse));
        }
    }
    links
}

/// The label of the chain of each slot linked: that of its slot read first.
fn chain_labels(reads: &[Read], links: &[(u64, u64)]) -> HashMap<u64, u64> {
    let mut first: HashMap<u64, f64> = HashMap::new();
    for read in reads {
        first.entry(read.slot).or_insert(read.arrived);
    }
    let mut parent: HashMap<u64, u64> = HashMap::new();
    let find = |parent: &mut HashMap<u64, u64>, mut slot: u64| {
        while let Some(&up) = parent.get(&slot).filter(|up| **up != slot) {
            slot = up;
        }
        slot
    };
    for &(a, b) in links {
        let (a, b) = (find(&mut parent, a), find(&mut parent, b));
        // The root is the slot read first.
        let (keep, join) = if first[&a] <= first[&b] { (a, b) } else { (b, a) };
        parent.insert(join, keep);
        parent.entry(keep).or_insert(keep);
    }
    let slots: Vec<u64> = parent.keys().copied().collect();
    slots.into_iter().map(|slot| (slot, find(&mut parent, slot))).collect()
}

/// Chains the slots of one day: the label of the unit of each slot that is in a chain.
pub(crate) fn chain_units(
    mut reads: Vec<Read>,
    chain: Chain,
) -> (HashMap<u64, u64>, Vec<(u64, u64)>) {
    let links = chain_day(&mut reads, chain);
    (chain_labels(&reads, &links), links)
}

/// The pooled FETCH of each slot day of a trace.
fn reads_by_day(trace: &Trace, mailboxes: Mailboxes) -> HashMap<u32, Vec<Read>> {
    let mut days: HashMap<u32, Vec<Read>> = HashMap::new();
    let fetches = trace.events.iter().filter(|e| e.command == Command::Fetch);
    for event in fetches.filter(|event| mailboxes.pools(event.mailbox)) {
        let read = Read { slot: event.slot.0, arrived: event.arrived, full: event.full };
        days.entry(event.day).or_default().push(read);
    }
    days
}

/// See [`crate::adversary::link_by_chain`].
pub(crate) fn link_by_chain(trace: &Trace, chain: Chain) -> Chains {
    let mut days: Vec<(u32, Vec<Read>)> =
        reads_by_day(trace, chain.mailboxes).into_iter().collect();
    days.sort_by_key(|(day, _)| *day);
    let chained = parallel::map(days.len(), |index| chain_units(days[index].1.clone(), chain));
    let mut labels: HashMap<u64, u64> = HashMap::new();
    let mut links = Vec::new();
    for (own, made) in chained {
        labels.extend(own);
        links.extend(made.into_iter().map(|(a, b)| (SlotId(a), SlotId(b))));
    }
    let units: Vec<u64> =
        trace.events.iter().map(|e| labels.get(&e.slot.0).copied().unwrap_or(e.slot.0)).collect();
    Chains { units: Units::by_rank(&units), links }
}

/// Where a slot is: flow, slot day and counter.
type Place = (u32, u32, u32);

/// Counts of the quality of links, to add up over days and worlds.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub(crate) struct Tally {
    links: usize,
    correct: usize,
    true_pairs: usize,
    slots: usize,
    chains: usize,
    long_chains: usize,
    mixed_chains: usize,
}

impl Tally {
    /// From the pooled events, each with its slot, place, unit, and whether it is a
    /// FETCH and whether that found the slot full; and from the links.
    pub(crate) fn of(
        events: impl Iterator<Item = (u64, Place, u64, bool, bool)>,
        links: &[(u64, u64)],
    ) -> Self {
        let mut place_of: HashMap<u64, Place> = HashMap::new();
        let mut read: HashSet<Place> = HashSet::new();
        let mut opened: HashSet<u64> = HashSet::new();
        let mut units: HashMap<u64, (HashSet<u64>, HashSet<u32>)> = HashMap::new();
        for (slot, place, unit, fetch, full) in events {
            place_of.insert(slot, place);
            if fetch {
                read.insert(place);
                if full {
                    opened.insert(slot);
                }
                let (slots, flows) = units.entry(unit).or_default();
                slots.insert(slot);
                flows.insert(place.0);
            }
        }
        let next = |place: Place| (place.0, place.1, place.2 + 1);
        let correct = links
            .iter()
            .filter(|(a, b)| match (place_of.get(a), place_of.get(b)) {
                (Some(a), Some(b)) => next(*a) == *b,
                _ => false,
            })
            .count();
        let true_pairs = opened.iter().filter(|slot| read.contains(&next(place_of[*slot]))).count();
        let long = units.values().filter(|(slots, _)| slots.len() > 1);
        Self {
            links: links.len(),
            correct,
            true_pairs,
            slots: units.values().map(|(slots, _)| slots.len()).sum(),
            chains: units.len(),
            long_chains: long.clone().count(),
            mixed_chains: long.filter(|(_, flows)| flows.len() > 1).count(),
        }
    }

    pub(crate) fn add(&mut self, other: &Self) {
        self.links += other.links;
        self.correct += other.correct;
        self.true_pairs += other.true_pairs;
        self.slots += other.slots;
        self.chains += other.chains;
        self.long_chains += other.long_chains;
        self.mixed_chains += other.mixed_chains;
    }

    pub(crate) fn quality(&self) -> LinkQuality {
        let share =
            |part: usize, whole: usize| if whole == 0 { 0.0 } else { part as f64 / whole as f64 };
        LinkQuality {
            links: self.links,
            correct: self.correct,
            true_pairs: self.true_pairs,
            mean_chain_length: if self.chains == 0 { 1.0 } else { share(self.slots, self.chains) },
            mixed_chains: share(self.mixed_chains, self.long_chains),
        }
    }
}

/// See [`crate::adversary::link_quality`].
pub(crate) fn link_quality(
    simulation: &Simulation,
    chains: &Chains,
    mailboxes: Mailboxes,
) -> LinkQuality {
    let events = simulation.trace.events.iter().zip(&simulation.truth.events).zip(&chains.units.0);
    let pooled = events.filter(|((seen, _), _)| mailboxes.pools(seen.mailbox)).map(
        |((seen, truth), unit)| {
            let place = (truth.flow.0, truth.day, truth.counter);
            (seen.slot.0, place, u64::from(unit.0), seen.command == Command::Fetch, seen.full)
        },
    );
    let links: Vec<(u64, u64)> = chains.links.iter().map(|(a, b)| (a.0, b.0)).collect();
    Tally::of(pooled, &links).quality()
}

/// See [`Chain::learn`]; for a population.
pub(crate) fn learn(
    population: &Population,
    mailboxes: Mailboxes,
    seed: u64,
) -> Result<Chain, ConfigError> {
    let mut population = *population;
    let config = &mut population.config;
    config.clients = config.clients.min(CLIENTS.max(config.contacts + 1));
    config.days = config.days.min(DAYS);
    let mut world = World::new(&population, seed)?;
    // Slot, place, pooled FETCH and whether full, by slot day.
    let mut days: HashMap<u32, Vec<(Read, Place, bool)>> = HashMap::new();
    while world.next_day() {
        for request in world.requests().filter(|request| mailboxes.pools(request.seen.mailbox)) {
            let (seen, truth) = (request.seen, request.truth);
            let read = Read { slot: seen.slot.0, arrived: seen.arrived, full: seen.full };
            let place = (truth.flow.0, truth.day, truth.counter);
            days.entry(seen.day).or_default().push((read, place, seen.command == Command::Fetch));
        }
    }
    let mut days: Vec<_> = days.into_values().collect();
    days.sort_by_key(|events| events.first().map(|event| event.1.1));
    let choices: Vec<Chain> = CHAIN_WINDOWS_S
        .iter()
        .flat_map(|window_s| {
            CHAIN_LOOKAHEADS_S.iter().map(move |lookahead_s| Chain {
                window_s: *window_s,
                lookahead_s: *lookahead_s,
                mailboxes,
            })
        })
        .collect();
    let scores = parallel::map(choices.len(), |index| {
        let mut tally = Tally::default();
        for events in &days {
            let reads: Vec<Read> = events.iter().filter(|e| e.2).map(|e| e.0).collect();
            let (labels, links) = chain_units(reads, choices[index]);
            let pooled = events.iter().map(|(read, place, fetch)| {
                let unit = labels.get(&read.slot).copied().unwrap_or(read.slot);
                (read.slot, *place, unit, *fetch, read.full)
            });
            tally.add(&Tally::of(pooled, &links));
        }
        let quality = tally.quality();
        quality.precision() * quality.recall()
    });
    let mut best = 0;
    for (index, score) in scores.iter().enumerate() {
        if *score > scores[best] {
            best = index;
        }
    }
    Ok(choices[best])
}

/// See [`Chain::learn`].
pub(crate) fn learn_config(
    config: &WorldConfig,
    mailboxes: Mailboxes,
    seed: u64,
) -> Result<Chain, ConfigError> {
    learn(&Population { config: *config, other: None }, mailboxes, seed)
}
