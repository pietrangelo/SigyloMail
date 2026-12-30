//! Linkage by chaining reads (model v5): only what the mailboxes record.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation
)]

use std::collections::{BTreeMap, BTreeSet, HashMap};

use anonymity_sim::{
    adversary::{
        CHAIN_LOOKAHEADS_S, CHAIN_WINDOWS_S, Chain, Chains, Level, Linking, Mailboxes,
        link_by_chain, link_quality, reader_rank,
    },
    delay::RouteDelay,
    profile::Profile,
    world::{
        Command, EventTruth, FlowId, MailboxId, Online, Simulation, SlotId, WorldConfig, simulate,
    },
};
use rand::{SeedableRng, rngs::ChaCha8Rng, seq::SliceRandom};

fn config(profile: Profile, clients: usize, days: u32) -> WorldConfig {
    WorldConfig {
        profile,
        clients,
        contacts: 5,
        messages_per_day: 2.0,
        days,
        online: Online::Always,
    }
}

fn learned(config: &WorldConfig, mailboxes: Mailboxes) -> Chain {
    let chain = Chain::learn(config, mailboxes, 99).unwrap();
    assert!(CHAIN_WINDOWS_S.contains(&chain.window_s), "{chain:?}");
    assert!(CHAIN_LOOKAHEADS_S.contains(&chain.lookahead_s), "{chain:?}");
    assert_eq!(chain.mailboxes, mailboxes);
    chain
}

/// Where a slot is, for the referee.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct Place {
    flow: FlowId,
    day: u32,
    counter: u32,
}

fn places(simulation: &Simulation) -> HashMap<SlotId, (Place, MailboxId)> {
    let events = simulation.trace.events.iter().zip(&simulation.truth.events);
    let place = |t: &EventTruth| Place { flow: t.flow, day: t.day, counter: t.counter };
    events.map(|(seen, truth)| (seen.slot, (place(truth), seen.mailbox))).collect()
}

#[test]
fn the_mailbox_records_what_it_answered_and_the_day_of_the_slot() {
    let simulation = simulate(&config(Profile::CURRENT, 20, 2), 1).unwrap();
    let mut full = 0;
    for (seen, truth) in simulation.trace.events.iter().zip(&simulation.truth.events) {
        assert_eq!(seen.day, truth.day, "{seen:?}");
        assert_eq!(seen.full, seen.command == Command::Fetch && truth.hit, "{seen:?}");
        full += usize::from(seen.full);
    }
    assert!(full > 100);
}

#[test]
fn links_join_slots_of_one_day_and_chains_are_their_components() {
    let config = config(Profile::CURRENT, 20, 2);
    let simulation = simulate(&config, 2).unwrap();
    let trace = &simulation.trace;
    let Chains { units, links } = link_by_chain(trace, learned(&config, Mailboxes::All));
    assert_eq!(units.0.len(), trace.events.len());
    assert!(links.len() > 100, "only {} links", links.len());

    let mut day_of: HashMap<SlotId, u32> = HashMap::new();
    let mut unit_of: HashMap<SlotId, _> = HashMap::new();
    for (event, unit) in trace.events.iter().zip(&units.0) {
        day_of.insert(event.slot, event.day);
        // All the events of a slot are in one unit.
        assert_eq!(*unit_of.entry(event.slot).or_insert(*unit), *unit);
    }
    let (mut before, mut after) = (BTreeSet::new(), BTreeSet::new());
    for (a, b) in &links {
        assert_ne!(a, b);
        assert_eq!(day_of[a], day_of[b], "a link across days");
        assert!(after.insert(*a), "{a:?} has two successors");
        assert!(before.insert(*b), "{b:?} has two predecessors");
        assert_eq!(unit_of[a], unit_of[b]);
    }
    // Without cycles, every link joins two chains into one.
    let chains: BTreeSet<_> = unit_of.values().collect();
    assert_eq!(chains.len(), unit_of.len() - links.len());
}

// Known answer of v5: one client, one flow, no mixing, no lookahead.
#[test]
fn one_reader_of_one_flow_without_mixing_is_chained_without_error() {
    let profile = Profile {
        flows: 1,
        hop_delay_s: 0.05,
        hold_mean_s: 0.05,
        hold_cap_s: 0.2,
        expected_share: 1.0,
        ..Profile::CURRENT
    };
    let config = WorldConfig { contacts: 0, ..config(profile, 1, 2) };
    let simulation = simulate(&config, 3).unwrap();
    let chains = link_by_chain(&simulation.trace, learned(&config, Mailboxes::All));
    let quality = link_quality(&simulation, &chains, Mailboxes::All);
    assert!(quality.true_pairs > 200, "{quality:?}");
    assert_eq!(quality.precision(), 1.0, "{quality:?}");
    assert!(quality.recall() > 0.9, "{quality:?}");
}

// Known answer of v5: reads in one random order across the slots of each day.
#[test]
fn reads_in_a_random_order_are_chained_no_better_than_chance() {
    let config = config(Profile::CURRENT, 50, 1);
    let chain = learned(&config, Mailboxes::All);
    let simulation = simulate(&config, 4).unwrap();
    let mut pairs: Vec<_> = simulation
        .trace
        .events
        .iter()
        .copied()
        .zip(simulation.truth.events.iter().copied())
        .collect();
    let mut rng = ChaCha8Rng::seed_from_u64(4);
    let mut fetches: BTreeMap<u32, Vec<usize>> = BTreeMap::new();
    for (index, (seen, _)) in pairs.iter().enumerate() {
        if seen.command == Command::Fetch {
            fetches.entry(seen.day).or_default().push(index);
        }
    }
    for indices in fetches.values() {
        let mut times: Vec<(f64, f64)> =
            indices.iter().map(|i| (pairs[*i].0.arrived, pairs[*i].0.answered)).collect();
        times.shuffle(&mut rng);
        for (index, (arrived, answered)) in indices.iter().zip(times) {
            (pairs[*index].0.arrived, pairs[*index].0.answered) = (arrived, answered);
        }
    }
    pairs.sort_by(|a, b| a.0.arrived.total_cmp(&b.0.arrived));
    let mut shuffled = simulation.clone();
    (shuffled.trace.events, shuffled.truth.events) = pairs.into_iter().unzip();

    // Base rate: the chance that a successor guessed among the reads of a day is the true one.
    let reads = fetches.values().map(Vec::len).sum::<usize>() as f64;
    let base = fetches.len() as f64 / reads;

    let chains = link_by_chain(&shuffled.trace, chain);
    let quality = link_quality(&shuffled, &chains, Mailboxes::All);
    assert!(quality.links > 1000, "{quality:?}");
    assert!(quality.precision() < 0.05, "{quality:?}");
    assert!(quality.precision() <= 10.0 * base, "{quality:?} base {base}");
    // With many clients the true order is no better: the next slot is read about 21 minutes
    // after the slot opens, while thousands of other first reads happen meanwhile. The
    // independent NumPy reference gives precision 1.2e-4 at 50 clients; Rust gave 0 correct
    // of 12,104 links. Single-flow worlds are where links are good (known answer above).
    let honest =
        link_quality(&simulation, &link_by_chain(&simulation.trace, chain), Mailboxes::All);
    assert!(honest.links > 1000, "{honest:?}");
    assert!(honest.precision() <= 10.0 * base, "{honest:?} base {base}");
}

// Known answer of v5.
#[test]
fn a_chain_never_crosses_a_slot_day() {
    let online = Online::Sessions { online_fraction: 0.5, mean_online_s: 8.0 * 3600.0 };
    let config = WorldConfig { online, ..config(Profile::CURRENT, 20, 3) };
    let simulation = simulate(&config, 5).unwrap();
    let chains = link_by_chain(&simulation.trace, learned(&config, Mailboxes::All));
    let mut days: BTreeMap<_, BTreeSet<u32>> = BTreeMap::new();
    let mut slots: BTreeMap<_, BTreeSet<SlotId>> = BTreeMap::new();
    let events = simulation.trace.events.iter().zip(&simulation.truth.events);
    for ((seen, truth), unit) in events.zip(&chains.units.0) {
        days.entry(*unit).or_default().insert(truth.day);
        slots.entry(*unit).or_default().insert(seen.slot);
    }
    assert!(days.values().all(|days| days.len() == 1));
    assert!(slots.values().any(|slots| slots.len() > 2), "no chain was made");
}

/// The quality of chains computed from the truth, on the slots of `mailboxes` only.
fn reference(simulation: &Simulation, chains: &Chains, mailboxes: Mailboxes) -> [usize; 3] {
    let places = places(simulation);
    let pooled = |mailbox: MailboxId| mailboxes == Mailboxes::All || mailbox == MailboxId(0);
    let correct = chains.links.iter().filter(|(a, b)| {
        let (a, b) = (places[a].0, places[b].0);
        (a.flow, a.day, a.counter + 1) == (b.flow, b.day, b.counter)
    });
    let (mut opened, mut read) = (BTreeSet::new(), BTreeSet::new());
    for seen in simulation.trace.events.iter().filter(|seen| pooled(seen.mailbox)) {
        if seen.command == Command::Fetch {
            let place = places[&seen.slot].0;
            read.insert(place);
            if seen.full {
                opened.insert(seen.slot);
            }
        }
    }
    let to_make = opened.iter().filter(|slot| {
        let place = places[*slot].0;
        read.contains(&Place { counter: place.counter + 1, ..place })
    });
    [chains.links.len(), correct.count(), to_make.count()]
}

#[test]
fn the_quality_of_links_is_measured_against_the_next_counter_of_the_flow_day() {
    let config = config(Profile::CURRENT, 20, 2);
    let simulation = simulate(&config, 6).unwrap();
    let chains = link_by_chain(&simulation.trace, learned(&config, Mailboxes::All));
    let quality = link_quality(&simulation, &chains, Mailboxes::All);
    let [links, correct, true_pairs] = reference(&simulation, &chains, Mailboxes::All);
    assert_eq!((quality.links, quality.correct, quality.true_pairs), (links, correct, true_pairs));
    // Many clients: links are mostly wrong (see the random-order test), but still counted.
    assert!(links > 0 && true_pairs > 0);
    assert!((quality.precision() - correct as f64 / links as f64).abs() < 1e-12);
    assert!((quality.recall() - correct as f64 / true_pairs as f64).abs() < 1e-12);
    assert!(quality.mean_chain_length > 1.0);
    assert!((0.0..=1.0).contains(&quality.mixed_chains));
}

#[test]
fn one_mailbox_chains_and_is_judged_on_its_own_slots_only() {
    let config = config(Profile::CURRENT, 20, 2);
    let simulation = simulate(&config, 7).unwrap();
    let chain = learned(&config, Mailboxes::One);
    let chains = link_by_chain(&simulation.trace, chain);
    let places = places(&simulation);
    assert!(!chains.links.is_empty());
    for (a, b) in &chains.links {
        assert_eq!((places[a].1, places[b].1), (MailboxId(0), MailboxId(0)));
    }
    // The events of the other mailboxes stay alone in their slot.
    let mut slots_of: HashMap<_, BTreeSet<SlotId>> = HashMap::new();
    for (seen, unit) in simulation.trace.events.iter().zip(&chains.units.0) {
        slots_of.entry(*unit).or_default().insert(seen.slot);
    }
    for (seen, unit) in simulation.trace.events.iter().zip(&chains.units.0) {
        if seen.mailbox != MailboxId(0) {
            assert_eq!(slots_of[unit].len(), 1, "{seen:?}");
        }
    }

    let quality = link_quality(&simulation, &chains, Mailboxes::One);
    let [links, correct, true_pairs] = reference(&simulation, &chains, Mailboxes::One);
    assert_eq!((quality.links, quality.correct, quality.true_pairs), (links, correct, true_pairs));
    let all = Chain { mailboxes: Mailboxes::All, ..chain };
    let everywhere =
        link_quality(&simulation, &link_by_chain(&simulation.trace, all), Mailboxes::All);
    assert!(
        true_pairs > 0 && true_pairs * 4 < everywhere.true_pairs,
        "{true_pairs} {everywhere:?}"
    );
}

/// The score of every candidate on the learning world of `config`, and the score of the chosen one.
fn scores_on_the_learning_world(config: &WorldConfig) -> (Chain, f64, Vec<(Chain, f64)>) {
    let chosen = learned(config, Mailboxes::All);
    let world = simulate(config, 99).unwrap();
    let score = |chain: Chain| {
        let quality = link_quality(&world, &link_by_chain(&world.trace, chain), Mailboxes::All);
        quality.precision() * quality.recall()
    };
    let mut others = Vec::new();
    for window_s in CHAIN_WINDOWS_S {
        for lookahead_s in CHAIN_LOOKAHEADS_S {
            let other = Chain { window_s, lookahead_s, mailboxes: Mailboxes::All };
            others.push((other, score(other)));
        }
    }
    (chosen, score(chosen), others)
}

#[test]
fn the_window_and_the_lookahead_are_the_best_on_the_world_learned_from() {
    // Many clients: every candidate may score zero; the chosen one is still not beaten.
    let (chosen, best, others) = scores_on_the_learning_world(&config(Profile::CURRENT, 20, 2));
    for (other, score) in others {
        assert!(score <= best, "{other:?} beats {chosen:?}");
    }
    // One flow without mixing: links are good, and the chosen candidate is the best.
    let profile = Profile {
        flows: 1,
        hop_delay_s: 0.05,
        hold_mean_s: 0.05,
        hold_cap_s: 0.2,
        expected_share: 1.0,
        ..Profile::CURRENT
    };
    let config = WorldConfig { contacts: 0, ..config(profile, 1, 2) };
    let (chosen, best, others) = scores_on_the_learning_world(&config);
    assert!(best > 0.0, "{chosen:?}");
    for (other, score) in others {
        assert!(score <= best, "{other:?} beats {chosen:?}");
    }
}

#[test]
fn chains_give_the_attack_units_with_more_reads_than_slots() {
    let config = config(Profile::CURRENT, 20, 2);
    let simulation = simulate(&config, 8).unwrap();
    let route = RouteDelay::of(&config.profile);
    let reads = |linking| {
        let units = reader_rank(&simulation, Level::AllEdges, linking, route, 200, 8);
        assert!(units.len() > 100);
        units.iter().map(|unit| unit.reads as f64).sum::<f64>() / units.len() as f64
    };
    let chained = reads(Linking::Chain(learned(&config, Mailboxes::All)));
    let (slot, flow_day) = (reads(Linking::Slot), reads(Linking::FlowDay));
    assert!(slot < chained && chained <= flow_day, "{slot} {chained} {flow_day}");
}

mod adversary {
    //! Chains are made from the trace alone: [`link_by_chain`] takes nothing else,
    //! and the trace has no field for the truth (see `tests/attack.rs`).

    use super::*;

    #[test]
    fn the_labels_of_the_slots_do_not_change_the_chains() {
        let config = config(Profile::CURRENT, 20, 2);
        let simulation = simulate(&config, 9).unwrap();
        let chain = learned(&config, Mailboxes::All);
        let original = link_by_chain(&simulation.trace, chain);

        // Another random label for each slot.
        let mut relabelled = simulation.trace.clone();
        let distinct: BTreeSet<SlotId> = relabelled.events.iter().map(|e| e.slot).collect();
        let mut labels: Vec<u64> =
            (0..distinct.len() as u64).map(|i| i.wrapping_mul(0x9e37_79b9_7f4a_7c15)).collect();
        labels.shuffle(&mut ChaCha8Rng::seed_from_u64(9));
        let renamed: HashMap<SlotId, SlotId> =
            distinct.into_iter().zip(labels.into_iter().map(SlotId)).collect();
        relabelled.events.iter_mut().for_each(|event| event.slot = renamed[&event.slot]);
        let other = link_by_chain(&relabelled, chain);

        let mapped: BTreeSet<_> =
            original.links.iter().map(|(a, b)| (renamed[a], renamed[b])).collect();
        assert_eq!(mapped, other.links.iter().copied().collect::<BTreeSet<_>>());
        // The same partition of the events.
        let partition = |units: &[anonymity_sim::world::UnitId]| {
            let mut first: HashMap<_, usize> = HashMap::new();
            units
                .iter()
                .enumerate()
                .map(|(i, unit)| *first.entry(*unit).or_insert(i))
                .collect::<Vec<_>>()
        };
        assert_eq!(partition(&original.units.0), partition(&other.units.0));
    }

    #[test]
    fn the_chains_of_one_mailbox_ignore_what_the_others_record() {
        let config = config(Profile::CURRENT, 20, 2);
        let simulation = simulate(&config, 10).unwrap();
        let chain = learned(&config, Mailboxes::One);
        let mut alone = simulation.trace.clone();
        alone.events.retain(|event| event.mailbox == MailboxId(0));
        let whole = link_by_chain(&simulation.trace, chain);
        assert!(!whole.links.is_empty());
        assert_eq!(whole.links, link_by_chain(&alone, chain).links);
    }
}
