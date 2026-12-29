//! The two statistics on "A writes to X", and the intervals.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation
)]

use std::collections::BTreeMap;

use anonymity_sim::{
    adversary::{
        Both, Challenge, Game, Level, Likelihood, Linking, SHAPES, Shapes, contact_game,
        contact_rank, contact_totals, link_by_slot, observe, shape, student_interval,
    },
    delay::RouteDelay,
    profile::Profile,
    world::{ClientId, Command, Gateway, MailboxId, Online, Simulation, WorldConfig, simulate},
};

const MIXNET_NO_COVER: Profile = Profile { cover: false, ..Profile::CURRENT };

const PAIR: Level = Level::OnePair { mailbox: MailboxId(0), gateway: Gateway(0) };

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

#[test]
fn the_shape_of_a_unit_counts_deposits_and_reads_by_powers_of_two() {
    for (deposits, reads, expected) in [
        (0, 0, 0),
        (1, 0, 10),
        (2, 1, 21),
        (3, 2, 22),
        (4, 7, 33),
        (8, 67, 47),
        (255, 256, 89),
        (256, 100_000, 99),
    ] {
        assert_eq!(shape(deposits, reads), expected, "{deposits} deposits, {reads} reads");
    }
}

#[test]
fn the_shapes_are_two_distributions_without_zeros() {
    let shapes =
        Shapes::learn(&config(Profile::CURRENT, 20, 2), Level::AllEdges, Linking::FlowDay, 1)
            .unwrap();
    let of = |real| -> Vec<f64> { (0..SHAPES).map(|z| shapes.share(real, z)).collect() };
    for shares in [of(true), of(false)] {
        assert!((shares.iter().sum::<f64>() - 1.0).abs() < 1e-9);
        assert!(shares.iter().all(|share| *share > 0.0));
    }
    // A real flow has 4 deposits a day, a dummy one nearly 18.
    let from_eight = |shares: Vec<f64>| shares[40..].iter().sum::<f64>();
    assert!(from_eight(of(true)) < 0.35);
    assert!(from_eight(of(false)) > 0.8);
}

#[test]
fn the_shapes_come_from_at_most_a_hundred_clients_and_seven_days() {
    let learn = |clients, days| {
        let config = config(MIXNET_NO_COVER, clients, days);
        Shapes::learn(&config, Level::AllEdges, Linking::Slot, 2).unwrap()
    };
    let largest = learn(100, 7);
    assert!((largest.share(true, 0) - largest.share(true, 11)).abs() > 0.0, "nothing was learned");
    assert_eq!(learn(300, 8), largest);
    assert_ne!(learn(50, 7), largest);
}

#[test]
fn an_interval_across_worlds_is_that_of_student() {
    assert_eq!(student_interval(&[]), None);
    assert_eq!(student_interval(&[0.3]), None);
    for (worlds, quantile) in
        [(2, 12.7062), (3, 4.3027), (6, 2.5706), (11, 2.2281), (31, 2.0423), (101, 1.9840)]
    {
        // Alternating values around 0.2.
        let values: Vec<f64> = (0..worlds).map(|i| 0.2 + 0.01 * f64::from(i % 2 * 2 - 1)).collect();
        let count = f64::from(worlds);
        let mean = values.iter().sum::<f64>() / count;
        let variance = values.iter().map(|x| (x - mean).powi(2)).sum::<f64>() / (count - 1.0);
        let reach = quantile * (variance / count).sqrt();
        let (low, high) = student_interval(&values).unwrap();
        assert!((low - (mean - reach)).abs() < 1e-5, "{worlds} worlds: {low}");
        assert!((high - (mean + reach)).abs() < 1e-5, "{worlds} worlds: {high}");
    }
}

#[test]
fn the_trials_are_at_most_half_of_the_pairs_of_contacts() {
    let config = config(Profile::NO_PROTECTION, 20, 1);
    let simulation = simulate(&config, 3).unwrap();
    let route = RouteDelay::of(&config.profile);
    let (level, linking) = (Level::LinksAndMailboxes, Linking::Slot);
    let shapes = Shapes::learn(&config, level, linking, 4).unwrap();
    let game =
        Game { level, linking, challenge: Challenge::Contact, trials: 1000, after_days: vec![1] };
    let outcome = contact_game(&simulation, &game, route, &shapes, 3)[0];
    assert_eq!((outcome.log_score.trials, outcome.likelihood_ratio.trials), (50, 50));
    let ranks = contact_rank(&simulation, level, linking, route, &shapes, 1000, 3);
    assert_eq!((ranks.log_score.len(), ranks.likelihood_ratio.len()), (50, 50));
}

/// A unit of one slot day, as the formulas want it.
struct Unit {
    real: bool,
    deposits: usize,
    reads: usize,
    /// ln W and ln V of each client.
    written: Vec<f64>,
    read: Vec<f64>,
}

/// S and T, term by term from their definition.
fn reference(
    simulation: &Simulation,
    level: Level,
    linking: Linking,
    route: RouteDelay,
    shapes: &Shapes,
    (a, x): (usize, usize),
) -> Both<f64> {
    let truth = &simulation.truth;
    let units = match linking {
        Linking::Slot => link_by_slot(&simulation.trace),
        Linking::FlowDay => truth.link_by_flow_day(),
    };
    let view = observe(&simulation.trace, &units, level);
    let likelihood = Likelihood::new(&view, route);
    let clients = simulation.trace.clients;
    let contacts = truth.flows.iter().filter(|flow| flow.real).count() as f64 / clients as f64;

    let watched = simulation.trace.events.iter().zip(&truth.events);
    let watched = watched
        .filter(|(seen, _)| level == Level::AllEdges || seen.mailbox == MailboxId(0))
        .map(|(_, truth)| truth);
    let mut days: BTreeMap<u32, BTreeMap<_, Unit>> = BTreeMap::new();
    // Sum over the deposits of a day of ln w_A, and their number.
    let mut usual: BTreeMap<u32, (f64, f64)> = BTreeMap::new();
    for (event, of_event) in view.events.iter().zip(watched) {
        let unit = days.entry(of_event.day).or_default().entry(event.unit).or_insert(Unit {
            real: truth.flows[of_event.flow.0 as usize].real,
            deposits: 0,
            reads: 0,
            written: vec![0.0; clients],
            read: vec![0.0; clients],
        });
        let deposit = event.command == Command::Deposit;
        *(if deposit { &mut unit.deposits } else { &mut unit.reads }) += 1;
        for client in [a, x] {
            let ln = likelihood.event(ClientId(client as u32), event);
            (if deposit { &mut unit.written } else { &mut unit.read })[client] += ln;
            if deposit && client == a {
                let usual = usual.entry(of_event.day).or_default();
                (usual.0, usual.1) = (usual.0 + ln, usual.1 + 1.0);
            }
        }
    }

    let (mut score, mut variance, mut ratio) = (0.0, 0.0, 0.0);
    for (day, units) in days {
        let units: Vec<Unit> = units.into_values().filter(|unit| unit.deposits > 0).collect();
        if units.is_empty() {
            continue;
        }
        let count = units.len() as f64;
        let real = units.iter().filter(|unit| unit.real).count() as f64 / count;
        let rho = real / (clients as f64 * contacts);
        let p_dum = (1.0 - real) / clients as f64;
        let rest_real = (real - 2.0 * contacts * rho).max(1e-9);
        let rest_dummy = (1.0 - real - 2.0 * p_dum).max(1e-9);
        let usual = usual[&day].0 / usual[&day].1;
        for unit in units {
            let shape = shape(unit.deposits, unit.reads);
            let (l_real, l_dummy) = (shapes.share(true, shape), shapes.share(false, shape));
            let [w_a, w_x] = [a, x].map(|client| unit.written[client].exp());
            let [v_a, v_x] = [a, x].map(|client| unit.read[client].exp());
            let deposits = unit.deposits as f64;

            let own = l_real * contacts * rho * v_x;
            let read_by_x =
                own / (l_real * rest_real + own + l_dummy * (rest_dummy + p_dum * w_x * v_x));
            score += read_by_x * (unit.written[a] - deposits * usual);
            variance += read_by_x * read_by_x * deposits;

            let without = l_real * (rest_real + contacts * rho * (v_x + w_a))
                + l_dummy * (rest_dummy + p_dum * (w_x * v_x + w_a * v_a));
            let gain = rho * l_real * (w_a - 1.0) * (v_x - 1.0) / without;
            ratio += (1.0 + gain).max(1e-6).ln();
        }
    }
    Both { log_score: score / f64::sqrt(variance), likelihood_ratio: ratio }
}

/// Few clients with little traffic, so that the definition is quick to follow.
fn both_statistics_follow_their_definition(cover: bool, level: Level, linking: Linking) {
    let profile = Profile {
        deposits_per_day: 48.0,
        reads_per_day: 216.0,
        flows: 8,
        cover,
        ..Profile::CURRENT
    };
    let config = WorldConfig { contacts: 3, ..config(profile, 10, 2) };
    let simulation = simulate(&config, 5).unwrap();
    let route = RouteDelay::of(&profile);
    let shapes = Shapes::learn(&config, level, linking, 6).unwrap();
    let pairs = [(0, 1), (1, 0), (2, 7), (9, 4), (5, 6)];
    let ids = pairs.map(|(a, x)| (ClientId(a as u32), ClientId(x as u32)));
    let measured = contact_totals(&simulation, level, linking, route, &shapes, &ids);
    assert_eq!(measured.len(), pairs.len());
    for (measured, pair) in measured.iter().zip(pairs) {
        let expected = reference(&simulation, level, linking, route, &shapes, pair);
        for (measured, expected) in [
            (measured.log_score, expected.log_score),
            (measured.likelihood_ratio, expected.likelihood_ratio),
        ] {
            assert!(expected.is_finite());
            assert!(
                (measured - expected).abs() <= 0.01 * (0.1 + expected.abs()),
                "{pair:?}: measured {measured}, expected {expected}"
            );
        }
    }
}

#[test]
fn both_statistics_follow_their_definition_on_flow_days() {
    both_statistics_follow_their_definition(true, Level::AllEdges, Linking::FlowDay);
}

#[test]
fn both_statistics_follow_their_definition_on_slots() {
    both_statistics_follow_their_definition(true, Level::AllEdges, Linking::Slot);
}

#[test]
fn both_statistics_follow_their_definition_without_cover() {
    both_statistics_follow_their_definition(false, Level::AllEdges, Linking::FlowDay);
}

#[test]
fn both_statistics_follow_their_definition_for_a_pair() {
    both_statistics_follow_their_definition(true, PAIR, Linking::FlowDay);
}

// From an independent NumPy program: 6 worlds of 50 clients, 7 days, all edges, flow
// days, no cover. S 0.632 and T 0.988, with a standard deviation of 0.031 and 0.003
// from world to world.
#[test]
fn without_cover_both_statistics_agree_with_an_independent_program() {
    let config = config(MIXNET_NO_COVER, 50, 7);
    let (level, linking) = (Level::AllEdges, Linking::FlowDay);
    let route = RouteDelay::of(&config.profile);
    let shapes = Shapes::learn(&config, level, linking, 99).unwrap();
    // The share of the 44 strangers of a writer that a contact beats, over all of them.
    let advantage = |ranks: Vec<f64>| {
        assert_eq!(ranks.len(), 125);
        1.0 - 2.0 * (ranks.iter().sum::<f64>() / 125.0 - 1.0) / 44.0
    };
    let worlds = (1..=6).map(|seed| {
        let simulation = simulate(&config, seed).unwrap();
        let ranks = contact_rank(&simulation, level, linking, route, &shapes, 1000, seed);
        (advantage(ranks.log_score), advantage(ranks.likelihood_ratio))
    });
    let worlds: Vec<(f64, f64)> = worlds.collect();
    let score = worlds.iter().map(|world| world.0).sum::<f64>() / 6.0;
    let ratio = worlds.iter().map(|world| world.1).sum::<f64>() / 6.0;
    assert!((score - 0.632).abs() <= 0.08, "log score {score}: {worlds:?}");
    assert!(ratio > 0.95, "likelihood ratio {ratio}: {worlds:?}");
}
