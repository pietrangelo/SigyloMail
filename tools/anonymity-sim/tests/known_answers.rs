//! Known answers: what the model must reproduce before any result of its own.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation
)]

use anonymity_sim::{
    adversary::{Both, Challenge, Game, Level, Linking, Shapes, contact_game, student_interval},
    delay::RouteDelay,
    known::{
        Disclosure, dummy_error_ratio, event_separation, mix_entropy, mix_occupancy, one_pair_ranks,
    },
    profile::{CoverShape, Profile},
    report::{Run, run},
    world::{Command, Online, WorldConfig, simulate},
};
use rand::{SeedableRng, rngs::ChaCha8Rng};

fn assert_near(measured: f64, expected: f64, tolerance: f64, what: &str) {
    assert!(
        (measured - expected).abs() <= tolerance,
        "{what}: measured {measured}, expected {expected} within {tolerance}"
    );
}

fn median(mut values: Vec<f64>) -> f64 {
    assert!(!values.is_empty(), "nothing was measured");
    values.sort_by(f64::total_cmp);
    values[values.len() / 2]
}

// 1.
#[test]
fn an_exponential_mix_holds_a_poisson_number_of_messages() {
    let occupancy = mix_occupancy(0.5, 20.0, 40_000, 1);
    assert_near(occupancy.mean, 10.0, 0.3, "mean");
    assert_near(occupancy.variance, 10.0, 0.6, "variance");
}

// 2.
#[test]
fn the_entropy_of_an_exponential_mix_is_one_plus_the_log_of_its_load() {
    for (arrivals, delay) in [(0.5, 20.0), (5.0, 20.0)] {
        let load: f64 = arrivals * delay;
        let entropy = mix_entropy(arrivals, delay, 20_000, 2);
        assert_near(entropy, 1.0 + load.ln(), 0.05, "entropy");
    }
}

/// P(Erlang-3 > `hops` mean hop delays).
fn erlang_tail(hops: f64) -> f64 {
    (-hops).exp() * (1.0 + hops + hops * hops / 2.0)
}

// 3.
#[test]
fn an_uncapped_route_delay_is_an_erlang_of_three_hops() {
    let route = RouteDelay::new(60.0, f64::INFINITY);
    let mut rng = ChaCha8Rng::seed_from_u64(3);
    let n = 400_000;
    let samples: Vec<f64> = (0..n).map(|_| route.sample(&mut rng)).collect();
    let mean = samples.iter().sum::<f64>() / f64::from(n);
    let variance = samples.iter().map(|x| (x - mean).powi(2)).sum::<f64>() / f64::from(n);
    assert_near(mean, 180.0, 1.0, "mean");
    assert_near(variance, 10_800.0, 150.0, "variance");
    for hops in [3.0, 6.0, 9.0] {
        let above = samples.iter().filter(|x| **x > hops * 60.0).count() as f64 / f64::from(n);
        assert_near(above, erlang_tail(hops), 0.003_f64.min(erlang_tail(hops) / 10.0), "tail");
    }
}

// 3.
#[test]
fn the_cap_redraws_one_route_in_160_and_leaves_none_above_it() {
    let route = RouteDelay::of(&Profile::CURRENT);
    assert_near(route.redrawn_share(), 0.0062, 0.000_05, "redrawn");
    let mut rng = ChaCha8Rng::seed_from_u64(4);
    let samples: Vec<f64> = (0..100_000).map(|_| route.sample(&mut rng)).collect();
    assert!(samples.iter().all(|x| *x > 0.0 && *x <= 540.0));
    // The mean of the Erlang below the cap.
    let kept = 1.0 - erlang_tail(9.0);
    let four = 1.0 - (-9.0_f64).exp() * (1.0 + 9.0 + 81.0 / 2.0 + 729.0 / 6.0);
    let mean = samples.iter().sum::<f64>() / 100_000.0;
    assert_near(mean, 180.0 * four / kept, 1.5, "mean below the cap");
}

// 3.
#[test]
fn the_density_of_the_route_is_that_of_its_draws() {
    let route = RouteDelay::of(&Profile::CURRENT);
    let area: f64 = (0..5400).map(|i| route.density((f64::from(i) + 0.5) * 0.1) * 0.1).sum();
    assert_near(area, 1.0, 1e-4, "area");
    let at_120 = 4.0 / 2.0 * (-2.0_f64).exp() / 60.0 / (1.0 - erlang_tail(9.0));
    assert_near(route.density(120.0), at_120, 1e-9, "density at two hops");
    assert_eq!(route.density(-1.0), 0.0);
    assert_eq!(route.density(540.1), 0.0);
}

const THESIS: Disclosure =
    Disclosure { recipients: 1000, contacts: 20, batch: 50, deviations: 2.0 };

// 4.
#[test]
fn statistical_disclosure_needs_the_rounds_of_the_thesis() {
    assert_eq!(THESIS.rounds(), 453);
    assert_eq!(Disclosure { deviations: 3.0, ..THESIS }.rounds(), 1019);
    assert_eq!(Disclosure { contacts: 10, batch: 20, ..THESIS }.rounds(), 88);
    assert_eq!(Disclosure { recipients: 10_000, batch: 100, ..THESIS }.rounds(), 184);
}

// 4.
#[test]
fn statistical_disclosure_finds_the_contacts_in_those_rounds() {
    let disclosed = THESIS.attack(453, 50, 5);
    assert!(disclosed.contacts_found >= 0.95, "{disclosed:?}");
    assert!(disclosed.false_positives <= 0.06, "{disclosed:?}");
    // An attack that always succeeds would prove nothing.
    let early = THESIS.attack(45, 50, 5);
    assert!(early.contacts_found < 0.8, "{early:?}");
}

// 5.
#[test]
fn sender_dummies_multiply_the_error_by_one_plus_their_ratio() {
    for dummies in [2.0, 4.0] {
        let expected = 1.0 + dummies / 2.0;
        let ratio = dummy_error_ratio(50, 2.0, dummies, 4000, 6);
        assert_near(ratio, expected, 0.15 * expected, "error ratio");
    }
}

// 6.
#[test]
fn one_event_separates_two_clients_as_the_closed_form_says() {
    for (hop, frames_per_day) in [(60.0, 2640.0), (30.0, 2640.0), (60.0, 5280.0)] {
        let rate: f64 = frames_per_day / 86_400.0;
        let expected = 0.1875 / (hop * rate);
        let measured = event_separation(hop, rate, 100_000, 7);
        assert_near(measured, expected, 0.15 * expected, "squared separation");
    }
}

// 8. The range comes from an independent program with the likelihood of the model:
// over 600 days, median rank 29 with 10 reads and 8.5 with 19. A day alone says
// little: with 160 the median of a correct model leaves the range less than once
// in a thousand.
#[test]
fn one_mailbox_and_one_gateway_rank_the_reader_of_an_empty_slot() {
    const DAYS: usize = 160;
    let ten = median(one_pair_ranks(500, 10, DAYS, 8));
    let nineteen = median(one_pair_ranks(500, 19, DAYS, 9));
    assert!((12.0..=60.0).contains(&ten), "10 reads: median rank {ten}");
    assert!((3.0..=21.0).contains(&nineteen), "19 reads: median rank {nineteen}");
    assert!(nineteen < ten, "19 reads: {nineteen}, 10 reads: {ten}");
}

// 9.
#[test]
fn the_same_seed_gives_the_same_bytes() {
    let small = Run { profile: Profile::CURRENT, clients: 20, days: 1, trials: 20, seed: 10 };
    let first = run(&small).unwrap();
    assert!(first.contains("| "), "no table: {first:?}");
    assert_eq!(first.as_bytes(), run(&small).unwrap().as_bytes());
    assert_ne!(first, run(&Run { seed: 11, ..small }).unwrap());
}

/// Kolmogorov-Smirnov distance between two samples.
fn ks_distance(mut one: Vec<f64>, mut other: Vec<f64>) -> f64 {
    one.sort_by(f64::total_cmp);
    other.sort_by(f64::total_cmp);
    let below = |sorted: &[f64], x: f64| {
        sorted.partition_point(|value| *value <= x) as f64 / sorted.len() as f64
    };
    one.iter()
        .chain(&other)
        .map(|x| (below(&one, *x) - below(&other, *x)).abs())
        .fold(0.0, f64::max)
}

/// Deposits of each flow day with at least one, for real and for dummy flows.
fn deposits_per_flow_day(profile: Profile) -> (Vec<f64>, Vec<f64>) {
    let config = WorldConfig {
        profile,
        clients: 50,
        contacts: 5,
        messages_per_day: 2.0,
        days: 7,
        online: Online::Always,
    };
    let simulation = simulate(&config, 12).unwrap();
    let mut counts: std::collections::BTreeMap<_, f64> = std::collections::BTreeMap::new();
    let events = simulation.trace.events.iter().zip(&simulation.truth.events);
    for (_, truth) in events.filter(|(seen, _)| seen.command == Command::Deposit) {
        *counts.entry((truth.flow, truth.day)).or_default() += 1.0;
    }
    let (mut real, mut dummy) = (Vec::new(), Vec::new());
    for ((flow, _), count) in counts {
        let real_flow = simulation.truth.flows[flow.0 as usize].real;
        (if real_flow { &mut real } else { &mut dummy }).push(count);
    }
    (real, dummy)
}

// v4: about 1750 real and 9450 dummy flow days; sampling alone exceeds 0.05 once in a
// few hundred worlds.
#[test]
fn with_a_uniform_cover_real_and_dummy_flow_days_have_as_many_deposits() {
    let uniform = Profile { cover_shape: CoverShape::Uniform, ..Profile::CURRENT };
    let (real, dummy) = deposits_per_flow_day(uniform);
    assert!(real.len() > 1400 && dummy.len() > 8000, "{} {}", real.len(), dummy.len());
    let distance = ks_distance(real, dummy);
    assert!(distance < 0.05, "KS distance {distance}");
    // The same measure tells the legacy cover apart.
    let (real, dummy) = deposits_per_flow_day(Profile::CURRENT);
    assert!(ks_distance(real, dummy) > 0.3);
}

mod adversary {
    //! 7. The two ends of the scale.

    use super::*;

    #[test]
    fn between_two_strangers_the_adversary_can_only_toss_a_coin() {
        let config = WorldConfig {
            profile: Profile::CURRENT,
            clients: 40,
            contacts: 5,
            messages_per_day: 2.0,
            days: 1,
            online: Online::Always,
        };
        let game = Game {
            level: Level::AllEdges,
            linking: Linking::Slot,
            challenge: Challenge::Stranger,
            trials: 100,
            after_days: vec![1],
        };
        let route = RouteDelay::of(&config.profile);
        let shapes = Shapes::learn(&config, game.level, game.linking, 99).unwrap();
        let worlds = (1..=6).map(|seed| {
            let simulation = simulate(&config, seed).unwrap();
            let outcome = contact_game(&simulation, &game, route, &shapes, seed);
            assert_eq!(outcome.len(), 1);
            assert_eq!(outcome[0].log_score.trials, 100);
            [outcome[0].log_score.value(), outcome[0].likelihood_ratio.value()]
        });
        let worlds: Vec<[f64; 2]> = worlds.collect();
        for statistic in [0, 1] {
            let values: Vec<f64> = worlds.iter().map(|world| world[statistic]).collect();
            let (low, high) = student_interval(&values).unwrap();
            assert!(low < high);
            // From 95% to 99.9%, with 5 degrees of freedom: a fair coin must not fail here.
            let reach = (high - low) / 2.0 * 6.869 / 2.571;
            let middle = (low + high) / 2.0;
            assert!(middle.abs() <= reach, "statistic {statistic}: {values:?}");
        }
    }

    #[test]
    fn without_mixing_or_cover_the_adversary_names_the_contact() {
        let config = WorldConfig {
            profile: Profile::NO_PROTECTION,
            clients: 40,
            contacts: 5,
            messages_per_day: 2.0,
            days: 7,
            online: Online::Always,
        };
        let game = Game {
            level: Level::LinksAndMailboxes,
            linking: Linking::Slot,
            challenge: Challenge::Contact,
            trials: 100,
            after_days: vec![1, 7],
        };
        let simulation = simulate(&config, 4).unwrap();
        let shapes = Shapes::learn(&config, game.level, game.linking, 99).unwrap();
        let route = RouteDelay::of(&config.profile);
        let outcome = contact_game(&simulation, &game, route, &shapes, 4);
        let outcome: Vec<_> = outcome.iter().map(Both::headline).collect();
        assert_eq!(outcome.iter().map(|o| o.days).collect::<Vec<_>>(), [1, 7]);
        assert!(outcome[1].value() > 0.95, "{outcome:?}");
    }
}
