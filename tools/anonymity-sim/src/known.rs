//! Published or closed-form answers the model must reproduce before any result.

use std::collections::BTreeMap;

use rand::{RngExt, rngs::ChaCha8Rng, seq::SliceRandom};

use crate::{
    adversary::{
        Advantage, Both, Chain, Challenge, Game, Level, Linking, Mailboxes, Shapes, contact_game,
        student_quantile,
    },
    attack::{Plan, rank},
    chain::{self, Tally},
    clients::{Population, hold},
    delay::RouteDelay,
    parallel,
    profile::{CoverShape, Profile},
    random::{derive, exponential, poisson, stream},
    report::{Run, attack_world, run},
    shapes::Learned,
    sums::{Paths, sum_at},
    world::{
        ClientId, Command, ConfigError, DAY_S, FlowId, Gateway, LinkFrame, Online, WorldConfig,
        simulate,
    },
};

/// The increasing times of a Poisson process, from zero to `end`.
fn arrivals(rng: &mut ChaCha8Rng, per_s: f64, end: f64) -> Vec<f64> {
    let next = |time: &f64| Some(time + exponential(&mut *rng, 1.0 / per_s));
    let first = 0.0;
    std::iter::successors(Some(first), next).skip(1).take_while(|time| *time < end).collect()
}

/// Mean and variance.
fn spread(values: &[f64]) -> (f64, f64) {
    let count = values.len() as f64;
    let mean = values.iter().sum::<f64>() / count;
    (mean, values.iter().map(|value| (value - mean).powi(2)).sum::<f64>() / count)
}

/// Occupancy of one exponential mix.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Occupancy {
    /// Mean number of messages inside.
    pub mean: f64,
    /// Its variance.
    pub variance: f64,
}

/// Samples the occupancy of a mix fed at `arrivals_per_s` that delays each message
/// by `mean_delay_s` on average.
pub fn mix_occupancy(
    arrivals_per_s: f64,
    mean_delay_s: f64,
    samples: usize,
    seed: u64,
) -> Occupancy {
    // Three mean delays between two samples make them nearly independent.
    let gap = 3.0 * mean_delay_s;
    let mut rng = stream(seed, 0, 0);
    let mut inside: Vec<f64> = Vec::new();
    let mut arrival = exponential(&mut rng, 1.0 / arrivals_per_s);
    let mut counts = Vec::with_capacity(samples);
    const WARM_UP: usize = 5;
    for sample in 1..=samples + WARM_UP {
        let now = sample as f64 * gap;
        while arrival < now {
            inside.push(arrival + exponential(&mut rng, mean_delay_s));
            arrival += exponential(&mut rng, 1.0 / arrivals_per_s);
        }
        inside.retain(|departure| *departure > now);
        if sample > WARM_UP {
            counts.push(inside.len() as f64);
        }
    }
    let (mean, variance) = spread(&counts);
    Occupancy { mean, variance }
}

/// Mean entropy, in nats, of which arrival a departure is, for whoever knows only
/// the arrival times and the law of the delay.
pub fn mix_entropy(arrivals_per_s: f64, mean_delay_s: f64, samples: usize, seed: u64) -> f64 {
    let mut rng = stream(seed, 0, 0);
    // The first departures see a mix not yet full.
    let warm_up = 10.0 * mean_delay_s;
    let end = warm_up + samples as f64 / arrivals_per_s;
    let arrivals = arrivals(&mut rng, arrivals_per_s, end);
    let mut departures: Vec<f64> =
        arrivals.iter().map(|time| time + exponential(&mut rng, mean_delay_s)).collect();
    departures.retain(|time| (warm_up..end).contains(time));
    departures.sort_by(f64::total_cmp);

    // An arrival of age x weighs w = e^-x. The entropy of the weights needs only
    // the sum of w and that of w ln w.
    let (mut weights, mut logs, mut now) = (0.0, 0.0, 0.0);
    let mut arrivals = arrivals.into_iter().peekable();
    let mut total = 0.0;
    for departure in &departures {
        let mut age = |time: f64, new: f64| {
            let step: f64 = (time - now) / mean_delay_s;
            logs = (-step).exp() * (logs - step * weights);
            weights = (-step).exp() * weights + new;
            now = time;
        };
        while let Some(arrival) = arrivals.next_if(|arrival| arrival < departure) {
            age(arrival, 1.0);
        }
        age(*departure, 0.0);
        total += f64::ln(weights) - logs / weights;
    }
    total / departures.len() as f64
}

/// The threshold mix of the statistical disclosure attack (Danezis, UCAM-CL-TR-594).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Disclosure {
    /// Possible recipients, N.
    pub recipients: usize,
    /// Contacts of the target, m.
    pub contacts: usize,
    /// Messages in a round, b, of which one is the target's.
    pub batch: usize,
    /// Standard deviations above the noise that make a contact, l.
    pub deviations: f64,
}

/// What the attack finds.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Disclosed {
    /// Share of the contacts found.
    pub contacts_found: f64,
    /// Share of the other recipients taken for contacts.
    pub false_positives: f64,
}

impl Disclosure {
    /// Rounds the attack needs, by equation 9.8 of the thesis, rounded up.
    pub fn rounds(&self) -> u32 {
        let contacts = self.contacts as f64;
        let others = self.others_variance();
        let own = (contacts - 1.0) / (contacts * contacts);
        let root = contacts * self.deviations * (others.sqrt() + (others + own).sqrt());
        (root * root).ceil() as u32
    }

    /// Variance in one round of what the others send to one recipient.
    fn others_variance(&self) -> f64 {
        let recipients = self.recipients as f64;
        (recipients - 1.0) * (self.batch as f64 - 1.0) / (recipients * recipients)
    }

    /// Runs the attack `repeats` times on `rounds` rounds each.
    pub fn attack(&self, rounds: u32, repeats: u32, seed: u64) -> Disclosed {
        let others = rounds as usize * (self.batch - 1);
        let noise = others as f64 / self.recipients as f64;
        let deviation = (f64::from(rounds) * self.others_variance()).sqrt();
        let threshold = noise + self.deviations * deviation;
        let found = parallel::map(repeats as usize, |repeat| {
            let mut rng = stream(seed, 0, repeat as u64);
            // The contacts are the first recipients.
            let mut received = vec![0_u32; self.recipients];
            for _ in 0..rounds {
                received[rng.random_range(0..self.contacts)] += 1;
            }
            for _ in 0..others {
                received[rng.random_range(0..self.recipients)] += 1;
            }
            let above = |part: &[u32]| {
                part.iter().filter(|count| f64::from(**count) > threshold).count() as f64
            };
            let (contacts, strangers) = received.split_at(self.contacts);
            (above(contacts), above(strangers))
        });
        let share = |found: f64, of: usize| found / (of as f64 * f64::from(repeats));
        Disclosed {
            contacts_found: share(found.iter().map(|f| f.0).sum(), self.contacts),
            false_positives: share(
                found.iter().map(|f| f.1).sum(),
                self.recipients - self.contacts,
            ),
        }
    }
}

/// Factor by which sender dummies multiply the squared error of the least-squares
/// profile estimate (Oya 2014), with `senders` senders that write to `senders`
/// receivers. Rates are messages per round of each sender, with no pool.
pub fn dummy_error_ratio(
    senders: usize,
    real_rate: f64,
    dummy_rate: f64,
    rounds: usize,
    seed: u64,
) -> f64 {
    const REPEATS: usize = 8;
    let errors = |dummies: f64, purpose: u64| -> f64 {
        let error = |repeat: usize| {
            let mut rng = stream(seed, purpose, repeat as u64);
            profile_error(senders, real_rate, dummies, rounds, &mut rng)
        };
        parallel::map(REPEATS, error).into_iter().sum()
    };
    errors(dummy_rate, 1) / errors(0.0, 0)
}

/// Mean squared error of the profiles that least squares give when every sender
/// writes to all the receivers alike.
fn profile_error(
    senders: usize,
    real_rate: f64,
    dummy_rate: f64,
    rounds: usize,
    rng: &mut ChaCha8Rng,
) -> f64 {
    // Each row holds the products of one sender's traffic with that of all the
    // senders and then with what all the receivers get.
    let mut rows = vec![vec![0.0; 2 * senders]; senders];
    for _ in 0..rounds {
        let mut round = vec![0.0; 2 * senders];
        for sender in 0..senders {
            let real = poisson(rng, real_rate);
            round[sender] = (real + poisson(rng, dummy_rate)) as f64;
            for _ in 0..real {
                round[senders + rng.random_range(0..senders)] += 1.0;
            }
        }
        for (row, sent) in rows.iter_mut().zip(&round) {
            row.iter_mut().zip(&round).for_each(|(cell, other)| *cell += sent * other);
        }
    }
    // Gauss-Jordan; the matrix is positive definite, so no pivot is needed.
    for pivot in 0..senders {
        let scale = rows[pivot][pivot];
        rows[pivot].iter_mut().for_each(|cell| *cell /= scale);
        let own = rows[pivot].clone();
        for (_, row) in rows.iter_mut().enumerate().filter(|(index, _)| *index != pivot) {
            let factor = row[pivot];
            row.iter_mut().zip(&own).for_each(|(cell, own)| *cell -= factor * own);
        }
    }
    // The attacker knows which share of the traffic is real.
    let share = real_rate / (real_rate + dummy_rate);
    let truth = 1.0 / senders as f64;
    let errors = rows.iter().flat_map(|row| &row[senders..]).map(|cell| cell / share - truth);
    errors.map(|error| error * error).sum::<f64>() / (senders * senders) as f64
}

/// d'² of one event: the squared gap between the mean of F_k(t) for the true sender
/// and for another client, over the variance for the other. Route cap as in the
/// current profile.
pub fn event_separation(hop_delay_s: f64, frames_per_s: f64, events: usize, seed: u64) -> f64 {
    let law = RouteDelay::new(hop_delay_s, Profile::CURRENT.route_cap_hops * hop_delay_s);
    // Far enough apart, on average, to be nearly independent.
    let end = events as f64 * 10.0 * hop_delay_s;
    let sends = |client| -> Vec<f64> { arrivals(&mut stream(seed, 0, client), frames_per_s, end) };
    let (sender, other) = (sends(0), sends(1));
    let mut rng = stream(seed, 1, 0);
    let mut own = Vec::with_capacity(events);
    let mut others = Vec::with_capacity(events);
    for _ in 0..events {
        let time = sender[rng.random_range(0..sender.len())] + law.sample(&mut rng);
        own.push(sum_at(&sender, &law, time));
        others.push(sum_at(&other, &law, time));
    }
    let (other_mean, variance) = spread(&others);
    (spread(&own).0 - other_mean).powi(2) / variance
}

/// Rank of the reader of an empty slot among `clients` always online with the
/// current profile, by both directions of `reads` linked reads in one day that all
/// go through the watched gateway. One rank for each of `repeats` independent days.
pub fn one_pair_ranks(clients: usize, reads: usize, repeats: usize, seed: u64) -> Vec<f64> {
    let profile = Profile::CURRENT;
    let law = RouteDelay::of(&profile);
    let gateway = Gateway(0);
    // Half of the frames go through the watched gateway.
    let per_s = (profile.deposits_per_day + profile.reads_per_day) / 2.0 / DAY_S;
    let everyone: Vec<usize> = (0..clients).collect();
    parallel::map(repeats, |repeat| {
        let mut rng = stream(seed, 0, repeat as u64);
        let mut paths = Paths::new(vec![law; clients], true, 1.0);
        // The reader is the first client.
        let mut of_reader = Vec::new();
        for client in (0..clients as u32).map(ClientId) {
            for time in arrivals(&mut rng, per_s, DAY_S) {
                let arrived = time + law.sample(&mut rng);
                let answered = arrived + hold(&mut rng, profile.hold_mean_s, profile.hold_cap_s);
                let returned = answered + law.sample(&mut rng);
                paths.sent(&LinkFrame { client, gateway, time });
                paths.returned(&LinkFrame { client, gateway, time: returned });
                if client.0 == 0 {
                    of_reader.push((arrived, answered));
                }
            }
        }
        paths.sort();
        let (linked, _) = of_reader.partial_shuffle(&mut rng, reads);
        rank(&paths.scores(&everyone, linked.iter().copied()), 0)
    })
}

/// One line of the validation table.
#[derive(Debug, Clone, PartialEq)]
pub struct KnownAnswer {
    /// What is checked.
    pub name: String,
    /// The answer and its tolerance.
    pub expected: String,
    /// What the simulator gives.
    pub measured: String,
    /// Whether it is within the tolerance.
    pub pass: bool,
}

/// Checks all the known answers.
pub fn validate(seed: u64) -> Vec<KnownAnswer> {
    let checks: [fn(u64) -> Vec<KnownAnswer>; 11] = [
        check_occupancy,
        check_entropy,
        check_route,
        check_disclosure,
        check_dummies,
        check_separation,
        check_extremes,
        check_one_pair,
        check_repeatable,
        check_cover_shape,
        check_reference,
    ];
    // The last ones are the longest: they start first.
    let mut answers = parallel::map(checks.len(), |index| {
        let number = checks.len() - index;
        let numbered = |answer: KnownAnswer| KnownAnswer {
            name: format!("{number}. {}", answer.name),
            ..answer
        };
        checks[number - 1](seed).into_iter().map(numbered).collect::<Vec<_>>()
    });
    answers.reverse();
    answers.into_iter().flatten().collect()
}

/// `measured` within `tolerance` of `expected`.
fn near(name: &str, measured: f64, expected: f64, tolerance: f64) -> KnownAnswer {
    KnownAnswer {
        name: name.to_owned(),
        expected: format!("{expected:.4} ± {tolerance:.4}"),
        measured: format!("{measured:.4}"),
        pass: (measured - expected).abs() <= tolerance,
    }
}

fn check_occupancy(seed: u64) -> Vec<KnownAnswer> {
    let Occupancy { mean, variance } = mix_occupancy(0.5, 20.0, 40_000, seed);
    vec![
        near("Mix occupancy, mean", mean, 10.0, 0.3),
        near("Mix occupancy, variance", variance, 10.0, 0.6),
    ]
}

fn check_entropy(seed: u64) -> Vec<KnownAnswer> {
    let check = |load: f64| {
        let entropy = mix_entropy(load / 20.0, 20.0, 20_000, seed);
        near(&format!("Mix entropy, load {load}, nats"), entropy, 1.0 + load.ln(), 0.05)
    };
    vec![check(10.0), check(100.0)]
}

fn check_route(seed: u64) -> Vec<KnownAnswer> {
    let mut rng = stream(seed, 0, 0);
    let route = RouteDelay::new(60.0, f64::INFINITY);
    let delays: Vec<f64> = (0..400_000).map(|_| route.sample(&mut rng)).collect();
    let (mean, variance) = spread(&delays);
    let above = delays.iter().filter(|delay| **delay > 540.0).count() as f64 / 400_000.0;
    vec![
        near("Route delay, mean, s", mean, 180.0, 1.0),
        near("Route delay, variance, s²", variance, 10_800.0, 150.0),
        near("Route delay, share above 9 hops", above, 0.0062, 0.0006),
        near(
            "Route delay, share redrawn",
            RouteDelay::of(&Profile::CURRENT).redrawn_share(),
            0.0062,
            0.000_05,
        ),
    ]
}

fn check_disclosure(seed: u64) -> Vec<KnownAnswer> {
    let thesis = Disclosure { recipients: 1000, contacts: 20, batch: 50, deviations: 2.0 };
    let rounds = thesis.rounds();
    let found = thesis.attack(rounds, 50, seed);
    vec![
        near("Statistical disclosure, rounds", f64::from(rounds), 453.0, 0.0),
        KnownAnswer {
            name: "Statistical disclosure, contacts found and false positives".to_owned(),
            expected: "at least 0.95, at most 0.06".to_owned(),
            measured: format!("{:.4}, {:.4}", found.contacts_found, found.false_positives),
            pass: found.contacts_found >= 0.95 && found.false_positives <= 0.06,
        },
    ]
}

fn check_dummies(seed: u64) -> Vec<KnownAnswer> {
    let check = |dummies: f64| {
        let expected = 1.0 + dummies / 2.0;
        let ratio = dummy_error_ratio(50, 2.0, dummies, 4000, seed);
        near(&format!("Error with {dummies} dummies for 2 real"), ratio, expected, 0.15 * expected)
    };
    vec![check(2.0), check(4.0)]
}

fn check_separation(seed: u64) -> Vec<KnownAnswer> {
    let check = |(hop, per_day): (f64, f64)| {
        let rate = per_day / DAY_S;
        let expected = 0.1875 / (hop * rate);
        let measured = event_separation(hop, rate, 100_000, seed);
        let name = format!("d'² of one event, hop {hop} s, {per_day} frames per day");
        near(&name, measured, expected, 0.15 * expected)
    };
    [(60.0, 2640.0), (30.0, 2640.0), (60.0, 5280.0)].into_iter().map(check).collect()
}

fn check_extremes(seed: u64) -> Vec<KnownAnswer> {
    const WORLDS: u64 = 6;
    let play = |profile: Profile, level, challenge, days| -> Vec<Both<Advantage>> {
        let config = small_world(profile, 40, days);
        let game =
            Game { level, linking: Linking::Slot, challenge, trials: 100, after_days: vec![days] };
        let route = RouteDelay::of(&profile);
        let Ok(shapes) = Shapes::learn(&config, level, game.linking, derive(seed, 1, 0)) else {
            return Vec::new();
        };
        let world = |world: usize| {
            let seed = derive(seed, 0, world as u64);
            let simulation = simulate(&config, seed).ok()?;
            contact_game(&simulation, &game, route, &shapes, seed).pop()
        };
        parallel::map(WORLDS as usize, world).into_iter().flatten().collect()
    };
    let null = play(Profile::CURRENT, Level::AllEdges, Challenge::Stranger, 1);
    let bare = play(Profile::NO_PROTECTION, Level::LinksAndMailboxes, Challenge::Contact, 7);
    let coin = |name: &str, statistic: fn(&Both<Advantage>) -> Advantage| {
        let worlds: Vec<f64> = null.iter().map(|world| statistic(world).value()).collect();
        let (mean, reach) = mean_and_reach(&worlds, 0.999);
        KnownAnswer {
            name: format!("Advantage between two strangers, 1 day, {name}"),
            expected: "99.9% interval contains 0".to_owned(),
            measured: format!("{mean:.3} ± {reach:.3}"),
            pass: mean.abs() <= reach,
        }
    };
    let bare: Vec<f64> = bare.iter().map(|world| world.headline().value()).collect();
    let (mean, _) = mean_and_reach(&bare, 0.95);
    vec![
        coin("log score", |both| both.log_score),
        coin("likelihood ratio", |both| both.likelihood_ratio),
        KnownAnswer {
            name: "Advantage without mixing or cover, 7 days".to_owned(),
            expected: "above 0.95".to_owned(),
            measured: format!("{mean:.3}"),
            pass: mean > 0.95,
        },
    ]
}

/// The usual world, always online.
fn small_world(profile: Profile, clients: usize, days: u32) -> WorldConfig {
    WorldConfig {
        profile,
        clients,
        contacts: 5,
        messages_per_day: 2.0,
        days,
        online: Online::Always,
    }
}

/// The mean of independent worlds, and half of its Student interval.
fn mean_and_reach(worlds: &[f64], inside: f64) -> (f64, f64) {
    let (mean, variance) = spread(worlds);
    let freedom = worlds.len().saturating_sub(1).max(1);
    // `spread` divides by the number of worlds, the estimate by the freedom.
    (mean, student_quantile(inside, freedom) * (variance / freedom as f64).sqrt())
}

/// The advantages an independent NumPy program finds on 50 clients in 30 days, for
/// whoever sees all the edges, with half of their 95% interval over 6 worlds.
///
/// Those without cover came without an interval: theirs is that of the standard
/// deviation from world to world, 0.031 and 0.003, that the same program has in 7 days.
/// Slog has the tolerance of model v4.
///
/// Where fewer worlds keep the check short, the interval of the measure widens the
/// tolerance: it is added to it.
fn check_reference(seed: u64) -> Vec<KnownAnswer> {
    const WORLDS: usize = 12;
    // Without cover the worlds differ little, and half offline the check is short.
    const FEW_WORLDS: usize = 6;
    let no_cover = Profile { cover: false, ..Profile::CURRENT };
    let half_offline = Online::Sessions { online_fraction: 0.5, mean_online_s: 8.0 * 3600.0 };
    type Case = (&'static str, Profile, Linking, Online, usize, Both<Option<(f64, f64)>>);
    let cases: [Case; 5] = [
        (
            "current, flow day",
            Profile::CURRENT,
            Linking::FlowDay,
            Online::Always,
            WORLDS,
            Both {
                log_score: Some((0.261, 0.012)),
                likelihood_ratio: Some((0.156, 0.012)),
                slog: Some((0.255, 0.05)),
            },
        ),
        (
            "current, flow day, half offline in periods of 8 h, 6 worlds",
            Profile::CURRENT,
            Linking::FlowDay,
            half_offline,
            FEW_WORLDS,
            Both { log_score: None, likelihood_ratio: None, slog: Some((0.21, 0.06)) },
        ),
        (
            "no cover, flow day, 6 worlds",
            no_cover,
            Linking::FlowDay,
            Online::Always,
            FEW_WORLDS,
            Both {
                log_score: Some((0.934, 0.033)),
                likelihood_ratio: Some((1.0, 0.003)),
                slog: None,
            },
        ),
        (
            "current, slot",
            Profile::CURRENT,
            Linking::Slot,
            Online::Always,
            WORLDS,
            Both { log_score: Some((0.074, 0.0385)), likelihood_ratio: None, slog: None },
        ),
        (
            "no cover, slot, 6 worlds",
            no_cover,
            Linking::Slot,
            Online::Always,
            FEW_WORLDS,
            Both { log_score: Some((0.781, 0.033)), likelihood_ratio: None, slog: None },
        ),
    ];
    let jobs: Vec<(usize, u64)> = (0..cases.len())
        .flat_map(|case| (0..cases[case].4 as u64).map(move |world| (case, world)))
        .collect();
    let mut worlds = parallel::map(jobs.len(), |index| {
        let (case, world) = jobs[index];
        let (_, profile, linking, online, _, expected) = cases[case];
        let slog = expected.slog.is_some();
        reference_world(profile, linking, online, slog, seed, world).ok().map(|(both, _)| both)
    })
    .into_iter();
    let mut answers = Vec::new();
    for (name, _, _, _, count, expected) in &cases {
        let worlds: Vec<_> = worlds.by_ref().take(*count).collect();
        let mut check =
            |statistic: &str, expected: Option<(f64, f64)>, of: fn(&Both<f64>) -> f64| {
                let Some((expected, reach)) = expected else { return };
                let values: Vec<f64> = worlds.iter().flatten().map(of).collect();
                let (mean, own_reach) = mean_and_reach(&values, 0.95);
                answers.push(KnownAnswer {
                    name: format!("NumPy program, {name}, 30 days, {statistic}"),
                    expected: format!("{expected:.3} ± {reach:.3}, and that of the measure"),
                    measured: format!("{mean:.3} ± {own_reach:.3}"),
                    pass: (mean - expected).abs() <= reach.hypot(own_reach),
                });
            };
        check("log score", expected.log_score, |both| both.log_score);
        check("likelihood ratio", expected.likelihood_ratio, |both| both.likelihood_ratio);
        check("slog", expected.slog, |both| both.slog);
    }
    answers
}

/// How often a contact beats a stranger of the same writer, over all the strangers of
/// half of the pairs of contacts, as an advantage.
fn reference_world(
    profile: Profile,
    linking: Linking,
    online: Online,
    slog: bool,
    seed: u64,
    world: u64,
) -> Result<(Both<f64>, Option<Tally>), ConfigError> {
    let config = WorldConfig { online, ..small_world(profile, 50, 30) };
    let population = Population { config, other: None };
    let level = Level::AllEdges;
    let linking = match linking {
        Linking::Chain(chain) => {
            Linking::Chain(chain::learn(&population, chain.mailboxes, derive(seed, 3, world))?)
        }
        other => other,
    };
    let plan = Plan {
        level,
        linking,
        days: config.days,
        after_days: vec![config.days],
        pairs: Vec::new(),
        ranked_units: 0,
        shapes: if slog {
            Learned::new(&population, level, linking, derive(seed, 3, world))?
        } else {
            Learned::without_slog(&population, level, linking, derive(seed, 3, world))?
        },
        seed: derive(seed, 1, world),
    };
    let found = attack_world(&population, derive(seed, 0, world), plan, u32::MAX)?;
    let strangers = (config.clients - 1 - config.contacts) as f64;
    let both = found.contact_ranks.map(|ranks| {
        let mean = ranks.iter().sum::<f64>() / ranks.len() as f64;
        1.0 - 2.0 * (mean - 1.0) / strangers
    });
    Ok((both, found.chain.map(|(_, tally)| tally)))
}

/// Chains on `current`, 50 clients, 30 days, all edges, all mailboxes, against the
/// independent NumPy program over 12 worlds: precision 1.2e-4 always online and 1.1e-3
/// half offline, both at chance; S on chain units 0.007 ± 0.035 and 0.054 ± 0.043.
/// Too long for `validate`: 24 worlds.
pub fn check_chain_reference(seed: u64) -> Vec<KnownAnswer> {
    const WORLDS: usize = 12;
    /// Links no better than chance: far below what a real chaining would give.
    const PRECISION_AT_CHANCE: f64 = 0.01;
    let half_offline = Online::Sessions { online_fraction: 0.5, mean_online_s: 8.0 * 3600.0 };
    let chain = Linking::Chain(Chain { window_s: 0, lookahead_s: 0, mailboxes: Mailboxes::All });
    let cases: [(&str, Online, f64, (f64, f64)); 2] = [
        ("always online", Online::Always, 1.2e-4, (0.007, 0.035)),
        ("half offline in periods of 8 h", half_offline, 1.1e-3, (0.054, 0.043)),
    ];
    let worlds = parallel::map(cases.len() * WORLDS, |index| {
        let online = cases[index / WORLDS].1;
        reference_world(Profile::CURRENT, chain, online, false, seed, (index % WORLDS) as u64).ok()
    });
    let mut answers = Vec::new();
    for ((name, _, precision, (expected, reach)), worlds) in cases.iter().zip(worlds.chunks(WORLDS))
    {
        let worlds: Vec<&(Both<f64>, Option<Tally>)> = worlds.iter().flatten().collect();
        let mut tally = Tally::default();
        worlds.iter().filter_map(|world| world.1.as_ref()).for_each(|own| tally.add(own));
        let measured = tally.quality().precision();
        answers.push(KnownAnswer {
            name: format!("NumPy program, chains, {name}, precision"),
            expected: format!("at chance, below {PRECISION_AT_CHANCE} (NumPy {precision:.1e})"),
            measured: format!("{measured:.2e}"),
            pass: worlds.len() == WORLDS && measured < PRECISION_AT_CHANCE,
        });
        let values: Vec<f64> = worlds.iter().map(|world| world.0.log_score).collect();
        let (mean, own_reach) = mean_and_reach(&values, 0.95);
        answers.push(KnownAnswer {
            name: format!("NumPy program, chains, {name}, 30 days, log score"),
            expected: format!("{expected:.3} ± {reach:.3}, and that of the measure"),
            measured: format!("{mean:.3} ± {own_reach:.3}"),
            pass: worlds.len() == WORLDS && (mean - expected).abs() <= reach.hypot(own_reach),
        });
    }
    answers
}

fn check_one_pair(seed: u64) -> Vec<KnownAnswer> {
    let check = |reads: usize, low: f64, high: f64| {
        let mut ranks = one_pair_ranks(500, reads, 160, seed);
        ranks.sort_by(f64::total_cmp);
        let median = ranks[ranks.len() / 2];
        KnownAnswer {
            name: format!("One pair, 500 clients, median rank with {reads} reads"),
            expected: format!("{low} to {high}"),
            measured: format!("{median}"),
            pass: (low..=high).contains(&median),
        }
    };
    vec![check(10, 12.0, 60.0), check(19, 3.0, 21.0)]
}

/// Deposits of each flow day with at least one, of real and of dummy flows, in a
/// world of 50 clients always online for 7 days.
fn deposits_per_flow_day(profile: Profile, seed: u64) -> Result<[Vec<f64>; 2], ConfigError> {
    let simulation = simulate(&small_world(profile, 50, 7), seed)?;
    let mut counts: BTreeMap<(FlowId, u32), f64> = BTreeMap::new();
    let events = simulation.trace.events.iter().zip(&simulation.truth.events);
    for (_, truth) in events.filter(|(seen, _)| seen.command == Command::Deposit) {
        *counts.entry((truth.flow, truth.day)).or_default() += 1.0;
    }
    let mut kinds = [Vec::new(), Vec::new()];
    for ((flow, _), count) in counts {
        kinds[usize::from(simulation.truth.flows[flow.0 as usize].real)].push(count);
    }
    Ok(kinds)
}

/// The largest distance between the empirical distributions of two samples.
fn ks_distance(mut one: Vec<f64>, mut other: Vec<f64>) -> f64 {
    one.sort_by(f64::total_cmp);
    other.sort_by(f64::total_cmp);
    let below = |sorted: &[f64], x: f64| {
        sorted.partition_point(|value| *value <= x) as f64 / sorted.len().max(1) as f64
    };
    let points = one.iter().chain(&other);
    points.map(|x| (below(&one, *x) - below(&other, *x)).abs()).fold(0.0, f64::max)
}

/// Under the uniform cover a real flow day has as many deposits as a dummy one.
fn check_cover_shape(seed: u64) -> Vec<KnownAnswer> {
    let uniform = Profile { cover_shape: CoverShape::Uniform, ..Profile::CURRENT };
    let distance = deposits_per_flow_day(uniform, seed)
        .map_or(f64::NAN, |[dummy, real]| ks_distance(real, dummy));
    vec![KnownAnswer {
        name: "Uniform cover, 50 clients always online, 7 days: deposits per flow day, real \
               against dummy, Kolmogorov-Smirnov distance"
            .to_owned(),
        expected: "below 0.05".to_owned(),
        measured: format!("{distance:.4}"),
        pass: distance < 0.05,
    }]
}

fn check_repeatable(seed: u64) -> Vec<KnownAnswer> {
    let small = Run { profile: Profile::CURRENT, clients: 20, days: 1, trials: 20, seed };
    let (first, second) = (run(&small), run(&small));
    let same = first.is_ok() && first == second;
    vec![KnownAnswer {
        name: "Same seed, same bytes".to_owned(),
        expected: "equal".to_owned(),
        measured: if same { "equal" } else { "different" }.to_owned(),
        pass: same,
    }]
}
