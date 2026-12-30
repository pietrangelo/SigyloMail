//! The view of each adversary, its likelihood and its metrics.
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
        Challenge, Game, Level, Likelihood, Linking, ObservedEvent, RATIO_FLOOR, Shapes, View,
        contact_game, contact_rank, link_by_slot, observe, reader_rank,
    },
    delay::RouteDelay,
    profile::Profile,
    world::{
        ClientId, Command, DAY_S, EventTruth, Flow, FlowId, Gateway, GroundTruth, LinkFrame,
        MailboxEvent, MailboxId, Online, Simulation, SlotId, Trace, UnitId, WorldConfig, simulate,
    },
};

use rand::{RngExt, SeedableRng, rngs::ChaCha8Rng};

const ROUTE_HOP_S: f64 = 60.0;

fn world(profile: Profile, days: u32) -> Simulation {
    let config = WorldConfig {
        profile,
        clients: 40,
        contacts: 5,
        messages_per_day: 2.0,
        days,
        online: Online::Always,
    };
    let simulation = simulate(&config, 1).unwrap();
    assert!(!simulation.trace.events.is_empty(), "the world is empty");
    simulation
}

fn frame(client: u32, time: f64) -> LinkFrame {
    LinkFrame { client: ClientId(client), gateway: Gateway(0), time }
}

fn route() -> RouteDelay {
    RouteDelay::new(ROUTE_HOP_S, 9.0 * ROUTE_HOP_S)
}

/// Erlang-3 density, up to the constant that every ratio cancels.
fn shape(x: f64) -> f64 {
    if x > 0.0 && x <= 9.0 * ROUTE_HOP_S { x * x * (-x / ROUTE_HOP_S).exp() } else { 0.0 }
}

fn assert_close(measured: f64, expected: f64) {
    assert!((measured - expected).abs() < 0.05, "measured {measured}, expected {expected}");
}

#[test]
fn a_slot_unit_groups_exactly_the_events_of_one_slot() {
    let trace = world(Profile::CURRENT, 1).trace;
    let units = link_by_slot(&trace).0;
    assert_eq!(units.len(), trace.events.len());
    let pairs: std::collections::BTreeSet<_> =
        units.iter().zip(&trace.events).map(|(unit, event)| (*unit, event.slot)).collect();
    let of_units: std::collections::BTreeSet<_> = pairs.iter().map(|pair| pair.0).collect();
    let of_slots: std::collections::BTreeSet<_> = pairs.iter().map(|pair| pair.1).collect();
    assert_eq!((of_units.len(), of_slots.len()), (pairs.len(), pairs.len()));
}

#[test]
fn only_whoever_controls_the_gateways_sees_the_responses_arrive() {
    let trace = world(Profile::CURRENT, 1).trace;
    let units = link_by_slot(&trace);
    let links = observe(&trace, &units, Level::LinksAndMailboxes);
    let edges = observe(&trace, &units, Level::AllEdges);
    for view in [&links, &edges] {
        assert_eq!(view.clients, trace.clients);
        assert_eq!(view.sends, trace.sends);
        assert_eq!(view.events.len(), trace.events.len());
    }
    assert_eq!(links.returns, None);
    assert_eq!(edges.returns, Some(trace.returns));
}

#[test]
fn one_pair_sees_only_its_mailbox_and_its_gateway() {
    let trace = world(Profile::CURRENT, 1).trace;
    let units = link_by_slot(&trace);
    let (mailbox, gateway) = (MailboxId(3), Gateway(1));
    let view = observe(&trace, &units, Level::OnePair { mailbox, gateway });
    let through = |frames: &[LinkFrame]| -> Vec<LinkFrame> {
        frames.iter().filter(|frame| frame.gateway == gateway).copied().collect()
    };
    let expected: Vec<ObservedEvent> = trace
        .events
        .iter()
        .zip(&units.0)
        .filter(|(event, _)| event.mailbox == mailbox)
        .map(|(event, unit)| ObservedEvent {
            unit: *unit,
            command: event.command,
            arrived: event.arrived,
            answered: event.answered,
        })
        .collect();
    assert!(!expected.is_empty() && expected.len() < trace.events.len());
    assert_eq!(view.events, expected);
    assert_eq!(view.sends, through(&trace.sends));
    assert_eq!(view.returns, Some(through(&trace.returns)));
}

#[test]
fn the_likelihood_is_the_share_of_the_client_in_the_expected_arrivals() {
    let view = View {
        clients: 2,
        frames_seen: 1.0,
        sends: vec![frame(0, 0.0), frame(0, 30.0), frame(1, 100.0), frame(0, 200.0)],
        returns: Some(vec![frame(1, 400.0), frame(0, 450.0)]),
        events: Vec::new(),
    };
    let likelihood = Likelihood::new(&view, route());
    let ours = shape(250.0) + shape(220.0) + shape(50.0);
    let theirs = shape(150.0);
    let mean = (ours + theirs) / 2.0;
    assert_close(likelihood.forward(ClientId(0), 250.0), (ours / mean).ln());
    assert_close(likelihood.forward(ClientId(1), 250.0), (theirs / mean).ln());

    let (ours, theirs) = (shape(170.0), shape(120.0));
    let mean = (ours + theirs) / 2.0;
    assert_close(likelihood.backward(ClientId(0), 280.0), (ours / mean).ln());

    let event =
        ObservedEvent { unit: UnitId(0), command: Command::Fetch, arrived: 250.0, answered: 280.0 };
    let both = likelihood.forward(ClientId(0), 250.0) + likelihood.backward(ClientId(0), 280.0);
    assert_close(likelihood.event(ClientId(0), &event), both);
}

#[test]
fn without_arrivals_an_event_is_judged_only_on_the_way_in() {
    let view = View {
        clients: 2,
        frames_seen: 1.0,
        sends: vec![frame(0, 0.0), frame(1, 100.0)],
        returns: None,
        events: Vec::new(),
    };
    let likelihood = Likelihood::new(&view, route());
    let event = ObservedEvent {
        unit: UnitId(0),
        command: Command::Deposit,
        arrived: 250.0,
        answered: 260.0,
    };
    assert_eq!(likelihood.backward(ClientId(0), 260.0), 0.0);
    let expected = (2.0 * shape(250.0) / (shape(250.0) + shape(150.0))).ln();
    assert_close(likelihood.event(ClientId(0), &event), expected);
}

#[test]
fn half_of_the_events_of_a_pair_could_have_been_sent_by_anyone() {
    let trace = world(Profile::CURRENT, 1).trace;
    let units = link_by_slot(&trace);
    let pair = Level::OnePair { mailbox: MailboxId(0), gateway: Gateway(0) };
    assert_eq!(observe(&trace, &units, Level::LinksAndMailboxes).frames_seen, 1.0);
    assert_eq!(observe(&trace, &units, Level::AllEdges).frames_seen, 1.0);
    assert_eq!(observe(&trace, &units, pair).frames_seen, 0.5);

    let view = View {
        clients: 2,
        frames_seen: 0.5,
        sends: vec![frame(0, 0.0), frame(1, 100.0), frame(1, 1000.0)],
        returns: Some(vec![frame(0, 1300.0)]),
        events: Vec::new(),
    };
    let likelihood = Likelihood::new(&view, route());
    let ratio = 2.0 * shape(250.0) / (shape(250.0) + shape(150.0));
    assert_close(likelihood.forward(ClientId(0), 250.0), (0.5 + 0.5 * ratio).ln());
    // Whoever sent nothing here may have used the other gateway.
    assert_close(likelihood.forward(ClientId(0), 1200.0), 0.5_f64.ln());
    assert_close(likelihood.forward(ClientId(1), 1200.0), 1.5_f64.ln());
    assert_close(likelihood.backward(ClientId(0), 1200.0), 1.5_f64.ln());
    assert_close(likelihood.backward(ClientId(1), 1200.0), 0.5_f64.ln());
}

#[test]
fn the_rank_of_a_reader_is_that_of_its_likelihood_also_for_a_pair() {
    let simulation = world(Profile::CURRENT, 1);
    let route = RouteDelay::of(&Profile::CURRENT);
    let level = Level::OnePair { mailbox: MailboxId(0), gateway: Gateway(0) };
    let view = observe(&simulation.trace, &link_by_slot(&simulation.trace), level);
    let likelihood = Likelihood::new(&view, route);

    let mut units: BTreeMap<UnitId, (ClientId, Vec<ObservedEvent>)> = BTreeMap::new();
    let events = simulation.trace.events.iter().zip(&simulation.truth.events);
    let watched = events.filter(|(seen, _)| seen.mailbox == MailboxId(0));
    for ((_, truth), event) in watched.zip(&view.events) {
        let flow = simulation.truth.flows[truth.flow.0 as usize];
        if flow.real && event.command != Command::Deposit {
            units.entry(event.unit).or_insert((flow.reader, Vec::new())).1.push(*event);
        }
    }
    let expected = units.into_values().map(|(reader, reads)| {
        let score = |client| reads.iter().map(|e| likelihood.event(client, e)).sum::<f64>();
        let scores: Vec<f64> = (0..40).map(|client| score(ClientId(client))).collect();
        let gaps = || scores.iter().map(|score| score - scores[reader.0 as usize]);
        let better = gaps().filter(|gap| *gap > 1e-9).count() as f64;
        let equal = gaps().filter(|gap| gap.abs() <= 1e-9).count() as f64;
        (reads.len(), better + (equal + 1.0) / 2.0)
    });
    let sorted = |mut ranks: Vec<(usize, f64)>| {
        ranks.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.total_cmp(&b.1)));
        ranks
    };
    let measured = reader_rank(&simulation, level, Linking::Slot, route, 1_000_000, 2);
    let measured = measured.into_iter().map(|unit| (unit.reads, unit.rank)).collect();
    let expected = sorted(expected.collect());
    assert!(expected.len() > 50);
    assert_eq!(sorted(measured), expected);
}

#[test]
fn more_linked_reads_bring_the_reader_closer_to_the_top() {
    let simulation = world(Profile::CURRENT, 1);
    let ranks = |linking| {
        let route = RouteDelay::of(&Profile::CURRENT);
        let units = reader_rank(&simulation, Level::AllEdges, linking, route, 100, 2);
        assert!(units.len() > 50, "only {} units", units.len());
        assert!(units.iter().all(|u| u.reads > 0 && (1.0..=40.0).contains(&u.rank)));
        let count = units.len() as f64;
        let reads = units.iter().map(|u| u.reads as f64).sum::<f64>() / count;
        (reads, units.iter().map(|u| u.rank).sum::<f64>() / count)
    };
    let (slot_reads, slot_rank) = ranks(Linking::Slot);
    let (day_reads, day_rank) = ranks(Linking::FlowDay);
    assert!(day_reads > slot_reads);
    assert!(day_rank < slot_rank, "{day_rank} is not better than {slot_rank}");
    assert!(slot_rank < 20.5, "{slot_rank} is no better than chance");
}

mod adversary {
    //! What the attack must and must not be able to do.

    use super::*;

    #[test]
    fn the_input_of_the_adversary_has_no_field_for_the_truth() {
        // Exhaustive patterns: a new field does not compile until someone looks at it here.
        let Trace { clients: _, seconds: _, sends: _, returns: _, events: _ } = Trace::default();
        let View { clients: _, frames_seen: _, sends: _, returns: _, events: _ } = View::default();
        let LinkFrame { client: _, gateway: _, time: _ } = frame(0, 0.0);
        // What the mailbox answers and the day its slots expire with are its own.
        let MailboxEvent {
            mailbox: _,
            slot: _,
            command: _,
            arrived: _,
            answered: _,
            full: _,
            day: _,
        } = MailboxEvent {
            mailbox: MailboxId(0),
            slot: SlotId(0),
            command: Command::Fetch,
            arrived: 0.0,
            answered: 0.0,
            full: false,
            day: 0,
        };
        let ObservedEvent { unit: _, command: _, arrived: _, answered: _ } =
            ObservedEvent { unit: UnitId(0), command: Command::Fetch, arrived: 0.0, answered: 0.0 };
    }

    #[test]
    fn a_client_that_could_not_have_sent_the_event_is_at_the_floor() {
        let view = View {
            clients: 2,
            frames_seen: 1.0,
            sends: vec![frame(0, 100.0), frame(1, 1000.0)],
            returns: Some(vec![frame(0, 1300.0), frame(1, 2500.0)]),
            events: Vec::new(),
        };
        let likelihood = Likelihood::new(&view, route());
        let floor = RATIO_FLOOR.ln();
        // Sent too early for the cap, or not sent yet.
        assert_close(likelihood.forward(ClientId(0), 1200.0), floor);
        assert_close(likelihood.forward(ClientId(1), 300.0), floor);
        // The only possible sender takes all the mean.
        assert_close(likelihood.forward(ClientId(1), 1200.0), 2.0_f64.ln());
        assert_close(likelihood.backward(ClientId(1), 1200.0), floor);
        assert_close(likelihood.backward(ClientId(0), 1200.0), 2.0_f64.ln());
    }

    #[test]
    fn an_event_nobody_explains_points_to_nobody() {
        let view = View {
            clients: 2,
            frames_seen: 1.0,
            sends: vec![frame(0, 100.0), frame(1, 200.0)],
            returns: None,
            events: Vec::new(),
        };
        let likelihood = Likelihood::new(&view, route());
        for client in [ClientId(0), ClientId(1)] {
            assert_close(likelihood.forward(client, 50.0), RATIO_FLOOR.ln());
        }
    }

    /// Of slots, for 40 clients with 5 contacts.
    fn no_protection_shapes(level: Level) -> Shapes {
        let config = WorldConfig {
            profile: Profile::NO_PROTECTION,
            clients: 40,
            contacts: 5,
            messages_per_day: 2.0,
            days: 7,
            online: Online::Always,
        };
        Shapes::learn(&config, level, Linking::Slot, 99).unwrap()
    }

    #[test]
    fn without_mixing_or_cover_reader_and_contact_come_first() {
        let simulation = world(Profile::NO_PROTECTION, 7);
        let route = RouteDelay::of(&Profile::NO_PROTECTION);
        let level = Level::LinksAndMailboxes;
        // A slot read once can still be mistaken: two clients may send together.
        let units = reader_rank(&simulation, level, Linking::FlowDay, route, 100, 3);
        assert!(units.len() > 50, "only {} units", units.len());
        let first = units.iter().filter(|unit| unit.rank == 1.0).count();
        assert!(first * 100 >= units.len() * 95, "{first} of {}", units.len());

        let shapes = no_protection_shapes(level);
        let ranks = contact_rank(&simulation, level, Linking::Slot, route, &shapes, 100, 3);
        let first = [ranks.log_score, ranks.likelihood_ratio].map(|ranks| {
            assert_eq!(ranks.len(), 100);
            ranks.iter().filter(|rank| **rank == 1.0).count()
        });
        assert!(first.iter().any(|first| *first >= 95), "{first:?} of 100");
    }

    const QUIET: u32 = 6;
    const CLIENTS: u32 = 40;
    const DAYS: u32 = 7;

    /// Six quiet clients write only to one another; the others are a ring of busy
    /// ones. So the strangers of a quiet client all receive much more than its contacts.
    fn contacts_of(client: u32) -> Vec<u32> {
        if client < QUIET {
            return (0..QUIET).filter(|other| *other != client).collect();
        }
        let ring = CLIENTS - QUIET;
        let steps = [1, 2, ring / 2, ring - 2, ring - 1];
        steps.iter().map(|step| QUIET + (client - QUIET + step) % ring).collect()
    }

    /// Requests without cover, with almost no delay.
    struct Requests {
        rng: ChaCha8Rng,
        all: Vec<(MailboxEvent, EventTruth)>,
    }

    impl Requests {
        /// Gives back when the request arrives.
        fn send(&mut self, client: u32, sent: f64, command: Command, slot: EventTruth) -> f64 {
            let route = RouteDelay::of(&Profile::NO_PROTECTION);
            let arrived = sent + route.sample(&mut self.rng);
            let answered = arrived + self.rng.random::<f64>();
            let returned = answered + route.sample(&mut self.rng);
            let gateway = Gateway(self.rng.random_range(0..2));
            // Any label will do, if each replica has its own.
            let label = u64::from(slot.flow.0) << 32 | u64::from(slot.counter * 2);
            let seen = MailboxEvent {
                mailbox: MailboxId((slot.counter % 5) as u8 * 2 + slot.replica),
                slot: SlotId((label | u64::from(slot.replica)).wrapping_mul(0x9e37_79b9_7f4a_7c15)),
                command,
                arrived,
                answered,
                full: false,
                day: slot.day,
            };
            let client = ClientId(client);
            self.all.push((seen, EventTruth { client, gateway, sent, returned, ..slot }));
            arrived
        }

        /// The messages of a flow. The reader asks for the next one until it finds it.
        fn flow(&mut self, id: u32, flow: Flow, per_day: u32) {
            let end = f64::from(DAYS) * DAY_S;
            let mut written: Vec<f64> =
                (0..per_day * DAYS).map(|_| self.rng.random::<f64>() * end).collect();
            written.sort_by(f64::total_cmp);
            let reads_per_s = 2160.0 / 32.0 / DAY_S;
            let mut now = 0.0;
            for (counter, time) in (0..).zip(written) {
                let slot = |replica| EventTruth {
                    client: flow.reader,
                    gateway: Gateway(0),
                    sent: 0.0,
                    returned: 0.0,
                    received: true,
                    flow: FlowId(id),
                    day: (time / DAY_S) as u32,
                    counter,
                    replica,
                    hit: false,
                };
                let full =
                    [0, 1].map(|r| self.send(flow.writer.0, time, Command::Deposit, slot(r)));
                let mut hit = false;
                while !hit && now < end {
                    now -= (1.0 - self.rng.random::<f64>()).ln() / reads_per_s;
                    let replica = self.rng.random_range(0..2);
                    let arrived = self.send(flow.reader.0, now, Command::Fetch, slot(replica));
                    hit = arrived > full[usize::from(replica)];
                    let last = self.all.last_mut().unwrap();
                    (last.0.full, last.1.hit) = (hit, hit);
                }
                for replica in [0, 1] {
                    let later = now + 3600.0 * (1.0 + 23.0 * self.rng.random::<f64>());
                    if hit && later < end {
                        self.send(flow.reader.0, later, Command::Ack, slot(replica));
                    }
                }
            }
        }
    }

    fn quiet_friends_among_busy_strangers(seed: u64) -> Simulation {
        let mut requests = Requests { rng: ChaCha8Rng::seed_from_u64(seed), all: Vec::new() };
        let mut flows = Vec::new();
        for writer in 0..CLIENTS {
            for reader in contacts_of(writer) {
                let flow = Flow { writer: ClientId(writer), reader: ClientId(reader), real: true };
                let per_day = if writer < QUIET { 2 } else { 8 };
                requests.flow(flows.len() as u32, flow, per_day);
                flows.push(flow);
            }
        }
        let mut all = requests.all;
        all.sort_by(|a, b| a.0.arrived.total_cmp(&b.0.arrived));
        let (seen, events): (Vec<_>, Vec<EventTruth>) = all.into_iter().unzip();
        let frames = |time: fn(&EventTruth) -> f64| {
            let frame =
                |t: &EventTruth| LinkFrame { client: t.client, gateway: t.gateway, time: time(t) };
            let mut frames: Vec<_> = events.iter().map(frame).collect();
            frames.sort_by(|a, b| a.time.total_cmp(&b.time));
            frames
        };
        let seconds = f64::from(DAYS) * DAY_S;
        let trace = Trace {
            clients: CLIENTS as usize,
            seconds,
            sends: frames(|t| t.sent),
            returns: frames(|t| t.returned),
            events: seen,
        };
        let online = vec![vec![(0.0, seconds)]; CLIENTS as usize];
        Simulation { trace, truth: GroundTruth { flows, online, events, ..GroundTruth::default() } }
    }

    #[test]
    fn mail_that_others_write_to_a_client_is_not_evidence_that_this_one_does() {
        let simulation = quiet_friends_among_busy_strangers(5);
        let game = Game {
            level: Level::LinksAndMailboxes,
            linking: Linking::Slot,
            challenge: Challenge::Contact,
            trials: 100,
            after_days: vec![DAYS],
        };
        let route = RouteDelay::of(&Profile::NO_PROTECTION);
        let outcome = contact_game(&simulation, &game, route, &no_protection_shapes(game.level), 5);
        let outcome = outcome[0].headline();
        assert_eq!(outcome.trials, 100);
        // One trial in seven has a quiet writer: losing those alone is losing the test.
        assert!(outcome.value() > 0.95, "{outcome:?}");
    }
}
