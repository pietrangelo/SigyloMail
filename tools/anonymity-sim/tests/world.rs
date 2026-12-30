//! The world against the rules of the model.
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
    profile::{CoverShape, PROFILES, Profile},
    world::{
        ClientId, Command, ConfigError, DAY_S, EventTruth, FlowId, Gateway, LinkFrame, MAILBOXES,
        Message, Online, Simulation, SlotId, WorldConfig, simulate,
    },
};

const HOUR_S: f64 = 3600.0;

fn config() -> WorldConfig {
    WorldConfig {
        profile: Profile::CURRENT,
        clients: 20,
        contacts: 5,
        messages_per_day: 2.0,
        days: 3,
        online: Online::Always,
    }
}

const CURRENT_U: Profile =
    Profile { name: "current-u", cover_shape: CoverShape::Uniform, ..Profile::CURRENT };

fn uniform() -> WorldConfig {
    WorldConfig { profile: CURRENT_U, ..config() }
}

/// The deposits of each client, in the order it sent them: when, and in which flow.
fn deposits_by_client(simulation: &Simulation) -> BTreeMap<ClientId, Vec<(f64, FlowId)>> {
    let mut sent: BTreeMap<ClientId, Vec<(f64, FlowId)>> = BTreeMap::new();
    let events = simulation.trace.events.iter().zip(&simulation.truth.events);
    for (_, truth) in events.filter(|(seen, _)| seen.command == Command::Deposit) {
        sent.entry(truth.client).or_default().push((truth.sent, truth.flow));
    }
    sent.values_mut().for_each(|list| list.sort_by(|a, b| a.0.total_cmp(&b.0)));
    sent
}

fn without_cover() -> WorldConfig {
    WorldConfig { profile: Profile { cover: false, ..Profile::CURRENT }, ..config() }
}

fn with_sessions(config: WorldConfig) -> WorldConfig {
    WorldConfig {
        online: Online::Sessions { online_fraction: 0.4, mean_online_s: 2.0 * HOUR_S },
        ..config
    }
}

/// A run that did something: every test below would pass on an empty world.
fn run(config: &WorldConfig, seed: u64) -> Simulation {
    let simulation = simulate(config, seed).unwrap();
    assert!(!simulation.trace.sends.is_empty(), "the clients sent nothing");
    assert!(!simulation.trace.events.is_empty(), "the mailboxes recorded nothing");
    assert_eq!(simulation.trace.events.len(), simulation.truth.events.len());
    simulation
}

/// Within four standard deviations of a Poisson count.
fn assert_poisson(measured: usize, mean: f64, what: &str) {
    let gap = (measured as f64 - mean).abs();
    assert!(gap <= 4.0 * mean.sqrt(), "{what}: {measured}, expected about {mean}");
}

fn count(simulation: &Simulation, wanted: &[Command]) -> usize {
    simulation.trace.events.iter().filter(|event| wanted.contains(&event.command)).count()
}

#[test]
fn a_day_of_the_current_profile_costs_43_mb_up_and_54_mb_down() {
    let profile = Profile::CURRENT;
    assert!((profile.up_bytes_per_day() / 1e6 - 43.25).abs() < 0.01);
    assert!((profile.down_bytes_per_day() / 1e6 - 54.07).abs() < 0.01);
}

#[test]
fn a_profile_is_found_by_its_name_only() {
    assert_eq!(Profile::named("current"), Some(Profile::CURRENT));
    assert_eq!(Profile::named("no-protection"), Some(Profile::NO_PROTECTION));
    assert_eq!(Profile::named("Current "), None);
}

#[test]
fn a_client_always_online_ticks_as_often_as_its_profile_says() {
    let config = config();
    let simulation = run(&config, 1);
    let client_days = config.clients as f64 * f64::from(config.days);
    assert_poisson(count(&simulation, &[Command::Deposit]), 480.0 * client_days, "deposits");
    let reads = count(&simulation, &[Command::Fetch, Command::Ack]);
    assert_poisson(reads, 2160.0 * client_days, "reads");
    for client in 0..config.clients as u32 {
        let sent = simulation.trace.sends.iter().filter(|f| f.client == ClientId(client)).count();
        assert_poisson(sent, 2640.0 * f64::from(config.days), "frames of a client");
    }
}

#[test]
fn the_ticks_do_not_depend_on_the_volume_of_messages() {
    let silent = run(&WorldConfig { messages_per_day: 0.0, ..config() }, 2);
    let busy = run(&WorldConfig { messages_per_day: 20.0, ..config() }, 2);
    assert!(silent.truth.messages.is_empty());
    assert!(!busy.truth.messages.is_empty());
    assert_eq!(silent.trace.sends, busy.trace.sends);
}

#[test]
fn each_gateway_carries_half_of_the_frames() {
    let simulation = run(&config(), 3);
    let total = simulation.trace.sends.len() as f64;
    let first = simulation.trace.sends.iter().filter(|f| f.gateway == Gateway(0)).count() as f64;
    assert!(simulation.trace.sends.iter().all(|f| f.gateway.0 < 2));
    assert!((first - total / 2.0).abs() <= 2.0 * total.sqrt(), "{first} of {total}");
}

#[test]
fn real_flows_join_symmetric_contacts_and_every_client_reads_all_its_flows() {
    let config = config();
    let flows = run(&config, 4).truth.flows;
    let real: BTreeSet<_> = flows.iter().filter(|f| f.real).map(|f| (f.writer, f.reader)).collect();
    assert_eq!(real.len(), config.clients * config.contacts);
    assert_eq!(flows.iter().filter(|f| f.real).count(), real.len(), "a contact is repeated");
    assert!(real.iter().all(|(writer, reader)| writer != reader));
    assert!(real.iter().all(|&(writer, reader)| real.contains(&(reader, writer))));
    assert!(flows.iter().filter(|f| !f.real).all(|f| f.writer == f.reader));
    for client in 0..config.clients as u32 {
        let read: Vec<_> = flows.iter().filter(|f| f.reader == ClientId(client)).collect();
        assert_eq!(read.len(), config.profile.flows);
        assert_eq!(read.iter().filter(|f| f.real).count(), config.contacts);
    }
}

#[test]
fn an_impossible_contact_graph_is_refused() {
    let odd = WorldConfig { clients: 21, ..config() };
    assert_eq!(simulate(&odd, 5), Err(ConfigError::NoContactGraph));
    let crowded = WorldConfig { clients: 4, ..config() };
    assert_eq!(simulate(&crowded, 5), Err(ConfigError::NoContactGraph));
    let few = Profile { flows: 4, ..Profile::CURRENT };
    assert_eq!(
        simulate(&WorldConfig { profile: few, ..config() }, 5),
        Err(ConfigError::TooFewFlows)
    );
    let never = Online::Sessions { online_fraction: 0.0, mean_online_s: HOUR_S };
    assert_eq!(
        simulate(&WorldConfig { online: never, ..config() }, 5),
        Err(ConfigError::OutOfRange)
    );
}

#[test]
fn every_message_reaches_a_reader_always_online_exactly_once() {
    let config = config();
    let simulation = run(&config, 6);
    let mean = config.messages_per_day * f64::from(config.days) * 100.0;
    assert_poisson(simulation.truth.messages.len(), mean, "messages");
    let settled = simulation.trace.seconds - DAY_S;
    for message in simulation.truth.messages.iter().filter(|m| m.written < settled) {
        assert_eq!(message.deliveries, 1, "{message:?}");
        assert!(message.delivered.unwrap() > message.written, "{message:?}");
        assert!(simulation.truth.flows[message.flow.0 as usize].real);
    }
    let delivered = simulation.truth.messages.iter().filter(|m| m.delivered.is_some()).count();
    assert_eq!(simulation.truth.latencies().len(), delivered);
}

#[test]
fn a_client_offline_neither_sends_nor_reads() {
    for config in [with_sessions(config()), with_sessions(without_cover())] {
        let simulation = run(&config, 7);
        assert_eq!(simulation.truth.online.len(), config.clients);
        for event in &simulation.truth.events {
            let online = &simulation.truth.online[event.client.0 as usize];
            assert!(
                online.iter().any(|&(start, end)| (start..=end).contains(&event.sent)),
                "{event:?} was sent offline"
            );
            // After the end nobody knows who is online.
            if event.returned <= simulation.trace.seconds {
                let back =
                    online.iter().any(|&(start, end)| (start..=end).contains(&event.returned));
                assert_eq!(event.received, back, "{event:?}");
            }
        }
    }
}

#[test]
fn time_online_and_ticks_follow_the_online_fraction() {
    let config = WorldConfig { clients: 60, days: 5, ..with_sessions(config()) };
    let simulation = run(&config, 8);
    let online: f64 =
        simulation.truth.online.iter().flatten().map(|(start, end)| end - start).sum();
    let share = online / (config.clients as f64 * simulation.trace.seconds);
    assert!((share - 0.4).abs() < 0.04, "online {share}");
    assert_poisson(simulation.trace.sends.len(), 2640.0 * online / DAY_S, "frames");
}

#[test]
fn messages_written_offline_are_queued_and_sent_later() {
    let simulation = run(&with_sessions(config()), 9);
    let written_offline = |message: &&Message| {
        let writer = simulation.truth.flows[message.flow.0 as usize].writer;
        let online = &simulation.truth.online[writer.0 as usize];
        !online.iter().any(|&(start, end)| (start..=end).contains(&message.written))
    };
    let queued: Vec<_> = simulation.truth.messages.iter().filter(written_offline).collect();
    assert!(queued.len() > 100);
    assert!(queued.iter().filter(|m| m.delivered.is_some()).count() > queued.len() / 4);
}

#[test]
fn a_replica_for_a_day_already_closed_is_stored_and_never_read() {
    let online = Online::Sessions { online_fraction: 0.1, mean_online_s: 2.0 * HOUR_S };
    let simulation = run(&WorldConfig { clients: 40, days: 10, online, ..config() }, 24);
    // When each reader leaves each day of each flow behind.
    let mut closed: BTreeMap<_, f64> = BTreeMap::new();
    let events = || simulation.trace.events.iter().zip(&simulation.truth.events);
    for (_, truth) in events().filter(|(seen, _)| seen.command == Command::Fetch) {
        for day in 0..truth.day {
            let first = closed.entry((truth.flow, day)).or_insert(f64::INFINITY);
            *first = first.min(truth.sent);
        }
    }
    let close = |truth: &EventTruth| closed.get(&(truth.flow, truth.day)).copied();
    let late = events().filter(|(seen, truth)| {
        seen.command == Command::Deposit && close(truth).is_some_and(|time| seen.arrived > time)
    });
    assert!(late.count() > 0, "no replica came late: the test says nothing");
    for (_, truth) in events().filter(|(seen, _)| seen.command == Command::Fetch) {
        assert!(close(truth).is_none_or(|time| truth.sent < time), "{truth:?} reads a closed day");
    }
}

#[test]
fn the_two_replicas_of_a_message_are_in_distinct_mailboxes_and_slots() {
    let simulation = run(&config(), 10);
    let mut replicas: BTreeMap<_, Vec<_>> = BTreeMap::new();
    for (seen, truth) in simulation.trace.events.iter().zip(&simulation.truth.events) {
        assert!(seen.mailbox.0 < MAILBOXES);
        if seen.command == Command::Deposit {
            let message = (truth.flow, truth.day, truth.counter);
            replicas.entry(message).or_default().push((truth.replica, seen.mailbox, seen.slot));
        }
    }
    let pairs: Vec<_> = replicas.values().filter(|r| r.len() == 2).collect();
    assert!(replicas.values().all(|r| r.len() <= 2), "a replica was deposited twice");
    assert!(pairs.len() * 100 > replicas.len() * 95, "too many messages have one replica");
    for pair in pairs {
        assert_ne!(pair[0].0, pair[1].0);
        assert_ne!(pair[0].1, pair[1].1);
        assert_ne!(pair[0].2, pair[1].2);
    }
}

#[test]
fn a_slot_is_one_replica_in_one_mailbox() {
    let simulation = run(&config(), 11);
    let mut slots = HashMap::new();
    let mut labels = HashMap::new();
    for (seen, truth) in simulation.trace.events.iter().zip(&simulation.truth.events) {
        let replica = (truth.flow, truth.day, truth.counter, truth.replica);
        assert_eq!(
            *slots.entry(seen.slot).or_insert((replica, seen.mailbox)),
            (replica, seen.mailbox)
        );
        assert_eq!(*labels.entry(replica).or_insert(seen.slot), seen.slot);
    }
}

#[test]
fn no_route_exceeds_the_cap_and_no_response_is_held_beyond_its_own() {
    let simulation = run(&config(), 12);
    let mut held = 0.0;
    for (seen, truth) in simulation.trace.events.iter().zip(&simulation.truth.events) {
        for route in [seen.arrived - truth.sent, truth.returned - seen.answered] {
            assert!(route > 0.0 && route <= 540.0 + 1e-6, "route of {route} s");
        }
        let hold = seen.answered - seen.arrived;
        assert!((0.0..=120.0 + 1e-6).contains(&hold), "hold of {hold} s");
        held += hold;
    }
    // Exponential of mean 30 s truncated at 120 s: 30 - 120 / (e^4 - 1).
    let mean = held / simulation.trace.events.len() as f64;
    assert!((mean - 27.76).abs() < 0.5, "mean hold {mean} s");
}

#[test]
fn a_fetch_finds_a_replica_only_after_its_deposit() {
    let simulation = run(&config(), 13);
    let mut full = BTreeSet::new();
    let mut deleted = BTreeSet::new();
    let mut hits = 0;
    for (seen, truth) in simulation.trace.events.iter().zip(&simulation.truth.events) {
        match seen.command {
            Command::Deposit => drop(full.insert(seen.slot)),
            Command::Ack => drop(deleted.insert(seen.slot)),
            Command::Fetch if truth.hit => {
                hits += 1;
                assert!(full.contains(&seen.slot), "{truth:?} hit an empty slot");
            }
            Command::Fetch => assert!(
                !full.contains(&seen.slot) || deleted.contains(&seen.slot),
                "{truth:?} missed a full slot"
            ),
        }
    }
    assert!(hits > 0);
}

#[test]
fn an_acknowledgement_leaves_at_least_an_hour_after_the_message_arrives() {
    let simulation = run(&config(), 14);
    let mut received: HashMap<_, f64> = HashMap::new();
    let key = |t: &EventTruth| (t.flow, t.day, t.counter);
    for truth in simulation.truth.events.iter().filter(|t| t.hit && t.received) {
        let first = received.entry(key(truth)).or_insert(f64::INFINITY);
        *first = first.min(truth.returned);
    }
    let mut acknowledged = BTreeSet::new();
    for (seen, truth) in simulation.trace.events.iter().zip(&simulation.truth.events) {
        if seen.command == Command::Ack {
            assert!(acknowledged.insert(seen.slot), "{truth:?} is a second ACK");
            assert!(truth.sent >= received[&key(truth)] + HOUR_S, "{truth:?} is too early");
        }
    }
    assert!(!acknowledged.is_empty());
}

#[test]
fn without_cover_only_real_flows_make_traffic() {
    let config = without_cover();
    let simulation = run(&config, 15);
    let real = |truth: &EventTruth| simulation.truth.flows[truth.flow.0 as usize].real;
    assert!(simulation.truth.events.iter().all(real));
    let deposits = count(&simulation, &[Command::Deposit]);
    assert_eq!(deposits, 2 * simulation.truth.messages.len());
    let reads = 2160.0 * 5.0 / 32.0 * config.clients as f64 * f64::from(config.days);
    assert_poisson(count(&simulation, &[Command::Fetch, Command::Ack]), reads, "reads");
}

#[test]
fn without_cover_and_without_messages_nothing_is_deposited() {
    let simulation = run(&WorldConfig { messages_per_day: 0.0, ..without_cover() }, 16);
    assert_eq!(count(&simulation, &[Command::Deposit]), 0);
}

#[test]
fn the_trace_and_the_truth_tell_the_same_frames() {
    let simulation = run(&with_sessions(config()), 17);
    let sorted = |mut frames: Vec<LinkFrame>| {
        frames.sort_by(|a, b| {
            a.time.total_cmp(&b.time).then(a.client.cmp(&b.client)).then(a.gateway.cmp(&b.gateway))
        });
        frames
    };
    let from_truth = |time: fn(&EventTruth) -> f64| {
        let frame =
            |t: &EventTruth| LinkFrame { client: t.client, gateway: t.gateway, time: time(t) };
        sorted(simulation.truth.events.iter().map(frame).collect())
    };
    assert_eq!(sorted(simulation.trace.sends.clone()), from_truth(|t| t.sent));
    assert_eq!(sorted(simulation.trace.returns.clone()), from_truth(|t| t.returned));
}

#[test]
fn the_same_seed_gives_the_same_world_and_another_seed_another() {
    let config = with_sessions(config());
    let first = run(&config, 18);
    assert!(first == run(&config, 18));
    assert!(first.trace.sends != run(&config, 19).trace.sends);
}

#[test]
fn every_profile_with_cover_has_a_uniform_twin_and_the_old_names_stay_legacy() {
    let mut twins = 0;
    for profile in PROFILES.iter().filter(|p| p.cover && p.cover_shape == CoverShape::Legacy) {
        let twin = Profile::named(&format!("{}-u", profile.name));
        let twin = twin.unwrap_or_else(|| panic!("{} has no twin", profile.name));
        assert_eq!(
            Profile { name: profile.name, cover_shape: CoverShape::Legacy, ..twin },
            *profile
        );
        assert_eq!(twin.cover_shape, CoverShape::Uniform);
        twins += 1;
    }
    assert_eq!(twins, 9);
    for name in ["mixnet-no-cover", "tor-like", "no-protection"] {
        assert_eq!(Profile::named(&format!("{name}-u")), None);
    }
    assert_eq!(Profile::CURRENT.cover_shape, CoverShape::Legacy);
}

#[test]
fn with_a_uniform_cover_a_client_ticks_as_often_as_its_profile_says() {
    let config = uniform();
    let simulation = run(&config, 30);
    let client_days = config.clients as f64 * f64::from(config.days);
    assert_poisson(count(&simulation, &[Command::Deposit]), 480.0 * client_days, "deposits");
    let reads = count(&simulation, &[Command::Fetch, Command::Ack]);
    assert_poisson(reads, 2160.0 * client_days, "reads");
}

#[test]
fn with_a_uniform_cover_every_flow_a_client_writes_is_picked_alike() {
    let config = WorldConfig { days: 4, ..uniform() };
    let simulation = run(&config, 31);
    let flows = &simulation.truth.flows;
    let mut picked: BTreeMap<FlowId, usize> = BTreeMap::new();
    for (_, list) in deposits_by_client(&simulation) {
        for (_, flow) in list {
            *picked.entry(flow).or_default() += 1;
        }
    }
    // 480 picks a day among 32 flows: 60 in 4 days for each flow.
    assert_eq!(picked.len(), flows.len(), "a flow was never picked");
    let mean = |real: bool| {
        let of_kind = picked.iter().filter(|(flow, _)| flows[flow.0 as usize].real == real);
        let counts: Vec<f64> = of_kind.map(|(_, count)| *count as f64).collect();
        counts.iter().sum::<f64>() / counts.len() as f64
    };
    for (real, mean) in [(true, mean(true)), (false, mean(false))] {
        assert!((mean - 60.0).abs() < 3.0, "real {real}: {mean} deposits per flow");
    }
    for (flow, count) in &picked {
        assert!((*count as f64 - 60.0).abs() <= 5.0 * 60.0_f64.sqrt(), "{flow:?}: {count}");
    }
}

#[test]
fn with_a_uniform_cover_each_flow_sends_its_replicas_in_order() {
    let simulation = run(&with_sessions(uniform()), 32);
    let mut last: BTreeMap<FlowId, (u32, u32)> = BTreeMap::new();
    let mut by_time: Vec<&EventTruth> = simulation
        .trace
        .events
        .iter()
        .zip(&simulation.truth.events)
        .filter(|(seen, _)| seen.command == Command::Deposit)
        .map(|(_, truth)| truth)
        .collect();
    by_time.sort_by(|a, b| a.sent.total_cmp(&b.sent));
    for truth in by_time {
        let now = (truth.day, truth.counter);
        let before = last.insert(truth.flow, now).unwrap_or((0, 0));
        assert!(before <= now, "{truth:?} after {before:?}");
    }
}

#[test]
fn with_a_uniform_cover_fillers_are_messages_read_like_real_ones() {
    let config = uniform();
    let simulation = run(&config, 33);
    let truth = &simulation.truth;
    let real_flow = |message: &Message| truth.flows[message.flow.0 as usize].real;
    let (fillers, mail): (Vec<&Message>, Vec<&Message>) =
        truth.messages.iter().partition(|message| message.filler);
    assert!(mail.iter().all(|message| real_flow(message)));
    let mean = config.messages_per_day * f64::from(config.days) * 100.0;
    assert_poisson(mail.len(), mean, "real messages");
    // Fillers go where a pick found nothing: in real flows too.
    assert!(fillers.iter().any(|message| real_flow(message)));
    assert!(fillers.iter().any(|message| !real_flow(message)));
    let settled = simulation.trace.seconds - DAY_S;
    for message in truth.messages.iter().filter(|m| m.written < settled) {
        assert_eq!(message.deliveries, 1, "{message:?}");
        assert!(message.first_replica.is_some_and(|sent| sent >= message.written), "{message:?}");
    }
    let delivered = mail.iter().filter(|m| m.delivered.is_some()).count();
    assert_eq!(truth.latencies().len(), delivered, "fillers have no latency");
}

#[test]
fn a_legacy_cover_writes_no_fillers() {
    let simulation = run(&config(), 34);
    assert!(simulation.truth.messages.iter().all(|message| !message.filler));
    let first = |m: &Message| m.first_replica.is_some_and(|sent| sent >= m.written);
    let settled = simulation.trace.seconds - DAY_S;
    assert!(simulation.truth.messages.iter().filter(|m| m.written < settled).all(first));
}

#[test]
fn with_a_uniform_cover_a_client_offline_neither_sends_nor_loses_its_mail() {
    let config = with_sessions(uniform());
    let simulation = run(&config, 35);
    for event in &simulation.truth.events {
        let online = &simulation.truth.online[event.client.0 as usize];
        assert!(
            online.iter().any(|&(start, end)| (start..=end).contains(&event.sent)),
            "{event:?} was sent offline"
        );
    }
    let written_offline = |message: &&Message| {
        let writer = simulation.truth.flows[message.flow.0 as usize].writer;
        let online = &simulation.truth.online[writer.0 as usize];
        !message.filler
            && !online.iter().any(|&(start, end)| (start..=end).contains(&message.written))
    };
    let queued: Vec<_> = simulation.truth.messages.iter().filter(written_offline).collect();
    assert!(queued.len() > 100);
    // A flow is picked about every hour and a half of time online.
    assert!(queued.iter().filter(|m| m.delivered.is_some()).count() > queued.len() / 10);
}

// model.md v4.1: a day is closed at the first MISS on its expected counter sent at
// least 12 h after its end, so that a second replica still waiting for a pick is read.
#[test]
fn a_second_replica_deposited_up_to_eleven_hours_after_its_day_is_still_read() {
    let online = Online::Sessions { online_fraction: 0.5, mean_online_s: 8.0 * HOUR_S };
    let config = WorldConfig { clients: 40, days: 10, messages_per_day: 10.0, online, ..uniform() };
    let simulation = run(&config, 39);
    let truth = &simulation.truth;
    let events = || simulation.trace.events.iter().zip(&truth.events);
    // Messages by flow and first replica, as the ground truth numbers them.
    let mut messages: HashMap<(FlowId, u64), &Message> = HashMap::new();
    for message in &truth.messages {
        if let Some(sent) = message.first_replica {
            messages.insert((message.flow, sent.to_bits()), message);
        }
    }
    let mut first_sent: HashMap<(FlowId, u32, u32), f64> = HashMap::new();
    for (_, event) in
        events().filter(|(seen, t)| seen.command == Command::Deposit && t.replica == 0)
    {
        first_sent.insert((event.flow, event.day, event.counter), event.sent);
    }
    let online_at = |client: ClientId, from: f64, to: f64| {
        truth.online[client.0 as usize].iter().any(|&(start, end)| start <= from && to <= end)
    };
    let mut late = 0;
    for (seen, event) in
        events().filter(|(seen, t)| seen.command == Command::Deposit && t.replica == 1)
    {
        let after_day = seen.arrived - f64::from(event.day + 1) * DAY_S;
        let reader = truth.flows[event.flow.0 as usize].reader;
        // The reader is there for an hour after it arrives, before the 12 h.
        if !(HOUR_S..11.0 * HOUR_S).contains(&after_day)
            || !online_at(reader, seen.arrived, seen.arrived + HOUR_S)
            || truth.flows[event.flow.0 as usize].writer == reader
        {
            continue;
        }
        let first = first_sent[&(event.flow, event.day, event.counter)];
        let message = messages[&(event.flow, first.to_bits())];
        late += 1;
        assert!(message.delivered.is_some(), "{message:?} was never read");
    }
    assert!(late >= 20, "only {late} late second replicas: the test says little");
}

#[test]
fn without_cover_the_cover_shape_changes_nothing() {
    let bare = Profile { cover: false, ..Profile::CURRENT };
    let legacy = run(&with_sessions(WorldConfig { profile: bare, ..config() }), 36);
    let profile = Profile { cover_shape: CoverShape::Uniform, ..bare };
    let uniform = run(&with_sessions(WorldConfig { profile, ..config() }), 36);
    assert!(legacy == uniform);
}

mod adversary {
    //! What a careless world would give away.

    use super::*;

    #[test]
    fn slot_labels_do_not_reveal_which_replicas_belong_together() {
        let simulation = run(&config(), 20);
        let labels: BTreeSet<SlotId> = simulation.trace.events.iter().map(|e| e.slot).collect();
        let labels: Vec<_> = labels.into_iter().collect();
        assert!(labels.len() > 10_000);
        // Counters would be neighbours; random labels fill the whole range.
        let half = labels.iter().filter(|slot| slot.0 > u64::MAX / 2).count();
        assert!(half * 100 > labels.len() * 45 && half * 100 < labels.len() * 55);
        assert!(labels.windows(2).all(|pair| pair[1].0 - pair[0].0 > 1 << 10));
    }

    #[test]
    fn the_order_of_the_trace_is_only_the_order_of_time() {
        let trace = run(&config(), 21).trace;
        assert!(trace.sends.windows(2).all(|pair| pair[0].time <= pair[1].time));
        assert!(trace.returns.windows(2).all(|pair| pair[0].time <= pair[1].time));
        assert!(trace.events.windows(2).all(|pair| pair[0].arrived <= pair[1].arrived));
    }

    #[test]
    fn a_reader_sends_as_many_frames_whether_or_not_it_gets_mail() {
        // Contacts write a lot to everyone in one world and nothing in the other.
        let silent = run(&WorldConfig { messages_per_day: 0.0, ..config() }, 22);
        let busy = run(&WorldConfig { messages_per_day: 20.0, ..config() }, 22);
        let reads = |s: &Simulation| count(s, &[Command::Fetch, Command::Ack]);
        assert_eq!(reads(&silent), reads(&busy));
    }

    #[test]
    fn units_of_the_oracle_are_flow_days_and_their_labels_carry_no_order() {
        let truth = run(&config(), 23).truth;
        let units = truth.link_by_flow_day().0;
        assert_eq!(units.len(), truth.events.len());
        let mut of_day = HashMap::new();
        for (unit, event) in units.iter().zip(&truth.events) {
            assert_eq!(*of_day.entry((event.flow, event.day)).or_insert(*unit), *unit);
        }
        let distinct: BTreeSet<_> = of_day.values().collect();
        assert_eq!(distinct.len(), of_day.len(), "two flow days share a unit");
        let mut by_flow: Vec<_> = of_day.iter().collect();
        by_flow.sort();
        let ascending = by_flow.windows(2).filter(|pair| pair[0].1 < pair[1].1).count();
        assert!(ascending * 10 > by_flow.len() * 4 && ascending * 10 < by_flow.len() * 6);
    }

    #[test]
    fn with_a_uniform_cover_the_flows_picked_do_not_depend_on_who_has_mail() {
        // Contacts write nothing in one world and a lot in the other, also while offline.
        let config = with_sessions(uniform());
        let silent = run(&WorldConfig { messages_per_day: 0.0, ..config }, 37);
        let busy = run(&WorldConfig { messages_per_day: 20.0, ..config }, 37);
        assert!(!busy.truth.messages.iter().all(|message| message.filler));
        let (silent, busy) = (deposits_by_client(&silent), deposits_by_client(&busy));
        assert_eq!(silent.len(), busy.len());
        for ((client, quiet), (_, loud)) in silent.iter().zip(&busy) {
            let first = quiet.iter().zip(loud).position(|(one, other)| one != other);
            let at = first.map(|at| (quiet[at], loud[at]));
            assert!(
                first.is_none() && quiet.len() == loud.len(),
                "{client:?}: first change {at:?}"
            );
        }
    }

    #[test]
    fn with_a_uniform_cover_a_reconnection_does_not_send_real_mail_first() {
        let profile_and_mail = |profile| WorldConfig {
            profile,
            clients: 40,
            days: 8,
            messages_per_day: 20.0,
            ..with_sessions(config())
        };
        // Share of real flows among the first three deposits after each reconnection.
        let share = |config: WorldConfig| {
            let simulation = run(&config, 38);
            let (mut real, mut all) = (0, 0);
            for (client, list) in deposits_by_client(&simulation) {
                let periods = &simulation.truth.online[client.0 as usize];
                for &(start, end) in periods.iter().filter(|(start, _)| *start > 0.0) {
                    let first = list.iter().filter(|(sent, _)| (start..=end).contains(sent));
                    for (_, flow) in first.take(3) {
                        real += usize::from(simulation.truth.flows[flow.0 as usize].real);
                        all += 1;
                    }
                }
            }
            assert!(all > 3000, "only {all} deposits after a reconnection");
            real as f64 / all as f64
        };
        // 5 real flows of 32 written.
        let uniform = share(profile_and_mail(CURRENT_U));
        assert!((uniform - 5.0 / 32.0).abs() < 0.03, "uniform: {uniform}");
        let legacy = share(profile_and_mail(Profile::CURRENT));
        assert!(legacy > 0.5, "legacy sends queued mail first: {legacy}");
    }
}
