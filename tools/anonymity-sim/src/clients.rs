//! The behaviour of the clients, one day at a time.
//!
//! What a writer does never depends on a reader. So each day runs first all the
//! writers, a little ahead, and then all the readers, each on its own.

use std::{
    cmp::Reverse,
    collections::{BTreeMap, BinaryHeap, VecDeque},
};

use rand::{Rng, RngExt, rngs::ChaCha8Rng, seq::SliceRandom};

use crate::{
    delay::RouteDelay,
    parallel,
    profile::{CoverShape, Profile},
    random::{derive, exponential, mix, stream},
    world::{
        ClientId, Command, ConfigError, DAY_S, EventTruth, Flow, FlowId, Gateway, GroundTruth,
        MAILBOXES, MailboxEvent, MailboxId, Message, Online, Request, SlotId, WorldConfig,
    },
};

/// How long after the end of a day a miss closes it for the reader.
const DAY_GRACE_S: f64 = 3600.0;
/// The same under a uniform cover: long enough for a second replica that waits for
/// the next pick of its flow.
const UNIFORM_DAY_GRACE_S: f64 = 12.0 * 3600.0;
/// Range of the delay of an ACK after the message arrives.
const ACK_DELAY_S: (f64, f64) = (3600.0, DAY_S);
/// How many counters after the expected one the other FETCH choose from.
const LOOKAHEAD: u32 = 3;
/// Days for which a reader remembers what it received, beyond the one it reads.
const REMEMBERED_DAYS: u32 = 2;
/// The shortest hop the grids of the attack can follow for a day.
const MIN_HOP_S: f64 = 0.05;
/// Bits of flow and day in the key of a slot.
const FLOW_BITS: u32 = 24;
const DAY_BITS: u32 = 12;

/// What each generator is for.
#[derive(Clone, Copy)]
enum Purpose {
    Graph,
    Online,
    Messages,
    DepositTicks,
    ReadTicks,
    Writer,
    Reader,
    Slots,
    Mailboxes,
    /// The flows a uniform cover picks: nothing else draws from it.
    Picks,
}

/// The clients to simulate: all alike, or half of them with another profile.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Population {
    /// The world, with the profile of the even clients.
    pub config: WorldConfig,
    /// The profile of the odd clients, if it is not the same.
    pub other: Option<Profile>,
}

impl Population {
    /// The profile of a client: public, it says nothing about its contacts.
    pub fn profile(&self, client: usize) -> &Profile {
        match &self.other {
            Some(other) if client % 2 == 1 => other,
            _ => &self.config.profile,
        }
    }

    /// How many profiles there are: client `k` has the one of number `k % profiles`.
    pub fn profiles(&self) -> usize {
        1 + usize::from(self.other.is_some())
    }

    /// The delay law of each client.
    pub fn laws(&self) -> Vec<RouteDelay> {
        (0..self.config.clients).map(|client| RouteDelay::of(self.profile(client))).collect()
    }

    fn check(&self) -> Result<(), ConfigError> {
        let WorldConfig { clients, contacts, messages_per_day, days, online, .. } = self.config;
        if contacts >= clients || clients * contacts % 2 == 1 {
            return Err(ConfigError::NoContactGraph);
        }
        let amount = |x: f64| x.is_finite() && x >= 0.0;
        let connected = match online {
            Online::Always => true,
            Online::Sessions { online_fraction, mean_online_s } => {
                online_fraction > 0.0
                    && online_fraction <= 1.0
                    && mean_online_s.is_finite()
                    && mean_online_s > 0.0
            }
        };
        if !connected || !amount(messages_per_day) || days == 0 || days >> DAY_BITS > 0 {
            return Err(ConfigError::OutOfRange);
        }
        for profile in [Some(&self.config.profile), self.other.as_ref()].into_iter().flatten() {
            if profile.flows < contacts + usize::from(profile.cover) {
                return Err(ConfigError::TooFewFlows);
            }
            let in_range = [profile.deposits_per_day, profile.reads_per_day, profile.down_factor]
                .into_iter()
                .chain([profile.hold_mean_s, profile.hold_cap_s])
                .all(amount)
                && profile.hop_delay_s.is_finite()
                && profile.hop_delay_s >= MIN_HOP_S
                && profile.route_cap_hops.is_finite()
                && profile.route_cap_hops >= 1.0
                && profile.hold_cap_s >= profile.hold_mean_s
                && (0.0..=1.0).contains(&profile.expected_share)
                && (clients * profile.flows) >> FLOW_BITS == 0;
            if !in_range {
                return Err(ConfigError::OutOfRange);
            }
        }
        Ok(())
    }
}

/// Position of a message in a flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Counter {
    day: u32,
    number: u32,
}

/// Names slots as writer and reader do: both derive label and mailbox alone.
#[derive(Clone, Copy)]
struct SlotNames {
    labels: u64,
    mailboxes: u64,
}

impl SlotNames {
    fn name(&self, flow: FlowId, at: Counter, replica: u8) -> (MailboxId, SlotId) {
        let counter_bits = 63 - FLOW_BITS - DAY_BITS;
        let message = (u64::from(flow.0) << DAY_BITS | u64::from(at.day)) << counter_bits
            | u64::from(at.number);
        let boxes = u64::from(MAILBOXES);
        let draw = mix(message ^ self.mailboxes);
        let first = draw % boxes;
        let second = (first + 1 + draw / boxes % (boxes - 1)) % boxes;
        let mailbox = if replica == 0 { first } else { second };
        let label = mix((message << 1 | u64::from(replica)) ^ self.labels);
        (MailboxId(mailbox as u8), SlotId(label))
    }
}

/// How the requests of one client travel.
struct Road {
    client: ClientId,
    route: RouteDelay,
    hold_mean_s: f64,
    hold_cap_s: f64,
    names: SlotNames,
}

/// What a client asks of a slot.
struct Ask {
    command: Command,
    flow: FlowId,
    at: Counter,
    replica: u8,
}

impl Road {
    /// The request with its times. `online` are the periods of the client.
    fn send(&self, rng: &mut ChaCha8Rng, tick: Tick, ask: &Ask, online: &[(f64, f64)]) -> Request {
        let arrived = tick.time + self.route.sample(rng);
        let answered = arrived + hold(rng, self.hold_mean_s, self.hold_cap_s);
        let returned = answered + self.route.sample(rng);
        let (mailbox, slot) = self.names.name(ask.flow, ask.at, ask.replica);
        Request {
            seen: MailboxEvent {
                mailbox,
                slot,
                command: ask.command,
                arrived,
                answered,
                full: false,
                day: ask.at.day,
            },
            truth: EventTruth {
                client: self.client,
                gateway: tick.gateway,
                sent: tick.time,
                returned,
                received: next_online(online, returned) == Some(returned),
                flow: ask.flow,
                day: ask.at.day,
                counter: ask.at.number,
                replica: ask.replica,
                hit: false,
            },
        }
    }
}

/// How long a mailbox holds a response: exponential, redrawn above the cap.
pub fn hold<R: Rng + ?Sized>(rng: &mut R, mean: f64, cap: f64) -> f64 {
    loop {
        let held = exponential(rng, mean);
        if held <= cap {
            return held;
        }
    }
}

/// The first moment from `time` on at which a client is online.
fn next_online(online: &[(f64, f64)], time: f64) -> Option<f64> {
    let period = online.partition_point(|(_, end)| *end < time);
    online.get(period).map(|(start, _)| start.max(time))
}

/// A moment at which a client sends one frame.
#[derive(Clone, Copy)]
struct Tick {
    time: f64,
    gateway: Gateway,
}

fn coin(rng: &mut ChaCha8Rng) -> Gateway {
    Gateway(u8::from(rng.random::<bool>()))
}

/// Poisson ticks while online, from a generator that nothing else uses.
struct Ticks {
    rng: ChaCha8Rng,
    mean_gap_s: f64,
    period: usize,
    next: Option<Tick>,
}

impl Ticks {
    fn new(rng: ChaCha8Rng, per_day: f64, online: &[(f64, f64)]) -> Self {
        let mut ticks = Self { rng, mean_gap_s: DAY_S / per_day, period: 0, next: None };
        ticks.draw(0.0, online);
        ticks
    }

    fn draw(&mut self, after: f64, online: &[(f64, f64)]) {
        self.next = None;
        while let Some(&(start, end)) = online.get(self.period) {
            let time = after.max(start) + exponential(&mut self.rng, self.mean_gap_s);
            if time < end {
                self.next = Some(Tick { time, gateway: coin(&mut self.rng) });
                return;
            }
            self.period += 1;
        }
    }

    /// The next tick, if it is before `until`.
    fn before(&mut self, until: f64, online: &[(f64, f64)]) -> Option<Tick> {
        let tick = self.next.filter(|tick| tick.time < until)?;
        self.draw(tick.time, online);
        Some(tick)
    }
}

/// A message of the ground truth: real mail, or a filler of a uniform cover.
#[derive(Debug, Clone, Copy)]
enum Mail {
    /// Its number among the real messages of the world.
    Real(u32),
    /// Its number among the fillers of its writer.
    Filler(u32),
}

/// A message to deposit, with one or two replicas still to send.
#[derive(Clone, Copy)]
struct Queued {
    flow: FlowId,
    message: Option<Mail>,
    /// Given when the first replica leaves.
    at: Option<Counter>,
}

/// A replica that will be in its mailbox.
struct Placed {
    flow: FlowId,
    at: Counter,
    replica: u8,
    message: Option<(ClientId, Mail)>,
    sent: f64,
    arrived: f64,
}

/// The half of a client that deposits.
struct Writer {
    road: Road,
    cover: Option<CoverShape>,
    /// When each real message is written, its flow and its number.
    mail: VecDeque<(f64, FlowId, u32)>,
    dummy_flows: Vec<FlowId>,
    /// The next counter of each flow it writes.
    counters: BTreeMap<FlowId, Counter>,
    real: VecDeque<Queued>,
    dummy: VecDeque<Queued>,
    /// For a uniform cover: every flow it writes, real ones first, with its queue.
    written: Vec<(FlowId, VecDeque<Queued>)>,
    /// The fillers it wrote.
    fillers: Vec<Message>,
    ticks: Ticks,
    picks: ChaCha8Rng,
    rng: ChaCha8Rng,
    requests: Vec<Request>,
    placed: Vec<Placed>,
}

impl Writer {
    fn advance(&mut self, until: f64, online: &[(f64, f64)]) {
        self.requests.clear();
        if self.cover == Some(CoverShape::Uniform) {
            while let Some(tick) = self.ticks.before(until, online) {
                self.collect_mail(tick.time);
                let pick = self.picks.random_range(0..self.written.len());
                let (flow, queue) = &mut self.written[pick];
                if queue.is_empty() {
                    let number = self.fillers.len() as u32;
                    self.fillers.push(Message {
                        flow: *flow,
                        written: tick.time,
                        delivered: None,
                        deliveries: 0,
                        filler: true,
                        first_replica: Some(tick.time),
                    });
                    let message = Some(Mail::Filler(number));
                    queue.push_back(Queued { flow: *flow, message, at: None });
                }
                let mut queue = std::mem::take(queue);
                self.deposit(&mut queue, tick, online);
                self.written[pick].1 = queue;
            }
        } else if self.cover.is_some() {
            while let Some(tick) = self.ticks.before(until, online) {
                self.collect_mail(tick.time);
                if self.real.is_empty() && self.dummy.is_empty() {
                    let flow = self.dummy_flows[self.rng.random_range(0..self.dummy_flows.len())];
                    self.dummy.push_back(Queued { flow, message: None, at: None });
                }
                let real = !self.real.is_empty();
                let mut queue = std::mem::take(if real { &mut self.real } else { &mut self.dummy });
                self.deposit(&mut queue, tick, online);
                *(if real { &mut self.real } else { &mut self.dummy }) = queue;
            }
        } else {
            while let Some(&(written, ..)) = self.mail.front() {
                let Some(time) = next_online(online, written).filter(|time| *time < until) else {
                    return;
                };
                self.collect_mail(written);
                let mut queue = std::mem::take(&mut self.real);
                while !queue.is_empty() {
                    let gateway = coin(&mut self.rng);
                    self.deposit(&mut queue, Tick { time, gateway }, online);
                }
            }
        }
    }

    fn collect_mail(&mut self, now: f64) {
        while let Some(&(_, flow, message)) = self.mail.front().filter(|mail| mail.0 <= now) {
            self.mail.pop_front();
            let queued = Queued { flow, message: Some(Mail::Real(message)), at: None };
            match self.written.iter_mut().find(|(own, _)| *own == flow) {
                Some((_, queue)) if self.cover == Some(CoverShape::Uniform) => {
                    queue.push_back(queued);
                }
                _ => self.real.push_back(queued),
            }
        }
    }

    /// Sends the oldest replica of a queue.
    fn deposit(&mut self, queue: &mut VecDeque<Queued>, tick: Tick, online: &[(f64, f64)]) {
        let Some(queued) = queue.front_mut() else { return };
        let Queued { flow, message, .. } = *queued;
        let (at, replica) = if let Some(at) = queued.at {
            queue.pop_front();
            (at, 1)
        } else {
            let day = (tick.time / DAY_S) as u32;
            let next = self.counters.entry(flow).or_insert(Counter { day, number: 0 });
            if next.day < day {
                *next = Counter { day, number: 0 };
            }
            let at = *next;
            next.number += 1;
            queued.at = Some(at);
            (at, 0)
        };
        let ask = Ask { command: Command::Deposit, flow, at, replica };
        let request = self.road.send(&mut self.rng, tick, &ask, online);
        self.placed.push(Placed {
            flow,
            at,
            replica,
            message: message.map(|message| (self.road.client, message)),
            sent: tick.time,
            arrived: request.seen.arrived,
        });
        self.requests.push(request);
    }

    fn oldest_open_day(&self) -> Option<u32> {
        let written = self.written.iter().flat_map(|(_, queue)| queue);
        let queued = self.real.iter().chain(&self.dummy).chain(written);
        queued.filter_map(|queued| queued.at).map(|at| at.day).min()
    }
}

/// The two replicas of one message, in the mailboxes from these times on.
#[derive(Clone, Copy)]
struct Stored {
    arrived: [f64; 2],
    message: Option<(ClientId, Mail)>,
}

/// The slots of one flow that are or will be full, by day and counter.
type Shelf = BTreeMap<u32, Vec<Stored>>;

/// Orders by time a thing that waits for it.
struct Due<T> {
    time: f64,
    what: T,
}

impl<T> PartialEq for Due<T> {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other).is_eq()
    }
}

impl<T> Eq for Due<T> {}

impl<T> PartialOrd for Due<T> {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl<T> Ord for Due<T> {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.time.total_cmp(&other.time)
    }
}

/// Things that wait, the earliest first.
type Agenda<T> = BinaryHeap<Reverse<Due<T>>>;

fn pop_due<T>(agenda: &mut Agenda<T>, now: f64) -> Option<Due<T>> {
    if agenda.peek()?.0.time > now {
        return None;
    }
    agenda.pop().map(|Reverse(due)| due)
}

/// The response to a FETCH.
struct Response {
    flow: usize,
    at: Counter,
    sent: f64,
    hit: bool,
}

/// How far the reader is in one flow.
struct Progress {
    expected: Counter,
    /// What it received, from [`REMEMBERED_DAYS`] before the expected day.
    received: Vec<Counter>,
}

/// The half of a client that reads.
struct Reader {
    road: Road,
    /// Probability that a FETCH asks for the next expected counter.
    expected_share: f64,
    /// How long after the end of a day a miss closes it.
    grace_s: f64,
    /// The first of its flows: the others follow.
    first_flow: usize,
    progress: Vec<Progress>,
    /// The flows it visits in this round, and how many it has visited.
    round: Vec<usize>,
    visited: usize,
    responses: Agenda<Response>,
    acks: Agenda<(usize, Counter, u8)>,
    ticks: Ticks,
    rng: ChaCha8Rng,
    requests: Vec<Request>,
    delivered: Vec<((ClientId, Mail), f64)>,
}

impl Reader {
    fn advance(&mut self, until: f64, shelves: &[Shelf], online: &[(f64, f64)]) {
        self.requests.clear();
        while let Some(tick) = self.ticks.before(until, online) {
            self.receive(tick.time, shelves);
            if let Some(due) = pop_due(&mut self.acks, tick.time) {
                let (flow, at, replica) = due.what;
                let ask = Ask { command: Command::Ack, flow: self.flow(flow), at, replica };
                self.requests.push(self.road.send(&mut self.rng, tick, &ask, online));
            } else if !self.round.is_empty() {
                self.fetch(tick, shelves, online);
            }
        }
        self.receive(until, shelves);
    }

    fn flow(&self, index: usize) -> FlowId {
        FlowId((self.first_flow + index) as u32)
    }

    fn fetch(&mut self, tick: Tick, shelves: &[Shelf], online: &[(f64, f64)]) {
        if self.visited == self.round.len() {
            self.visited = 0;
        }
        if self.visited == 0 {
            self.round.shuffle(&mut self.rng);
        }
        let flow = self.round[self.visited];
        self.visited += 1;

        let mut at = self.progress[flow].expected;
        if !self.rng.random_bool(self.expected_share) {
            at.number += self.rng.random_range(1..=LOOKAHEAD);
        }
        let replica = u8::from(self.rng.random::<bool>());
        let ask = Ask { command: Command::Fetch, flow: self.flow(flow), at, replica };
        let mut request = self.road.send(&mut self.rng, tick, &ask, online);
        let hit = self
            .stored(shelves, flow, at)
            .is_some_and(|stored| stored.arrived[usize::from(replica)] <= request.seen.arrived);
        (request.seen.full, request.truth.hit) = (hit, hit);
        self.requests.push(request);
        if request.truth.received {
            let what = Response { flow, at, sent: tick.time, hit };
            self.responses.push(Reverse(Due { time: request.truth.returned, what }));
        }
    }

    fn stored(&self, shelves: &[Shelf], flow: usize, at: Counter) -> Option<Stored> {
        shelves[self.first_flow + flow].get(&at.day)?.get(at.number as usize).copied()
    }

    /// Takes in the responses that arrived up to `now`.
    fn receive(&mut self, now: f64, shelves: &[Shelf]) {
        while let Some(Due { time, what: response }) = pop_due(&mut self.responses, now) {
            let Response { flow, at, sent, hit } = response;
            let progress = &mut self.progress[flow];
            if hit {
                if progress.received.contains(&at) {
                    continue;
                }
                progress.received.push(at);
                while progress.received.contains(&progress.expected) {
                    progress.expected.number += 1;
                }
                for replica in 0..2 {
                    let due = time + self.rng.random_range(ACK_DELAY_S.0..ACK_DELAY_S.1);
                    self.acks.push(Reverse(Due { time: due, what: (flow, at, replica) }));
                }
                let message = self.stored(shelves, flow, at).and_then(|stored| stored.message);
                self.delivered.extend(message.map(|message| (message, time)));
            } else if at == progress.expected
                && sent >= f64::from(at.day + 1) * DAY_S + self.grace_s
            {
                progress.expected = Counter { day: at.day + 1, number: 0 };
                progress.received.retain(|old| old.day + REMEMBERED_DAYS > at.day);
            }
        }
    }

    fn oldest_open_day(&self) -> Option<u32> {
        let reading = self.round.iter().map(|flow| self.progress[*flow].expected.day);
        let waiting = self.responses.iter().map(|Reverse(due)| due.what.at.day);
        let deleting = self.acks.iter().map(|Reverse(due)| due.what.1.day);
        reading.chain(waiting).chain(deleting).min()
    }
}

/// All the clients, stopped at the end of a day.
pub struct World {
    days: u32,
    day: u32,
    /// How far ahead of the readers the writers must be.
    lead_s: f64,
    flows: Vec<Flow>,
    online: Vec<Vec<(f64, f64)>>,
    messages: Vec<Message>,
    writers: Vec<Writer>,
    readers: Vec<Reader>,
    shelves: Vec<Shelf>,
}

impl World {
    /// The clients before the first day.
    pub fn new(population: &Population, seed: u64) -> Result<Self, ConfigError> {
        population.check()?;
        let WorldConfig { clients, contacts, messages_per_day, days, online, .. } =
            population.config;
        let rng = |purpose: Purpose, client: usize| stream(seed, purpose as u64, client as u64);
        let end = f64::from(days) * DAY_S;
        let names = SlotNames {
            labels: derive(seed, Purpose::Slots as u64, 0),
            mailboxes: derive(seed, Purpose::Mailboxes as u64, 0),
        };
        let graph = contact_graph(clients, contacts, &mut rng(Purpose::Graph, 0));

        let mut world = Self {
            days,
            day: 0,
            lead_s: population.laws().iter().map(RouteDelay::cap_s).fold(0.0, f64::max),
            flows: Vec::new(),
            online: (0..clients)
                .map(|client| periods(online, end, &mut rng(Purpose::Online, client)))
                .collect(),
            messages: Vec::new(),
            writers: Vec::new(),
            readers: Vec::new(),
            shelves: Vec::new(),
        };
        // The flows of a reader are neighbours: first the real ones, then the dummies.
        let mut first_flows = Vec::new();
        for (client, writers) in graph.iter().enumerate() {
            first_flows.push(world.flows.len());
            let reader = ClientId(client as u32);
            let dummies = population.profile(client).flows - contacts;
            let real = writers.iter().map(|&writer| Flow { writer, reader, real: true });
            let dummy = Flow { writer: reader, reader, real: false };
            world.flows.extend(real.chain(std::iter::repeat_n(dummy, dummies)));
        }
        world.shelves.resize_with(world.flows.len(), Shelf::new);

        for client in 0..clients {
            let profile = population.profile(client);
            let id = ClientId(client as u32);
            let road = || Road {
                client: id,
                route: RouteDelay::of(profile),
                hold_mean_s: profile.hold_mean_s,
                hold_cap_s: profile.hold_cap_s,
                names,
            };
            let first_flow = first_flows[client];
            let online = &world.online[client];

            let mut mail = Vec::new();
            let mut outgoing = Vec::new();
            let mut written = rng(Purpose::Messages, client);
            for reader in &graph[client] {
                let reader = reader.0 as usize;
                let place = graph[reader].iter().position(|writer| *writer == id);
                let flow = FlowId((first_flows[reader] + place.unwrap_or_default()) as u32);
                outgoing.push(flow);
                let mean_gap_s = DAY_S / messages_per_day;
                let mut time = exponential(&mut written, mean_gap_s);
                while time < end {
                    mail.push((time, flow));
                    time += exponential(&mut written, mean_gap_s);
                }
            }
            mail.sort_by(|a, b| a.0.total_cmp(&b.0));
            let first_message = world.messages.len();
            world.messages.extend(mail.iter().map(|&(written, flow)| Message {
                flow,
                written,
                delivered: None,
                deliveries: 0,
                filler: false,
                first_replica: None,
            }));
            let numbered = (first_message as u32..).zip(mail);
            let dummy_flows: Vec<FlowId> =
                (contacts..profile.flows).map(|flow| FlowId((first_flow + flow) as u32)).collect();
            let uniform = profile.cover && profile.cover_shape == CoverShape::Uniform;
            let every_flow = outgoing.into_iter().chain(dummy_flows.iter().copied());

            world.writers.push(Writer {
                road: road(),
                cover: profile.cover.then_some(profile.cover_shape),
                mail: numbered.map(|(number, (time, flow))| (time, flow, number)).collect(),
                written: if uniform {
                    every_flow.map(|flow| (flow, VecDeque::new())).collect()
                } else {
                    Vec::new()
                },
                dummy_flows,
                fillers: Vec::new(),
                counters: BTreeMap::new(),
                real: VecDeque::new(),
                dummy: VecDeque::new(),
                ticks: Ticks::new(
                    rng(Purpose::DepositTicks, client),
                    profile.deposits_per_day,
                    online,
                ),
                picks: rng(Purpose::Picks, client),
                rng: rng(Purpose::Writer, client),
                requests: Vec::new(),
                placed: Vec::new(),
            });

            let visited = if profile.cover { profile.flows } else { contacts };
            let reads_per_day = profile.reads_per_day * visited as f64 / profile.flows as f64;
            let start =
                || Progress { expected: Counter { day: 0, number: 0 }, received: Vec::new() };
            world.readers.push(Reader {
                road: road(),
                expected_share: profile.expected_share,
                grace_s: if uniform { UNIFORM_DAY_GRACE_S } else { DAY_GRACE_S },
                first_flow,
                progress: std::iter::repeat_with(start).take(profile.flows).collect(),
                round: (0..visited).collect(),
                visited: 0,
                responses: Agenda::new(),
                acks: Agenda::new(),
                ticks: Ticks::new(rng(Purpose::ReadTicks, client), reads_per_day, online),
                rng: rng(Purpose::Reader, client),
                requests: Vec::new(),
                delivered: Vec::new(),
            });
        }
        Ok(world)
    }

    /// Runs one more day. False if there is none left.
    pub fn next_day(&mut self) -> bool {
        if self.day == self.days {
            return false;
        }
        self.day += 1;
        let (until, online) = (self.known_until(), &self.online);
        let of = |road: &Road| online[road.client.0 as usize].as_slice();

        let lead = until + self.lead_s;
        parallel::for_each_mut(&mut self.writers, |w| w.advance(lead, of(&w.road)));
        for placed in self.writers.iter_mut().flat_map(|writer| writer.placed.drain(..)) {
            let shelf = &mut self.shelves[placed.flow.0 as usize];
            if placed.replica == 0 {
                if let Some((_, Mail::Real(message))) = placed.message {
                    self.messages[message as usize].first_replica.get_or_insert(placed.sent);
                }
                // The writer numbers the messages of a day from zero, without gaps.
                let stored =
                    Stored { arrived: [placed.arrived, f64::INFINITY], message: placed.message };
                shelf.entry(placed.at.day).or_default().push(stored);
            } else if let Some(day) = shelf.get_mut(&placed.at.day) {
                // After long offline the reader may have closed the day: nobody reads it.
                day[placed.at.number as usize].arrived[1] = placed.arrived;
            }
        }

        let shelves = &self.shelves;
        parallel::for_each_mut(&mut self.readers, |r| r.advance(until, shelves, of(&r.road)));
        for reader in &mut self.readers {
            for ((writer, mail), time) in reader.delivered.drain(..) {
                let message = match mail {
                    Mail::Real(number) => &mut self.messages[number as usize],
                    Mail::Filler(number) => {
                        &mut self.writers[writer.0 as usize].fillers[number as usize]
                    }
                };
                message.delivered.get_or_insert(time);
                message.deliveries += 1;
            }
            for (progress, shelf) in
                reader.progress.iter().zip(&mut self.shelves[reader.first_flow..])
            {
                let oldest = progress.expected.day.saturating_sub(REMEMBERED_DAYS);
                shelf.retain(|day, _| *day >= oldest);
            }
        }
        true
    }

    /// The requests of the last day run. The writers are ahead: all those sent
    /// before [`known_until`](Self::known_until) are in this day or in one before.
    pub fn requests(&self) -> impl Iterator<Item = Request> {
        let deposits = self.writers.iter().flat_map(|writer| &writer.requests);
        deposits.chain(self.readers.iter().flat_map(|reader| &reader.requests)).copied()
    }

    /// The end of the last day run, in seconds.
    pub fn known_until(&self) -> f64 {
        f64::from(self.day) * DAY_S
    }

    /// No request will name a slot of a day before this one.
    pub fn oldest_open_day(&self) -> u32 {
        let writers = self.writers.iter().filter_map(Writer::oldest_open_day);
        let readers = self.readers.iter().filter_map(Reader::oldest_open_day);
        writers.chain(readers).chain([self.day]).min().unwrap_or_default()
    }

    /// All flows, real and dummy.
    pub fn flows(&self) -> &[Flow] {
        &self.flows
    }

    /// The truth, without the events: the real messages first, then the fillers of
    /// each writer.
    pub fn into_truth(self) -> GroundTruth {
        let Self { flows, online, mut messages, writers, .. } = self;
        writers.into_iter().for_each(|writer| messages.extend(writer.fillers));
        GroundTruth { flows, online, messages, events: Vec::new() }
    }

    /// The real messages, without the fillers.
    pub fn into_mail(self) -> Vec<Message> {
        self.messages
    }
}

/// When a client is online.
fn periods(online: Online, end: f64, rng: &mut ChaCha8Rng) -> Vec<(f64, f64)> {
    let Online::Sessions { online_fraction, mean_online_s } = online else {
        return vec![(0.0, end)];
    };
    let mean_offline_s = mean_online_s * (1.0 - online_fraction) / online_fraction;
    let mut periods = Vec::new();
    let mut time = 0.0;
    if !rng.random_bool(online_fraction) {
        time += exponential(rng, mean_offline_s);
    }
    while time < end {
        let stop = (time + exponential(rng, mean_online_s)).min(end);
        periods.push((time, stop));
        time = stop + exponential(rng, mean_offline_s);
    }
    periods
}

/// A random graph in which every client has `degree` contacts: a ring, shuffled by
/// exchanging the ends of pairs of edges.
fn contact_graph(clients: usize, degree: usize, rng: &mut ChaCha8Rng) -> Vec<Vec<ClientId>> {
    let mut contacts = vec![Vec::with_capacity(degree); clients];
    let mut edges = Vec::new();
    for a in 0..clients {
        let near = (1..=degree / 2).map(|step| (a + step) % clients);
        let across = (degree % 2 == 1 && a < clients / 2).then_some(a + clients / 2);
        for b in near.chain(across) {
            edges.push((a, b));
            contacts[a].push(b);
            contacts[b].push(a);
        }
    }
    let replace = |list: &mut Vec<usize>, old: usize, new: usize| {
        list.retain(|contact| *contact != old);
        list.push(new);
    };
    for _ in 0..edges.len() * 20 {
        let (i, j) = (rng.random_range(0..edges.len()), rng.random_range(0..edges.len()));
        let (a, b) = edges[i];
        let (mut c, mut d) = edges[j];
        if rng.random::<bool>() {
            (c, d) = (d, c);
        }
        if a == c
            || b == d
            || a == d
            || b == c
            || contacts[a].contains(&c)
            || contacts[b].contains(&d)
        {
            continue;
        }
        replace(&mut contacts[a], b, c);
        replace(&mut contacts[b], a, d);
        replace(&mut contacts[c], d, a);
        replace(&mut contacts[d], c, b);
        edges[i] = (a, c);
        edges[j] = (b, d);
    }
    let name = |list: Vec<usize>| list.into_iter().map(|c| ClientId(c as u32)).collect();
    contacts.into_iter().map(name).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn in_a_split_population_each_half_keeps_its_own_rates_delays_and_flows() -> Result<(), String>
    {
        let named = |name| Profile::named(name).unwrap_or(Profile::CURRENT);
        let config = WorldConfig {
            profile: named("current"),
            clients: 40,
            contacts: 5,
            messages_per_day: 2.0,
            days: 1,
            online: Online::Always,
        };
        let population = Population { config, other: Some(named("quarter-slow")) };
        let mut world = World::new(&population, 1).map_err(|error| error.to_string())?;
        assert!(world.next_day());
        for (parity, frames, hop) in [(0, 2640.0, 60.0), (1, 660.0, 240.0)] {
            let own = || world.requests().filter(|r| r.truth.client.0 % 2 == parity);
            // The writers of the first day are ahead by less than an hour.
            let sent = own().filter(|r| r.truth.sent < DAY_S).count() as f64;
            assert!((sent / (20.0 * frames) - 1.0).abs() < 0.05, "{sent} frames");
            let way: f64 = own().map(|r| r.seen.arrived - r.truth.sent).sum();
            let mean = way / own().count() as f64;
            assert!((mean / (3.0 * hop) - 1.0).abs() < 0.05, "{mean} s");
        }
        let reads = |client: u32| world.flows().iter().filter(|f| f.reader.0 == client).count();
        assert_eq!((reads(0), reads(1)), (32, 16));
        let mixed = |f: &&Flow| f.real && f.writer.0 % 2 != f.reader.0 % 2;
        assert!(world.flows().iter().filter(mixed).count() > 50);
        Ok(())
    }
}
