//! The simulated clients and mailboxes.
//!
//! The output has two halves of different types: [`Trace`], which an observer can
//! record, and [`GroundTruth`], which only the scoring of an attack may read.

use std::fmt;

use crate::{
    clients::{Population, World},
    profile::Profile,
    random::mix,
};

/// Mailboxes in the network.
pub const MAILBOXES: u8 = 10;
/// Seconds in a day.
pub const DAY_S: f64 = 86_400.0;

/// A client, from 0 to the number of clients excluded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ClientId(pub u32);

/// A mailbox, from 0 to [`MAILBOXES`] excluded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MailboxId(pub u8);

/// Which of the two gateways of a client: 0 or 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Gateway(pub u8);

/// What a mailbox sees of a slot: a random label, unrelated to flow, day,
/// counter, replica and order of creation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SlotId(pub u64);

/// Index in [`GroundTruth::flows`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FlowId(pub u32);

/// A set of events the adversary attributes to one flow. It says nothing else.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UnitId(pub u32);

/// The unit of each event, in the order of [`Trace::events`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Units(pub Vec<UnitId>);

/// When clients are connected.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Online {
    /// From the start to the end.
    Always,
    /// Exponential periods online and offline, independent for each client.
    Sessions {
        /// Mean share of the time spent online, in `(0, 1]`.
        online_fraction: f64,
        /// Mean length of a period online, in seconds.
        mean_online_s: f64,
    },
}

/// What to simulate.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct WorldConfig {
    /// Parameters of every client.
    pub profile: Profile,
    /// Number of clients.
    pub clients: usize,
    /// Real contacts of each client.
    pub contacts: usize,
    /// Mean real messages per day in each real flow.
    pub messages_per_day: f64,
    /// Length of the simulation.
    pub days: u32,
    /// When clients are connected.
    pub online: Online,
}

/// Parameters for which no world exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigError {
    /// `clients * contacts` is odd, or a client would need more contacts than there are clients.
    NoContactGraph,
    /// More contacts than flows to read them with, or no flow left for the cover.
    TooFewFlows,
    /// A rate, a delay or a share is negative, not finite or out of its range.
    OutOfRange,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NoContactGraph => "no symmetric contact graph has this size and degree",
            Self::TooFewFlows => "too few flows for the contacts and the cover",
            Self::OutOfRange => "a parameter is out of range",
        })
    }
}

impl std::error::Error for ConfigError {}

/// One frame on the link between a client and one of its gateways.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct LinkFrame {
    /// The client.
    pub client: ClientId,
    /// The gateway.
    pub gateway: Gateway,
    /// Seconds from the start.
    pub time: f64,
}

/// What a request asks of the mailbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Command {
    /// Writes a slot.
    Deposit,
    /// Reads a slot.
    Fetch,
    /// Deletes a slot already read.
    Ack,
}

/// One request, as the mailbox records it.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct MailboxEvent {
    /// The mailbox.
    pub mailbox: MailboxId,
    /// The slot it names.
    pub slot: SlotId,
    /// What it asks.
    pub command: Command,
    /// When it is executed.
    pub arrived: f64,
    /// When the response leaves.
    pub answered: f64,
    /// For a FETCH, whether the slot was full: the mailbox knows what it answers.
    pub full: bool,
    /// The day of the slot, which the mailbox knows because its slots expire with it.
    pub day: u32,
}

/// Everything that can be recorded on links and in mailboxes, and nothing else.
///
/// Each list is sorted by time, so that a position in one says nothing about a
/// position in another. All requests sent before the end are here with their
/// responses, even if they arrive after it.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Trace {
    /// Number of clients.
    pub clients: usize,
    /// Length of the simulation, in seconds.
    pub seconds: f64,
    /// Frames from the clients.
    pub sends: Vec<LinkFrame>,
    /// Responses that reach a gateway, also for a client offline.
    pub returns: Vec<LinkFrame>,
    /// Requests at the mailboxes, sorted by arrival.
    pub events: Vec<MailboxEvent>,
}

/// Who writes to whom.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Flow {
    /// Who deposits.
    pub writer: ClientId,
    /// Who reads.
    pub reader: ClientId,
    /// False if it carries only cover: then writer and reader are the same client.
    pub real: bool,
}

/// A real message.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Message {
    /// The flow that carries it.
    pub flow: FlowId,
    /// When it is written.
    pub written: f64,
    /// When the reader first receives it.
    pub delivered: Option<f64>,
    /// How many times it is handed to the reader.
    pub deliveries: u32,
    /// Cover written where a pick found nothing to send: not mail of anyone.
    pub filler: bool,
    /// When its first replica was sent.
    pub first_replica: Option<f64>,
}

/// The truth about one event of the trace.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct EventTruth {
    /// Who sent it.
    pub client: ClientId,
    /// The gateway of request and response.
    pub gateway: Gateway,
    /// When it was sent.
    pub sent: f64,
    /// When the response reaches the gateway.
    pub returned: f64,
    /// False if the client was offline at that moment.
    pub received: bool,
    /// The flow of the slot.
    pub flow: FlowId,
    /// The day of the slot.
    pub day: u32,
    /// The counter of the slot within its day.
    pub counter: u32,
    /// 0 or 1.
    pub replica: u8,
    /// For a FETCH, whether the slot was full.
    pub hit: bool,
}

/// What no observer sees.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct GroundTruth {
    /// All flows, real and dummy.
    pub flows: Vec<Flow>,
    /// Periods online of each client, as start and end in seconds.
    pub online: Vec<Vec<(f64, f64)>>,
    /// Real messages.
    pub messages: Vec<Message>,
    /// The truth of each event, in the order of [`Trace::events`].
    pub events: Vec<EventTruth>,
}

/// A run of the world.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Simulation {
    /// What can be recorded.
    pub trace: Trace,
    /// What must be guessed.
    pub truth: GroundTruth,
}

impl Units {
    /// One unit for each distinct label, numbered in the order of the labels.
    pub(crate) fn by_rank(labels: &[u64]) -> Self {
        let mut distinct = labels.to_vec();
        distinct.sort_unstable();
        distinct.dedup();
        let unit = |label| UnitId(distinct.partition_point(|other| other < label) as u32);
        Self(labels.iter().map(unit).collect())
    }
}

/// Seconds from written to received, for the real messages that arrived.
pub(crate) fn latencies(messages: &[Message]) -> Vec<f64> {
    let real = messages.iter().filter(|m| !m.filler);
    real.filter_map(|m| m.delivered.map(|time| time - m.written)).collect()
}

/// A request with its truth, before the trace separates them.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Request {
    /// What the mailbox records.
    pub seen: MailboxEvent,
    /// What it does not.
    pub truth: EventTruth,
}

impl Simulation {
    /// The requests, in the order of [`Trace::events`].
    pub(crate) fn requests(&self) -> impl Iterator<Item = Request> {
        let both = self.trace.events.iter().zip(&self.truth.events);
        both.map(|(seen, truth)| Request { seen: *seen, truth: *truth })
    }
}

impl GroundTruth {
    /// The pessimistic oracle: all the events of one flow in one slot day share a
    /// unit. Unit numbers are random labels.
    pub fn link_by_flow_day(&self) -> Units {
        // The order of the mixed keys is a random order of the flow days.
        let labels: Vec<u64> = self
            .events
            .iter()
            .map(|event| mix(u64::from(event.flow.0) << 32 | u64::from(event.day)))
            .collect();
        Units::by_rank(&labels)
    }

    /// Seconds from written to received, for the real messages that arrived.
    pub fn latencies(&self) -> Vec<f64> {
        latencies(&self.messages)
    }
}

/// Runs the world. The ticks of a client have a generator of their own: the same
/// seed gives the same send times whatever the messages, if there is cover.
///
/// # Errors
///
/// If no world has these parameters.
pub fn simulate(config: &WorldConfig, seed: u64) -> Result<Simulation, ConfigError> {
    let mut world = World::new(&Population { config: *config, other: None }, seed)?;
    let mut requests: Vec<Request> = Vec::new();
    while world.next_day() {
        requests.extend(world.requests());
    }
    requests.sort_by(|a, b| a.seen.arrived.total_cmp(&b.seen.arrived));

    let frames = |time: fn(&EventTruth) -> f64| {
        let frame = |request: &Request| LinkFrame {
            client: request.truth.client,
            gateway: request.truth.gateway,
            time: time(&request.truth),
        };
        let mut frames: Vec<LinkFrame> = requests.iter().map(frame).collect();
        let place = |f: &LinkFrame| (f.client, f.gateway);
        frames.sort_by(|a, b| a.time.total_cmp(&b.time).then(place(a).cmp(&place(b))));
        frames
    };
    let trace = Trace {
        clients: config.clients,
        seconds: f64::from(config.days) * DAY_S,
        sends: frames(|truth| truth.sent),
        returns: frames(|truth| truth.returned),
        events: requests.iter().map(|request| request.seen).collect(),
    };
    let events = requests.iter().map(|request| request.truth).collect();
    Ok(Simulation { trace, truth: GroundTruth { events, ..world.into_truth() } })
}
