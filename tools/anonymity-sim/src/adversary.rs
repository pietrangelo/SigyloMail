//! The passive adversary: what it records, how it scores a client, how often it
//! is right. Only the metrics read [`GroundTruth`](crate::world::GroundTruth), to
//! choose the trials and to score them.

use rand::RngExt;

use crate::{
    attack::{Attack, Findings, Plan, Strangers, Trial, rank},
    delay::RouteDelay,
    random::stream,
    sums::{Paths, Way},
    world::{
        ClientId, Command, DAY_S, Gateway, LinkFrame, MailboxId, Simulation, Trace, UnitId, Units,
    },
};

/// The smallest ratio of an event: impossible is only very unlikely.
pub const RATIO_FLOOR: f64 = 1e-6;

/// Who watches. Mixes are always honest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    /// All the send times and all the mailboxes (A7).
    LinksAndMailboxes,
    /// The same, with the arrival of the responses at the gateways (A4).
    AllEdges,
    /// One mailbox and one gateway (L12).
    OnePair {
        /// The mailbox.
        mailbox: MailboxId,
        /// The gateway, the same one for every client.
        gateway: Gateway,
    },
}

impl Level {
    pub(crate) fn sees_mailbox(self, other: MailboxId) -> bool {
        !matches!(self, Self::OnePair { mailbox, .. } if mailbox != other)
    }

    pub(crate) fn sees_gateway(self, other: Gateway) -> bool {
        !matches!(self, Self::OnePair { gateway, .. } if gateway != other)
    }

    pub(crate) fn sees_returns(self) -> bool {
        self != Self::LinksAndMailboxes
    }
}

/// Which events the adversary knows to belong together.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Linking {
    /// Those on the same slot: what a mailbox can do.
    Slot,
    /// Those of a flow in a slot day: an oracle, pessimistic.
    FlowDay,
}

/// An event of a mailbox the adversary controls.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ObservedEvent {
    /// The unit it is linked to.
    pub unit: UnitId,
    /// What it asks.
    pub command: Command,
    /// When it arrived.
    pub arrived: f64,
    /// When the response left.
    pub answered: f64,
}

/// All that one adversary knows.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct View {
    /// Number of clients.
    pub clients: usize,
    /// Send times it sees.
    pub sends: Vec<LinkFrame>,
    /// Arrivals of responses, if it sees them.
    pub returns: Option<Vec<LinkFrame>>,
    /// Events of its mailboxes.
    pub events: Vec<ObservedEvent>,
}

/// One unit for each slot.
pub fn link_by_slot(trace: &Trace) -> Units {
    let labels: Vec<u64> = trace.events.iter().map(|event| event.slot.0).collect();
    Units::by_rank(&labels)
}

/// Reduces a trace to what `level` records.
pub fn observe(trace: &Trace, units: &Units, level: Level) -> View {
    let seen = |frames: &[LinkFrame]| -> Vec<LinkFrame> {
        frames.iter().filter(|frame| level.sees_gateway(frame.gateway)).copied().collect()
    };
    let events = trace.events.iter().zip(&units.0);
    View {
        clients: trace.clients,
        sends: seen(&trace.sends),
        returns: level.sees_returns().then(|| seen(&trace.returns)),
        events: events
            .filter(|(event, _)| level.sees_mailbox(event.mailbox))
            .map(|(event, unit)| ObservedEvent {
                unit: *unit,
                command: event.command,
                arrived: event.arrived,
                answered: event.answered,
            })
            .collect(),
    }
}

/// Scores a client against the population, from a view and the law of the delay.
#[derive(Debug, Clone)]
pub struct Likelihood {
    paths: Paths,
}

impl Likelihood {
    /// Prepares the scores of every client.
    pub fn new(view: &View, delay: RouteDelay) -> Self {
        let mut paths = Paths::new(vec![delay; view.clients], view.returns.is_some());
        view.sends.iter().for_each(|frame| paths.sent(frame));
        view.returns.iter().flatten().for_each(|frame| paths.returned(frame));
        paths.sort();
        Self { paths }
    }

    /// ln of F_k(t) over its mean on all clients, floored at [`RATIO_FLOOR`]:
    /// how well the frames `client` sent explain an arrival at `time`. If no
    /// client explains it, it is the floor for all.
    pub fn forward(&self, client: ClientId, time: f64) -> f64 {
        self.paths.ln_ratios(Way::Forward, time)[client.0 as usize]
    }

    /// The same for a response that left at `time` and the arrivals of `client`.
    /// Zero if the view has no arrivals.
    pub fn backward(&self, client: ClientId, time: f64) -> f64 {
        self.paths.ln_ratios(Way::Backward, time)[client.0 as usize]
    }

    /// Both directions of one event.
    pub fn event(&self, client: ClientId, event: &ObservedEvent) -> f64 {
        self.forward(client, event.arrived) + self.backward(client, event.answered)
    }
}

/// The place of the true reader of one unit.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RankedUnit {
    /// FETCH and ACK the adversary linked to the unit.
    pub reads: usize,
    /// 1 is the best; ties share the mean of their places.
    pub rank: f64,
}

/// Runs a plan on a whole simulation.
fn attack(simulation: &Simulation, delay: RouteDelay, plan: Plan) -> Findings {
    let laws = vec![delay; simulation.trace.clients];
    let mut attack = Attack::new(plan, laws, &simulation.truth.flows);
    attack.watch(simulation.requests());
    attack.finish()
}

fn days(simulation: &Simulation) -> u32 {
    (simulation.trace.seconds / DAY_S).round() as u32
}

/// M1: ranks the true reader among all clients, for at most `sample` units of
/// real flows with at least one read in the view.
pub fn reader_rank(
    simulation: &Simulation,
    level: Level,
    linking: Linking,
    delay: RouteDelay,
    sample: usize,
    seed: u64,
) -> Vec<RankedUnit> {
    let plan = Plan {
        level,
        linking,
        days: days(simulation),
        profiles: 1,
        after_days: Vec::new(),
        pairs: Vec::new(),
        ranked_units: sample,
        seed,
    };
    attack(simulation, delay, plan).ranked
}

/// Who B is in a trial of the game.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Challenge {
    /// A contact of A.
    Contact,
    /// A stranger, like C: nobody can do better than a coin.
    Stranger,
}

/// Parameters of M2.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Game {
    /// Who watches.
    pub level: Level,
    /// What it can link.
    pub linking: Linking,
    /// Who B is.
    pub challenge: Challenge,
    /// Number of triples (A, B, C).
    pub trials: u32,
    /// Days after which to guess, increasing, on the same world.
    pub after_days: Vec<u32>,
}

/// Outcome of M2 at one day.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Advantage {
    /// Days watched.
    pub days: u32,
    /// Triples played.
    pub trials: u32,
    /// Guesses of B, ties decided by a coin.
    pub right: u32,
}

impl Advantage {
    /// `2 * Pr[right] - 1`.
    pub fn value(&self) -> f64 {
        2.0 * f64::from(self.right) / f64::from(self.trials.max(1)) - 1.0
    }

    /// Its 95% Wilson interval.
    pub fn interval(&self) -> (f64, f64) {
        const Z: f64 = 1.959_963_985;
        if self.trials == 0 {
            return (-1.0, 1.0);
        }
        let n = f64::from(self.trials);
        let share = f64::from(self.right) / n;
        let middle = share + Z * Z / (2.0 * n);
        let half = Z * (share * (1.0 - share) / n + Z * Z / (4.0 * n * n)).sqrt();
        let advantage = |x: f64| 2.0 * x / (1.0 + Z * Z / n) - 1.0;
        (advantage(middle - half), advantage(middle + half))
    }
}

/// Counts the guesses of B at each checkpoint of `after_days`.
pub(crate) fn play(
    findings: &Findings,
    trials: &[Trial],
    after_days: &[u32],
    seed: u64,
) -> Vec<Advantage> {
    let mut coin = stream(seed, 0, 3);
    let mut right = |checkpoint: usize, trial: &Trial| {
        let candidate = findings.total(checkpoint, (trial.writer, trial.candidate));
        let stranger = findings.total(checkpoint, (trial.writer, trial.stranger));
        if candidate == stranger { coin.random() } else { candidate > stranger }
    };
    let outcome = |(checkpoint, days): (usize, &u32)| Advantage {
        days: *days,
        trials: trials.len() as u32,
        right: trials.iter().filter(|trial| right(checkpoint, trial)).count() as u32,
    };
    after_days.iter().enumerate().map(outcome).collect()
}

/// M2: tells the contact B of A from the stranger C. The adversary is given the
/// expected share of units with a deposit that belong to one real flow.
pub fn contact_game(
    simulation: &Simulation,
    game: &Game,
    delay: RouteDelay,
    seed: u64,
) -> Vec<Advantage> {
    let strangers = Strangers::new(simulation.trace.clients, &simulation.truth.flows, seed);
    let trials = strangers.trials(game.trials, game.challenge == Challenge::Stranger, seed);
    let plan = Plan {
        level: game.level,
        linking: game.linking,
        days: days(simulation),
        profiles: 1,
        after_days: game.after_days.clone(),
        pairs: trials
            .iter()
            .flat_map(|t| [(t.writer, t.candidate), (t.writer, t.stranger)])
            .collect(),
        ranked_units: 0,
        seed,
    };
    play(&attack(simulation, delay, plan), &trials, &game.after_days, seed)
}

/// Strangers among which M3 ranks a contact, at most.
const RANKED_STRANGERS: usize = 200;

/// The pairs M3 needs for one trial: first the contact, then the strangers.
pub(crate) fn rivals(strangers: &Strangers, trial: &Trial) -> Vec<(ClientId, ClientId)> {
    let others = strangers.of(trial.writer).take(RANKED_STRANGERS);
    std::iter::once(trial.candidate).chain(others).map(|other| (trial.writer, other)).collect()
}

/// Ranks the contact of each trial among its rivals, at one checkpoint.
pub(crate) fn rank_contacts(
    findings: &Findings,
    strangers: &Strangers,
    trials: &[Trial],
    checkpoint: usize,
) -> Vec<f64> {
    let place = |trial: &Trial| {
        let pairs = rivals(strangers, trial).into_iter();
        let totals: Vec<f64> = pairs.map(|pair| findings.total(checkpoint, pair)).collect();
        rank(&totals, 0)
    };
    trials.iter().map(place).collect()
}

/// M3: rank of a contact B of A among at most 200 strangers of A, for `trials`
/// pairs. Ties share the mean of their places.
pub fn contact_rank(
    simulation: &Simulation,
    level: Level,
    linking: Linking,
    delay: RouteDelay,
    trials: u32,
    seed: u64,
) -> Vec<f64> {
    let strangers = Strangers::new(simulation.trace.clients, &simulation.truth.flows, seed);
    let trials = strangers.trials(trials, false, seed);
    let days = days(simulation);
    let plan = Plan {
        level,
        linking,
        days,
        profiles: 1,
        after_days: vec![days],
        pairs: trials.iter().flat_map(|trial| rivals(&strangers, trial)).collect(),
        ranked_units: 0,
        seed,
    };
    rank_contacts(&attack(simulation, delay, plan), &strangers, &trials, 0)
}
