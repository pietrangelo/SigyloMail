//! The passive adversary: what it records, how it scores a client, how often it
//! is right. Only the metrics read [`GroundTruth`](crate::world::GroundTruth), to
//! choose the trials and to score them.

use rand::RngExt;

pub use crate::shapes::{SHAPES, SLOG_CUTS, Shapes, shape};

use crate::{
    attack::{Attack, Findings, Plan, Strangers, Trial, rank},
    chain,
    delay::RouteDelay,
    random::stream,
    shapes::Learned,
    sums::{Paths, Way},
    world::{
        ClientId, Command, ConfigError, DAY_S, Gateway, LinkFrame, MailboxId, Simulation, SlotId,
        Trace, UnitId, Units, WorldConfig,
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

    /// The share of the frames of a client that pass by its gateways.
    pub(crate) fn frames_seen(self) -> f64 {
        if matches!(self, Self::OnePair { .. }) { 0.5 } else { 1.0 }
    }
}

/// Which events the adversary knows to belong together.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Linking {
    /// Those on the same slot: what a mailbox can do.
    Slot,
    /// Those of a flow in a slot day: an oracle, pessimistic.
    FlowDay,
    /// Slots chained by the times of their reads, from the mailbox events alone.
    Chain(Chain),
}

/// Which mailboxes pool their events to chain slots.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mailboxes {
    /// All of them: the strongest coalition.
    All,
    /// Mailbox 0 alone: links only among its slots.
    One,
}

/// Windows, in seconds, among which the adversary chooses.
pub const CHAIN_WINDOWS_S: [u32; 7] = [600, 1200, 1800, 2700, 3600, 5400, 7200];
/// Lookahead allowances, in seconds, among which the adversary chooses.
pub const CHAIN_LOOKAHEADS_S: [u32; 3] = [0, 1800, 3600];

/// How slots are chained: b follows a when b is first read within `window_s` after a
/// is opened (its first OK FETCH), and was not read earlier than `lookahead_s`
/// before that opening.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Chain {
    /// W, in seconds.
    pub window_s: u32,
    /// L, in seconds.
    pub lookahead_s: u32,
    /// Whose events are pooled.
    pub mailboxes: Mailboxes,
}

impl Chain {
    /// The window and the lookahead of [`CHAIN_WINDOWS_S`] and [`CHAIN_LOOKAHEADS_S`]
    /// with the largest precision times recall on a world of its own, simulated from
    /// `config` and `seed` with at most 100 clients and 7 days: the profile is public.
    /// Ties go to the first window, then the first lookahead. `seed` must not be that
    /// of the world under attack.
    ///
    /// # Errors
    ///
    /// If no world has these parameters.
    pub fn learn(
        config: &WorldConfig,
        mailboxes: Mailboxes,
        seed: u64,
    ) -> Result<Self, ConfigError> {
        chain::learn_config(config, mailboxes, seed)
    }
}

/// The chains of a trace.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Chains {
    /// The unit of each event of the trace, in its order: a chain, or else its slot.
    pub units: Units,
    /// Each link made: the earlier slot, then the one chained after it.
    pub links: Vec<(SlotId, SlotId)>,
}

/// Chains the slots of each slot day from what the mailboxes record, and nothing else.
pub fn link_by_chain(trace: &Trace, chain: Chain) -> Chains {
    chain::link_by_chain(trace, chain)
}

/// How good the links are, measured against the truth: only the referee calls it.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct LinkQuality {
    /// Links made.
    pub links: usize,
    /// Links from a slot to one of the next counter of the same flow day.
    pub correct: usize,
    /// Opened slots in the view for which a slot of the next counter of the same flow
    /// day was read in the view: the links there were to make.
    pub true_pairs: usize,
    /// Mean number of slots in a chain, singletons included.
    pub mean_chain_length: f64,
    /// Share of the chains of two slots or more that hold slots of two flows.
    pub mixed_chains: f64,
}

impl LinkQuality {
    /// Correct links over links made; zero if none was made.
    pub fn precision(&self) -> f64 {
        if self.links == 0 { 0.0 } else { self.correct as f64 / self.links as f64 }
    }

    /// Correct links over the links there were to make; zero if there were none.
    pub fn recall(&self) -> f64 {
        if self.true_pairs == 0 { 0.0 } else { self.correct as f64 / self.true_pairs as f64 }
    }
}

/// Measures chains on the slots of the mailboxes they pooled.
pub fn link_quality(simulation: &Simulation, chains: &Chains, mailboxes: Mailboxes) -> LinkQuality {
    chain::link_quality(simulation, chains, mailboxes)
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
    /// Expected share of the frames of a client among those it sees: 1, or one
    /// half with one gateway of two. The rest could have been sent by anyone.
    pub frames_seen: f64,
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
        frames_seen: level.frames_seen(),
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
    /// All of them.
    clients: Vec<usize>,
}

impl Likelihood {
    /// Prepares the scores of every client.
    pub fn new(view: &View, delay: RouteDelay) -> Self {
        let mut paths =
            Paths::new(vec![delay; view.clients], view.returns.is_some(), view.frames_seen);
        view.sends.iter().for_each(|frame| paths.sent(frame));
        view.returns.iter().flatten().for_each(|frame| paths.returned(frame));
        paths.sort();
        Self { paths, clients: (0..view.clients).collect() }
    }

    /// ln of F_k(t) over its mean on all clients, floored at [`RATIO_FLOOR`]:
    /// how well the frames `client` sent explain an arrival at `time`. If no
    /// client explains it, it is the floor for all. If the view has only a share `s`
    /// of the frames, a ratio `r` becomes `1 - s + s * r`.
    pub fn forward(&self, client: ClientId, time: f64) -> f64 {
        self.paths.ln_ratios(Way::Forward, &self.clients, time)[client.0 as usize]
    }

    /// The same for a response that left at `time` and the arrivals of `client`.
    /// Zero if the view has no arrivals.
    pub fn backward(&self, client: ClientId, time: f64) -> f64 {
        self.paths.ln_ratios(Way::Backward, &self.clients, time)[client.0 as usize]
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
/// real flows with at least one read in the view. With more than 500 clients it
/// ranks it among 500 of them, and scales the place to all.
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
        // Nobody is compared.
        shapes: Learned::uniform(&Shapes::unknown()),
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
}

/// One value for each of the two statistics on "A writes to X".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Both<T> {
    /// S: how much better than usual A explains the deposits of the units that X
    /// seems to read, in standard deviations.
    pub log_score: T,
    /// T: the logarithm of the likelihood ratio of "the flow A->X exists".
    pub likelihood_ratio: T,
    /// Slog: on the units with few deposits that X most likely reads, how much
    /// better than the mean of all clients A explains their deposits.
    pub slog: T,
}

impl<T> Both<T> {
    /// The same function of both.
    pub(crate) fn map<U>(self, f: impl Fn(T) -> U) -> Both<U> {
        Both {
            log_score: f(self.log_score),
            likelihood_ratio: f(self.likelihood_ratio),
            slog: f(self.slog),
        }
    }
}

impl Both<Advantage> {
    /// That of the best statistic; of the first of those tied.
    pub fn headline(&self) -> Advantage {
        let mut best = self.log_score;
        for other in [self.likelihood_ratio, self.slog] {
            if other.value() > best.value() {
                best = other;
            }
        }
        best
    }
}

/// The 95% Student interval of the mean of independent worlds; none for fewer than two.
pub fn student_interval(worlds: &[f64]) -> Option<(f64, f64)> {
    let freedom = worlds.len().checked_sub(1).filter(|freedom| *freedom > 0)?;
    let count = worlds.len() as f64;
    let mean = worlds.iter().sum::<f64>() / count;
    let variance = worlds.iter().map(|x| (x - mean).powi(2)).sum::<f64>() / freedom as f64;
    let reach = student_quantile(0.95, freedom) * (variance / count).sqrt();
    Some((mean - reach, mean + reach))
}

/// The `t` that a Student variable exceeds, in absolute value, with probability
/// `1 - inside`.
pub(crate) fn student_quantile(inside: f64, freedom: usize) -> f64 {
    let (mut low, mut high) = (0.0, std::f64::consts::FRAC_PI_2);
    // On the angle of `t`, which is bounded.
    for _ in 0..60 {
        let middle = (low + high) / 2.0;
        if student_inside(middle, freedom) < inside { low = middle } else { high = middle }
    }
    low.tan() * (freedom as f64).sqrt()
}

/// The probability of being within `tan(angle) * sqrt(freedom)` of zero: a finite sum
/// for whole degrees of freedom (Abramowitz and Stegun, 26.7.3 and 26.7.4).
fn student_inside(angle: f64, freedom: usize) -> f64 {
    let (sine, cosine) = angle.sin_cos();
    let odd = freedom % 2 == 1;
    let mut term = if odd { sine * cosine } else { sine };
    let mut sum = 0.0;
    for power in (2 + usize::from(odd)..=freedom).step_by(2) {
        sum += term;
        term *= cosine * cosine * (power - 1) as f64 / power as f64;
    }
    if odd { (angle + sum) * std::f64::consts::FRAC_2_PI } else { sum }
}

/// Both statistics of each pair of a writer A and a reader X, on the whole
/// simulation. These are the totals that [`contact_game`] and [`contact_rank`] compare.
pub fn contact_totals(
    simulation: &Simulation,
    level: Level,
    linking: Linking,
    delay: RouteDelay,
    shapes: &Shapes,
    pairs: &[(ClientId, ClientId)],
) -> Vec<Both<f64>> {
    let days = days(simulation);
    let plan = Plan {
        level,
        linking,
        days,
        shapes: Learned::uniform(shapes),
        after_days: vec![days],
        pairs: pairs.to_vec(),
        ranked_units: 0,
        seed: 0,
    };
    let findings = attack(simulation, delay, plan);
    pairs.iter().map(|pair| findings.statistics(0, *pair)).collect()
}

/// Counts the guesses of B at each checkpoint of `after_days`.
pub(crate) fn play(
    findings: &Findings,
    trials: &[Trial],
    after_days: &[u32],
    seed: u64,
) -> Vec<Both<Advantage>> {
    let mut coin = stream(seed, 0, 3);
    let mut outcome = |checkpoint: usize, days: u32, statistic: fn(Both<f64>) -> f64| {
        let total = |writer, other| statistic(findings.statistics(checkpoint, (writer, other)));
        let right = trials.iter().filter(|trial| {
            let candidate = total(trial.writer, trial.candidate);
            let stranger = total(trial.writer, trial.stranger);
            if candidate == stranger { coin.random() } else { candidate > stranger }
        });
        Advantage { days, trials: trials.len() as u32, right: right.count() as u32 }
    };
    let checkpoints = after_days.iter().enumerate();
    checkpoints
        .map(|(checkpoint, days)| Both {
            log_score: outcome(checkpoint, *days, |both| both.log_score),
            likelihood_ratio: outcome(checkpoint, *days, |both| both.likelihood_ratio),
            slog: outcome(checkpoint, *days, |both| both.slog),
        })
        .collect()
}

/// M2: tells the contact B of A from the stranger C, with each statistic. The
/// adversary is given the shares of units with a deposit of real and dummy flows.
/// The trials are at most half of the pairs of a writer and its contact.
pub fn contact_game(
    simulation: &Simulation,
    game: &Game,
    delay: RouteDelay,
    shapes: &Shapes,
    seed: u64,
) -> Vec<Both<Advantage>> {
    let strangers = Strangers::new(simulation.trace.clients, &simulation.truth.flows, seed);
    let trials = strangers.trials(game.trials, game.challenge == Challenge::Stranger, seed);
    let plan = Plan {
        level: game.level,
        linking: game.linking,
        days: days(simulation),
        shapes: Learned::uniform(shapes),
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

/// The pairs M3 needs for one trial: first the contact, then the strangers. Those of
/// M2 are among them.
pub(crate) fn rivals(strangers: &Strangers, trial: &Trial) -> Vec<(ClientId, ClientId)> {
    let others = strangers.of(trial.writer);
    std::iter::once(trial.candidate).chain(others).map(|other| (trial.writer, other)).collect()
}

/// Ranks the contact of each trial among its rivals, at one checkpoint.
pub(crate) fn rank_contacts(
    findings: &Findings,
    strangers: &Strangers,
    trials: &[Trial],
    checkpoint: usize,
) -> Both<Vec<f64>> {
    let place = |trial: &Trial, statistic: fn(Both<f64>) -> f64| {
        let pairs = rivals(strangers, trial).into_iter();
        let totals = pairs.map(|pair| statistic(findings.statistics(checkpoint, pair)));
        rank(&totals.collect::<Vec<f64>>(), 0)
    };
    Both {
        log_score: trials.iter().map(|t| place(t, |both| both.log_score)).collect(),
        likelihood_ratio: trials.iter().map(|t| place(t, |both| both.likelihood_ratio)).collect(),
        slog: trials.iter().map(|t| place(t, |both| both.slog)).collect(),
    }
}

/// M3: rank of a contact B of A among at most 50 strangers of A, for `trials`
/// pairs but at most half of them, with each statistic. Ties share the mean of
/// their places.
pub fn contact_rank(
    simulation: &Simulation,
    level: Level,
    linking: Linking,
    delay: RouteDelay,
    shapes: &Shapes,
    trials: u32,
    seed: u64,
) -> Both<Vec<f64>> {
    let strangers = Strangers::new(simulation.trace.clients, &simulation.truth.flows, seed);
    let trials = strangers.trials(trials, false, seed);
    let days = days(simulation);
    let plan = Plan {
        level,
        linking,
        days,
        shapes: Learned::uniform(shapes),
        after_days: vec![days],
        pairs: trials.iter().flat_map(|trial| rivals(&strangers, trial)).collect(),
        ranked_units: 0,
        seed,
    };
    rank_contacts(&attack(simulation, delay, plan), &strangers, &trials, 0)
}
