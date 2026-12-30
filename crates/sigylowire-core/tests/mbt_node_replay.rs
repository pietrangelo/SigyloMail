//! Model-based tests: replays the ITF traces of `models/node_replay.qnt`, in
//! `models/traces/node_replay/`, against the real `NodeIngress`,
//! `InMemoryReplayGuard` and `EpochWindow`, with a real AEAD behind the port.
//!
//! Every action of a trace is one call, with the outcome that the model gives it.
//! After each one the bounds of the window, the tags, the keys and the epoch log
//! must be those of the model. A crash unwinds out of the call at the port where
//! the model says, and the node is then rebuilt from what was on disk.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

mod support;

use std::{
    cell::{Cell, RefCell},
    collections::{BTreeMap, BTreeSet, btree_map::Entry},
    fs,
    panic::{AssertUnwindSafe, catch_unwind, resume_unwind},
    path::{Path, PathBuf},
    rc::Rc,
};

use serde_json::Value;
use sigylowire_core::{
    Action, Admitted, AuthenticationFailed, DiscardReason, EPOCH_SECONDS, Epoch, EpochKeys,
    EpochLog, EpochLogUnavailable, EpochWindow, FRAME_LEN, Frame, FrameOpener, InMemoryReplayGuard,
    KeyRefused, NodeIngress, Opened, ReplayError, UnixTime,
};
use support::{NODE, TestHop, Wire, guard, rng};

type Node = NodeIngress<KeyRing, InMemoryReplayGuard, LogFile>;

/// What a crash unwinds with, to tell it from a failed assertion.
struct Crash;

fn die() -> ! {
    resume_unwind(Box::new(Crash))
}

/// The epoch log, on a disk that outlives the node and fails on request.
#[derive(Clone, Default)]
struct LogFile {
    stored: Rc<Cell<Option<Epoch>>>,
    /// The `io` of the model's call.
    io: Rc<RefCell<String>>,
}

impl EpochLog for LogFile {
    fn record_opened(&mut self, newest: Epoch) -> Result<(), EpochLogUnavailable> {
        let io = self.io.borrow().clone();
        if io == "logFails" {
            return Err(EpochLogUnavailable);
        }
        self.stored.set(Some(newest));
        match io.as_str() {
            "logFailsWritten" => Err(EpochLogUnavailable),
            "crashAfterLog" => die(),
            _ => Ok(()),
        }
    }
}

/// An opener with a key per epoch, which keeps to the contract of its port.
#[derive(Clone, Default)]
struct KeyRing {
    keys: Rc<RefCell<BTreeMap<Epoch, TestHop>>>,
    /// The last `forget_before`: the node's own view of its oldest epoch.
    oldest: Rc<Cell<Option<Epoch>>>,
    io: Rc<RefCell<String>>,
}

impl FrameOpener for KeyRing {
    type Instructions = u8;

    fn open_header(&self, frame: &Frame<'_>) -> Result<Opened<u8>, AuthenticationFailed> {
        self.keys.borrow().get(&frame.epoch).ok_or(AuthenticationFailed)?.open_header(frame)
    }

    fn open_payload(&self, left: u8, frame: &Frame<'_>) -> Result<Action, AuthenticationFailed> {
        // The tag has just been registered.
        if *self.io.borrow() == "crashAfterTag" {
            die();
        }
        self.keys.borrow().get(&frame.epoch).ok_or(AuthenticationFailed)?.open_payload(left, frame)
    }

    fn forget_before(&mut self, oldest: Epoch) {
        self.oldest.set(Some(oldest));
        self.keys.borrow_mut().retain(|epoch, _| *epoch >= oldest);
    }
}

impl EpochKeys for KeyRing {
    type PrivateKey = TestHop;

    fn install_key(&mut self, epoch: Epoch, key: TestHop) -> Result<(), KeyRefused> {
        match self.keys.borrow_mut().entry(epoch) {
            Entry::Occupied(_) => Err(KeyRefused::AlreadyInstalled),
            Entry::Vacant(vacant) => {
                vacant.insert(key);
                Ok(())
            }
        }
    }
}

// ------------------------------------------------------------------ ITF reader

fn int(value: &Value) -> i64 {
    match value.get("#bigint") {
        Some(big) => big.as_str().and_then(|digits| digits.parse().ok()),
        None => value.as_i64(),
    }
    .unwrap_or_else(|| panic!("not an integer: {value}"))
}

fn text(value: &Value) -> &str {
    value.as_str().unwrap_or_else(|| panic!("not a string: {value}"))
}

fn set(value: &Value) -> &[Value] {
    value["#set"].as_array().unwrap_or_else(|| panic!("not a set: {value}"))
}

/// The model writes -1 for "no epoch".
fn epoch(value: &Value) -> Option<Epoch> {
    u32::try_from(int(value)).ok().map(Epoch::new)
}

fn epochs(value: &Value) -> BTreeSet<Epoch> {
    set(value).iter().map(|item| epoch(item).unwrap()).collect()
}

/// One state of a trace, its variables by short name.
struct State<'t>(BTreeMap<&'t str, &'t Value>);

impl<'t> State<'t> {
    fn new(state: &'t Value) -> Self {
        let variables = state.as_object().unwrap().iter();
        Self(variables.map(|(name, value)| (name.rsplit("::").next().unwrap(), value)).collect())
    }

    fn var(&self, name: &str) -> &'t Value {
        self.0.get(name).unwrap_or_else(|| panic!("no variable {name} in the trace"))
    }

    fn last(&self, field: &str) -> &'t Value {
        &self.var("last")[field]
    }

    /// What the node reads on its clock.
    fn now(&self) -> UnixTime {
        let seconds = int(self.var("trueTime")) + int(self.var("offset"));
        UnixTime::from_seconds(seconds.try_into().unwrap())
    }
}

// --------------------------------------------------------------------- harness

/// The key of an epoch, in the given generation of keys.
fn key(epoch: Epoch, generation: i64) -> TestHop {
    TestHop::new(u8::try_from(i64::from(epoch.get()) % 50 + 50 * (generation % 5)).unwrap())
}

/// The bytes of a frame of the model.
fn wire(kind: &str, frame: &Value) -> Wire {
    let epoch = epoch(&frame["epoch"]).unwrap();
    let unique = u32::try_from(int(&frame["n"])).unwrap();
    match kind {
        "genuine" => key(epoch, int(&frame["gen"])).deposit(epoch, unique, b"x"),
        "tampered" => {
            let mut wire = key(epoch, int(&frame["gen"])).deposit(epoch, unique, b"x");
            wire[FRAME_LEN - 1] ^= 1;
            wire
        }
        "forged" => forged(epoch),
        other => panic!("unknown kind of frame: {other}"),
    }
}

/// A frame under a key that no node ever has.
fn forged(epoch: Epoch) -> Wire {
    TestHop::new(255).deposit(epoch, 0, b"x")
}

/// The name that the model gives to what `accept` returned.
fn outcome_of(result: Result<Admitted, DiscardReason>) -> &'static str {
    match result {
        Ok(_) => "accepted",
        Err(DiscardReason::OutsideWindow) => "outsideWindow",
        Err(DiscardReason::Authentication(_)) => "authentication",
        Err(DiscardReason::EpochLog(_)) => "epochLog",
        Err(DiscardReason::Replay(ReplayError::Replayed)) => "replayed",
        Err(DiscardReason::Replay(ReplayError::Full)) => "full",
        Err(other) => panic!("the model knows no such outcome: {other:?}"),
    }
}

/// `CAPACITY` of the instance `node_replay_main`, which writes every trace.
fn capacity() -> usize {
    let main = model().split("module node_replay_main").nth(1).unwrap().to_owned();
    let value = main.split("CAPACITY = ").nth(1).unwrap();
    value.split(',').next().unwrap().parse().unwrap()
}

/// What outlives a crash, and the node while it is up.
struct Harness {
    log: LogFile,
    ring: KeyRing,
    node: Option<Node>,
}

impl Harness {
    /// A new process, with an empty memory and the keys that were on disk.
    fn start(&mut self, state: &State<'_>, window: EpochWindow) {
        let generation = int(state.var("gen"));
        self.ring = KeyRing { io: Rc::clone(&self.log.io), ..KeyRing::default() };
        for epoch in epochs(state.var("stored")) {
            self.ring.install_key(epoch, key(epoch, generation)).unwrap();
        }
        let (ring, log) = (self.ring.clone(), self.log.clone());
        self.node = Some(NodeIngress::new(NODE, ring, guard(capacity()), log, window));
    }

    fn node(&mut self) -> &mut Node {
        self.node.as_mut().expect("the model calls a node that is down")
    }

    /// Repeats the action that led to `state` and returns its outcome.
    fn act(&mut self, state: &State<'_>) -> &'static str {
        let (now, frame) = (state.now(), state.last("frame"));
        match text(state.last("op")) {
            "init" => {
                self.start(state, EpochWindow::starting_at(now));
                ""
            }
            // The node does not know until its next call.
            "tick" | "setClock" => "",
            "advanceTo" => {
                self.node().advance_to(now);
                ""
            }
            "installKey" => {
                let epoch = epoch(&frame["epoch"]).unwrap();
                match self.node().install_key(now, epoch, key(epoch, int(&frame["gen"]))) {
                    Ok(()) => "installed",
                    Err(KeyRefused::EpochForgotten) => "epochForgotten",
                    Err(KeyRefused::AlreadyInstalled) => "alreadyInstalled",
                }
            }
            "accept" => {
                let wire = wire(text(state.last("kind")), frame);
                *self.log.io.borrow_mut() = text(state.last("io")).to_owned();
                let node = self.node();
                let result = catch_unwind(AssertUnwindSafe(|| {
                    outcome_of(node.accept(now, &wire[..], &mut rng()).map_err(|d| d.reason()))
                }));
                "ok".clone_into(&mut self.log.io.borrow_mut());
                result.unwrap_or_else(|cause| {
                    if !cause.is::<Crash>() {
                        resume_unwind(cause);
                    }
                    self.node = None;
                    "crashed"
                })
            }
            "crash" => {
                self.node = None;
                ""
            }
            "restart" => {
                assert!(self.node.is_none(), "the model restarts a node that is up");
                if text(state.last("outcome")) == "startingAt" {
                    // The caller's duty: no log, so new keys.
                    self.log.stored.set(None);
                    self.start(state, EpochWindow::starting_at(now));
                    "startingAt"
                } else {
                    let last_opened = self.log.stored.get().expect("the model still has a log");
                    self.start(state, EpochWindow::resuming_after(last_opened, now));
                    "resumingAfter"
                }
            }
            other => panic!("unknown action: {other}"),
        }
    }

    /// Everything that can be observed must be what the model says.
    fn check(&mut self, state: &State<'_>) {
        assert_eq!(self.log.stored.get(), epoch(state.var("log")), "epoch log");
        assert_eq!(self.node.is_some(), state.var("up").as_bool().unwrap(), "up");
        if self.node.is_none() {
            return;
        }
        let window = state.var("win");
        let model_now = UnixTime::from_seconds(int(&window["now"]).try_into().unwrap());
        let oldest = epoch(&window["oldest"]).unwrap();
        let newest = EpochWindow::starting_at(model_now).newest();
        let held: BTreeSet<Epoch> = self.ring.keys.borrow().keys().copied().collect();
        assert_eq!(self.ring.oldest.get(), Some(oldest), "oldest epoch");
        assert_eq!(held, epochs(state.var("held")), "keys");
        // Before the probes: each of them closes epochs once more, and would hide
        // tags that outlive their key by one call.
        let remembered = self.node().replay_guard().remembered();
        assert_eq!(remembered, set(state.var("tags")).len(), "tags");

        // The node does not show its window. A forged frame does: outside it is
        // refused before its header is opened, inside after. The time 0 cannot
        // move the node on, and a forgery must leave no trace.
        for number in oldest.get() - 5..=oldest.get() + 5 {
            let probe = forged(Epoch::new(number));
            let discarded = self
                .node()
                .accept(UnixTime::from_seconds(0), &probe[..], &mut rng())
                .expect_err("a forged frame was accepted");
            let open = (oldest.get()..=newest.get()).contains(&number);
            let expected = if open { "authentication" } else { "outsideWindow" };
            assert_eq!(outcome_of(Err(discarded.reason())), expected, "window at epoch {number}");
        }
        let remembered = self.node().replay_guard().remembered();
        assert_eq!(remembered, set(state.var("tags")).len(), "tags after forgeries");
        assert_eq!(self.log.stored.get(), epoch(state.var("log")), "epoch log after forgeries");
    }
}

fn repository(path: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").join(path)
}

fn model() -> String {
    fs::read_to_string(repository("models/node_replay.qnt")).unwrap()
}

/// Every trace, step by step. All of them run, so that a failure says which
/// traces catch it.
#[test]
fn the_node_does_what_the_model_says() {
    let folder = repository("models/traces/node_replay");
    let mut traces: Vec<PathBuf> = fs::read_dir(&folder)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.to_string_lossy().ends_with(".itf.json"))
        .collect();
    traces.sort();
    assert!(!traces.is_empty(), "no trace in {}", folder.display());

    let mut outcomes = BTreeSet::new();
    let mut failures = Vec::new();
    for path in traces {
        let trace: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        let states = trace["states"].as_array().unwrap();
        assert!(states.len() > 1, "{}: nothing happens", path.display());
        let mut harness = Harness { log: LogFile::default(), ring: KeyRing::default(), node: None };
        for (step, state) in states.iter().map(State::new).enumerate() {
            let expected = text(state.last("outcome"));
            let done = catch_unwind(AssertUnwindSafe(|| {
                assert_eq!(harness.act(&state), expected, "outcome");
                harness.check(&state);
            }));
            if done.is_err() {
                let (name, op) = (path.file_name().unwrap(), state.last("op"));
                failures.push(format!("{}, step {step}, {op}", name.display()));
                break;
            }
            outcomes.insert(expected.to_owned());
        }
    }
    assert!(failures.is_empty(), "the node and the model disagree:\n{}", failures.join("\n"));

    // The traces are worth replaying only while they reach every outcome.
    let all = [
        "accepted",
        "alreadyInstalled",
        "authentication",
        "crashed",
        "epochForgotten",
        "epochLog",
        "full",
        "installed",
        "outsideWindow",
        "replayed",
        "resumingAfter",
        "startingAt",
    ];
    for outcome in all {
        assert!(outcomes.contains(outcome), "no trace reaches {outcome}");
    }
}

/// The value of `pure val NAME = <integer>` in the text of the model.
fn constant(name: &str) -> u64 {
    let declaration = format!("pure val {name} = ");
    let text = model();
    let mut values = text.lines().filter_map(|line| line.trim().strip_prefix(&declaration));
    let value = values.next().unwrap_or_else(|| panic!("the model has no constant {name}"));
    assert_eq!(values.next(), None, "{name} is declared twice");
    value.parse().unwrap()
}

/// The tolerance and the lead are private to the crate: what shows them is the
/// second at which epochs open, close and change.
#[test]
fn the_model_uses_the_constants_of_the_crate() {
    let [length, tolerance, lead] = ["EPOCH", "TOLERANCE", "LEAD"].map(constant);
    assert_eq!(length, EPOCH_SECONDS);

    let (previous, epoch) = (Epoch::new(999), Epoch::new(1_000));
    let start = 1_000 * length;
    let window = |seconds| EpochWindow::starting_at(UnixTime::from_seconds(seconds));
    assert!(!window(start - tolerance - 1).accepts(epoch));
    assert!(window(start - tolerance).accepts(epoch));
    assert!(window(start + tolerance - 1).accepts(previous));
    assert!(!window(start + tolerance).accepts(previous));

    let sent_at = |seconds| Epoch::for_sending(UnixTime::from_seconds(seconds));
    assert_eq!(sent_at(start - lead - 1), previous);
    assert_eq!(sent_at(start - lead), epoch);
}
