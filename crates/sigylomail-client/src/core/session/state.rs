//! State of a session (RFC 0003, §7). What follows from something else is not
//! kept twice: a state that contradicts itself cannot be written.

use sigylowire_core::SlotDay;

use super::{
    envelope::Envelope,
    expiring::Expiring,
    layout::{MAX_CLOSED_STEPS, MAX_SKIPPED_KEYS, MAX_STEP_MESSAGES},
    outcome::Role,
    values::{
        ChainKey, DhPublic, DhSecret, Duplicate, KemPublic, KemSeed, MessageKey, RootKey,
        StepDigest, TranscriptHash,
    },
};

/// Skipped keys by `(step, n)`.
pub type SkippedKeys = Expiring<(u32, u32), MessageKey, MAX_SKIPPED_KEYS>;
/// Digests of the closed steps.
pub type ClosedSteps = Expiring<u32, StepDigest, MAX_CLOSED_STEPS>;

/// Everything a session remembers.
pub struct State {
    /// `th`.
    pub th: TranscriptHash,
    /// `RK`.
    pub root: RootKey,
    /// The last day given to the session.
    pub today: SlotDay,
    /// See SW-129.
    pub recovery_day: SlotDay,
    /// Day of the last repeated deposit (SW-119).
    pub deposited_again: Option<SlotDay>,
    /// Our chain.
    pub sending: Sending,
    /// The chain of the peer. `None` only at the replier, until step 1.
    pub receiving: Option<Receiving>,
    /// Keys of messages not yet arrived.
    pub skipped: SkippedKeys,
    /// Receiving steps already passed.
    pub closed: ClosedSteps,
}

/// Our sending step.
pub enum Sending {
    /// Its keys do not exist until the first send (SW-114).
    ToOpen(ToOpen),
    /// At least one message was encrypted in it.
    Open(OpenChain),
}

/// What it takes to open our next step.
pub struct ToOpen {
    /// The step to open.
    pub step: u32,
    /// Messages of our previous step.
    pub pn: u32,
    /// `R_{s-1}` of the peer.
    pub peer: DhPublic,
    /// Our part in the ML-KEM exchange.
    pub kem: KemTurn,
}

/// What a side does with ML-KEM when it opens a step.
pub enum KemTurn {
    /// The inviter makes a new key.
    Generate,
    /// The replier encapsulates to the last key of the inviter, already checked.
    EncapsulateTo(KemPublic),
}

/// An open sending chain. Step, `pn`, position, `R_s` and `kem_s` are those of
/// its last envelope.
pub struct OpenChain {
    /// `CK`, for the next message.
    pub chain: ChainKey,
    /// The private half of `R_s`.
    pub ratchet: DhSecret,
    /// The last envelope (SW-119).
    pub last: Envelope,
    /// What the step keeps besides.
    pub kept: Kept,
}

/// What an open step keeps until the peer answers it, by kind of step.
pub enum Kept {
    /// Step 0: its envelope 0, the reply to the invitation (SW-119, SW-145).
    Reply(Envelope),
    /// Odd steps.
    KemSeed {
        /// The private key of `ek_s`.
        seed: KemSeed,
        /// The day it was made (SW-129).
        made: SlotDay,
    },
    /// Even steps from 2 on.
    Nothing,
}

/// The current receiving chain. At least one of its messages was accepted.
pub struct Receiving {
    /// `r`.
    pub step: u32,
    /// `CK` at `position`.
    pub chain: ChainKey,
    /// The next position to derive.
    pub position: u32,
    /// `SHA-256(R_r | kem_r)`.
    pub digest: StepDigest,
}

impl State {
    /// Our side of the invitation: the replier sends the even steps.
    pub fn role(&self) -> Role {
        let step = match &self.sending {
            Sending::ToOpen(next) => next.step,
            Sending::Open(chain) => chain.last.step(),
        };
        if step.is_multiple_of(2) { Role::Replier } else { Role::Inviter }
    }

    /// Our sending chain, if it is open.
    pub fn open_chain(&self) -> Option<&OpenChain> {
        match &self.sending {
            Sending::ToOpen(_) => None,
            Sending::Open(chain) => Some(chain),
        }
    }

    /// Whether the peer has used its last position and we have not answered yet
    /// (SW-124). The position itself is the saved request. With our next step
    /// already open there is nothing to ask for, not even later: the step that
    /// follows starts from another position.
    pub fn reply_due(&self) -> bool {
        let at_the_cap = |chain: &Receiving| chain.position >= MAX_STEP_MESSAGES;
        self.open_chain().is_none() && self.receiving.as_ref().is_some_and(at_the_cap)
    }

    /// The last envelope, unless one was already repeated today (SW-119).
    pub fn envelope_to_repeat(&self) -> Option<&Envelope> {
        let chain = self.open_chain()?;
        (self.deposited_again != Some(self.today)).then_some(&chain.last)
    }

    /// Lets a later day in (SW-127).
    pub fn begin_day(&mut self, today: SlotDay) {
        self.today = today;
        self.skipped.expire(today);
        self.closed.expire(today);
    }
}

impl OpenChain {
    /// Messages encrypted in the step, which is also the next position.
    pub fn sent(&self) -> u32 {
        self.last.n().saturating_add(1)
    }

    /// Whether the step has no position left (SW-119).
    pub fn is_full(&self) -> bool {
        self.sent() >= MAX_STEP_MESSAGES
    }
}

impl Duplicate for State {
    fn duplicate(&self) -> Self {
        Self {
            th: self.th.clone(),
            root: self.root.duplicate(),
            today: self.today,
            recovery_day: self.recovery_day,
            deposited_again: self.deposited_again,
            sending: self.sending.duplicate(),
            receiving: self.receiving.as_ref().map(Duplicate::duplicate),
            skipped: self.skipped.duplicate(),
            closed: self.closed.duplicate(),
        }
    }
}

impl Duplicate for Sending {
    fn duplicate(&self) -> Self {
        match self {
            Self::ToOpen(ToOpen { step, pn, peer, kem }) => {
                let kem = match kem {
                    KemTurn::Generate => KemTurn::Generate,
                    KemTurn::EncapsulateTo(key) => KemTurn::EncapsulateTo(key.clone()),
                };
                Self::ToOpen(ToOpen { step: *step, pn: *pn, peer: peer.clone(), kem })
            }
            Self::Open(OpenChain { chain, ratchet, last, kept }) => Self::Open(OpenChain {
                chain: chain.duplicate(),
                ratchet: ratchet.duplicate(),
                last: last.duplicate(),
                kept: kept.duplicate(),
            }),
        }
    }
}

impl Duplicate for Kept {
    fn duplicate(&self) -> Self {
        match self {
            Self::Reply(first) => Self::Reply(first.duplicate()),
            Self::KemSeed { seed, made } => Self::KemSeed { seed: seed.duplicate(), made: *made },
            Self::Nothing => Self::Nothing,
        }
    }
}

impl Duplicate for Receiving {
    fn duplicate(&self) -> Self {
        Self {
            step: self.step,
            chain: self.chain.duplicate(),
            position: self.position,
            digest: self.digest.clone(),
        }
    }
}
