use std::fmt;

use rand_core::CryptoRng;
use sigylowire_core::SlotDay;

use super::{
    handshake,
    keys::{InvitationKeys, ReplierKeys},
    ports::{Change, Effect, SessionStore, SessionSuite},
    receiving, sending,
};
use crate::core::session::{
    block::VerifiedBlock,
    envelope::Envelope,
    outcome::{CorruptRecord, ReceiveError, ReplyError, Role, SendError},
    record::Record,
    state::{Kept, OpenChain, State},
    values::{AuthHash, Duplicate, FlowSeed, OobSecret, Plaintext, TranscriptHash},
};

/// State of the end-to-end encryption with one contact. It has a single owner
/// (SW-128), and a refused message leaves it unchanged (SW-121).
///
/// Every operation that changes it returns a candidate, which gives its result
/// only through `commit`. Dropped, or with a failed `commit`, it leaves the
/// session as it was.
pub struct Session {
    state: State,
}

impl Session {
    /// Stage two of the replier: the handshake and envelope 0 of step 0. If the
    /// save fails the keys are read again from the store.
    ///
    /// Fills of `rng`, in order: encapsulation, `R_0`, `rnd`.
    ///
    /// # Errors
    ///
    /// [`ReplyError::InvalidBlock`] if a key of the block must not be used
    /// (SW-110, SW-111); [`ReplyError::Suite`] if a library failed.
    pub fn reply<S: SessionSuite>(
        suite: &S,
        keys: ReplierKeys,
        block: &VerifiedBlock,
        oob: OobSecret,
        first: &Plaintext,
        today: SlotDay,
        rng: &mut impl CryptoRng,
    ) -> Result<NewReply, ReplyError> {
        let (state, envelope, flow_seed) =
            handshake::reply(suite, keys, block, oob, first, today, rng)?;
        Ok(NewReply { state, envelope, flow_seed })
    }

    /// The first message at the inviter. It takes the keys, because an invitation
    /// serves for a single session. A refusal does not consume it (SW-125).
    ///
    /// # Errors
    ///
    /// [`NotAccepted`] with a [`ReceiveError`]: there is no session, and the keys
    /// come back.
    pub fn accept<S: SessionSuite>(
        suite: &S,
        keys: InvitationKeys,
        auth: &AuthHash,
        oob: &OobSecret,
        message: &[u8],
        today: SlotDay,
    ) -> Result<NewAcceptance, NotAccepted<ReceiveError>> {
        match handshake::accept(suite, &keys, auth, oob, message, today) {
            Ok((state, plaintext, flow_seed)) => {
                Ok(NewAcceptance { keys, state, plaintext, flow_seed })
            }
            Err(error) => Err(NotAccepted { keys, error }),
        }
    }

    /// Encrypts one message. Fills of `rng`, in order: if it opens a step, `R_s`
    /// and then the KEM; always, `rnd`.
    ///
    /// # Errors
    ///
    /// [`SendError`]: nothing was encrypted.
    pub fn send<S: SessionSuite>(
        &mut self,
        suite: &S,
        plaintext: &Plaintext,
        rng: &mut impl CryptoRng,
    ) -> Result<Outgoing<'_>, SendError> {
        let (next, envelope) = sending::send(&self.state, suite, plaintext, rng)?;
        Ok(Outgoing { session: self, next, envelope, repeated: false })
    }

    /// Opens the content of an opened blob.
    ///
    /// # Errors
    ///
    /// [`ReceiveError`]. A malformed envelope is
    /// [`Refusal::Diverged`](super::Refusal::Diverged).
    pub fn receive<S: SessionSuite>(
        &mut self,
        suite: &S,
        message: &[u8],
    ) -> Result<Incoming<'_>, ReceiveError> {
        let (next, plaintext) = receiving::receive(&self.state, suite, message)?;
        Ok(Incoming { session: self, next, plaintext })
    }

    /// The last envelope once more. `None` if one was already deposited again
    /// today, for either reason, or if it no longer exists (SW-119).
    pub fn deposit_again(&mut self) -> Option<Outgoing<'_>> {
        let envelope = self.state.envelope_to_repeat()?.duplicate();
        let mut next = self.state.duplicate();
        next.deposited_again = Some(next.today);
        Some(Outgoing { session: self, next, envelope, repeated: true })
    }

    /// Expiry of skipped keys and closed steps (SW-127). A day not later than the
    /// current one changes nothing.
    ///
    /// # Errors
    ///
    /// That of the store.
    pub fn new_day<T: SessionStore>(
        &mut self,
        today: SlotDay,
        store: &mut T,
    ) -> Result<(), T::Error> {
        if today <= self.state.today {
            return Ok(());
        }
        let mut next = self.state.duplicate();
        next.begin_day(today);
        self.replace(next, Effect::NewDay, store)
    }

    /// Our side of the invitation.
    #[must_use]
    pub fn role(&self) -> Role {
        self.state.role()
    }

    /// `transcript_hash`.
    #[must_use]
    pub fn transcript_hash(&self) -> &TranscriptHash {
        &self.state.th
    }

    /// The last day given to this session.
    #[must_use]
    pub fn today(&self) -> SlotDay {
        self.state.today
    }

    /// The day this device last created KEM material that has entered the root
    /// (SW-129).
    #[must_use]
    pub fn recovery_day(&self) -> SlotDay {
        self.state.recovery_day
    }

    /// The step is full: `send` would answer
    /// [`AwaitingReply`](SendError::AwaitingReply), and `deposit_again` is due
    /// every day.
    #[must_use]
    pub fn awaiting_reply(&self) -> bool {
        self.state.open_chain().is_some_and(OpenChain::is_full)
    }

    /// The peer is at the cap and waits for a message from us: part of the saved
    /// state, true until our next step is open (SW-124).
    #[must_use]
    pub fn reply_due(&self) -> bool {
        self.state.reply_due()
    }

    /// The replier's reply, for SW-145. `None` once step 1 has been accepted.
    #[must_use]
    pub fn first_envelope(&self) -> Option<&Envelope> {
        match &self.state.open_chain()?.kept {
            Kept::Reply(first) => Some(first),
            Kept::KemSeed { .. } | Kept::Nothing => None,
        }
    }

    /// The form to save.
    #[must_use]
    pub fn export(&self) -> Record {
        self.state.save()
    }

    /// Reads the saved form.
    ///
    /// # Errors
    ///
    /// [`CorruptRecord`] if this version did not write it.
    pub fn import(record: &Record) -> Result<Self, CorruptRecord> {
        State::restore(record).map(|state| Self { state }).ok_or(CorruptRecord)
    }

    /// The only way a session changes: first the store, then the memory.
    fn replace<T: SessionStore>(
        &mut self,
        next: State,
        effect: Effect<'_>,
        store: &mut T,
    ) -> Result<(), T::Error> {
        store.commit(Change { state: &next.save(), effect })?;
        self.state = next;
        Ok(())
    }
}

/// A reply not yet saved.
#[must_use = "without `commit` there is no session"]
pub struct NewReply {
    state: State,
    envelope: Envelope,
    flow_seed: FlowSeed,
}

impl NewReply {
    /// Saves the session and its first envelope, then releases them.
    ///
    /// # Errors
    ///
    /// That of the store: nothing was saved.
    pub fn commit<T: SessionStore>(self, store: &mut T) -> Result<(Session, Envelope), T::Error> {
        let Self { state, envelope, flow_seed } = self;
        let effect = Effect::Replied { envelope: &envelope, th: &state.th, flow_seed: &flow_seed };
        store.commit(Change { state: &state.save(), effect })?;
        Ok((Session { state }, envelope))
    }
}

/// An invitation that opened no session, and why. It is still good.
pub struct NotAccepted<E> {
    /// The keys, as they were.
    pub keys: InvitationKeys,
    /// The cause.
    pub error: E,
}

/// Only the cause: the keys are secret.
impl<E: fmt::Debug> fmt::Debug for NotAccepted<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NotAccepted").field("error", &self.error).finish_non_exhaustive()
    }
}

/// A first message opened and not yet saved.
///
/// Dropping it drops the keys in memory only. The saved ones go away in the
/// transaction of `commit` (SW-138): without it, they are read again from the store.
#[must_use = "without `commit` there is no session"]
pub struct NewAcceptance {
    keys: InvitationKeys,
    state: State,
    plaintext: Plaintext,
    flow_seed: FlowSeed,
}

impl NewAcceptance {
    /// Saves the session and the first message, then releases them. The keys of
    /// the invitation end here.
    ///
    /// # Errors
    ///
    /// [`NotAccepted`] with the error of the store: nothing was saved, and the keys
    /// come back.
    pub fn commit<T: SessionStore>(
        self,
        store: &mut T,
    ) -> Result<(Session, Plaintext), NotAccepted<T::Error>> {
        let Self { keys, state, plaintext, flow_seed } = self;
        let effect =
            Effect::Accepted { plaintext: &plaintext, th: &state.th, flow_seed: &flow_seed };
        match store.commit(Change { state: &state.save(), effect }) {
            Ok(()) => Ok((Session { state }, plaintext)),
            Err(error) => Err(NotAccepted { keys, error }),
        }
    }
}

/// An envelope not yet saved. It does not show it: only a committed send releases
/// it (SW-118).
#[must_use = "without `commit` nothing was sent"]
pub struct Outgoing<'a> {
    session: &'a mut Session,
    next: State,
    envelope: Envelope,
    repeated: bool,
}

impl Outgoing<'_> {
    /// Saves state and envelope together, then releases the envelope.
    ///
    /// # Errors
    ///
    /// That of the store: nothing was saved and the session is as before.
    pub fn commit<T: SessionStore>(self, store: &mut T) -> Result<Envelope, T::Error> {
        let Self { session, next, envelope, repeated } = self;
        let effect = if repeated {
            Effect::DepositedAgain { envelope: &envelope }
        } else {
            Effect::Sent { envelope: &envelope }
        };
        session.replace(next, effect, store)?;
        Ok(envelope)
    }
}

/// A message opened and not yet saved. It does not show it.
#[must_use = "without `commit` nothing was received"]
pub struct Incoming<'a> {
    session: &'a mut Session,
    next: State,
    plaintext: Plaintext,
}

impl Incoming<'_> {
    /// Saves state and plaintext together, then releases the plaintext.
    ///
    /// # Errors
    ///
    /// That of the store: nothing was saved and the session is as before.
    pub fn commit<T: SessionStore>(self, store: &mut T) -> Result<Plaintext, T::Error> {
        let Self { session, next, plaintext } = self;
        session.replace(next, Effect::Received { plaintext: &plaintext }, store)?;
        Ok(plaintext)
    }
}
