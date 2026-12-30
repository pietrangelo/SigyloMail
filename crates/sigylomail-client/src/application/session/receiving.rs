//! How a message is opened (RFC 0003, §9 and §10).

use sigylowire_core::SlotDay;

use super::{
    ports::{RootSecrets, SessionSuite},
    sending::root_context,
};
use crate::core::session::{
    envelope::Envelope,
    layout::SKIP_WINDOW,
    outcome::{ReceiveError, Refusal, SuiteFailure},
    place::Place,
    state::{KemTurn, Kept, OpenChain, Receiving, Sending, SkippedKeys, State, ToOpen},
    values::{Duplicate, MessageKey, Plaintext, StepDigest, TranscriptHash},
};

/// The state after `message`, and its plaintext. Everything happens on a copy,
/// so a refusal leaves `state` as it was (SW-121).
pub(super) fn receive<S: SessionSuite>(
    state: &State,
    suite: &S,
    message: &[u8],
) -> Result<(State, Plaintext), ReceiveError> {
    let envelope = Envelope::parse(message)?;
    let arrival = Arrival::new(suite, &state.th, state.today, &envelope);
    let digest = suite.step_digest(envelope.ratchet(), envelope.kem());
    match state.place(&envelope, &digest)? {
        Place::Skipped => arrival.open_skipped(state),
        Place::Ahead(current) => {
            let mut next = state.duplicate();
            let mut chain = current.duplicate();
            let plaintext = arrival.open_ahead(&mut chain, &mut next.skipped)?;
            next.receiving = Some(chain);
            Ok((next, plaintext))
        }
        Place::NextStep(ours) => arrival.open_step(state, ours, digest),
    }
}

/// An envelope being opened, and what does not change meanwhile.
pub(super) struct Arrival<'a, S> {
    suite: &'a S,
    th: &'a TranscriptHash,
    today: SlotDay,
    envelope: &'a Envelope,
}

impl<'a, S: SessionSuite> Arrival<'a, S> {
    pub fn new(
        suite: &'a S,
        th: &'a TranscriptHash,
        today: SlotDay,
        envelope: &'a Envelope,
    ) -> Self {
        Self { suite, th, today, envelope }
    }

    fn open_skipped(&self, state: &State) -> Result<(State, Plaintext), ReceiveError> {
        let mut next = state.duplicate();
        // Out of the candidate state for good, if the message is authentic (SW-126).
        let key = next
            .skipped
            .take((self.envelope.step(), self.envelope.n()))
            .ok_or(Refusal::Duplicate { deposit_again: false })?;
        let plaintext = self.open(key)?;
        Ok((next, plaintext))
    }

    /// Opens the envelope at its position of `chain`, not below the current one.
    pub fn open_ahead(
        &self,
        chain: &mut Receiving,
        skipped: &mut SkippedKeys,
    ) -> Result<Plaintext, ReceiveError> {
        self.skip(chain, self.envelope.n(), skipped)?;
        let key = self.advance(chain)?;
        self.open(key)
    }

    /// The row `r + 2` of SW-120. The checks that need no derivation come first.
    fn open_step(
        &self,
        state: &State,
        ours: &OpenChain,
        digest: StepDigest,
    ) -> Result<(State, Plaintext), ReceiveError> {
        let head = self.envelope.of_step();
        let answer = head.step.checked_add(1).ok_or(Refusal::Diverged)?;
        let mut next = state.duplicate();
        let (secrets, kem) = match &ours.kept {
            Kept::KemSeed { seed, made } => {
                let dh = self.suite.agree(&ours.ratchet, &head.ratchet)?;
                let shared = self.suite.decapsulate(seed, &head.kem.ciphertext());
                // Our key enters the root only now (SW-129, trap D19).
                next.recovery_day = *made;
                (RootSecrets::Hybrid(dh, shared), KemTurn::Generate)
            }
            Kept::Reply(_) | Kept::Nothing => {
                let key = head.kem.key();
                self.suite.check(&key)?;
                let dh = self.suite.agree(&ours.ratchet, &head.ratchet)?;
                (RootSecrets::Classical(dh), KemTurn::EncapsulateTo(key))
            }
        };
        if let Some(mut old) = next.receiving.take() {
            self.skip(&mut old, head.pn, &mut next.skipped)?;
            next.closed.insert(old.step, old.digest, self.today);
        }
        let context = root_context(self.th, ours.last.ratchet(), head);
        let (root, chain) = self.suite.root(&state.root, secrets, &context)?;
        let mut chain = Receiving { step: head.step, chain, position: 0, digest };
        let plaintext = self.open_ahead(&mut chain, &mut next.skipped)?;
        next.root = root;
        next.receiving = Some(chain);
        // With our chain go its private keys and its last envelope (SW-119, SW-122).
        let peer = head.ratchet.clone();
        next.sending = Sending::ToOpen(ToOpen { step: answer, pn: ours.sent(), peer, kem });
        Ok((next, plaintext))
    }

    /// Takes `chain` to position `end`, and stores the last keys on the way
    /// (SW-126).
    fn skip(
        &self,
        chain: &mut Receiving,
        end: u32,
        skipped: &mut SkippedKeys,
    ) -> Result<(), SuiteFailure> {
        for n in chain.position..end {
            let key = self.advance(chain)?;
            if end.saturating_sub(n) <= SKIP_WINDOW {
                skipped.insert((chain.step, n), key, self.today);
            }
        }
        Ok(())
    }

    /// The message key at the position of `chain`, which goes to the next one.
    fn advance(&self, chain: &mut Receiving) -> Result<MessageKey, SuiteFailure> {
        let (after, key) = self.suite.chain(&chain.chain)?;
        chain.chain = after;
        chain.position = chain.position.saturating_add(1);
        Ok(key)
    }

    fn open(&self, key: MessageKey) -> Result<Plaintext, ReceiveError> {
        let keys = self.suite.envelope_keys(key, self.envelope.fresh())?;
        Ok(self.suite.open(keys, self.th, self.envelope)?)
    }
}
