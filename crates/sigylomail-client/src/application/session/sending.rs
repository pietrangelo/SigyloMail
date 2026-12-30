//! How a message is encrypted (RFC 0003, §4, §5 and §8).

use rand_core::CryptoRng;
use zeroize::Zeroizing;

use super::ports::{RootContext, RootSecrets, SessionSuite};
use crate::core::session::{
    envelope::{Envelope, Head, StepHead},
    outcome::{SendError, SuiteFailure},
    state::{KemTurn, Kept, OpenChain, Sending, State, ToOpen},
    values::{
        ChainKey, DhPublic, Duplicate, FreshRandom, KemField, Plaintext, RootKey, TranscriptHash,
    },
};

/// The state after one more message, and its envelope.
pub(super) fn send<S: SessionSuite>(
    state: &State,
    suite: &S,
    plaintext: &Plaintext,
    rng: &mut impl CryptoRng,
) -> Result<(State, Envelope), SendError> {
    match &state.sending {
        Sending::ToOpen(turn) => Ok(open_step(state, turn, suite, plaintext, rng)?),
        // Before the chain moves and before any randomness (SW-119).
        Sending::Open(ours) if ours.is_full() => Err(SendError::AwaitingReply),
        Sending::Open(ours) => Ok(go_on(state, ours, suite, plaintext, rng)?),
    }
}

/// The next message of an open step.
fn go_on<S: SessionSuite>(
    state: &State,
    ours: &OpenChain,
    suite: &S,
    plaintext: &Plaintext,
    rng: &mut impl CryptoRng,
) -> Result<(State, Envelope), SuiteFailure> {
    let place = (ours.last.of_step().clone(), ours.sent());
    let (chain, envelope) = seal(suite, &state.th, &ours.chain, place, plaintext, rng)?;
    let mut next = state.duplicate();
    next.sending = Sending::Open(OpenChain {
        chain,
        ratchet: ours.ratchet.duplicate(),
        last: envelope.duplicate(),
        kept: ours.kept.duplicate(),
    });
    Ok((next, envelope))
}

/// The first message of our next step, with the keys of the step (SW-114).
fn open_step<S: SessionSuite>(
    state: &State,
    turn: &ToOpen,
    suite: &S,
    plaintext: &Plaintext,
    rng: &mut impl CryptoRng,
) -> Result<(State, Envelope), SuiteFailure> {
    let mut next = state.duplicate();
    let (ratchet, public) = suite.generate_dh(rng);
    // The key of the peer has already given an agreement and passed its check: if
    // it fails now, the fault is of the library.
    let dh = suite.agree(&ratchet, &turn.peer).map_err(|_| SuiteFailure)?;
    let (secrets, kem, kept) = match &turn.kem {
        KemTurn::Generate => {
            let (seed, key) = suite.generate_kem(rng);
            let kept = Kept::KemSeed { seed, made: state.today };
            (RootSecrets::Classical(dh), KemField::of_key(&key), kept)
        }
        KemTurn::EncapsulateTo(key) => {
            let (ciphertext, shared) = suite.encapsulate(key, rng).map_err(|_| SuiteFailure)?;
            next.recovery_day = state.today;
            let kem = KemField::of_ciphertext(&ciphertext);
            (RootSecrets::Hybrid(dh, shared), kem, Kept::Nothing)
        }
    };
    let step = NewStep {
        th: &state.th,
        root: &state.root,
        previous: &turn.peer,
        secrets,
        head: StepHead { step: turn.step, pn: turn.pn, ratchet: public, kem },
    };
    let (root, chain, envelope) = step.open(suite, plaintext, rng)?;
    next.root = root;
    next.sending = Sending::Open(OpenChain { chain, ratchet, last: envelope.duplicate(), kept });
    Ok((next, envelope))
}

/// What a sender needs to open a step, whichever it is.
pub(super) struct NewStep<'a> {
    pub th: &'a TranscriptHash,
    /// Root key of the step before.
    pub root: &'a RootKey,
    /// `R_{s-1}`.
    pub previous: &'a DhPublic,
    pub secrets: RootSecrets,
    pub head: StepHead,
}

impl NewStep<'_> {
    /// `RK'`, `CK` at position 1 and envelope 0.
    pub fn open<S: SessionSuite>(
        self,
        suite: &S,
        plaintext: &Plaintext,
        rng: &mut impl CryptoRng,
    ) -> Result<(RootKey, ChainKey, Envelope), SuiteFailure> {
        let context = root_context(self.th, self.previous, &self.head);
        let (root, chain) = suite.root(self.root, self.secrets, &context)?;
        let (chain, envelope) = seal(suite, self.th, &chain, (self.head, 0), plaintext, rng)?;
        Ok((root, chain, envelope))
    }
}

/// What a root step binds, the same for who sends and who receives.
pub(super) fn root_context<'a>(
    th: &'a TranscriptHash,
    previous: &'a DhPublic,
    head: &'a StepHead,
) -> RootContext<'a> {
    let StepHead { step, ratchet, kem, .. } = head;
    RootContext { th, step: *step, ratchet, previous, kem }
}

/// Encrypts one message at position `n` of a step, where the chain is. Returns
/// the chain at the position after.
fn seal<S: SessionSuite>(
    suite: &S,
    th: &TranscriptHash,
    chain: &ChainKey,
    (of_step, n): (StepHead, u32),
    plaintext: &Plaintext,
    rng: &mut impl CryptoRng,
) -> Result<(ChainKey, Envelope), SuiteFailure> {
    let (chain, key) = suite.chain(chain)?;
    let mut rnd = Zeroizing::new([0; 32]);
    rng.fill_bytes(rnd.as_mut_slice());
    let fresh = suite.fresh(&key, &FreshRandom::new(rnd), plaintext)?;
    let keys = suite.envelope_keys(key, &fresh)?;
    let head = Head { of_step, n, fresh };
    let (ciphertext, tag) = suite.seal(keys, th, &head.encode(), plaintext)?;
    Ok((chain, Envelope::assemble(head, &ciphertext, &tag)))
}
