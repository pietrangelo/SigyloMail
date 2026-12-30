//! The handshake and step 0 (RFC 0003, §3).

use rand_core::CryptoRng;
use sigylowire_core::SlotDay;

use super::{
    keys::{InvitationKeys, ReplierKeys},
    ports::{HandshakeSecrets, RootSecrets, SessionSuite},
    receiving::Arrival,
    sending::{NewStep, root_context},
};
use crate::core::session::{
    block::VerifiedBlock,
    envelope::{Envelope, StepHead},
    outcome::{ReceiveError, Refusal, ReplyError},
    state::{
        ClosedSteps, KemTurn, Kept, OpenChain, Receiving, Sending, SkippedKeys, State, ToOpen,
    },
    values::{AuthHash, Duplicate, FlowSeed, KemField, OobSecret, Plaintext},
};

/// The replier's side: the new state, envelope 0 of step 0 and `flow_seed`.
/// `keys` and `oob` end here (SW-112).
pub(super) fn reply<S: SessionSuite>(
    suite: &S,
    keys: ReplierKeys,
    VerifiedBlock { block, auth }: &VerifiedBlock,
    oob: OobSecret,
    first: &Plaintext,
    today: SlotDay,
    rng: &mut impl CryptoRng,
) -> Result<(State, Envelope, FlowSeed), ReplyError> {
    // Before any other use of the fields of the block (SW-110).
    suite.check(block.kem())?;
    let (identity, ephemeral) = (&keys.identity, &keys.ephemeral);
    let identity_prekey = suite.agree(&identity.0, block.prekey())?;
    let ephemeral_identity = suite.agree(&ephemeral.0, block.identity())?;
    let ephemeral_prekey = suite.agree(&ephemeral.0, block.prekey())?;
    let (ciphertext, shared) = suite.encapsulate(block.kem(), rng)?;
    let secrets =
        HandshakeSecrets { identity_prekey, ephemeral_identity, ephemeral_prekey, kem: shared };
    let kem = KemField::of_handshake(&identity.1, &ephemeral.1, &ciphertext);
    let th = suite.transcript(auth, block, &kem);
    let (root, flow_seed) = suite.handshake(&oob, secrets, &th)?;

    let (ratchet, public) = suite.generate_dh(rng);
    let step = NewStep {
        th: &th,
        root: &root,
        previous: block.prekey(),
        secrets: RootSecrets::Classical(suite.agree(&ratchet, block.prekey())?),
        head: StepHead { step: 0, pn: 0, ratchet: public, kem },
    };
    let (root, chain, envelope) = step.open(suite, first, rng)?;
    let kept = Kept::Reply(envelope.duplicate());
    let state = State {
        th,
        root,
        today,
        recovery_day: today,
        deposited_again: None,
        sending: Sending::Open(OpenChain { chain, ratchet, last: envelope.duplicate(), kept }),
        receiving: None,
        skipped: SkippedKeys::new(),
        closed: ClosedSteps::new(),
    };
    Ok((state, envelope, flow_seed))
}

/// The inviter's side: the new state, the plaintext and `flow_seed`.
pub(super) fn accept<S: SessionSuite>(
    suite: &S,
    keys: &InvitationKeys,
    auth: &AuthHash,
    oob: &OobSecret,
    message: &[u8],
    today: SlotDay,
) -> Result<(State, Plaintext, FlowSeed), ReceiveError> {
    let envelope = Envelope::parse(message)?;
    let head = envelope.of_step();
    // Before any message only step 0 is acceptable (SW-120).
    if head.step != 0 {
        return Err(Refusal::Diverged.into());
    }
    // Days never go back, not even if the invitation is from a later one.
    let today = today.max(keys.made);

    let dh = suite.agree(&keys.prekey, &head.ratchet)?;
    let (identity, ephemeral, ciphertext) = head.kem.handshake();
    let secrets = HandshakeSecrets {
        identity_prekey: suite.agree(&keys.prekey, &identity)?,
        ephemeral_identity: suite.agree(&keys.identity, &ephemeral)?,
        ephemeral_prekey: suite.agree(&keys.prekey, &ephemeral)?,
        kem: suite.decapsulate(&keys.seed, &ciphertext),
    };
    let th = suite.transcript(auth, &keys.block, &head.kem);
    let (root, flow_seed) = suite.handshake(oob, secrets, &th)?;
    let context = root_context(&th, keys.block.prekey(), head);
    let (root, chain) = suite.root(&root, RootSecrets::Classical(dh), &context)?;

    let digest = suite.step_digest(&head.ratchet, &head.kem);
    let mut chain = Receiving { step: 0, chain, position: 0, digest };
    let mut skipped = SkippedKeys::new();
    let arrival = Arrival::new(suite, &th, today, &envelope);
    let plaintext = arrival.open_ahead(&mut chain, &mut skipped)?;
    let peer = head.ratchet.clone();
    let state = State {
        th,
        root,
        today,
        recovery_day: keys.made,
        deposited_again: None,
        sending: Sending::ToOpen(ToOpen { step: 1, pn: 0, peer, kem: KemTurn::Generate }),
        receiving: Some(chain),
        skipped,
        closed: ClosedSteps::new(),
    };
    Ok((state, plaintext, flow_seed))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use zeroize::Zeroizing;

    use super::{
        super::{
            Session,
            fakes::{FakeRng, FakeStore, FakeSuite},
        },
        *,
    };

    /// RFC 0003, §1: `today` never goes back. A state from before its own
    /// invitation would not be read again.
    #[test]
    fn a_session_never_begins_before_its_invitation() {
        let (suite, day) = (FakeSuite::default(), SlotDay::new);
        let secret = || OobSecret::new(Zeroizing::new([1; 32]));
        let invitation = InvitationKeys::generate(&suite, day(9), &mut FakeRng::new(1));
        let auth = AuthHash::new([2; 32]);
        let block = VerifiedBlock::assume_verified(invitation.block().clone(), auth.clone());
        let mut rng = FakeRng::new(2);
        let keys = ReplierKeys::generate(&suite, &mut rng);
        let first = Plaintext::new(Zeroizing::new([3; 4_096]));
        let (_, envelope, _) =
            reply(&suite, keys, &block, secret(), &first, day(9), &mut rng).unwrap();
        let message = envelope.as_bytes();
        let new = Session::accept(&suite, invitation, &auth, &secret(), message, day(8)).unwrap();
        let (session, _) = new.commit(&mut FakeStore::default()).unwrap();
        assert_eq!(session.today(), day(9));
        assert!(Session::import(&session.export()).is_ok());
    }
}
