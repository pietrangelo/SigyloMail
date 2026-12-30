//! The digests and derivations of RFC 0001, §7.2. The labels are written only here.

use sigylomail_client::{
    invitation::{
        CARD_HEAD_LEN, CardDigest, CardSecret, INVITATION_HEAD_LEN, InvitationFlowSecret,
        InvitationSchedule, InvitationSecret, InviterRandom,
    },
    session::{AuthHash, BLOCK_LEN, DhPublic, OobSecret, SuiteFailure, TranscriptHash},
};
use sigylowire_core::SlotDay;

use crate::session::{ClientSuite, expand, extract, hash, keyed};

const AUTH: &[u8] = b"SigyloWire/1/invite-auth";
const CARD: &[u8] = b"SigyloWire/1/reply-card";
const FLOWS: &[u8] = b"SigyloWire/1/invite";
const SAFETY_CODE: &[u8] = b"SigyloWire/1/safety-code";

impl InvitationSchedule for ClientSuite {
    fn invitation_checksum(&self, head: &[u8; INVITATION_HEAD_LEN]) -> [u8; 4] {
        checksum(&[head])
    }

    fn auth_hash(
        &self,
        version_and_flags: [u8; 2],
        expiry: SlotDay,
        ra: &InviterRandom,
        block: &[u8; BLOCK_LEN],
    ) -> AuthHash {
        let expiry = expiry.get().to_be_bytes();
        AuthHash::new(hash(&[AUTH, &version_and_flags, &expiry, ra.as_bytes(), block]))
    }

    fn card_digest(&self, identity: &DhPublic, ephemeral: &DhPublic) -> CardDigest {
        CardDigest::new(hash(&[CARD, identity.as_bytes(), ephemeral.as_bytes()]))
    }

    fn card_checksum(&self, head: &[u8; CARD_HEAD_LEN], auth: &AuthHash) -> [u8; 4] {
        checksum(&[head, auth.as_bytes()])
    }

    fn in_person_secret(&self, inv: &InvitationSecret, conf: &CardSecret) -> OobSecret {
        let (secret, _) = extract(inv.as_bytes(), &[conf.as_bytes()]);
        OobSecret::new(secret)
    }

    fn flow_secret(&self, inv: &InvitationSecret) -> InvitationFlowSecret {
        let (secret, _) = extract(FLOWS, &[inv.as_bytes()]);
        InvitationFlowSecret::new(secret)
    }

    fn safety_bytes(&self, th: &TranscriptHash) -> Result<[u8; 60], SuiteFailure> {
        // The transcript is the key, and the code is public.
        Ok(*expand(&keyed(th.as_bytes())?, &[SAFETY_CODE])?)
    }
}

/// The first 4 bytes of the SHA-256.
fn checksum(parts: &[&[u8]]) -> [u8; 4] {
    let [a, b, c, d, ..] = hash(parts);
    [a, b, c, d]
}
