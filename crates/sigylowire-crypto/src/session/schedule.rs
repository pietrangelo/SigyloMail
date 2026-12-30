//! The derivations of RFC 0003, §3 to §5. The labels are written only here.

use hkdf::{Hkdf, HkdfExtract};
use sha2::{Digest, Sha256};
use sigylomail_client::session::{
    AuthHash, ChainKey, DhPublic, EnvelopeKeys, FlowSeed, Fresh, FreshRandom, HandshakeSecrets,
    KemField, MessageKey, OobSecret, Plaintext, PublicBlock, RootContext, RootKey, RootSecrets,
    SessionKeySchedule, StepDigest, SuiteFailure, TranscriptHash,
};
use zeroize::Zeroizing;

use super::ClientSuite;
use crate::{halves, secret_from};

const TRANSCRIPT: &[u8] = b"SigyloWire/1/e2e/transcript";
const HANDSHAKE: &[u8] = b"SigyloWire/1/e2e/handshake";
const SESSION: &[u8] = b"SigyloWire/1/e2e/session";
const ROOT: &[u8] = b"SigyloWire/1/e2e/root";
const CHAIN: &[u8] = b"SigyloWire/1/e2e/chain";
const FRESH: &[u8] = b"SigyloWire/1/e2e/fresh";
const MESSAGE: &[u8] = b"SigyloWire/1/e2e/message";

impl SessionKeySchedule for ClientSuite {
    fn transcript(&self, auth: &AuthHash, block: &PublicBlock, kem: &KemField) -> TranscriptHash {
        let block = block.encode();
        TranscriptHash::new(hash(&[TRANSCRIPT, auth.as_bytes(), block.as_slice(), kem.as_bytes()]))
    }

    fn handshake(
        &self,
        oob: &OobSecret,
        secrets: HandshakeSecrets,
        th: &TranscriptHash,
    ) -> Result<(RootKey, FlowSeed), SuiteFailure> {
        let HandshakeSecrets { identity_prekey, ephemeral_identity, ephemeral_prekey, kem } =
            secrets;
        let (_, hs) = extract(
            oob.as_bytes(),
            &[
                HANDSHAKE,
                identity_prekey.as_bytes(),
                ephemeral_identity.as_bytes(),
                ephemeral_prekey.as_bytes(),
                kem.as_bytes(),
            ],
        );
        let (root, flow_seed) = expand_pair(&hs, &[SESSION, th.as_bytes()])?;
        Ok((RootKey::new(root), FlowSeed::new(flow_seed)))
    }

    fn root(
        &self,
        root: &RootKey,
        secrets: RootSecrets,
        context: &RootContext<'_>,
    ) -> Result<(RootKey, ChainKey), SuiteFailure> {
        let salt = root.as_bytes();
        let (_, prk) = match secrets {
            RootSecrets::Classical(dh) => extract(salt, &[dh.as_bytes()]),
            RootSecrets::Hybrid(dh, kem) => extract(salt, &[dh.as_bytes(), kem.as_bytes()]),
        };
        let info: [&[u8]; 6] = [
            ROOT,
            context.th.as_bytes(),
            &context.step.to_be_bytes(),
            context.ratchet.as_bytes(),
            context.previous.as_bytes(),
            &hash(&[context.kem.as_bytes()]),
        ];
        let (root, chain) = expand_pair(&prk, &info)?;
        Ok((RootKey::new(root), ChainKey::new(chain)))
    }

    fn chain(&self, chain: &ChainKey) -> Result<(ChainKey, MessageKey), SuiteFailure> {
        let (next, key) = expand_pair(&keyed(chain.as_bytes())?, &[CHAIN])?;
        Ok((ChainKey::new(next), MessageKey::new(key)))
    }

    fn fresh(
        &self,
        key: &MessageKey,
        rnd: &FreshRandom,
        plaintext: &Plaintext,
    ) -> Result<Fresh, SuiteFailure> {
        let info: [&[u8]; 3] = [FRESH, rnd.as_bytes(), plaintext.as_bytes()];
        // Public from here on: it travels in the envelope.
        Ok(Fresh::new(*expand(&keyed(key.as_bytes())?, &info)?))
    }

    fn envelope_keys(&self, key: MessageKey, fresh: &Fresh) -> Result<EnvelopeKeys, SuiteFailure> {
        expand(&keyed(key.as_bytes())?, &[MESSAGE, fresh.as_bytes()]).map(EnvelopeKeys::new)
    }

    fn step_digest(&self, ratchet: &DhPublic, kem: &KemField) -> StepDigest {
        StepDigest::new(hash(&[ratchet.as_bytes(), kem.as_bytes()]))
    }
}

pub(crate) fn hash(parts: &[&[u8]]) -> [u8; 32] {
    let mut hash = Sha256::new();
    parts.iter().for_each(|part| hash.update(part));
    hash.finalize().into()
}

/// HKDF-Extract over the concatenation of `ikm`, which is never put together in
/// memory. Returns the key and the state that expands it.
pub(crate) fn extract(salt: &[u8], ikm: &[&[u8]]) -> (Zeroizing<[u8; 32]>, Hkdf<Sha256>) {
    let mut hkdf = HkdfExtract::<Sha256>::new(Some(salt));
    ikm.iter().for_each(|part| hkdf.input_ikm(part));
    let (prk, hkdf) = hkdf.finalize();
    (secret_from(prk), hkdf)
}

/// The state that expands a key which is already pseudorandom.
pub(crate) fn keyed(key: &[u8; 32]) -> Result<Hkdf<Sha256>, SuiteFailure> {
    Hkdf::from_prk(key).map_err(|_| SuiteFailure)
}

pub(crate) fn expand<const N: usize>(
    hkdf: &Hkdf<Sha256>,
    info: &[&[u8]],
) -> Result<Zeroizing<[u8; N]>, SuiteFailure> {
    let mut okm = Zeroizing::new([0; N]);
    hkdf.expand_multi_info(info, okm.as_mut_slice()).map_err(|_| SuiteFailure)?;
    Ok(okm)
}

/// Two keys of 32 bytes, in the order in which HKDF gives them.
#[expect(clippy::type_complexity, reason = "two secrets, named by the caller")]
fn expand_pair(
    hkdf: &Hkdf<Sha256>,
    info: &[&[u8]],
) -> Result<(Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>), SuiteFailure> {
    let okm = expand::<64>(hkdf, info)?;
    let (first, second) = halves(&okm);
    Ok((Zeroizing::new(*first), Zeroizing::new(*second)))
}
