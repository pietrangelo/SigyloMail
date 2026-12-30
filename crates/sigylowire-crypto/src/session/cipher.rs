//! ChaCha20, then HMAC-SHA256 (RFC 0003, §5).

use chacha20::{
    ChaCha20,
    cipher::{KeyIvInit, StreamCipher},
};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use sigylomail_client::session::{
    ENVELOPE_HEAD_LEN, Envelope, EnvelopeKeys, MessageCipher, OpenError, PLAINTEXT_LEN, Plaintext,
    SuiteFailure, Tag, TranscriptHash,
};
use zeroize::Zeroizing;

use super::ClientSuite;
use crate::{halves, hmac_with};

const TAG: &[u8] = b"SigyloWire/1/e2e/tag";

impl MessageCipher for ClientSuite {
    fn seal(
        &self,
        keys: EnvelopeKeys,
        th: &TranscriptHash,
        head: &[u8; ENVELOPE_HEAD_LEN],
        plaintext: &Plaintext,
    ) -> Result<(Box<[u8; PLAINTEXT_LEN]>, Tag), SuiteFailure> {
        let (enc, mac) = halves(keys.as_bytes());
        // Wiped if the cipher fails before it has encrypted everything.
        let mut text = Box::new(Zeroizing::new([0; PLAINTEXT_LEN]));
        text.copy_from_slice(plaintext.as_bytes());
        apply_keystream(enc, text.as_mut_slice())?;
        let ciphertext = Box::new(**text);
        let tag = authenticate(mac, th, &[head, ciphertext.as_slice()]).finalize().into_bytes();
        Ok((ciphertext, Tag::new(tag.into())))
    }

    fn open(
        &self,
        keys: EnvelopeKeys,
        th: &TranscriptHash,
        envelope: &Envelope,
    ) -> Result<Plaintext, OpenError> {
        let (enc, mac) = halves(keys.as_bytes());
        let (signed, tag) = split(envelope.as_bytes())?;
        // `verify` compares the whole tag in constant time (SW-117).
        authenticate(mac, th, &[signed]).verify(tag.into()).map_err(|_| OpenError::NotAuthentic)?;
        let (_, ciphertext) = split::<PLAINTEXT_LEN>(signed)?;
        let mut text = Zeroizing::new(*ciphertext);
        apply_keystream(enc, text.as_mut_slice())?;
        Ok(Plaintext::new(text))
    }
}

/// The last `N` bytes and what comes before. An envelope is always long enough.
fn split<const N: usize>(bytes: &[u8]) -> Result<(&[u8], &[u8; N]), SuiteFailure> {
    bytes.split_last_chunk().ok_or(SuiteFailure)
}

/// Encrypts or decrypts. The nonce can be fixed because each key serves once.
fn apply_keystream(key: &[u8; 32], text: &mut [u8]) -> Result<(), SuiteFailure> {
    let mut cipher = ChaCha20::new(key.into(), &[0; 12].into());
    cipher.try_apply_keystream(text).map_err(|_| SuiteFailure)
}

fn authenticate(key: &[u8; 32], th: &TranscriptHash, signed: &[&[u8]]) -> Hmac<Sha256> {
    let mut hmac = hmac_with(key);
    hmac.update(TAG);
    hmac.update(th.as_bytes());
    signed.iter().for_each(|part| hmac.update(part));
    hmac
}
