use super::{
    codec::{Reader, join},
    layout::{ENVELOPE_HEAD_LEN, ENVELOPE_LEN, MAX_STEP_MESSAGES, PLAINTEXT_LEN, PREFIX, TAG_LEN},
    outcome::MalformedEnvelope,
    values::{DhPublic, Duplicate, Fresh, KemField, Tag},
};

/// What all the messages of one step repeat.
#[derive(Clone, PartialEq, Eq)]
pub struct StepHead {
    /// `s`.
    pub step: u32,
    /// Messages of step `s-2`.
    pub pn: u32,
    /// `R_s`.
    pub ratchet: DhPublic,
    /// `kem_s`.
    pub kem: KemField,
}

/// Everything that comes before the ciphertext.
pub struct Head {
    /// The part that does not change within the step.
    pub of_step: StepHead,
    /// Position in the step, from 0.
    pub n: u32,
    /// `fresh`.
    pub fresh: Fresh,
}

impl Head {
    /// The bytes of `envelope[0..1712]`.
    pub fn encode(&self) -> Box<[u8; ENVELOPE_HEAD_LEN]> {
        let StepHead { step, pn, ratchet, kem } = &self.of_step;
        join(&[
            &PREFIX,
            &step.to_be_bytes(),
            &pn.to_be_bytes(),
            &self.n.to_be_bytes(),
            self.fresh.as_bytes(),
            ratchet.as_bytes(),
            kem.as_bytes(),
        ])
    }

    /// Reads and checks the fields. The counters come first: a bad one costs
    /// nothing more (trap A05).
    fn read(reader: &mut Reader<'_>) -> Option<Self> {
        if *reader.take()? != PREFIX {
            return None;
        }
        let (step, pn, n) = (reader.number()?, reader.number()?, reader.number()?);
        if n >= MAX_STEP_MESSAGES || pn > MAX_STEP_MESSAGES || (step < 2 && pn != 0) {
            return None;
        }
        let fresh = Fresh::new(*reader.take()?);
        let ratchet = DhPublic::new(*reader.take()?);
        let kem = KemField::new(*reader.take()?);
        if step != 0 && !kem.is_padded() {
            return None;
        }
        Some(Self { of_step: StepHead { step, pn, ratchet, kem }, n, fresh })
    }
}

/// An encrypted message of a session, always 5840 bytes (RFC 0003, §6). Its
/// fields are in the allowed ranges; whether it is authentic is not known yet.
pub struct Envelope {
    head: Head,
    bytes: Box<[u8; ENVELOPE_LEN]>,
}

impl Envelope {
    /// The checks of SW-116 that do not need the session: all except the parity
    /// of `step`.
    ///
    /// # Errors
    ///
    /// [`MalformedEnvelope`], whichever check fails.
    pub fn parse(bytes: &[u8]) -> Result<Self, MalformedEnvelope> {
        let bytes: &[u8; ENVELOPE_LEN] = bytes.try_into().map_err(|_| MalformedEnvelope)?;
        let head = Head::read(&mut Reader::new(bytes)).ok_or(MalformedEnvelope)?;
        Ok(Self { head, bytes: Box::new(*bytes) })
    }

    /// Puts together what the cipher returned and the head it authenticated.
    pub(crate) fn assemble(head: Head, ciphertext: &[u8; PLAINTEXT_LEN], tag: &Tag) -> Self {
        const { assert!(ENVELOPE_HEAD_LEN + PLAINTEXT_LEN + TAG_LEN == ENVELOPE_LEN) };
        let bytes = join(&[head.encode().as_slice(), ciphertext, tag.as_bytes()]);
        Self { head, bytes }
    }

    /// The bytes as they travel inside a blob.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; ENVELOPE_LEN] {
        &self.bytes
    }

    /// The step, that is, the sending chain it belongs to.
    #[must_use]
    pub fn step(&self) -> u32 {
        self.head.of_step.step
    }

    /// Messages of the sender's previous step.
    #[must_use]
    pub fn pn(&self) -> u32 {
        self.head.of_step.pn
    }

    /// Position in the step, from 0.
    #[must_use]
    pub fn n(&self) -> u32 {
        self.head.n
    }

    /// `IK_B` and `EK_B`, only in step 0: the inviter compares them with the
    /// reply card (SW-141).
    #[must_use]
    pub fn replier_keys(&self) -> Option<(DhPublic, DhPublic)> {
        let (identity, ephemeral, _) = self.kem().handshake();
        (self.step() == 0).then_some((identity, ephemeral))
    }

    /// What it shares with the other messages of its step.
    pub(crate) fn of_step(&self) -> &StepHead {
        &self.head.of_step
    }

    /// `fresh`.
    pub(crate) fn fresh(&self) -> &Fresh {
        &self.head.fresh
    }

    /// `R_s`.
    pub(crate) fn ratchet(&self) -> &DhPublic {
        &self.head.of_step.ratchet
    }

    /// `kem_s`.
    pub(crate) fn kem(&self) -> &KemField {
        &self.head.of_step.kem
    }
}

impl Duplicate for Envelope {
    fn duplicate(&self) -> Self {
        let Head { of_step, n, fresh } = &self.head;
        let head = Head { of_step: of_step.clone(), n: *n, fresh: fresh.clone() };
        Self { head, bytes: self.bytes.clone() }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::arithmetic_side_effects)]
mod tests {
    use super::*;

    /// The table of RFC 0003, §6, with a different filler in every field.
    fn bytes(step: u32, pn: u32, n: u32) -> Vec<u8> {
        let kem_end = if step == 0 { [0xc4; 64] } else { [0; 64] };
        [
            &[1, 1, 0, 0][..],
            &step.to_be_bytes(),
            &pn.to_be_bytes(),
            &n.to_be_bytes(),
            &[0xf0; 32],
            &[0xf1; 32],
            &[0xc1; 32],
            &[0xc2; 32],
            &[0xc3; 1_504],
            &kem_end,
            &[0xd0; 4_096],
            &[0xe0; 32],
        ]
        .concat()
    }

    fn refused(bytes: &[u8]) -> bool {
        Envelope::parse(bytes).err() == Some(MalformedEnvelope)
    }

    #[test]
    fn an_envelope_keeps_its_bytes_and_shows_its_counters() {
        for (step, pn, n) in [(0, 0, 0), (1, 0, 1_999), (2, 2_000, 5), (u32::MAX, 0x0102, 0x0304)] {
            let envelope = Envelope::parse(&bytes(step, pn, n)).unwrap();
            assert_eq!((envelope.step(), envelope.pn(), envelope.n()), (step, pn, n));
            assert!(envelope.as_bytes()[..] == bytes(step, pn, n));
        }
    }

    /// SW-141 needs them. In the other steps those bytes are a KEM key or ciphertext.
    #[test]
    fn only_step_0_carries_the_keys_of_the_replier() {
        let keys = |step| Envelope::parse(&bytes(step, 0, 0)).unwrap().replier_keys();
        assert_eq!(keys(0), Some((DhPublic::new([0xc1; 32]), DhPublic::new([0xc2; 32]))));
        assert_eq!(keys(1), None);
        assert_eq!(keys(2), None);
    }

    mod adversary {
        use super::*;

        /// SW-116.
        #[test]
        fn every_length_but_the_exact_one_is_refused() {
            let long = [bytes(0, 0, 0), bytes(0, 0, 0)].concat();
            for len in [0, 1, 4, 16, 1_712, 5_808, 5_839, 5_841, 11_680] {
                assert!(refused(&long[..len]), "{len} bytes");
            }
        }

        /// SW-116.
        #[test]
        fn every_bit_of_version_suite_and_reserved_bytes_matters() {
            for bit in 0..32 {
                let mut changed = bytes(1, 0, 0);
                changed[bit / 8] ^= 1 << (bit % 8);
                assert!(refused(&changed), "bit {bit}");
            }
        }

        /// SW-116, trap A05.
        #[test]
        fn counters_beyond_the_limits_are_refused() {
            assert!(!refused(&bytes(2, 2_000, 1_999)));
            for n in [2_000, 2_001, u32::MAX] {
                assert!(refused(&bytes(2, 0, n)), "n = {n}");
            }
            for pn in [2_001, u32::MAX] {
                assert!(refused(&bytes(2, pn, 0)), "pn = {pn}");
            }
        }

        /// SW-116.
        #[test]
        fn steps_0_and_1_have_no_step_before_to_count() {
            for step in [0, 1] {
                assert!(!refused(&bytes(step, 0, 0)));
                assert!(refused(&bytes(step, 1, 0)), "step {step}");
            }
            assert!(!refused(&bytes(2, 1, 0)));
        }

        /// SW-116. In step 0 the same bytes are the end of `ct_0`.
        #[test]
        fn every_bit_of_the_padding_of_kem_matters() {
            for step in [1, 2] {
                for bit in 0..512 {
                    let mut changed = bytes(step, 0, 0);
                    changed[1_648 + bit / 8] ^= 1 << (bit % 8);
                    assert!(refused(&changed), "step {step}, bit {bit}");
                }
            }
        }
    }
}
