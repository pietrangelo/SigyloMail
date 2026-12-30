//! The saved form of a state. Fields are in the order written here, numbers are
//! big-endian and lists are sorted, so that one state has one form.
//!
//! What cannot be checked without cryptography is trusted: that a public key
//! belongs to its private half, that the last envelope is authentic.

use sigylowire_core::SlotDay;

use super::{
    codec::{Kind, Reader, Sink, save},
    envelope::Envelope,
    layout::{ENVELOPE_LEN, MAX_STEP_MESSAGES},
    record::Record,
    state::{
        ClosedSteps, KemTurn, Kept, OpenChain, Receiving, Sending, SkippedKeys, State, ToOpen,
    },
    values::{
        ChainKey, DhPublic, DhSecret, KemPublic, KemSeed, MessageKey, RootKey, StepDigest,
        TranscriptHash,
    },
};

impl State {
    /// The bytes to seal and save.
    pub fn save(&self) -> Record {
        save(Kind::Session, |sink| self.write(sink))
    }

    /// Reads a saved state, and refuses one that no session writes.
    pub fn restore(record: &Record) -> Option<Self> {
        let mut reader = Reader::of_record(record, Kind::Session)?;
        let today = SlotDay::new(reader.number()?);
        let recovery_day = reader.day_until(today)?;
        let deposited_again = if reader.flag()? { Some(reader.day_until(today)?) } else { None };
        let th = TranscriptHash::new(*reader.take()?);
        let root = RootKey::new(reader.secret()?);
        let sending = read_sending(&mut reader, today)?;
        // The step of the peer is always the one before ours.
        let receiving = match sending.step().checked_sub(1) {
            Some(step) => Some(read_receiving(&mut reader, step)?),
            None => None,
        };
        let skipped = read_skipped(&mut reader, receiving.as_ref(), today)?;
        let closed = read_closed(&mut reader, receiving.as_ref(), today)?;
        reader.finish()?;
        Some(Self {
            th,
            root,
            today,
            recovery_day,
            deposited_again,
            sending,
            receiving,
            skipped,
            closed,
        })
    }

    fn write(&self, sink: &mut dyn Sink) {
        sink.day(self.today);
        sink.day(self.recovery_day);
        sink.flag(self.deposited_again.is_some());
        if let Some(day) = self.deposited_again {
            sink.day(day);
        }
        sink.put(self.th.as_bytes());
        sink.put(self.root.as_bytes());
        write_sending(sink, &self.sending);
        if let Some(Receiving { step: _, chain, position, digest }) = &self.receiving {
            sink.put(chain.as_bytes());
            sink.number(*position);
            sink.put(digest.as_bytes());
        }
        write_count(sink, self.skipped.len());
        for ((step, n), key, since) in self.skipped.iter() {
            sink.number(step);
            sink.number(n);
            sink.put(key.as_bytes());
            sink.day(since);
        }
        write_count(sink, self.closed.len());
        for (step, digest, since) in self.closed.iter() {
            sink.number(step);
            sink.put(digest.as_bytes());
            sink.day(since);
        }
    }
}

impl Sending {
    fn step(&self) -> u32 {
        match self {
            Self::ToOpen(next) => next.step,
            Self::Open(chain) => chain.last.step(),
        }
    }
}

/// Both lists are far shorter than what a `u32` counts.
fn write_count(sink: &mut dyn Sink, count: usize) {
    sink.number(u32::try_from(count).unwrap_or(u32::MAX));
}

fn write_sending(sink: &mut dyn Sink, sending: &Sending) {
    match sending {
        Sending::ToOpen(ToOpen { step, pn, peer, kem }) => {
            sink.flag(false);
            sink.number(*step);
            sink.number(*pn);
            sink.put(peer.as_bytes());
            if let KemTurn::EncapsulateTo(key) = kem {
                sink.put(key.as_bytes());
            }
        }
        Sending::Open(OpenChain { chain, ratchet, last, kept }) => {
            sink.flag(true);
            sink.put(chain.as_bytes());
            sink.put(ratchet.as_bytes());
            sink.put(last.as_bytes());
            match kept {
                Kept::Reply(first) => sink.put(first.as_bytes()),
                Kept::KemSeed { seed, made } => {
                    sink.put(seed.as_bytes());
                    sink.day(*made);
                }
                Kept::Nothing => {}
            }
        }
    }
}

fn read_sending(reader: &mut Reader<'_>, today: SlotDay) -> Option<Sending> {
    let sending = if reader.flag()? {
        Sending::Open(read_open_chain(reader, today)?)
    } else {
        Sending::ToOpen(read_to_open(reader)?)
    };
    Some(sending)
}

fn read_to_open(reader: &mut Reader<'_>) -> Option<ToOpen> {
    let (step, pn) = (reader.number()?, reader.number()?);
    // Step 0 opens with the session.
    if step == 0 || !is_previous_count(step, pn) {
        return None;
    }
    let peer = DhPublic::new(*reader.take()?);
    let kem = if step.is_multiple_of(2) {
        KemTurn::EncapsulateTo(KemPublic::new(*reader.take()?))
    } else {
        KemTurn::Generate
    };
    Some(ToOpen { step, pn, peer, kem })
}

fn read_open_chain(reader: &mut Reader<'_>, today: SlotDay) -> Option<OpenChain> {
    let chain = ChainKey::new(reader.secret()?);
    let ratchet = DhSecret::new(reader.secret()?);
    let last = read_envelope(reader)?;
    if !is_previous_count(last.step(), last.pn()) {
        return None;
    }
    let kept = match last.step() {
        0 => Kept::Reply(read_envelope(reader).filter(|first| is_reply_before(first, &last))?),
        step if step.is_multiple_of(2) => Kept::Nothing,
        _ => Kept::KemSeed { seed: KemSeed::new(reader.secret()?), made: reader.day_until(today)? },
    };
    Some(OpenChain { chain, ratchet, last, kept })
}

/// Whether `pn` can be the number of messages of our step before `step`: none if
/// there was no such step, otherwise at least the one that opened it.
fn is_previous_count(step: u32, pn: u32) -> bool {
    pn <= MAX_STEP_MESSAGES && (pn == 0) == (step < 2)
}

fn is_reply_before(first: &Envelope, last: &Envelope) -> bool {
    let same_message = last.n() != 0 || first.as_bytes() == last.as_bytes();
    first.n() == 0 && first.of_step() == last.of_step() && same_message
}

fn read_envelope(reader: &mut Reader<'_>) -> Option<Envelope> {
    let bytes: &[u8; ENVELOPE_LEN] = reader.take()?;
    Envelope::parse(bytes).ok()
}

fn read_receiving(reader: &mut Reader<'_>, step: u32) -> Option<Receiving> {
    let chain = ChainKey::new(reader.secret()?);
    let position = reader.number().filter(|n| (1..=MAX_STEP_MESSAGES).contains(n))?;
    let digest = StepDigest::new(*reader.take()?);
    Some(Receiving { step, chain, position, digest })
}

fn read_skipped(
    reader: &mut Reader<'_>,
    current: Option<&Receiving>,
    today: SlotDay,
) -> Option<SkippedKeys> {
    let mut skipped = SkippedKeys::new();
    for _ in 0..reader.number()? {
        let (step, n) = (reader.number()?, reader.number()?);
        let current = current?;
        let end = if step == current.step { current.position } else { MAX_STEP_MESSAGES };
        if !is_received(step, current) || n >= end {
            return None;
        }
        let key = MessageKey::new(reader.secret()?);
        skipped.restore((step, n), key, reader.day_until(today)?, today)?;
    }
    Some(skipped)
}

fn read_closed(
    reader: &mut Reader<'_>,
    current: Option<&Receiving>,
    today: SlotDay,
) -> Option<ClosedSteps> {
    let mut closed = ClosedSteps::new();
    for _ in 0..reader.number()? {
        let step = reader.number()?;
        let current = current?;
        if !is_received(step, current) || step == current.step {
            return None;
        }
        let digest = StepDigest::new(*reader.take()?);
        closed.restore(step, digest, reader.day_until(today)?, today)?;
    }
    Some(closed)
}

/// Whether `step` is a step of the peer, not later than the current one.
fn is_received(step: u32, current: &Receiving) -> bool {
    current.step.checked_sub(step).is_some_and(|distance| distance.is_multiple_of(2))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]
mod tests {
    use zeroize::Zeroizing;

    use super::*;
    use crate::core::session::{
        envelope::{Head, StepHead},
        layout::PLAINTEXT_LEN,
        values::{Fresh, KemField, Tag},
    };

    const TODAY: u32 = 100;

    fn day(number: u32) -> SlotDay {
        SlotDay::new(number)
    }

    fn secret(byte: u8) -> Zeroizing<[u8; 32]> {
        Zeroizing::new([byte; 32])
    }

    fn envelope(step: u32, pn: u32, n: u32) -> Envelope {
        let (ratchet, kem) =
            (DhPublic::new([1; 32]), KemField::of_key(&KemPublic::new([2; 1_568])));
        let of_step = StepHead { step, pn, ratchet, kem };
        let head = Head { of_step, n, fresh: Fresh::new([3; 32]) };
        Envelope::assemble(head, &[4; PLAINTEXT_LEN], &Tag::new([5; 32]))
    }

    fn open(last: Envelope, kept: Kept) -> Sending {
        let (chain, ratchet) = (ChainKey::new(secret(6)), DhSecret::new(secret(7)));
        Sending::Open(OpenChain { chain, ratchet, last, kept })
    }

    fn seed(made: u32) -> Kept {
        Kept::KemSeed { seed: KemSeed::new(Zeroizing::new([8; 64])), made: day(made) }
    }

    /// The inviter in step 5, with step 4 at position 600, one key of step 2 and
    /// steps 0 and 2 closed.
    fn inviter() -> State {
        let mut skipped = SkippedKeys::new();
        for at in [(2, 1_999), (4, 0), (4, 599)] {
            skipped.insert(at, MessageKey::new(secret(9)), day(TODAY - 15));
        }
        let mut closed = ClosedSteps::new();
        for step in [0, 2] {
            closed.insert(step, StepDigest::new([10; 32]), day(TODAY));
        }
        State {
            th: TranscriptHash::new([11; 32]),
            root: RootKey::new(secret(12)),
            today: day(TODAY),
            recovery_day: day(TODAY),
            deposited_again: Some(day(TODAY)),
            sending: open(envelope(5, 1, 3), seed(TODAY)),
            receiving: Some(Receiving {
                step: 4,
                chain: ChainKey::new(secret(13)),
                position: 600,
                digest: StepDigest::new([14; 32]),
            }),
            skipped,
            closed,
        }
    }

    /// The replier before any message, after two of its own.
    fn replier() -> State {
        State {
            sending: open(envelope(0, 0, 1), Kept::Reply(envelope(0, 0, 0))),
            receiving: None,
            skipped: SkippedKeys::new(),
            closed: ClosedSteps::new(),
            ..inviter()
        }
    }

    fn to_open(step: u32, pn: u32, kem: KemTurn) -> Sending {
        Sending::ToOpen(ToOpen { step, pn, peer: DhPublic::new([15; 32]), kem })
    }

    fn survives(state: &State) -> bool {
        let record = state.save();
        State::restore(&record).is_some_and(|read| read.save().as_bytes() == record.as_bytes())
    }

    /// One state has one form.
    #[test]
    fn a_state_survives_a_round_trip() {
        assert!(survives(&inviter()));
        assert!(survives(&replier()));
        assert!(survives(&State { deposited_again: None, ..inviter() }));
        assert!(survives(&State { sending: to_open(5, 2_000, KemTurn::Generate), ..inviter() }));
        assert!(survives(&State {
            sending: open(envelope(0, 0, 0), Kept::Reply(envelope(0, 0, 0))),
            ..replier()
        }));
    }

    mod adversary {
        use super::*;

        fn refused(state: &State) -> bool {
            State::restore(&state.save()).is_none()
        }

        #[test]
        fn days_to_come_are_refused() {
            let later = day(TODAY + 1);
            assert!(refused(&State { recovery_day: later, ..inviter() }));
            assert!(refused(&State { deposited_again: Some(later), ..inviter() }));
            let sending = open(envelope(5, 1, 3), seed(TODAY + 1));
            assert!(refused(&State { sending, ..inviter() }));
        }

        #[test]
        fn a_sending_step_that_no_session_reaches_is_refused() {
            for sending in [
                to_open(5, 0, KemTurn::Generate),
                to_open(5, 2_001, KemTurn::Generate),
                open(envelope(5, 0, 3), seed(TODAY)),
            ] {
                assert!(refused(&State { sending, ..inviter() }));
            }
            let key = KemTurn::EncapsulateTo(KemPublic::new([16; 1_568]));
            assert!(refused(&State { sending: to_open(0, 0, key), ..replier() }));
            for first in [envelope(0, 0, 1), envelope(1, 0, 0)] {
                let sending = open(envelope(0, 0, 1), Kept::Reply(first));
                assert!(refused(&State { sending, ..replier() }));
            }
        }

        #[test]
        fn a_position_outside_the_step_is_refused() {
            for position in [0, 2_001, u32::MAX] {
                let mut state = inviter();
                state.receiving = state.receiving.map(|chain| Receiving { position, ..chain });
                assert!(refused(&state), "{position}");
            }
        }

        /// Without skipped keys, which would refuse it on their own.
        #[test]
        fn a_received_step_at_position_0_is_refused() {
            let mut state = State { skipped: SkippedKeys::new(), ..inviter() };
            state.receiving = state.receiving.map(|chain| Receiving { position: 0, ..chain });
            assert!(refused(&state));
        }

        /// SW-119, SW-145: with one message sent, the first and the last are the same.
        #[test]
        fn two_different_envelopes_0_are_refused() {
            let StepHead { step, pn, ratchet, kem } = envelope(0, 0, 0).of_step().clone();
            let of_step = StepHead { step, pn, ratchet, kem };
            let head = Head { of_step, n: 0, fresh: Fresh::new([33; 32]) };
            let other = Envelope::assemble(head, &[4; PLAINTEXT_LEN], &Tag::new([5; 32]));
            let sending = open(envelope(0, 0, 0), Kept::Reply(other));
            assert!(refused(&State { sending, ..replier() }));
        }

        /// Our own steps, the current chain at its position or beyond, later steps.
        #[test]
        fn a_skipped_key_for_an_impossible_position_is_refused() {
            for at in [(1, 0), (4, 600), (2, 2_000), (6, 0)] {
                let mut state = inviter();
                state.skipped.insert(at, MessageKey::new(secret(9)), day(TODAY));
                assert!(refused(&state), "{at:?}");
            }
            let mut state = replier();
            state.skipped.insert((1, 0), MessageKey::new(secret(9)), day(TODAY));
            assert!(refused(&state));
        }

        #[test]
        fn a_closed_step_that_is_not_past_is_refused() {
            for step in [1, 4, 6] {
                let mut state = inviter();
                state.closed.insert(step, StepDigest::new([10; 32]), day(TODAY));
                assert!(refused(&state), "{step}");
            }
        }

        /// SW-127: they should have been deleted with the new day.
        #[test]
        fn what_has_expired_is_refused() {
            let mut state = inviter();
            state.skipped.insert((4, 1), MessageKey::new(secret(9)), day(TODAY - 16));
            assert!(refused(&state));
            let mut state = inviter();
            state.closed.insert(2, StepDigest::new([10; 32]), day(TODAY - 16));
            assert!(refused(&state));
        }

        /// SW-126 holds for a saved state too, whatever length its lists declare.
        #[test]
        fn a_list_longer_than_its_limit_is_refused() {
            let mut empty = inviter();
            (empty.skipped, empty.closed) = (SkippedKeys::new(), ClosedSteps::new());
            let bytes = empty.save();
            // Without version, kind and the two counts.
            let fixed = bytes.as_bytes().get(2..bytes.as_bytes().len() - 8).unwrap();
            let with_keys = |declared: u32, written: u32| {
                let record = save(Kind::Session, |sink| {
                    sink.put(fixed);
                    sink.number(declared);
                    for index in 0..written {
                        sink.number(index / 2_000 * 2);
                        sink.number(index % 2_000);
                        sink.put(&[9; 32]);
                        sink.day(day(TODAY));
                    }
                    sink.number(0);
                });
                State::restore(&record).is_some()
            };
            assert!(with_keys(2_048, 2_048));
            assert!(!with_keys(2_049, 2_049));
            assert!(!with_keys(u32::MAX, 0));
        }
    }
}
