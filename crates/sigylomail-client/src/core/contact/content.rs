use std::fmt;

use thiserror::Error;
use zeroize::Zeroizing;

use crate::core::session::{
    codec::{Reader, join, join_secret},
    values::{Plaintext, public},
};

/// Length of the data of one content.
pub const CONTENT_DATA_LEN: usize = 3_936;
/// How many messages one content can confirm.
pub const MAX_CONFIRMATIONS: usize = 8;
/// Length of the confirmations, the unused ones included.
const CONFIRMATIONS_LEN: usize = MAX_CONFIRMATIONS * 16;
/// The only fragment, number 0 of 1 (SW-072).
const SINGLE_FRAGMENT: [u8; 2] = [0, 1];

/// What a message is for: the first byte of §9.3.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ContentKind {
    /// Written by the user. The only kind that a pending contact holds (SW-143).
    Mail = 1,
    /// A new root for one direction (RFC 0001, §7.4).
    Reseed = 2,
    /// Nothing but confirmations.
    Confirmations = 3,
    /// Nothing.
    Filler = 4,
}

impl ContentKind {
    fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            1 => Some(Self::Mail),
            2 => Some(Self::Reseed),
            3 => Some(Self::Confirmations),
            4 => Some(Self::Filler),
            _ => None,
        }
    }

    fn has_data(self) -> bool {
        matches!(self, Self::Mail | Self::Reseed)
    }
}

public!(
    /// `msg_id`: random, the same in every copy of one message.
    #[derive(Clone, PartialEq, Eq)]
    MessageId,
    16,
    [u8; 16]
);

/// It could link a log to a message.
impl fmt::Debug for MessageId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MessageId(<redacted>)")
    }
}

/// The bytes are not a content that this version reads. It does not say why.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
#[error("malformed content")]
pub struct MalformedContent;

/// Too much data, too many confirmations, or data in a kind that has none.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
#[error("invalid content")]
pub struct InvalidContent;

/// What one envelope carries: the 4096 bytes of RFC 0001, §9.3, in a single fragment.
/// It has no `Clone`, no `==`, and a `Debug` that shows nothing.
pub struct Content {
    kind: ContentKind,
    id: MessageId,
    confirmed: Vec<MessageId>,
    data: Zeroizing<Vec<u8>>,
}

impl Content {
    /// A content that can be sent.
    ///
    /// # Errors
    ///
    /// [`InvalidContent`]: more than [`MAX_CONFIRMATIONS`] or [`CONTENT_DATA_LEN`], or
    /// data in [`Confirmations`](ContentKind::Confirmations) or
    /// [`Filler`](ContentKind::Filler).
    pub fn new(
        kind: ContentKind,
        id: MessageId,
        confirmed: &[MessageId],
        data: &[u8],
    ) -> Result<Self, InvalidContent> {
        let longest = if kind.has_data() { CONTENT_DATA_LEN } else { 0 };
        if confirmed.len() > MAX_CONFIRMATIONS || data.len() > longest {
            return Err(InvalidContent);
        }
        Ok(Self { kind, id, confirmed: confirmed.to_vec(), data: Zeroizing::new(data.to_vec()) })
    }

    /// Filler with this name.
    pub(crate) fn filler(id: MessageId) -> Self {
        let kind = ContentKind::Filler;
        Self { kind, id, confirmed: Vec::new(), data: Zeroizing::default() }
    }

    /// Reads what an envelope carried.
    ///
    /// # Errors
    ///
    /// [`MalformedContent`]: unknown kind, more than one fragment, reserved bytes,
    /// unused confirmations or padding that are not zero, counts or lengths out of range.
    pub fn parse(plaintext: &Plaintext) -> Result<Self, MalformedContent> {
        Self::read(Reader::new(plaintext.as_bytes())).ok_or(MalformedContent)
    }

    fn read(mut reader: Reader<'_>) -> Option<Self> {
        let [kind, index, fragments, count] = *reader.take()?;
        let kind = ContentKind::from_byte(kind)?;
        let len = usize::try_from(reader.number()?).ok()?;
        let id = MessageId::new(*reader.take()?);
        let reserved = reader.take::<8>()?;
        let (names, _) = reader.take::<CONFIRMATIONS_LEN>()?.as_chunks::<16>();
        let (confirmed, unused) = names.split_at_checked(count.into())?;
        let (data, padding) = reader.take::<CONTENT_DATA_LEN>()?.split_at_checked(len)?;
        reader.finish()?;
        let mut zeros = reserved.iter().chain(unused.as_flattened()).chain(padding);
        if [index, fragments] != SINGLE_FRAGMENT || zeros.any(|byte| *byte != 0) {
            return None;
        }
        let confirmed: Vec<_> = confirmed.iter().copied().map(MessageId::new).collect();
        Self::new(kind, id, &confirmed, data).ok()
    }

    /// What an envelope will carry.
    #[must_use]
    pub fn encode(&self) -> Plaintext {
        let [index, fragments] = SINGLE_FRAGMENT;
        // Neither saturates: `new` has judged both.
        let count = u8::try_from(self.confirmed.len()).unwrap_or(u8::MAX);
        let len = u32::try_from(self.data.len()).unwrap_or(u32::MAX);
        let names: Vec<&[u8]> = self.confirmed.iter().map(|id| id.as_bytes().as_slice()).collect();
        let names = join::<CONFIRMATIONS_LEN>(&names);
        // Copied, not moved: a moved buffer would be freed without being wiped (trap R06).
        let bytes = join_secret(&[
            &[self.kind as u8, index, fragments, count],
            &len.to_be_bytes(),
            self.id.as_bytes(),
            &[0; 8],
            names.as_slice(),
            &self.data,
        ]);
        Plaintext::new(Zeroizing::new(**bytes))
    }

    /// What it is for.
    #[must_use]
    pub fn kind(&self) -> ContentKind {
        self.kind
    }

    /// Its name.
    #[must_use]
    pub fn id(&self) -> &MessageId {
        &self.id
    }

    /// The messages that it confirms.
    #[must_use]
    pub fn confirmed(&self) -> &[MessageId] {
        &self.confirmed
    }

    /// The data, without padding.
    #[must_use]
    pub fn data(&self) -> &[u8] {
        &self.data
    }
}

impl fmt::Debug for Content {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Content(<redacted>)")
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::arithmetic_side_effects)]
mod tests {
    use super::*;

    const KINDS: [(ContentKind, u8); 4] = [
        (ContentKind::Mail, 1),
        (ContentKind::Reseed, 2),
        (ContentKind::Confirmations, 3),
        (ContentKind::Filler, 4),
    ];

    fn ids(count: u8) -> Vec<MessageId> {
        (0..count).map(|number| MessageId::new([0xa0 + number; 16])).collect()
    }

    /// The table of §9.3, by hand.
    fn table(kind: u8, confirmed: &[MessageId], data: &[u8]) -> Vec<u8> {
        let mut bytes = vec![0; 4_096];
        bytes[..4].copy_from_slice(&[kind, 0, 1, confirmed.len().try_into().unwrap()]);
        bytes[4..8].copy_from_slice(&u32::try_from(data.len()).unwrap().to_be_bytes());
        bytes[8..24].copy_from_slice(&[0x1d; 16]);
        for (at, id) in (32..).step_by(16).zip(confirmed) {
            bytes[at..at + 16].copy_from_slice(id.as_bytes());
        }
        bytes[160..160 + data.len()].copy_from_slice(data);
        bytes
    }

    fn parse(bytes: &[u8]) -> Result<Content, MalformedContent> {
        Content::parse(&Plaintext::new(Zeroizing::new(bytes.try_into().unwrap())))
    }

    #[test]
    fn a_content_has_the_fields_of_the_table_in_both_directions() {
        for (kind, byte) in KINDS {
            let lengths: &[usize] = if byte < 3 { &[0, 1, 36, 3_935, 3_936] } else { &[0] };
            for (count, length) in
                [0, 1, 8].into_iter().flat_map(|n| lengths.iter().map(move |l| (n, *l)))
            {
                let (confirmed, data) = (ids(count), vec![0xda; length]);
                let expected = table(byte, &confirmed, &data);
                let id = MessageId::new([0x1d; 16]);
                let content = Content::new(kind, id.clone(), &confirmed, &data).unwrap();
                assert!(content.encode().as_bytes()[..] == expected);
                let read = parse(&expected).unwrap();
                assert_eq!((read.kind(), read.id()), (kind, &id));
                assert_eq!((read.confirmed(), read.data()), (&confirmed[..], &data[..]));
            }
        }
    }

    /// Trap R03.
    #[test]
    fn a_content_never_shows_itself() {
        let content = Content::new(ContentKind::Mail, MessageId::new([1; 16]), &[], b"hi").unwrap();
        assert_eq!(format!("{content:?}"), "Content(<redacted>)");
        assert_eq!(format!("{:?}", content.id()), "MessageId(<redacted>)");
    }

    mod adversary {
        use super::*;

        #[test]
        fn what_does_not_fit_is_not_made() {
            let new = |kind, count, length: usize| {
                Content::new(kind, MessageId::new([1; 16]), &ids(count), &vec![1; length]).err()
            };
            assert_eq!(new(ContentKind::Mail, 8, 3_936), None);
            assert_eq!(new(ContentKind::Mail, 9, 0), Some(InvalidContent));
            assert_eq!(new(ContentKind::Mail, 0, 3_937), Some(InvalidContent));
            assert_eq!(new(ContentKind::Filler, 0, 1), Some(InvalidContent));
            assert_eq!(new(ContentKind::Confirmations, 1, 1), Some(InvalidContent));
        }

        /// Every value of the first four bytes: kind, index, fragments, confirmations.
        #[test]
        fn every_other_kind_fragment_or_count_is_refused() {
            let honest = table(1, &ids(8), b"mail");
            assert!(parse(&honest).is_ok());
            for (at, good) in [(0, vec![1, 2]), (1, vec![0]), (2, vec![1]), (3, vec![8])] {
                for value in 0..=0xff {
                    let mut bytes = honest.clone();
                    bytes[at] = value;
                    assert_eq!(parse(&bytes).is_ok(), good.contains(&value), "{at}: {value}");
                }
            }
        }

        /// Reserved bytes, unused confirmations, padding: a place to hide something.
        #[test]
        fn every_byte_that_must_be_zero_is_checked() {
            let honest = table(1, &ids(3), b"mail");
            assert!(parse(&honest).is_ok());
            for at in (24..32).chain(80..160).chain(164..4_096) {
                let mut bytes = honest.clone();
                bytes[at] = 0x80;
                assert!(parse(&bytes).is_err(), "byte {at}");
            }
        }

        #[test]
        fn a_length_beyond_the_data_or_in_a_kind_without_data_is_refused() {
            for (kind, limit) in [(1, 3_936), (2, 3_936), (3, 0), (4, 0)] {
                for length in [0, 1, 3_936, 3_937, 4_096, 0x100, 0x0100_0000, u32::MAX] {
                    let mut bytes = table(kind, &[], &[]);
                    bytes[4..8].copy_from_slice(&length.to_be_bytes());
                    assert_eq!(parse(&bytes).is_ok(), length <= limit, "{kind}: {length}");
                }
            }
        }
    }
}
