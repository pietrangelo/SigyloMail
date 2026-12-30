use crate::core::{
    contact::content::Content,
    session::{
        envelope::Envelope,
        record::Record,
        values::{FlowSeed, TranscriptHash},
    },
};

/// Port: one transaction of one contact. The caller builds it knowing which, and, for
/// an envelope, the slots and the keys of its two blobs.
pub trait ContactStore {
    /// Why the save failed.
    type Error: ::core::error::Error;

    /// Carries out the whole change, durably, or nothing.
    ///
    /// # Errors
    ///
    /// An error means that nothing was saved. If that is not certain, the
    /// implementer must not return: the contact is loaded again from the store.
    fn commit(&mut self, change: ContactChange<'_>) -> Result<(), Self::Error>;
}

/// What one transaction does.
pub enum ContactChange<'a> {
    /// The contact lives on.
    Saved {
        /// Its whole new state, that of the session included.
        contact: &'a Record,
        /// What must happen together with it.
        effect: ContactEffect<'a>,
    },
    /// Delete the contact, the roots and the queue of its flows, and the held content,
    /// unread. The requests that SW-088 keeps stay: the ACK_DELETEs already queued and
    /// the DEPOSITs already sent. Nothing is queued for the other side (SW-144).
    Closed,
}

/// The rest of a transaction, by the operation that caused it.
pub enum ContactEffect<'a> {
    /// As [`Effect::Replied`](crate::session::Effect::Replied).
    Replied {
        /// Envelope 0 of step 0.
        envelope: &'a Envelope,
        /// `transcript_hash`.
        th: &'a TranscriptHash,
        /// From which the roots of the flows come.
        flow_seed: &'a FlowSeed,
    },
    /// As [`Effect::Accepted`](crate::session::Effect::Accepted): the deletions of
    /// SW-138, and one ACK_DELETE for each replica whatever the message is.
    Accepted {
        /// What to do with the first message.
        message: Disposition<'a>,
        /// `transcript_hash`.
        th: &'a TranscriptHash,
        /// From which the roots of the flows come.
        flow_seed: &'a FlowSeed,
    },
    /// As [`Effect::Sent`](crate::session::Effect::Sent).
    Sent {
        /// The new envelope.
        envelope: &'a Envelope,
    },
    /// As [`Effect::DepositedAgain`](crate::session::Effect::DepositedAgain).
    DepositedAgain {
        /// The same bytes as the first time.
        envelope: &'a Envelope,
    },
    /// Queue the ACK_DELETEs in the same way whatever the message is (SW-061). In
    /// person, at the replier, the first one deletes the record of the card (SW-142).
    Received {
        /// What to do with the message.
        message: Disposition<'a>,
    },
    /// Only the state.
    NewDay,
    /// Deliver what is held, in the order it came. From now on it can be confirmed to
    /// the sender (SW-143).
    Confirmed,
}

/// What a received message is for the store. The domain decides it, never the store.
#[derive(Clone, Copy)]
pub enum Disposition<'a> {
    /// Mail of a confirmed contact: give it to the user.
    Deliver(&'a Content),
    /// Mail of a pending contact: keep it encrypted, neither shown nor announced, nor
    /// confirmed to the sender.
    Hold(&'a Content),
    /// RESEED, confirmations or filler: never for the user, whatever the contact is.
    Protocol(&'a Content),
    /// Authentic, but not a content of this version. Nothing to keep.
    Drop,
}
