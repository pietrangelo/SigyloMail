use crate::core::{
    contact::content::{Content, MessageId},
    session::{
        envelope::Envelope,
        record::Record,
        values::{FlowSeed, TranscriptHash},
    },
};

/// Port: one transaction of one contact. The caller builds it knowing which, and, for
/// an envelope, the slots and the keys of its two blobs.
///
/// The sender of a mail that was not confirmed sends it again with the same `msg_id`
/// (SW-119). The store removes the duplicate: a `msg_id` that it already holds or has
/// delivered **for this contact** is neither stored nor shown again, before or after
/// [`ContactEffect::Confirmed`], a restart, or the deletion of the mail by the user. So
/// it remembers the names until the contact is closed. The rest of the transaction does
/// not change: the state is saved, the ACK_DELETEs are queued, and a duplicate of a
/// delivered mail is confirmed to the sender once more, because the first confirmation
/// may be lost. What was dropped or was [`Disposition::Protocol`] does not count.
///
/// Every kind of content may carry confirmations ([`Content::confirmed`]). The store
/// processes those of **every** message that it is given, delivered, held or protocol:
/// also of a duplicate, which may carry others than the first copy, and at once, without
/// waiting for [`ContactEffect::Confirmed`]. Mail does not come out of the contact, so
/// nobody else sees them. A confirmation counts only for mail sent to this contact, and
/// more than once is as once. One that matches nothing is ignored, silently: a pending
/// contact never sent mail, so there it is so for all of them.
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
    ///
    /// If the contact ends because of a message that came after the limit
    /// ([`NotReceived::Over`](super::NotReceived::Over)), the ACK_DELETEs of its blob are
    /// queued in this transaction and never before it. Otherwise, after a crash and with
    /// a clock that went back, the mail would be lost with the contact still pending.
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
    /// Mail of a confirmed contact: give it to the user, unless this name was already
    /// held or delivered. It can be confirmed to the sender in both cases.
    Deliver {
        /// `msg_id`.
        id: &'a MessageId,
        /// The mail.
        content: &'a Content,
    },
    /// Mail of a pending contact: keep it encrypted, neither shown nor announced, nor
    /// confirmed to the sender. Nothing, if this name is already held.
    Hold {
        /// `msg_id`.
        id: &'a MessageId,
        /// The mail.
        content: &'a Content,
    },
    /// RESEED, confirmations or filler: never for the user, whatever the contact is.
    Protocol(&'a Content),
    /// Authentic, but not a content of this version. Nothing to keep.
    Drop,
}
