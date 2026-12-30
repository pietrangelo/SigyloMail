use std::fmt;

use rand_core::CryptoRng;
use sigylowire_core::SlotDay;
use thiserror::Error;

use super::{
    bridge::{Bridge, record},
    ports::{ContactChange, ContactEffect, ContactStore},
};
use crate::{
    application::{
        invitation::InvitationSchedule,
        session::{NewAcceptance, NewReply, NotAccepted, Session, SessionSuite},
    },
    core::{
        contact::{
            content::{Content, MessageId},
            status::{Limit, Status},
        },
        invitation::{expiry::Expiry, safety::SafetyCode, values::Mode},
        session::{
            codec::{Kind, Reader},
            envelope::Envelope,
            outcome::{CorruptRecord, ReceiveError, Refusal, SendError, SuiteFailure},
            record::Record,
        },
    },
};

/// The contact that an invitation opens, by its mode. The caller does not choose.
#[must_use = "it is the only owner of the session"]
pub enum Opened {
    /// Remote: the user has not compared the safety code yet (SW-143).
    Pending(PendingContact),
    /// In person, or confirmed since then.
    Confirmed(Contact),
}

/// Filler with a `msg_id` of its own. Takes one fill of 16 bytes.
pub fn filler(rng: &mut impl CryptoRng) -> Content {
    let mut id = [0; 16];
    rng.fill_bytes(&mut id);
    Content::filler(MessageId::new(id))
}

impl Opened {
    fn of(session: Session, status: Status) -> Self {
        let (latest, session) = (session.today(), Box::new(session));
        match status {
            Status::Pending { limit, held } => {
                Self::Pending(PendingContact { session, limit, held, latest })
            }
            Status::Confirmed => Self::Confirmed(Contact { session }),
        }
    }

    /// Commits the reply to an invitation of this mode.
    pub(crate) fn replied<T: ContactStore>(
        reply: NewReply,
        invitation: (Mode, Expiry),
        store: &mut T,
    ) -> Result<(Self, Envelope), T::Error> {
        let mut bridge = Bridge::new(store, Status::born(invitation));
        let (session, envelope) = reply.commit(&mut bridge)?;
        Ok((Self::of(session, bridge.status), envelope))
    }

    /// Commits the first message at the inviter. Its content comes out as from
    /// [`Contact::receive`], and never from a pending contact.
    pub(crate) fn accepted<T: ContactStore>(
        accepted: NewAcceptance,
        invitation: (Mode, Expiry),
        store: &mut T,
    ) -> Result<(Self, Option<Content>), NotAccepted<T::Error>> {
        let mut bridge = Bridge::new(store, Status::born(invitation));
        let (session, _) = accepted.commit(&mut bridge)?;
        Ok((Self::of(session, bridge.status), bridge.released))
    }

    /// Reads the saved form. A pending contact never comes back confirmed. It cannot
    /// tell that the limit was moved by a few days, or whether something is held.
    ///
    /// # Errors
    ///
    /// [`CorruptRecord`] if this version did not write it, or if no contact can have
    /// that limit.
    pub fn import(record: &Record) -> Result<Self, CorruptRecord> {
        Reader::whole(record, Kind::Contact, |reader| {
            let status = Status::read(reader)?;
            let session = Session::import(&reader.record()).ok()?;
            status.is_possible(session.today()).then(|| Self::of(session, status))
        })
        .ok_or(CorruptRecord)
    }
}

/// A contact born from a remote invitation, until its user confirms the comparison of
/// the safety code (SW-134). It has no operation for writing, and does not say what
/// comes in (SW-143).
#[must_use = "it is the only owner of the session"]
pub struct PendingContact {
    /// Boxed, because a refusal gives the whole contact back.
    session: Box<Session>,
    limit: Limit,
    held: bool,
    /// The last day seen: the clock going back does not reopen anything.
    latest: SlotDay,
}

impl PendingContact {
    fn status(&self) -> Status {
        Status::Pending { limit: self.limit, held: self.held }
    }

    /// Whether the limit has passed today, or on any day already seen.
    fn is_over(&mut self, today: SlotDay) -> bool {
        self.latest = self.latest.max(today);
        self.limit.has_passed(self.latest)
    }

    /// Sends a message that says nothing. It is all that a pending contact can send,
    /// and it confirms nothing. Fills of `rng`: 16 bytes, then those of
    /// [`Session::send`](crate::session::Session::send).
    ///
    /// # Errors
    ///
    /// [`ContactError`]: nothing was sent.
    pub fn filler<S: SessionSuite, T: ContactStore>(
        &mut self,
        suite: &S,
        store: &mut T,
        today: SlotDay,
        rng: &mut impl CryptoRng,
    ) -> Result<Envelope, ContactError<SendError, T::Error>> {
        if self.is_over(today) {
            return Err(ContactError::Over);
        }
        let filler = filler(rng);
        Bridge::new(store, self.status()).send(&mut self.session, suite, &filler, rng)
    }

    /// The last envelope once more, when it is due (SW-119): as for any other contact.
    ///
    /// # Errors
    ///
    /// [`ContactError`]: nothing was deposited.
    pub fn deposit_again<T: ContactStore>(
        &mut self,
        store: &mut T,
        today: SlotDay,
    ) -> Result<Option<Envelope>, ContactError<SendError, T::Error>> {
        if self.is_over(today) {
            return Err(ContactError::Over);
        }
        let bridge = Bridge::new(store, self.status());
        bridge.deposit_again(&mut self.session).map_err(ContactError::Store)
    }

    /// Opens and saves the content of an opened blob. The answer is the same whatever
    /// it says: mail is held, neither shown nor announced (SW-143).
    ///
    /// # Errors
    ///
    /// [`NotReceived`], which also says when the ACK_DELETE of the blob is due (SW-061).
    pub fn receive<S: SessionSuite, T: ContactStore>(
        mut self,
        suite: &S,
        store: &mut T,
        message: &[u8],
        today: SlotDay,
    ) -> Result<Self, NotReceived<T::Error>> {
        if self.is_over(today) {
            return Err(NotReceived::Over { closing: self.close(Unread::Unknown) });
        }
        let mut bridge = Bridge::new(store, self.status());
        let incoming = match self.session.receive(suite, message) {
            Ok(incoming) => incoming,
            Err(ReceiveError::Refused(error)) => {
                return Err(NotReceived::Refused { contact: self, error });
            }
            Err(ReceiveError::Suite(error)) => {
                return Err(NotReceived::Suite { contact: self, error });
            }
        };
        if let Err(error) = incoming.commit(&mut bridge) {
            return Err(NotReceived::NotSaved { contact: self, error });
        }
        self.held = matches!(bridge.status, Status::Pending { held: true, .. });
        Ok(self)
    }

    /// The peer is at the cap of its step and waits for a message: a
    /// [`filler`](Self::filler) is enough (SW-124).
    #[must_use]
    pub fn reply_due(&self) -> bool {
        self.session.reply_due()
    }

    /// The code to compare with the other side, not inside this conversation (SW-134).
    ///
    /// # Errors
    ///
    /// [`SuiteFailure`]: never a code that was not derived.
    pub fn safety_code(&self, suite: &impl InvitationSchedule) -> Result<SafetyCode, SuiteFailure> {
        SafetyCode::of(suite, self.session.transcript_hash())
    }

    /// The user says that the codes are the same. What was held is delivered in the same
    /// transaction, and only then can it be confirmed to the sender.
    ///
    /// # Errors
    ///
    /// [`NotConfirmed`], with the contact still pending.
    pub fn confirm<T: ContactStore>(
        mut self,
        store: &mut T,
        today: SlotDay,
    ) -> Result<Contact, NotConfirmed<T::Error>> {
        if self.is_over(today) {
            return Err(NotConfirmed { contact: self, error: ConfirmError::Over });
        }
        let contact = &record(Status::Confirmed, &self.session.export());
        let change = ContactChange::Saved { contact, effect: ContactEffect::Confirmed };
        match store.commit(change) {
            Ok(()) => Ok(Contact { session: self.session }),
            Err(error) => Err(NotConfirmed { contact: self, error: ConfirmError::Store(error) }),
        }
    }

    /// The user says that the codes differ: the contact is closed (SW-144).
    ///
    /// # Errors
    ///
    /// [`NotClosed`]: the contact has ended, but the store still has it.
    pub fn differs<T: ContactStore>(self, store: &mut T) -> Result<Closed, NotClosed<T::Error>> {
        self.close(Unread::Nothing).commit(store)
    }

    /// Begins a day. After the limit the contact is closed (SW-144).
    ///
    /// # Errors
    ///
    /// [`NewDayError`], with what is left of the contact.
    pub fn new_day<T: ContactStore>(
        mut self,
        store: &mut T,
        today: SlotDay,
    ) -> Result<DayBegun, NewDayError<T::Error>> {
        if self.is_over(today) {
            return match self.close(Unread::Nothing).commit(store) {
                Ok(closed) => Ok(DayBegun::Closed(closed)),
                Err(NotClosed { closing, error }) => Err(NewDayError::NotClosed { closing, error }),
            };
        }
        let mut bridge = Bridge::new(store, self.status());
        match self.session.new_day(today, &mut bridge) {
            Ok(()) => Ok(DayBegun::Pending(self)),
            Err(error) => Err(NewDayError::NotSaved { contact: self, error }),
        }
    }

    /// The session ends here, whether or not the store deletes it. `otherwise` is what to
    /// say if nothing is held.
    fn close(self, otherwise: Unread) -> Closing {
        Closing { unread: if self.held { Unread::Mail } else { otherwise } }
    }
}

/// Someone the user can write to: met in person, or confirmed (SW-143).
#[must_use = "it is the only owner of the session"]
pub struct Contact {
    session: Box<Session>,
}

impl Contact {
    /// Sends a content. Fills of `rng`: those of
    /// [`Session::send`](crate::session::Session::send).
    ///
    /// # Errors
    ///
    /// [`ContactError`], never `Over`: nothing was sent.
    pub fn write<S: SessionSuite, T: ContactStore>(
        &mut self,
        suite: &S,
        store: &mut T,
        content: &Content,
        rng: &mut impl CryptoRng,
    ) -> Result<Envelope, ContactError<SendError, T::Error>> {
        Bridge::new(store, Status::Confirmed).send(&mut self.session, suite, content, rng)
    }

    /// Sends a message that says nothing, with the fills of [`PendingContact::filler`].
    ///
    /// # Errors
    ///
    /// As [`write`](Self::write).
    pub fn filler<S: SessionSuite, T: ContactStore>(
        &mut self,
        suite: &S,
        store: &mut T,
        rng: &mut impl CryptoRng,
    ) -> Result<Envelope, ContactError<SendError, T::Error>> {
        let filler = filler(rng);
        self.write(suite, store, &filler, rng)
    }

    /// The last envelope once more, when it is due (SW-119).
    ///
    /// # Errors
    ///
    /// That of the store: nothing was deposited.
    pub fn deposit_again<T: ContactStore>(
        &mut self,
        store: &mut T,
    ) -> Result<Option<Envelope>, T::Error> {
        Bridge::new(store, Status::Confirmed).deposit_again(&mut self.session)
    }

    /// Opens and saves the content of an opened blob. What is not for the user comes out:
    /// RESEED, confirmations, filler. Mail does not, because only the store knows
    /// whether it is a duplicate: it delivers it. `None` for mail and for an authentic but
    /// malformed message.
    ///
    /// # Errors
    ///
    /// [`ReceiveFailure`]: the contact is as before. It also says whether the ACK_DELETE
    /// of the blob is due (SW-061).
    pub fn receive<S: SessionSuite, T: ContactStore>(
        &mut self,
        suite: &S,
        store: &mut T,
        message: &[u8],
    ) -> Result<Option<Content>, ReceiveFailure<T::Error>> {
        let mut bridge = Bridge::new(store, Status::Confirmed);
        let incoming = self.session.receive(suite, message)?;
        incoming.commit(&mut bridge).map_err(ReceiveFailure::NotSaved)?;
        Ok(bridge.released)
    }

    /// The peer is at the cap of its step and waits for a message, if only a
    /// [`filler`](Self::filler) (SW-124).
    #[must_use]
    pub fn reply_due(&self) -> bool {
        self.session.reply_due()
    }

    /// The code, which can be compared again at any time.
    ///
    /// # Errors
    ///
    /// [`SuiteFailure`]: never a code that was not derived.
    pub fn safety_code(&self, suite: &impl InvitationSchedule) -> Result<SafetyCode, SuiteFailure> {
        SafetyCode::of(suite, self.session.transcript_hash())
    }

    /// Begins a day. No day closes a confirmed contact.
    ///
    /// # Errors
    ///
    /// That of the store: the contact is as before.
    pub fn new_day<T: ContactStore>(
        &mut self,
        store: &mut T,
        today: SlotDay,
    ) -> Result<(), T::Error> {
        self.session.new_day(today, &mut Bridge::new(store, Status::Confirmed))
    }
}

/// Why an operation of a contact did nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum ContactError<C, E> {
    /// The contact is still pending after its last day: it can only be closed (SW-144).
    #[error("the contact was not confirmed in time")]
    Over,
    /// The session refused.
    #[error("the session refused")]
    Session(#[source] C),
    /// The store did not save.
    #[error("the store failed")]
    Store(#[source] E),
}

/// Why a confirmed contact received nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum ReceiveFailure<E> {
    /// The session refused. The ACK_DELETE of the blob is due all the same.
    #[error("the session refused")]
    Refused(#[source] Refusal),
    /// A library failed, and nobody knows what the message is. There must be no
    /// ACK_DELETE: the same message may open at the next try.
    #[error("a library failed")]
    Suite(#[source] SuiteFailure),
    /// The store did not save. There must be no ACK_DELETE.
    #[error("the store failed")]
    NotSaved(#[source] E),
}

impl<E> From<ReceiveError> for ReceiveFailure<E> {
    fn from(error: ReceiveError) -> Self {
        match error {
            ReceiveError::Refused(refusal) => Self::Refused(refusal),
            ReceiveError::Suite(failure) => Self::Suite(failure),
        }
    }
}

/// Why a pending contact received nothing. Its `Debug` shows only the cause.
#[derive(Error)]
pub enum NotReceived<E> {
    /// The session refused. The ACK_DELETE of the blob is due all the same.
    #[error("the session refused")]
    Refused {
        /// The contact, as it was.
        contact: PendingContact,
        /// The cause.
        #[source]
        error: Refusal,
    },
    /// A library failed, and nobody knows what the message is. There must be no
    /// ACK_DELETE: the same message may open at the next try.
    #[error("a library failed")]
    Suite {
        /// The contact, as it was.
        contact: PendingContact,
        /// The cause.
        #[source]
        error: SuiteFailure,
    },
    /// The store did not save. There must be no ACK_DELETE.
    #[error("the store failed")]
    NotSaved {
        /// The contact, as it was.
        contact: PendingContact,
        /// The cause.
        #[source]
        error: E,
    },
    /// The limit has passed and the message was not opened. The ACK_DELETE of the blob
    /// goes in the transaction of this closing, never before it (SW-061, SW-144).
    #[error("the contact was not confirmed in time")]
    Over {
        /// To be committed at once.
        closing: Closing,
    },
}

impl<E: fmt::Debug> fmt::Debug for NotReceived<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (name, error): (_, &dyn fmt::Debug) = match self {
            Self::Refused { error, .. } => ("Refused", error),
            Self::Suite { error, .. } => ("Suite", error),
            Self::NotSaved { error, .. } => ("NotSaved", error),
            Self::Over { .. } => return f.write_str("Over"),
        };
        f.debug_struct(name).field("error", error).finish_non_exhaustive()
    }
}

/// Why a contact was not confirmed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum ConfirmError<E> {
    /// It is too late (SW-144).
    #[error("the contact was not confirmed in time")]
    Over,
    /// The store did not save.
    #[error("the store failed")]
    Store(#[source] E),
}

/// A contact that stays pending, and why. Its `Debug` shows only the cause.
pub struct NotConfirmed<E> {
    /// The contact, as it was.
    pub contact: PendingContact,
    /// The cause.
    pub error: ConfirmError<E>,
}

impl<E: fmt::Debug> fmt::Debug for NotConfirmed<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NotConfirmed").field("error", &self.error).finish_non_exhaustive()
    }
}

/// A pending contact after the beginning of a day.
#[must_use = "it may be the only owner of the session"]
pub enum DayBegun {
    /// There is still time.
    Pending(PendingContact),
    /// The limit has passed.
    Closed(Closed),
}

/// Why a day did not begin. Its `Debug` shows only the cause.
#[derive(Error)]
pub enum NewDayError<E> {
    /// The day was not saved.
    #[error("the store did not save the day")]
    NotSaved {
        /// The contact, as it was.
        contact: PendingContact,
        /// The cause.
        #[source]
        error: E,
    },
    /// The limit has passed, but the store still has the contact.
    #[error("the store did not close the contact")]
    NotClosed {
        /// To be committed again.
        closing: Closing,
        /// The cause.
        #[source]
        error: E,
    },
}

impl<E: fmt::Debug> fmt::Debug for NewDayError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (name, error) = match self {
            Self::NotSaved { error, .. } => ("NotSaved", error),
            Self::NotClosed { error, .. } => ("NotClosed", error),
        };
        f.debug_struct(name).field("error", error).finish_non_exhaustive()
    }
}

/// A contact that has ended and that the store has not deleted yet. The session is no
/// longer in it.
#[must_use = "until `commit` the store still has the contact"]
pub struct Closing {
    unread: Unread,
}

impl Closing {
    /// Deletes the contact (SW-144).
    ///
    /// # Errors
    ///
    /// [`NotClosed`]: try again.
    pub fn commit<T: ContactStore>(self, store: &mut T) -> Result<Closed, NotClosed<T::Error>> {
        match store.commit(ContactChange::Closed) {
            Ok(()) => Ok(Closed { unread: self.unread }),
            Err(error) => Err(NotClosed { closing: self, error }),
        }
    }
}

/// A closing that the store did not save. Its `Debug` shows only the error.
pub struct NotClosed<E> {
    /// To be committed again.
    pub closing: Closing,
    /// The cause.
    pub error: E,
}

impl<E: fmt::Debug> fmt::Debug for NotClosed<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NotClosed").field("error", &self.error).finish_non_exhaustive()
    }
}

/// A contact that is no more. A new invitation is needed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Closed {
    /// What nobody will read: the user is told (SW-144).
    pub unread: Unread,
}

/// What a contact had for its user when it was closed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unread {
    /// Nothing was held.
    Nothing,
    /// Nothing was held, but a message came after the limit. It was never opened, so
    /// nobody knows whether it was mail.
    Unknown,
    /// Some mail was held, whatever came after the limit.
    Mail,
}
