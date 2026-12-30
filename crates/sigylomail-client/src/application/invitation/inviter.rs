use std::fmt;

use rand_core::CryptoRng;
use sigylowire_core::SlotDay;
use thiserror::Error;
use zeroize::Zeroizing;

use super::ports::{InvitationChange, InvitationSchedule, InvitationStore};
use crate::{
    application::{
        contact::{ContactStore, Content, Opened},
        draw,
        session::{
            DiffieHellman, InvitationKeys, NewAcceptance, NotAccepted, Session, SessionKem,
            SessionSuite,
        },
    },
    core::{
        invitation::{
            card::ReplyCard,
            expiry::Expiry,
            layout::OFFER_LEN,
            offered::Invitation,
            outcome::{CardRefusal, InvalidExpiry, RefusedReply},
            values::{InvitationFlowSecret, InvitationSecret, InviterRandom, Mode, Source},
        },
        session::{
            codec::{Kind, Reader, join_secret, save},
            envelope::Envelope,
            outcome::CorruptRecord,
            record::Record,
        },
    },
};

/// An invitation at the inviter, saved and open until a reply is accepted, a
/// different card is scanned or its days end.
pub struct IssuedInvitation {
    invitation: Invitation,
    random: InviterRandom,
    /// Boxed, because a refusal gives the whole invitation back.
    keys: Box<InvitationKeys>,
    /// Only in person, and only once scanned.
    card: Option<ReplyCard>,
}

impl IssuedInvitation {
    /// A new invitation, with secrets and keys of its own (SW-131). Draws `inv`,
    /// `ra`, then the keys of the block, then saves: nobody sees it before that.
    ///
    /// # Errors
    ///
    /// [`IssueError`]. Nothing of the invitation is left.
    pub fn issue<S: InvitationSchedule + DiffieHellman + SessionKem, T: InvitationStore>(
        suite: &S,
        store: &mut T,
        mode: Mode,
        expiry: SlotDay,
        today: SlotDay,
        rng: &mut impl CryptoRng,
    ) -> Result<Self, IssueError<T::Error>> {
        let expiry = Expiry::new(expiry)
            .filter(|expiry| expiry.may_be_issued(today))
            .ok_or(InvalidExpiry)?;
        let secret = InvitationSecret::new(draw(rng));
        let random = InviterRandom::new(draw(rng));
        let keys = Box::new(InvitationKeys::generate(suite, today, rng));
        let block = keys.block().encode();
        let auth = suite.auth_hash(mode.version_and_flags(), expiry.day(), &random, &block);
        let invitation = Invitation { mode, expiry, secret, auth };
        let issued = Self { invitation, random, keys, card: None };
        store.commit(InvitationChange::Issued(&issued.export())).map_err(IssueError::Store)?;
        Ok(issued)
    }

    /// What to show or to send.
    #[must_use]
    pub fn invitation(&self) -> &Invitation {
        &self.invitation
    }

    /// `ra | block`, the same bytes every time (SW-131). `ra` is secret: the copy is
    /// wiped when it is dropped.
    #[must_use]
    pub fn offer(&self) -> Box<Zeroizing<[u8; OFFER_LEN]>> {
        join_secret(&[self.random.as_bytes(), self.keys.block().encode().as_slice()])
    }

    /// Takes a scanned reply card and saves what it changes. A different one from the
    /// card already scanned ends the invitation (SW-141).
    ///
    /// # Errors
    ///
    /// [`ScanError`]. The checks are, in this order: day, mode, source, card.
    pub fn scan<T: InvitationStore>(
        self,
        suite: &impl InvitationSchedule,
        store: &mut T,
        card: &[u8],
        source: Source,
        today: SlotDay,
    ) -> Result<Scanned, ScanError<T::Error>> {
        let card = match self.read_card(suite, card, source, today) {
            Ok(card) => card,
            Err(cause) => return Err(ScanError::Refused { invitation: self, cause }),
        };
        match &self.card {
            None => {
                let scanned = Self { card: Some(card), ..self };
                match store.commit(InvitationChange::CardScanned(&scanned.export())) {
                    Ok(()) => Ok(Scanned::Ready(scanned)),
                    Err(error) => {
                        let invitation = Self { card: None, ..scanned };
                        Err(ScanError::NotSaved { invitation, error })
                    }
                }
            }
            Some(first) if first.matches(&card) => Ok(Scanned::Ready(self)),
            Some(_) => {
                let flows = suite.flow_secret(&self.invitation.secret);
                let ended = Cancellation { flows, expiry: self.invitation.expiry() };
                // The keys, `inv` and `conf` go, whatever the store answers.
                drop(self);
                match ended.commit(store) {
                    Ok(()) => Ok(Scanned::Cancelled),
                    Err(NotCancelled { cancellation, error }) => {
                        Err(ScanError::NotCancelled { cancellation, error })
                    }
                }
            }
        }
    }

    fn read_card(
        &self,
        suite: &impl InvitationSchedule,
        card: &[u8],
        source: Source,
        today: SlotDay,
    ) -> Result<ReplyCard, CardRefusal> {
        if self.is_over(today) {
            return Err(CardRefusal::Over);
        }
        if self.invitation.mode == Mode::Remote {
            return Err(CardRefusal::Remote);
        }
        if source != Source::Camera {
            return Err(CardRefusal::NotFromCamera);
        }
        ReplyCard::parse(suite, card, &self.invitation.auth).map_err(|_| CardRefusal::Malformed)
    }

    /// Opens a session with a message read in `inv/B`. All the checks and the handshake
    /// are on these same bytes, and in person only the keys of the scanned card pass
    /// (SW-141). The order is: day, a card scanned, envelope of step 0, its keys, the
    /// handshake.
    ///
    /// # Errors
    ///
    /// [`Unaccepted`], with the invitation unchanged. After [`RefusedReply::Suite`] there
    /// must be no ACK_DELETE of the blob: it is tried again.
    pub fn accept<S: InvitationSchedule + SessionSuite>(
        self,
        suite: &S,
        message: &[u8],
        today: SlotDay,
    ) -> Result<AcceptedReply, Unaccepted<RefusedReply>> {
        if let Err(error) = self.check_reply(suite, message, today) {
            return Err(Unaccepted { invitation: self, error });
        }
        let Self { invitation, random, keys, card } = self;
        let oob = invitation.oob_secret(suite, card.as_ref());
        let accepted = Session::accept(suite, *keys, &invitation.auth, &oob, message, today);
        let rest = WithoutKeys { invitation, random, card };
        match accepted {
            Ok(session) => Ok(AcceptedReply { session, rest }),
            Err(NotAccepted { keys, error }) => {
                Err(Unaccepted { invitation: rest.with(keys), error: error.into() })
            }
        }
    }

    fn check_reply(
        &self,
        suite: &impl InvitationSchedule,
        message: &[u8],
        today: SlotDay,
    ) -> Result<(), RefusedReply> {
        if self.is_over(today) {
            return Err(RefusedReply::Over);
        }
        if self.invitation.mode == Mode::InPerson && self.card.is_none() {
            return Err(RefusedReply::NoCardYet);
        }
        let reply = Envelope::parse(message).map_err(|_| RefusedReply::NotAReply)?;
        let (identity, ephemeral) = reply.replier_keys().ok_or(RefusedReply::NotAReply)?;
        if self.card.as_ref().is_some_and(|card| !card.is_of(suite, &identity, &ephemeral)) {
            return Err(RefusedReply::NotTheCard);
        }
        Ok(())
    }

    /// Whether the day after the expiry day has ended: the keys must go (SW-132).
    #[must_use]
    pub fn is_over(&self, today: SlotDay) -> bool {
        self.invitation.expiry.is_over(today)
    }

    /// The form to save.
    pub(super) fn export(&self) -> Record {
        save(Kind::IssuedInvitation, |sink| {
            sink.put(self.invitation.head().as_slice());
            sink.put(self.random.as_bytes());
            self.keys.write(sink);
            sink.flag(self.card.is_some());
            if let Some(card) = &self.card {
                sink.put(card.head().as_slice());
            }
        })
    }

    /// Reads the saved form.
    ///
    /// # Errors
    ///
    /// [`CorruptRecord`] if this version did not write it.
    pub fn import(record: &Record) -> Result<Self, CorruptRecord> {
        Reader::whole(record, Kind::IssuedInvitation, Self::read).ok_or(CorruptRecord)
    }

    fn read(reader: &mut Reader<'_>) -> Option<Self> {
        let invitation = Invitation::read(reader.take()?)?;
        let random = InviterRandom::new(reader.secret()?);
        let keys = Box::new(InvitationKeys::read(reader)?);
        let card = if reader.flag()? { Some(ReplyCard::read(reader.take()?)?) } else { None };
        // A remote invitation never takes a card.
        let possible = invitation.mode == Mode::InPerson || card.is_none();
        possible.then_some(Self { invitation, random, keys, card })
    }
}

/// Why no invitation was issued.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum IssueError<E> {
    /// The expiry day is below 30, in the past or more than 29 days away (SW-130).
    #[error(transparent)]
    Expiry(#[from] InvalidExpiry),
    /// The store did not save.
    #[error("the store failed")]
    Store(#[source] E),
}

/// What a valid reply card has done. It is saved.
#[must_use = "without the invitation no reply is accepted"]
pub enum Scanned {
    /// The invitation accepts the reply of this card, scanned now or before.
    Ready(IssuedInvitation),
    /// It was a different card: the invitation has ended (SW-141).
    Cancelled,
}

/// Why a scan did not complete. Its `Debug` shows only the cause.
#[derive(Error)]
pub enum ScanError<E> {
    /// The card changes nothing.
    #[error("reply card refused")]
    Refused {
        /// The invitation, as it was.
        invitation: IssuedInvitation,
        /// The cause.
        #[source]
        cause: CardRefusal,
    },
    /// The first card was not saved.
    #[error("the store did not save the card")]
    NotSaved {
        /// The invitation, still without a card.
        invitation: IssuedInvitation,
        /// The cause.
        #[source]
        error: E,
    },
    /// The invitation has ended, but the store still has it.
    #[error("the store did not cancel the invitation")]
    NotCancelled {
        /// To be committed again.
        cancellation: Cancellation,
        /// The cause.
        #[source]
        error: E,
    },
}

impl<E: fmt::Debug> fmt::Debug for ScanError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (name, cause): (_, &dyn fmt::Debug) = match self {
            Self::Refused { cause, .. } => ("Refused", cause),
            Self::NotSaved { error, .. } => ("NotSaved", error),
            Self::NotCancelled { error, .. } => ("NotCancelled", error),
        };
        f.debug_struct(name).field("cause", cause).finish_non_exhaustive()
    }
}

/// An invitation that a different card has ended, and that the store has not deleted
/// yet. Neither keys, nor `inv`, nor `conf` are left in it (SW-141).
#[must_use = "until `commit` the store still has the invitation"]
pub struct Cancellation {
    flows: InvitationFlowSecret,
    expiry: SlotDay,
}

impl Cancellation {
    /// Deletes the invitation. Only `pinv` and the expiry day remain.
    ///
    /// # Errors
    ///
    /// [`NotCancelled`]: try again.
    pub fn commit<T: InvitationStore>(self, store: &mut T) -> Result<(), NotCancelled<T::Error>> {
        let change = InvitationChange::Cancelled { flows: &self.flows, expiry: self.expiry };
        store.commit(change).map_err(|error| NotCancelled { cancellation: self, error })
    }
}

/// A cancellation that the store did not save. Its `Debug` shows only the error.
pub struct NotCancelled<E> {
    /// To be committed again.
    pub cancellation: Cancellation,
    /// The cause.
    pub error: E,
}

impl<E: fmt::Debug> fmt::Debug for NotCancelled<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NotCancelled").field("error", &self.error).finish_non_exhaustive()
    }
}

/// What is left of an invitation while its keys are in the handshake.
struct WithoutKeys {
    invitation: Invitation,
    random: InviterRandom,
    card: Option<ReplyCard>,
}

impl WithoutKeys {
    fn with(self, keys: InvitationKeys) -> IssuedInvitation {
        let Self { invitation, random, card } = self;
        IssuedInvitation { invitation, random, keys: Box::new(keys), card }
    }
}

/// A reply that opens a session, not saved yet. It shows neither of them.
#[must_use = "without `commit` there is no session"]
pub struct AcceptedReply {
    session: NewAcceptance,
    rest: WithoutKeys,
}

impl AcceptedReply {
    /// Saves the contact and the first message, then releases them. If the invitation is
    /// remote the contact is pending, and the message does not come out even if there
    /// is something to hold (SW-143). In person it comes out as from
    /// [`Contact::receive`](crate::contact::Contact::receive): not if it is mail or
    /// malformed. The invitation ends here: the transaction does the deletions of SW-138.
    ///
    /// # Errors
    ///
    /// [`Unaccepted`] with the error of the store, and the invitation as it was.
    pub fn commit<T: ContactStore>(
        self,
        store: &mut T,
    ) -> Result<(Opened, Option<Content>), Unaccepted<T::Error>> {
        let Self { session, rest } = self;
        let born = (rest.invitation.mode, rest.invitation.expiry);
        Opened::accepted(session, born, store).map_err(|NotAccepted { keys, error }| Unaccepted {
            invitation: rest.with(keys),
            error,
        })
    }
}

/// An invitation that opened no session, and why. It is still good. Its `Debug` shows
/// only the cause.
pub struct Unaccepted<E> {
    /// The invitation, as it was.
    pub invitation: IssuedInvitation,
    /// The cause.
    pub error: E,
}

impl<E: fmt::Debug> fmt::Debug for Unaccepted<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Unaccepted").field("error", &self.error).finish_non_exhaustive()
    }
}
