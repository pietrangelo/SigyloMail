use std::fmt;

use rand_core::CryptoRng;
use sigylowire_core::SlotDay;
use thiserror::Error;

use super::ports::{InvitationChange, InvitationSchedule, InvitationStore};
use crate::{
    application::{
        draw,
        session::{DiffieHellman, InvitationKeys, SessionKem},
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
            codec::{Kind, Reader, join, save},
            envelope::Envelope,
            outcome::CorruptRecord,
            record::Record,
            values::OobSecret,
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
    /// `ra`, then the keys of the block.
    ///
    /// # Errors
    ///
    /// [`InvalidExpiry`] unless `expiry` is at least 30 and from `today` to 29 days
    /// later (SW-130).
    pub fn issue<S: InvitationSchedule + DiffieHellman + SessionKem>(
        suite: &S,
        mode: Mode,
        expiry: SlotDay,
        today: SlotDay,
        rng: &mut impl CryptoRng,
    ) -> Result<NewInvitation, InvalidExpiry> {
        let expiry = Expiry::new(expiry)
            .filter(|expiry| expiry.may_be_issued(today))
            .ok_or(InvalidExpiry)?;
        let secret = InvitationSecret::new(draw(rng));
        let random = InviterRandom::new(draw(rng));
        let keys = Box::new(InvitationKeys::generate(suite, today, rng));
        let block = keys.block().encode();
        let auth = suite.auth_hash(mode.version_and_flags(), expiry.day(), &random, &block);
        let invitation = Invitation { mode, expiry, secret, auth };
        Ok(NewInvitation(Self { invitation, random, keys, card: None }))
    }

    /// What to show or to send.
    #[must_use]
    pub fn invitation(&self) -> &Invitation {
        &self.invitation
    }

    /// `ra | block`, the same bytes every time (SW-131).
    #[must_use]
    pub fn offer(&self) -> Box<[u8; OFFER_LEN]> {
        join(&[self.random.as_bytes(), self.keys.block().encode().as_slice()])
    }

    /// Takes a scanned reply card. A different one from the card already scanned
    /// ends the invitation (SW-141).
    ///
    /// # Errors
    ///
    /// [`RefusedCard`], with the invitation unchanged.
    pub fn scan(
        self,
        suite: &impl InvitationSchedule,
        card: &[u8],
        source: Source,
    ) -> Result<Scanned, RefusedCard> {
        let card = match self.read_card(suite, card, source) {
            Ok(card) => card,
            Err(cause) => return Err(RefusedCard { invitation: self, cause }),
        };
        Ok(match &self.card {
            None => Scanned::First(NewScan(Self { card: Some(card), ..self })),
            Some(first) if first.matches(&card) => Scanned::Same(self),
            Some(_) => {
                let flows = suite.flow_secret(&self.invitation.secret);
                Scanned::Different(Cancellation { invitation: self, flows })
            }
        })
    }

    fn read_card(
        &self,
        suite: &impl InvitationSchedule,
        card: &[u8],
        source: Source,
    ) -> Result<ReplyCard, CardRefusal> {
        if self.invitation.mode == Mode::Remote {
            return Err(CardRefusal::Remote);
        }
        if source != Source::Camera {
            return Err(CardRefusal::NotFromCamera);
        }
        ReplyCard::parse(suite, card, &self.invitation.auth).map_err(|_| CardRefusal::Malformed)
    }

    /// The secret for the handshake with this reply, which must be of step 0. In
    /// person it exists only for the keys of the card already scanned (SW-141), and
    /// the missing card is the first thing checked.
    ///
    /// # Errors
    ///
    /// [`RefusedReply`]. The invitation is not consumed.
    pub fn secret_for(
        &self,
        suite: &impl InvitationSchedule,
        reply: &Envelope,
    ) -> Result<OobSecret, RefusedReply> {
        if self.invitation.mode == Mode::InPerson && self.card.is_none() {
            return Err(RefusedReply::NoCardYet);
        }
        let (identity, ephemeral) = reply.replier_keys().ok_or(RefusedReply::NotAReply)?;
        if let Some(card) = &self.card
            && !card.digest.matches(&suite.card_digest(&identity, &ephemeral))
        {
            return Err(RefusedReply::NotTheCard);
        }
        Ok(self.invitation.oob_secret(suite, self.card.as_ref()))
    }

    /// Whether the day after the expiry day has ended: the keys must go (SW-132).
    #[must_use]
    pub fn is_over(&self, today: SlotDay) -> bool {
        self.invitation.expiry.is_over(today)
    }

    /// The form to save.
    #[must_use]
    pub fn export(&self) -> Record {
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

/// An invitation that nobody has seen, because it is not saved yet.
pub struct NewInvitation(IssuedInvitation);

impl NewInvitation {
    /// Saves it. Only now it can be shown and deposited.
    ///
    /// # Errors
    ///
    /// That of the store. Nothing of the invitation is left.
    pub fn commit<T: InvitationStore>(self, store: &mut T) -> Result<IssuedInvitation, T::Error> {
        store.commit(InvitationChange::Issued(&self.0.export()))?;
        Ok(self.0)
    }
}

/// A valid reply card.
pub enum Scanned {
    /// The first one: to be saved before any reply is read.
    First(NewScan),
    /// The one already scanned. Nothing changes.
    Same(IssuedInvitation),
    /// Another one: the invitation ends here (SW-141).
    Different(Cancellation),
}

/// The first card of an invitation, not saved yet.
pub struct NewScan(IssuedInvitation);

impl NewScan {
    /// Saves the card. Only now the invitation accepts its reply.
    ///
    /// # Errors
    ///
    /// [`NotSaved`], with the invitation as it was before the scan.
    pub fn commit<T: InvitationStore>(
        self,
        store: &mut T,
    ) -> Result<IssuedInvitation, NotSaved<T::Error>> {
        match store.commit(InvitationChange::CardScanned(&self.0.export())) {
            Ok(()) => Ok(self.0),
            Err(error) => {
                let invitation = IssuedInvitation { card: None, ..self.0 };
                Err(NotSaved { invitation, error })
            }
        }
    }
}

/// An invitation that a different card has ended, not deleted yet.
pub struct Cancellation {
    invitation: IssuedInvitation,
    flows: InvitationFlowSecret,
}

impl Cancellation {
    /// Deletes the keys of the block, `inv` and `conf`. Only `pinv` and the expiry
    /// day remain (SW-141).
    ///
    /// # Errors
    ///
    /// [`NotSaved`], with the invitation as it was before the scan.
    pub fn commit<T: InvitationStore>(self, store: &mut T) -> Result<(), NotSaved<T::Error>> {
        let Self { invitation, flows } = self;
        let expiry = invitation.invitation.expiry();
        store
            .commit(InvitationChange::Cancelled { flows: &flows, expiry })
            .map_err(|error| NotSaved { invitation, error })
    }
}

/// A card that changes nothing. Its `Debug` shows only the cause.
#[derive(Error)]
#[error("reply card refused")]
pub struct RefusedCard {
    /// The invitation, as it was.
    pub invitation: IssuedInvitation,
    /// The cause.
    #[source]
    pub cause: CardRefusal,
}

impl fmt::Debug for RefusedCard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RefusedCard").field("cause", &self.cause).finish_non_exhaustive()
    }
}

/// A scan that the store did not save. Its `Debug` shows only the error.
pub struct NotSaved<E> {
    /// The invitation, as it was before the scan.
    pub invitation: IssuedInvitation,
    /// The cause.
    pub error: E,
}

impl<E: fmt::Debug> fmt::Debug for NotSaved<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NotSaved").field("error", &self.error).finish_non_exhaustive()
    }
}
