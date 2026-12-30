use std::fmt;

use rand_core::CryptoRng;
use sigylowire_core::SlotDay;
use thiserror::Error;
use zeroize::Zeroizing;

use super::ports::{InvitationChange, InvitationSchedule, InvitationStore, Known};
use crate::{
    application::{
        contact::{ContactStore, Opened, filler},
        draw,
        session::{DiffieHellman, NewReply, ReplierKeys, Session, SessionSuite},
    },
    core::{
        invitation::{
            card::ReplyCard,
            expiry::Expiry,
            layout::{OFFER_LEN, REPLY_CARD_LEN, USED_MARKER},
            offered::Invitation,
            outcome::{RefusedInvitation, RefusedOffer},
            values::{CardSecret, InviterRandom, Mode, Source},
        },
        session::{
            block::{PublicBlock, VerifiedBlock},
            codec::{Kind, Reader, part, save},
            envelope::Envelope,
            layout::BLOCK_LEN,
            outcome::CorruptRecord,
            record::Record,
            values::{AuthHash, Duplicate},
        },
    },
};

/// An invitation that the replier may answer, with no keys yet.
pub struct ReceivedInvitation(Invitation);

impl ReceivedInvitation {
    /// Reads an invitation and checks where it comes from and its days.
    ///
    /// # Errors
    ///
    /// [`RefusedInvitation`]: malformed, in person but not from the camera
    /// (SW-139), or outside its days (SW-130), in this order.
    pub fn open(
        suite: &impl InvitationSchedule,
        bytes: &[u8],
        source: Source,
        today: SlotDay,
    ) -> Result<Self, RefusedInvitation> {
        let invitation =
            Invitation::parse(suite, bytes).map_err(|_| RefusedInvitation::Malformed)?;
        if invitation.mode == Mode::InPerson && source != Source::Camera {
            return Err(RefusedInvitation::NotFromCamera);
        }
        if !invitation.expiry.admits(today) {
            return Err(RefusedInvitation::OutOfDays);
        }
        Ok(Self(invitation))
    }

    /// How it travelled.
    #[must_use]
    pub fn mode(&self) -> Mode {
        self.0.mode
    }

    /// Finds the keys of the handshake, or generates and saves them if the store does
    /// not know this invitation (SW-140). Outside the days of the invitation it does
    /// nothing. Otherwise it asks the store, then draws `IK_B`, `EK_B` and, in person,
    /// `conf`, then saves: there is no card before that.
    ///
    /// # Errors
    ///
    /// [`PrepareError`]. No keys come out, and nothing was saved.
    pub fn prepare<S: InvitationSchedule + DiffieHellman, T: InvitationStore>(
        self,
        suite: &S,
        store: &mut T,
        today: SlotDay,
        rng: &mut impl CryptoRng,
    ) -> Result<Preparation, PrepareError<T::Error>> {
        let Self(invitation) = self;
        if !invitation.expiry.admits(today) {
            return Err(PrepareError::OutOfDays);
        }
        let flows = suite.flow_secret(&invitation.secret);
        match store.known(&flows).map_err(PrepareError::Store)? {
            None => {}
            Some(Known::Answered(card)) => {
                let card = card.map(|record| ShownCard::import(&record)).transpose()?;
                if card.as_ref().is_some_and(|shown| !shown.auth.matches(&invitation.auth)) {
                    return Err(PrepareError::Conflicting);
                }
                return Ok(Preparation::Answered(card));
            }
            Some(Known::Prepared(record)) => {
                let saved = Replier::import(suite, &record)?;
                if !saved.invitation.matches(&invitation) {
                    return Err(PrepareError::Conflicting);
                }
                return Ok(Preparation::Ready(saved));
            }
        }
        let keys = Box::new(ReplierKeys::generate(suite, rng));
        let card = (invitation.mode == Mode::InPerson).then(|| ShownCard {
            card: Box::new(ReplyCard {
                secret: CardSecret::new(draw(rng)),
                digest: suite.card_digest(keys.identity(), keys.ephemeral()),
            }),
            auth: invitation.auth.clone(),
        });
        let replier = Replier { invitation, keys, card };
        let shown = replier.card.as_ref().map(ShownCard::export);
        store
            .commit(InvitationChange::Prepared {
                flows: &flows,
                replier: &replier.export(),
                card: shown.as_ref(),
            })
            .map_err(PrepareError::Store)?;
        Ok(Preparation::Ready(replier))
    }
}

/// What the replier does with an opened invitation.
pub enum Preparation {
    /// Keys that are saved: new ones or, scanned again, those of the first time.
    Ready(Replier),
    /// The single handshake of this invitation was already made (SW-132). In person, the
    /// first card can still be shown until the inviter has written (SW-142). The day after
    /// the expiry day it comes only from its record, with [`ShownCard::import`].
    Answered(Option<ShownCard>),
}

/// Why an invitation was not prepared.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum PrepareError<E> {
    /// Today is before `D0` or after the expiry day (SW-130).
    #[error("the invitation is not valid today")]
    OutOfDays,
    /// The store did not answer, or did not save.
    #[error("the store failed")]
    Store(#[source] E),
    /// The store knows the invitation, but its record, or that of the card, is not
    /// readable.
    #[error(transparent)]
    Corrupt(#[from] CorruptRecord),
    /// The store knows this `inv` with another mode, expiry day or `auth_hash`. The
    /// first invitation stays as it was. After the reply only `auth_hash` is compared,
    /// and only while the card is saved.
    #[error("another invitation with the same secret is already prepared")]
    Conflicting,
}

/// The replier with its keys saved, until it has a block.
pub struct Replier {
    invitation: Invitation,
    /// Boxed, because a refusal gives the whole replier back.
    keys: Box<ReplierKeys>,
    /// In person, always. If remote, never.
    card: Option<ShownCard>,
}

impl Replier {
    /// The reply card, or `None` if the invitation is remote. The same bytes every
    /// time, after a restart too (SW-140).
    #[must_use]
    pub fn card(
        &self,
        suite: &impl InvitationSchedule,
    ) -> Option<Box<Zeroizing<[u8; REPLY_CARD_LEN]>>> {
        self.card.as_ref().map(|shown| shown.encode(suite))
    }

    /// Answers one message read in `inv/A`. The order is: days, length, marker,
    /// `auth_hash` over the raw bytes and in constant time, then the block and its keys
    /// (SW-130, SW-147). The handshake is with the keys of the card.
    ///
    /// The first message is always filler (SW-143).
    ///
    /// Draws nothing before `auth_hash` matches, then 16 bytes for the filler, then what
    /// [`Session::reply`](crate::session::Session::reply) draws.
    ///
    /// # Errors
    ///
    /// [`Unanswered`], with the replier unchanged.
    pub fn reply<S: InvitationSchedule + SessionSuite>(
        self,
        suite: &S,
        message: &[u8],
        today: SlotDay,
        rng: &mut impl CryptoRng,
    ) -> Result<Answer, Unanswered> {
        match self.answer(suite, message, today, rng) {
            Ok(Some(reply)) => Ok(Answer::Reply(UnsavedReply {
                reply: Box::new(reply),
                mode: self.invitation.mode,
                expiry: self.invitation.expiry,
                card: self.card,
            })),
            Ok(None) => Ok(Answer::Used(self)),
            Err(cause) => Err(Unanswered { replier: self, cause }),
        }
    }

    /// The reply, or `None` to the used marker.
    fn answer<S: InvitationSchedule + SessionSuite>(
        &self,
        suite: &S,
        message: &[u8],
        today: SlotDay,
        rng: &mut impl CryptoRng,
    ) -> Result<Option<NewReply>, RefusedOffer> {
        let Some(block) = self.verify(suite, message, today)? else { return Ok(None) };
        let card = self.card.as_ref().map(|shown| &*shown.card);
        let oob = self.invitation.oob_secret(suite, card);
        // The handshake consumes the keys even when it fails: it gets a copy.
        let keys = self.keys.duplicate();
        let first = filler(rng).encode();
        Ok(Some(Session::reply(suite, keys, &block, oob, &first, today, rng)?))
    }

    /// The block of this invitation, or `None` for the used marker.
    fn verify(
        &self,
        suite: &impl InvitationSchedule,
        message: &[u8],
        today: SlotDay,
    ) -> Result<Option<VerifiedBlock>, RefusedOffer> {
        let Invitation { mode, expiry, auth, .. } = &self.invitation;
        if !expiry.admits(today) {
            return Err(RefusedOffer::OutOfDays);
        }
        if message == USED_MARKER {
            return Ok(None);
        }
        let message: &[u8; OFFER_LEN] = message.try_into().map_err(|_| RefusedOffer::Malformed)?;
        let random = InviterRandom::new(Zeroizing::new(part::<0, 32, OFFER_LEN>(message)));
        let block = part::<32, BLOCK_LEN, OFFER_LEN>(message);
        let found = suite.auth_hash(mode.version_and_flags(), expiry.day(), &random, &block);
        if !found.matches(auth) {
            return Err(RefusedOffer::NotAuthentic);
        }
        let block = PublicBlock::parse(&block).map_err(|_| RefusedOffer::Malformed)?;
        Ok(Some(VerifiedBlock::assume_verified(block, found)))
    }

    /// The form to save.
    #[must_use]
    pub fn export(&self) -> Record {
        save(Kind::PreparedReplier, |sink| {
            sink.put(self.invitation.head().as_slice());
            self.keys.write(sink);
            if let Some(shown) = &self.card {
                sink.put(shown.card.head().as_slice());
            }
        })
    }

    /// Reads the saved form.
    ///
    /// # Errors
    ///
    /// [`CorruptRecord`] if this version did not write it, or if the card is not that
    /// of the saved keys: the inviter would refuse the reply.
    pub fn import(suite: &impl InvitationSchedule, record: &Record) -> Result<Self, CorruptRecord> {
        Reader::whole(record, Kind::PreparedReplier, Self::read)
            .filter(|replier| replier.has_its_card(suite))
            .ok_or(CorruptRecord)
    }

    fn has_its_card(&self, suite: &impl InvitationSchedule) -> bool {
        let (identity, ephemeral) = (self.keys.identity(), self.keys.ephemeral());
        self.card.as_ref().is_none_or(|shown| shown.card.is_of(suite, identity, ephemeral))
    }

    fn read(reader: &mut Reader<'_>) -> Option<Self> {
        let invitation = Invitation::read(reader.take()?)?;
        let keys = Box::new(ReplierKeys::read(reader)?);
        let card = match invitation.mode {
            Mode::InPerson => {
                let card = Box::new(ReplyCard::read(reader.take()?)?);
                Some(ShownCard { card, auth: invitation.auth.clone() })
            }
            Mode::Remote => None,
        };
        Some(Self { invitation, keys, card })
    }
}

/// The reply card with what it takes to show it, also once the keys are gone (SW-142).
/// It has no `Clone`, no `==`, and a `Debug` that shows nothing.
pub struct ShownCard {
    /// Boxed, because a refusal gives the whole replier back.
    card: Box<ReplyCard>,
    auth: AuthHash,
}

impl ShownCard {
    /// The same 69 bytes as [`Replier::card`].
    #[must_use]
    pub fn encode(&self, suite: &impl InvitationSchedule) -> Box<Zeroizing<[u8; REPLY_CARD_LEN]>> {
        self.card.encode(suite, &self.auth)
    }

    /// The form to save: neither keys nor `inv`.
    #[must_use]
    pub fn export(&self) -> Record {
        save(Kind::ShownCard, |sink| {
            sink.put(self.auth.as_bytes());
            sink.put(self.card.head().as_slice());
        })
    }

    /// Reads the saved form. Without the keys it cannot tell that `conf`, the hash or
    /// `auth_hash` have changed.
    ///
    /// # Errors
    ///
    /// [`CorruptRecord`] if this version did not write it.
    pub fn import(record: &Record) -> Result<Self, CorruptRecord> {
        Reader::whole(record, Kind::ShownCard, Self::read).ok_or(CorruptRecord)
    }

    fn read(reader: &mut Reader<'_>) -> Option<Self> {
        let auth = AuthHash::new(*reader.take()?);
        let card = Box::new(ReplyCard::read(reader.take()?)?);
        Some(Self { card, auth })
    }
}

impl fmt::Debug for ShownCard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ShownCard(<redacted>)")
    }
}

/// What came of a message in `inv/A`.
#[must_use = "the replier or its reply is in it"]
pub enum Answer {
    /// The used marker. It is only a notice, and changes nothing (SW-148).
    Used(Replier),
    /// The block of this invitation, and the reply to it.
    Reply(UnsavedReply),
}

/// The single reply to an invitation (SW-132), not saved yet. It does not show it.
#[must_use = "without `commit` there is no session"]
pub struct UnsavedReply {
    reply: Box<NewReply>,
    mode: Mode,
    expiry: Expiry,
    card: Option<ShownCard>,
}

impl UnsavedReply {
    /// Saves the contact and its first envelope, then releases them. If the invitation is
    /// remote the contact is pending (SW-143). The transaction
    /// deletes the keys, after which the store knows the invitation as answered. In
    /// person the card comes out too: the inviter may not have scanned it yet (SW-142).
    /// It holds `conf`: drop it when its record goes.
    ///
    /// # Errors
    ///
    /// That of the store: nothing was saved. The keys in memory are gone, and the
    /// [`Replier`] is read again from the store.
    pub fn commit<T: ContactStore>(
        self,
        store: &mut T,
    ) -> Result<(Opened, Envelope, Option<ShownCard>), T::Error> {
        let Self { reply, mode, expiry, card } = self;
        let (contact, envelope) = Opened::replied(*reply, (mode, expiry), store)?;
        Ok((contact, envelope, card))
    }
}

/// A message that got no reply, and why. Its `Debug` shows only the cause.
#[derive(Error)]
#[error("no reply")]
pub struct Unanswered {
    /// The replier, as it was.
    pub replier: Replier,
    /// The cause.
    #[source]
    pub cause: RefusedOffer,
}

impl fmt::Debug for Unanswered {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Unanswered").field("cause", &self.cause).finish_non_exhaustive()
    }
}
