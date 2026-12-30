use rand_core::CryptoRng;
use sigylowire_core::SlotDay;
use thiserror::Error;
use zeroize::Zeroizing;

use super::ports::{InvitationChange, InvitationSchedule, InvitationStore, Known};
use crate::{
    application::{
        draw,
        session::{DiffieHellman, ReplierKeys},
    },
    core::{
        invitation::{
            card::ReplyCard,
            layout::{OFFER_LEN, REPLY_CARD_LEN, USED_MARKER},
            offered::Invitation,
            outcome::{RefusedInvitation, RefusedOffer},
            values::{CardSecret, InviterRandom, Mode, Source},
        },
        session::{
            block::{PublicBlock, VerifiedBlock},
            codec::{Kind, Reader, part, save},
            layout::BLOCK_LEN,
            outcome::CorruptRecord,
            record::Record,
            values::OobSecret,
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
    /// not know this invitation (SW-140). It asks the store, then draws `IK_B`,
    /// `EK_B` and, in person, `conf`, then saves: there is no card before that.
    ///
    /// # Errors
    ///
    /// [`PrepareError`]. No keys come out, and nothing was saved.
    pub fn prepare<S: InvitationSchedule + DiffieHellman, T: InvitationStore>(
        self,
        suite: &S,
        store: &mut T,
        rng: &mut impl CryptoRng,
    ) -> Result<Preparation, PrepareError<T::Error>> {
        let Self(invitation) = self;
        let flows = suite.flow_secret(&invitation.secret);
        match store.known(&flows).map_err(PrepareError::Store)? {
            None => {}
            Some(Known::Answered) => return Ok(Preparation::Answered),
            Some(Known::Prepared(record)) => {
                let saved = Replier::import(&record)?;
                if !saved.invitation.matches(&invitation) {
                    return Err(PrepareError::Conflicting);
                }
                return Ok(Preparation::Ready(saved));
            }
        }
        let keys = ReplierKeys::generate(suite, rng);
        let card = (invitation.mode == Mode::InPerson).then(|| ReplyCard {
            secret: CardSecret::new(draw(rng)),
            digest: suite.card_digest(keys.identity(), keys.ephemeral()),
        });
        let replier = Replier { invitation, keys, card };
        store
            .commit(InvitationChange::Prepared { flows: &flows, replier: &replier.export() })
            .map_err(PrepareError::Store)?;
        Ok(Preparation::Ready(replier))
    }
}

/// What the replier does with an opened invitation.
pub enum Preparation {
    /// Keys that are saved: new ones or, scanned again, those of the first time.
    Ready(Replier),
    /// The single handshake of this invitation was already made (SW-132).
    Answered,
}

/// Why an invitation was not prepared.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum PrepareError<E> {
    /// The store did not answer, or did not save.
    #[error("the store failed")]
    Store(#[source] E),
    /// The store knows the invitation, but its record is not readable.
    #[error(transparent)]
    Corrupt(#[from] CorruptRecord),
    /// The store knows this `inv` with another mode, expiry day or `auth_hash`. The
    /// first invitation stays as it was.
    #[error("another invitation with the same secret is already prepared")]
    Conflicting,
}

/// The replier with its keys saved, until it has a block.
pub struct Replier {
    invitation: Invitation,
    keys: ReplierKeys,
    /// In person, always. If remote, never.
    card: Option<ReplyCard>,
}

impl Replier {
    /// The reply card, or `None` if the invitation is remote. The same bytes every
    /// time, after a restart too (SW-140).
    #[must_use]
    pub fn card(
        &self,
        suite: &impl InvitationSchedule,
    ) -> Option<Box<Zeroizing<[u8; REPLY_CARD_LEN]>>> {
        self.card.as_ref().map(|card| card.encode(suite, &self.invitation.auth))
    }

    /// Judges one message read in `inv/A`. The order is: days, length, marker,
    /// `auth_hash` over the raw bytes and in constant time, and only then the block
    /// (SW-130, SW-147).
    ///
    /// # Errors
    ///
    /// [`RefusedOffer`]. No field of the block has been used.
    pub fn verify(
        &self,
        suite: &impl InvitationSchedule,
        message: &[u8],
        today: SlotDay,
    ) -> Result<Found, RefusedOffer> {
        let Invitation { mode, expiry, auth, .. } = &self.invitation;
        if !expiry.admits(today) {
            return Err(RefusedOffer::OutOfDays);
        }
        if message == USED_MARKER {
            return Ok(Found::Used);
        }
        let message: &[u8; OFFER_LEN] = message.try_into().map_err(|_| RefusedOffer::Malformed)?;
        let random = InviterRandom::new(Zeroizing::new(part::<0, 32, OFFER_LEN>(message)));
        let block = part::<32, BLOCK_LEN, OFFER_LEN>(message);
        let found = suite.auth_hash(mode.version_and_flags(), expiry.day(), &random, &block);
        if !found.matches(auth) {
            return Err(RefusedOffer::NotAuthentic);
        }
        let block = PublicBlock::parse(&block).map_err(|_| RefusedOffer::Malformed)?;
        Ok(Found::Block { block: VerifiedBlock::assume_verified(block, found), random })
    }

    /// `oob_secret`: `inv` if remote, mixed with `conf` in person.
    #[must_use]
    pub fn secret(&self, suite: &impl InvitationSchedule) -> OobSecret {
        self.invitation.oob_secret(suite, self.card.as_ref())
    }

    /// The form to save.
    #[must_use]
    pub fn export(&self) -> Record {
        save(Kind::PreparedReplier, |sink| {
            sink.put(self.invitation.head().as_slice());
            self.keys.write(sink);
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
        Reader::whole(record, Kind::PreparedReplier, Self::read).ok_or(CorruptRecord)
    }

    fn read(reader: &mut Reader<'_>) -> Option<Self> {
        let invitation = Invitation::read(reader.take()?)?;
        let keys = ReplierKeys::read(reader)?;
        let card = match invitation.mode {
            Mode::InPerson => Some(ReplyCard::read(reader.take()?)?),
            Mode::Remote => None,
        };
        Some(Self { invitation, keys, card })
    }
}

/// What a message in `inv/A` turned out to be.
#[derive(Debug)]
pub enum Found {
    /// The used marker. It is only a notice, and changes nothing (SW-148).
    Used,
    /// The block of this invitation.
    Block {
        /// What the handshake accepts.
        block: VerifiedBlock,
        /// `ra`.
        random: InviterRandom,
    },
}
