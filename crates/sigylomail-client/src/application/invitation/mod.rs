//! The invitation of RFC 0001, §7.2, up to the point where a session can start:
//! the code of the inviter, the reply card of the replier, the check of the block
//! and the safety code.
//!
//! **This code has not been audited.**
//!
//! ```text
//! IssuedInvitation::issue -> NewInvitation -> commit -> IssuedInvitation
//! ReceivedInvitation::open -> prepare, which saves -> Replier, its card
//! IssuedInvitation::scan -> First | Same | Different -> commit
//! Replier::verify -> VerifiedBlock
//! ```
//!
//! What a caller cannot write is part of the contract. Each example below is
//! followed by what it gets wrong.
//!
//! The replier has a card only once its keys are saved (SW-140). This compiles:
//!
//! ```no_run
//! use sigylomail_client::{invitation::*, session::DiffieHellman};
//! fn after<S: InvitationSchedule + DiffieHellman, T: InvitationStore>(
//!     opened: ReceivedInvitation, suite: &S, store: &mut T, rng: &mut impl rand_core::CryptoRng,
//! ) -> Result<bool, PrepareError<T::Error>> {
//!     Ok(match opened.prepare(suite, store, rng)? {
//!         Preparation::Ready(replier) => replier.card(suite).is_some(),
//!         Preparation::Answered => false,
//!     })
//! }
//! ```
//!
//! An invitation that is only opened has no card to show:
//!
//! ```compile_fail,E0599
//! use sigylomail_client::invitation::*;
//! fn before<S: InvitationSchedule>(opened: &ReceivedInvitation, suite: &S) -> bool {
//!     opened.card(suite).is_some()
//! }
//! ```
//!
//! nor a secret for the handshake:
//!
//! ```compile_fail,E0599
//! use sigylomail_client::invitation::*;
//! fn before<S: InvitationSchedule>(opened: &ReceivedInvitation, suite: &S) {
//!     let _ = opened.secret(suite);
//! }
//! ```
//!
//! and nothing else prepares one without a store:
//!
//! ```compile_fail,E0061
//! use sigylomail_client::{invitation::*, session::DiffieHellman};
//! fn unsaved<S: InvitationSchedule + DiffieHellman>(
//!     opened: ReceivedInvitation, suite: &S, rng: &mut impl rand_core::CryptoRng,
//! ) {
//!     let _ = opened.prepare(suite, rng);
//! }
//! ```
//!
//! One opened invitation prepares one set of keys, so one card:
//!
//! ```compile_fail,E0382
//! use sigylomail_client::{invitation::*, session::DiffieHellman};
//! fn twice<S: InvitationSchedule + DiffieHellman, T: InvitationStore>(
//!     opened: ReceivedInvitation, suite: &S, store: &mut T, rng: &mut impl rand_core::CryptoRng,
//! ) {
//!     let _ = opened.prepare(suite, store, rng);
//!     let _ = opened.prepare(suite, store, rng);
//! }
//! ```
//!
//! The inviter saves an invitation before showing it. This compiles:
//!
//! ```no_run
//! use sigylomail_client::invitation::*;
//! fn after<T: InvitationStore>(new: NewInvitation, store: &mut T) -> Result<Mode, T::Error> {
//!     Ok(new.commit(store)?.invitation().mode())
//! }
//! ```
//!
//! Before the commit there is nothing to show:
//!
//! ```compile_fail,E0599
//! use sigylomail_client::invitation::*;
//! fn before(new: &NewInvitation) -> Mode {
//!     new.invitation().mode()
//! }
//! ```
//!
//! nor to deposit:
//!
//! ```compile_fail,E0599
//! use sigylomail_client::invitation::*;
//! fn before(new: &NewInvitation) {
//!     let _ = new.offer();
//! }
//! ```
//!
//! Scanning a card takes the invitation. A refused card gives it back (SW-141):
//!
//! ```no_run
//! use sigylomail_client::invitation::*;
//! fn next_after_a_refusal<S: InvitationSchedule>(issued: IssuedInvitation, suite: &S) {
//!     if let Err(refused) = issued.scan(suite, &[1], Source::Camera) {
//!         let _ = refused.invitation.scan(suite, &[2], Source::Camera);
//!     }
//! }
//! ```
//!
//! After any other outcome it is not there to accept a reply:
//!
//! ```compile_fail,E0382
//! use sigylomail_client::{invitation::*, session::Envelope};
//! fn after<S: InvitationSchedule>(issued: IssuedInvitation, suite: &S, reply: &Envelope) {
//!     let _ = issued.scan(suite, &[1], Source::Camera);
//!     let _ = issued.secret_for(suite, reply);
//! }
//! ```
//!
//! A card that is not saved yet accepts no reply:
//!
//! ```compile_fail,E0599
//! use sigylomail_client::{invitation::*, session::Envelope};
//! fn before<S: InvitationSchedule>(scan: &NewScan, suite: &S, reply: &Envelope) {
//!     let _ = scan.secret_for(suite, reply);
//! }
//! ```
//!
//! and a different card leaves an invitation that accepts none, ever:
//!
//! ```compile_fail,E0599
//! use sigylomail_client::{invitation::*, session::Envelope};
//! fn cancelled<S: InvitationSchedule>(ended: &Cancellation, suite: &S, reply: &Envelope) {
//!     let _ = ended.secret_for(suite, reply);
//! }
//! ```
//!
//! The two secrets behind `oob_secret` do not swap:
//!
//! ```compile_fail,E0308
//! use sigylomail_client::invitation::*;
//! fn swapped<S: InvitationSchedule>(suite: &S, inv: &InvitationSecret, conf: &CardSecret) {
//!     let _ = suite.in_person_secret(conf, inv);
//! }
//! ```
//!
//! Nothing secret has `Clone` or `==`. This compiles only because of that: with
//! either of them, two implementations of `Lacks` would fit and `_` would be
//! ambiguous.
//!
//! ```
//! use sigylomail_client::invitation::*;
//! trait Lacks<Which> { fn check() {} }
//! struct Cloned;
//! struct Compared;
//! impl<T> Lacks<()> for T {}
//! impl<T: Clone> Lacks<Cloned> for T {}
//! impl<T: PartialEq> Lacks<Compared> for T {}
//! macro_rules! lack_both { ($($name:ty),*) => { $(<$name as Lacks<_>>::check();)* } }
//! lack_both!(
//!     InvitationSecret, InviterRandom, CardSecret, InvitationFlowSecret, Invitation, ReplyCard,
//!     NewInvitation, IssuedInvitation, NewScan, Cancellation, ReceivedInvitation, Preparation,
//!     Replier
//! );
//! ```
//!
//! The same check refuses the digest of a card, which has both:
//!
//! ```compile_fail,E0283
//! use sigylomail_client::invitation::*;
//! trait Lacks<Which> { fn check() {} }
//! struct Cloned;
//! impl<T> Lacks<()> for T {}
//! impl<T: Clone> Lacks<Cloned> for T {}
//! <CardDigest as Lacks<_>>::check();
//! ```

mod codes;
mod inviter;
mod ports;
mod replier;

#[cfg(test)]
mod fakes;
#[cfg(test)]
mod tests;

pub use crate::core::invitation::{
    card::ReplyCard,
    layout::{CARD_HEAD_LEN, INVITATION_HEAD_LEN, INVITATION_LEN, OFFER_LEN, REPLY_CARD_LEN},
    offered::Invitation,
    outcome::{
        CardRefusal, InvalidExpiry, MalformedCard, MalformedInvitation, RefusedInvitation,
        RefusedOffer, RefusedReply,
    },
    safety::SafetyCode,
    values::{
        CardDigest, CardSecret, InvitationFlowSecret, InvitationSecret, InviterRandom, Mode, Source,
    },
};
pub use inviter::{
    Cancellation, IssuedInvitation, NewInvitation, NewScan, NotSaved, RefusedCard, Scanned,
};
pub use ports::{InvitationChange, InvitationSchedule, InvitationStore, Known};
pub use replier::{Found, Preparation, PrepareError, ReceivedInvitation, Replier};
