//! The invitation of RFC 0001, §7.2, up to the [`contact`](crate::contact) that it opens:
//! the code of the inviter, the reply card of the replier, the check of the block
//! and the safety code.
//!
//! **This code has not been audited.**
//!
//! ```text
//! IssuedInvitation::issue, which saves -> its code, its offer
//! ReceivedInvitation::open -> prepare, which saves -> Replier, its card
//! IssuedInvitation::scan, which saves -> Ready | Cancelled
//! Replier::reply + offer -> Used | UnsavedReply -> commit -> Opened, Envelope, ShownCard
//! IssuedInvitation::accept + envelope -> AcceptedReply -> commit -> Opened, Content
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
//!     opened: ReceivedInvitation, suite: &S, store: &mut T, today: sigylowire_core::SlotDay,
//!     rng: &mut impl rand_core::CryptoRng,
//! ) -> Result<bool, PrepareError<T::Error>> {
//!     Ok(match opened.prepare(suite, store, today, rng)? {
//!         Preparation::Ready(replier) => replier.card(suite).is_some(),
//!         Preparation::Answered(card) => card.is_some(),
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
//!     opened: ReceivedInvitation, suite: &S, today: sigylowire_core::SlotDay,
//!     rng: &mut impl rand_core::CryptoRng,
//! ) {
//!     let _ = opened.prepare(suite, today, rng);
//! }
//! ```
//!
//! One opened invitation prepares one set of keys, so one card:
//!
//! ```compile_fail,E0382
//! use sigylomail_client::{invitation::*, session::DiffieHellman};
//! fn twice<S: InvitationSchedule + DiffieHellman, T: InvitationStore>(
//!     opened: ReceivedInvitation, suite: &S, store: &mut T, today: sigylowire_core::SlotDay,
//!     rng: &mut impl rand_core::CryptoRng,
//! ) {
//!     let _ = opened.prepare(suite, store, today, rng);
//!     let _ = opened.prepare(suite, store, today, rng);
//! }
//! ```
//!
//! The inviter has an invitation to show only once it is saved: none is made without a
//! store.
//!
//! ```compile_fail,E0061
//! use sigylomail_client::{invitation::*, session::*};
//! fn unsaved<S: InvitationSchedule + DiffieHellman + SessionKem>(
//!     suite: &S, day: sigylowire_core::SlotDay, rng: &mut impl rand_core::CryptoRng,
//! ) {
//!     let _ = IssuedInvitation::issue(suite, Mode::Remote, day, day, rng);
//! }
//! ```
//!
//! Scanning a card and accepting a reply take the invitation. A refusal gives it back
//! (SW-132, SW-141):
//!
//! ```no_run
//! use sigylomail_client::{invitation::*, session::SessionSuite};
//! fn next_after_a_refusal<S: InvitationSchedule + SessionSuite, T: InvitationStore>(
//!     issued: IssuedInvitation, suite: &S, store: &mut T, today: sigylowire_core::SlotDay,
//! ) {
//!     let Err(ScanError::Refused { invitation, .. }) =
//!         issued.scan(suite, store, &[1], Source::Camera, today)
//!     else { return };
//!     let Err(refused) = invitation.accept(suite, &[1], today) else { return };
//!     let _ = refused.invitation.accept(suite, &[2], today);
//! }
//! ```
//!
//! After any other scan it is not there to accept a reply:
//!
//! ```compile_fail,E0382
//! use sigylomail_client::{invitation::*, session::SessionSuite};
//! fn after<S: InvitationSchedule + SessionSuite, T: InvitationStore>(
//!     issued: IssuedInvitation, suite: &S, store: &mut T, today: sigylowire_core::SlotDay,
//! ) {
//!     let _ = issued.scan(suite, store, &[1], Source::Camera, today);
//!     let _ = issued.accept(suite, &[1], today);
//! }
//! ```
//!
//! nor to accept two:
//!
//! ```compile_fail,E0382
//! use sigylomail_client::{invitation::*, session::SessionSuite};
//! fn twice<S: InvitationSchedule + SessionSuite>(
//!     issued: IssuedInvitation, suite: &S, today: sigylowire_core::SlotDay,
//! ) {
//!     let _ = issued.accept(suite, &[1], today);
//!     let _ = issued.accept(suite, &[2], today);
//! }
//! ```
//!
//! A cancellation that is not saved can only be saved:
//!
//! ```no_run
//! use sigylomail_client::invitation::*;
//! fn again<T: InvitationStore>(ended: Cancellation, store: &mut T) {
//!     if let Err(failed) = ended.commit(store) {
//!         let _ = failed.cancellation.commit(store);
//!     }
//! }
//! ```
//!
//! It accepts no reply:
//!
//! ```compile_fail,E0599
//! use sigylomail_client::{invitation::*, session::SessionSuite};
//! fn cancelled<S: InvitationSchedule + SessionSuite>(
//!     ended: Cancellation, suite: &S, today: sigylowire_core::SlotDay,
//! ) {
//!     let _ = ended.accept(suite, &[1], today);
//! }
//! ```
//!
//! and gives back neither the invitation:
//!
//! ```compile_fail,E0599
//! fn cancelled(ended: &sigylomail_client::invitation::Cancellation) {
//!     let _ = ended.invitation();
//! }
//! ```
//!
//! nor what to deposit, nor its saved form:
//!
//! ```compile_fail,E0599
//! fn cancelled(ended: &sigylomail_client::invitation::Cancellation) {
//!     let _ = ended.offer();
//! }
//! ```
//!
//! ```compile_fail,E0599
//! fn cancelled(ended: &sigylomail_client::invitation::Cancellation) {
//!     let _ = ended.export();
//! }
//! ```
//!
//! Nor does the saved form of any of these come out: it goes to the store.
//!
//! ```compile_fail,E0624
//! fn copy(issued: &sigylomail_client::invitation::IssuedInvitation) {
//!     let _ = issued.export();
//! }
//! ```
//!
//! The replier:
//!
//! ```compile_fail,E0624
//! fn copy(replier: &sigylomail_client::invitation::Replier) {
//!     let _ = replier.export();
//! }
//! ```
//!
//! The card already shown:
//!
//! ```compile_fail,E0624
//! fn copy(shown: &sigylomail_client::invitation::ShownCard) {
//!     let _ = shown.export();
//! }
//! ```
//!
//! The secret of the handshake does not come out of the inviter:
//!
//! ```compile_fail,E0599
//! use sigylomail_client::{invitation::*, session::Envelope};
//! fn secret<S: InvitationSchedule>(issued: &IssuedInvitation, suite: &S, reply: &Envelope) {
//!     let _ = issued.secret_for(suite, reply);
//! }
//! ```
//!
//! nor out of the replier:
//!
//! ```compile_fail,E0599
//! use sigylomail_client::invitation::*;
//! fn secret<S: InvitationSchedule>(replier: &Replier, suite: &S) {
//!     let _ = replier.secret(suite);
//! }
//! ```
//!
//! which answers once (SW-132):
//!
//! ```compile_fail,E0382
//! use sigylomail_client::{invitation::*, session::*};
//! fn twice<S: InvitationSchedule + SessionSuite>(
//!     replier: Replier, suite: &S, today: sigylowire_core::SlotDay,
//!     rng: &mut impl rand_core::CryptoRng,
//! ) {
//!     let _ = replier.reply(suite, &[1], today, rng);
//!     let _ = replier.reply(suite, &[2], today, rng);
//! }
//! ```
//!
//! The first message is filler: there is nothing to pass for it (SW-143).
//!
//! ```compile_fail,E0061
//! use sigylomail_client::{invitation::*, session::*};
//! fn with_mail<S: InvitationSchedule + SessionSuite>(
//!     replier: Replier, suite: &S, first: &Plaintext, today: sigylowire_core::SlotDay,
//!     rng: &mut impl rand_core::CryptoRng,
//! ) {
//!     let _ = replier.reply(suite, &[1], first, today, rng);
//! }
//! ```
//!
//! Neither side gets a bare session:
//!
//! ```compile_fail,E0308
//! use sigylomail_client::{contact::ContactStore, invitation::*, session::Session};
//! fn bare<T: ContactStore>(reply: UnsavedReply, store: &mut T) -> Option<Session> {
//!     reply.commit(store).ok().map(|(opened, _, _)| opened)
//! }
//! ```
//!
//! ```compile_fail,E0308
//! use sigylomail_client::{contact::ContactStore, invitation::*, session::Session};
//! fn bare<T: ContactStore>(accepted: AcceptedReply, store: &mut T) -> Option<Session> {
//!     accepted.commit(store).ok().map(|(opened, _)| opened)
//! }
//! ```
//!
//! What is not saved yet has to be. This compiles, because `let _` says it is dropped
//! on purpose:
//!
//! ```no_run
//! #![deny(unused_must_use)]
//! use sigylomail_client::invitation::*;
//! fn dropped(a: fn() -> Cancellation, b: fn() -> AcceptedReply, c: fn() -> UnsavedReply) {
//!     let _ = (a(), b(), c());
//! }
//! ```
//!
//! A cancellation, an accepted reply and a reply are not forgotten in silence:
//!
//! ```compile_fail
//! #![deny(unused_must_use)]
//! fn forgotten(make: fn() -> sigylomail_client::invitation::Cancellation) { make(); }
//! ```
//!
//! ```compile_fail
//! #![deny(unused_must_use)]
//! fn forgotten(make: fn() -> sigylomail_client::invitation::AcceptedReply) { make(); }
//! ```
//!
//! ```compile_fail
//! #![deny(unused_must_use)]
//! fn forgotten(make: fn() -> sigylomail_client::invitation::UnsavedReply) { make(); }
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
//!     IssuedInvitation, Scanned, Cancellation, AcceptedReply, ReceivedInvitation, Preparation,
//!     Replier, Answer, UnsavedReply, ShownCard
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
pub(crate) mod fakes;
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
    AcceptedReply, Cancellation, IssueError, IssuedInvitation, NotCancelled, ScanError, Scanned,
    Unaccepted,
};
pub use ports::{InvitationChange, InvitationSchedule, InvitationStore, Known};
pub use replier::{
    Answer, Preparation, PrepareError, ReceivedInvitation, Replier, ShownCard, Unanswered,
    UnsavedReply,
};
