//! The contact that an invitation opens (RFC 0001, §7.2): pending until its user has
//! compared the safety code, if the invitation was remote.
//!
//! **This code has not been audited.**
//!
//! ```text
//! UnsavedReply, AcceptedReply -> commit -> Opened::{Pending, Confirmed}
//! PendingContact: filler, receive, new_day; confirm -> Contact; differs -> Closed
//! Contact: write, filler, receive, new_day
//! ```
//!
//! What a caller cannot write is part of the contract. Each example below is
//! followed by what it gets wrong.
//!
//! Writing takes a contact that is confirmed (SW-143). This compiles:
//!
//! ```no_run
//! use sigylomail_client::{contact::*, session::SessionSuite};
//! fn after<S: SessionSuite, T: ContactStore>(
//!     pending: PendingContact, suite: &S, store: &mut T, mail: &Content,
//!     today: sigylowire_core::SlotDay, rng: &mut impl rand_core::CryptoRng,
//! ) {
//!     let Ok(mut contact) = pending.confirm(store, today) else { return };
//!     let _ = contact.write(suite, store, mail, rng);
//! }
//! ```
//!
//! A pending contact has no such operation:
//!
//! ```compile_fail,E0599
//! use sigylomail_client::{contact::*, session::SessionSuite};
//! fn before<S: SessionSuite, T: ContactStore>(
//!     mut pending: PendingContact, suite: &S, store: &mut T, mail: &Content,
//!     rng: &mut impl rand_core::CryptoRng,
//! ) {
//!     let _ = pending.write(suite, store, mail, rng);
//! }
//! ```
//!
//! nor chooses what its filler says:
//!
//! ```compile_fail,E0308
//! use sigylomail_client::{contact::*, session::SessionSuite};
//! fn before<S: SessionSuite, T: ContactStore>(
//!     mut pending: PendingContact, suite: &S, store: &mut T, mail: &Content,
//!     rng: &mut impl rand_core::CryptoRng,
//! ) {
//!     let _ = pending.filler(suite, store, mail, rng);
//! }
//! ```
//!
//! nor lends its session:
//!
//! ```compile_fail,E0616
//! fn before(pending: sigylomail_client::contact::PendingContact) {
//!     let _ = pending.session;
//! }
//! ```
//!
//! What an invitation opens is not known to be writable:
//!
//! ```compile_fail,E0599
//! use sigylomail_client::{contact::*, session::SessionSuite};
//! fn at_once<S: SessionSuite, T: ContactStore>(
//!     mut opened: Opened, suite: &S, store: &mut T, mail: &Content,
//!     rng: &mut impl rand_core::CryptoRng,
//! ) {
//!     let _ = opened.write(suite, store, mail, rng);
//! }
//! ```
//!
//! and nobody makes a contact without a confirmation:
//!
//! ```compile_fail,E0451
//! use sigylomail_client::{contact::Contact, session::Session};
//! fn made(session: Session) -> Contact {
//!     Contact { session: Box::new(session) }
//! }
//! ```
//!
//! Receiving on a pending contact says nothing of the message. This compiles:
//!
//! ```no_run
//! use sigylomail_client::{contact::*, session::SessionSuite};
//! fn silent<S: SessionSuite, T: ContactStore>(
//!     pending: &mut PendingContact, suite: &S, store: &mut T, today: sigylowire_core::SlotDay,
//! ) {
//!     if let Ok(()) = pending.receive(suite, store, &[1], today) {}
//! }
//! ```
//!
//! nor can it be asked:
//!
//! ```compile_fail,E0616
//! fn ask(pending: &sigylomail_client::contact::PendingContact) -> bool {
//!     pending.held
//! }
//! ```
//!
//! After `confirm` there is no pending contact to close:
//!
//! ```compile_fail,E0382
//! use sigylomail_client::contact::*;
//! fn both<T: ContactStore>(
//!     pending: PendingContact, store: &mut T, today: sigylowire_core::SlotDay,
//! ) {
//!     let _ = pending.confirm(store, today);
//!     let _ = pending.differs(store);
//! }
//! ```
//!
//! nor to confirm after `differs`:
//!
//! ```compile_fail,E0382
//! use sigylomail_client::contact::*;
//! fn both<T: ContactStore>(
//!     pending: PendingContact, store: &mut T, today: sigylowire_core::SlotDay,
//! ) {
//!     let _ = pending.differs(store);
//!     let _ = pending.confirm(store, today);
//! }
//! ```
//!
//! A closing that was not saved can only be committed again:
//!
//! ```no_run
//! use sigylomail_client::contact::*;
//! fn again<T: ContactStore>(failed: NotClosed<T::Error>, store: &mut T) {
//!     let _ = failed.closing.commit(store);
//! }
//! ```
//!
//! not confirmed:
//!
//! ```compile_fail,E0599
//! use sigylomail_client::contact::*;
//! fn again<T: ContactStore>(
//!     failed: NotClosed<T::Error>, store: &mut T, today: sigylowire_core::SlotDay,
//! ) {
//!     let _ = failed.closing.confirm(store, today);
//! }
//! ```
//!
//! None of these has `Clone` or `==`: two owners of a session would use one position
//! twice, and a copy of a pending contact would outlive its closing.
//!
//! ```
//! use sigylomail_client::contact::*;
//! trait Lacks<Which> { fn check() {} }
//! struct Cloned;
//! struct Compared;
//! impl<T> Lacks<()> for T {}
//! impl<T: Clone> Lacks<Cloned> for T {}
//! impl<T: PartialEq> Lacks<Compared> for T {}
//! macro_rules! lack_both { ($($name:ty),*) => { $(<$name as Lacks<_>>::check();)* } }
//! lack_both!(Opened, PendingContact, Contact, DayBegun, Closing, Content);
//! ```

mod bridge;
mod machine;
mod ports;

#[cfg(test)]
pub(crate) mod fakes;
#[cfg(test)]
mod tests;

pub use crate::core::contact::content::{
    CONTENT_DATA_LEN, Content, ContentKind, InvalidContent, MAX_CONFIRMATIONS, MalformedContent,
    MessageId,
};
pub(crate) use machine::filler;
pub use machine::{
    Closed, Closing, ConfirmError, Contact, ContactError, DayBegun, NewDayError, NotClosed,
    NotConfirmed, Opened, PendingContact,
};
pub use ports::{ContactChange, ContactEffect, ContactStore, Disposition};
