//! The end-to-end session of RFC 0003: handshake and hybrid ratchet between two
//! contacts. The design is in RFC 0002, §6.4.
//!
//! **The ratchet is ours and has not been audited.** It is not ready to protect
//! real people.
//!
//! ```text
//! ReplierKeys + VerifiedBlock -> Session::reply  -> commit -> Session, Envelope
//! InvitationKeys + envelope   -> Session::accept -> commit -> Session, Plaintext
//! Session::send -> Outgoing -> commit -> Envelope
//! Session::receive -> Incoming -> commit -> Plaintext
//! ```
//!
//! What a caller cannot write is part of the contract. Each example below is
//! followed by what it gets wrong.
//!
//! One operation at a time (SW-128). This compiles:
//!
//! ```no_run
//! use sigylomail_client::session::*;
//! fn one_after_the_other<S: SessionSuite, T: SessionStore>(
//!     session: &mut Session, suite: &S, store: &mut T, text: &Plaintext,
//!     today: sigylowire_core::SlotDay, rng: &mut impl rand_core::CryptoRng,
//! ) {
//!     let outgoing = session.send(suite, text, rng);
//!     drop(outgoing);
//!     let incoming = session.receive(suite, &[]);
//!     drop(incoming);
//!     let again = session.deposit_again();
//!     drop(again);
//!     let _ = session.new_day(today, store);
//!     let _ = session.reply_due();
//! }
//! ```
//!
//! Receiving while a message is being sent does not:
//!
//! ```compile_fail,E0499
//! use sigylomail_client::session::*;
//! fn two_at_once<S: SessionSuite>(
//!     session: &mut Session, suite: &S, text: &Plaintext, rng: &mut impl rand_core::CryptoRng,
//! ) {
//!     let outgoing = session.send(suite, text, rng);
//!     let incoming = session.receive(suite, &[]);
//!     drop(outgoing);
//! }
//! ```
//!
//! Nor sending twice, which would use one position for two messages:
//!
//! ```compile_fail,E0499
//! use sigylomail_client::session::*;
//! fn two_at_once<S: SessionSuite>(
//!     session: &mut Session, suite: &S, text: &Plaintext, rng: &mut impl rand_core::CryptoRng,
//! ) {
//!     let first = session.send(suite, text, rng);
//!     let second = session.send(suite, text, rng);
//!     drop(first);
//! }
//! ```
//!
//! Nor changing the day while a message is being received:
//!
//! ```compile_fail,E0499
//! use sigylomail_client::session::*;
//! fn two_at_once<S: SessionSuite, T: SessionStore>(
//!     session: &mut Session, suite: &S, store: &mut T, today: sigylowire_core::SlotDay,
//! ) {
//!     let incoming = session.receive(suite, &[]);
//!     let _ = session.new_day(today, store);
//!     drop(incoming);
//! }
//! ```
//!
//! Nor reading the state in the middle of an operation:
//!
//! ```compile_fail,E0502
//! use sigylomail_client::session::*;
//! fn two_at_once<S: SessionSuite>(session: &mut Session, suite: &S) {
//!     let incoming = session.receive(suite, &[]);
//!     let _ = session.reply_due();
//!     drop(incoming);
//! }
//! ```
//!
//! Nor copying it from outside at any time: every operation saves it.
//!
//! ```compile_fail,E0624
//! fn copy(session: &sigylomail_client::session::Session) {
//!     let _ = session.export();
//! }
//! ```
//!
//! A session has a single owner, so it cannot be copied:
//!
//! ```compile_fail,E0277
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<sigylomail_client::session::Session>();
//! ```
//!
//! The envelope of a send is released only by its commit (SW-118):
//!
//! ```no_run
//! use sigylomail_client::session::*;
//! fn after<T: SessionStore>(outgoing: Outgoing<'_>, store: &mut T) -> Result<Envelope, T::Error> {
//!     outgoing.commit(store)
//! }
//! ```
//!
//! An `Outgoing` is not an envelope:
//!
//! ```compile_fail,E0308
//! use sigylomail_client::session::*;
//! fn before(outgoing: Outgoing<'_>) -> Envelope {
//!     outgoing
//! }
//! ```
//!
//! and does not lend its bytes:
//!
//! ```compile_fail,E0599
//! use sigylomail_client::session::*;
//! fn before(outgoing: &Outgoing<'_>) -> usize {
//!     outgoing.as_bytes().len()
//! }
//! ```
//!
//! Nor does it commit twice:
//!
//! ```compile_fail,E0382
//! use sigylomail_client::session::*;
//! fn twice<T: SessionStore>(outgoing: Outgoing<'_>, store: &mut T) {
//!     let _ = outgoing.commit(store);
//!     let _ = outgoing.commit(store);
//! }
//! ```
//!
//! A block that nobody has verified does not reach the handshake (SW-110):
//!
//! ```compile_fail,E0308
//! use sigylomail_client::session::*;
//! fn unverified<S: SessionSuite>(
//!     suite: &S, keys: ReplierKeys, block: &PublicBlock, oob: OobSecret, first: &Plaintext,
//!     today: sigylowire_core::SlotDay, rng: &mut impl rand_core::CryptoRng,
//! ) {
//!     let _ = Session::reply(suite, keys, block, oob, first, today, rng);
//! }
//! ```
//!
//! With a `VerifiedBlock` the same call compiles:
//!
//! ```no_run
//! use sigylomail_client::session::*;
//! fn verified<S: SessionSuite>(
//!     suite: &S, keys: ReplierKeys, block: &VerifiedBlock, oob: OobSecret, first: &Plaintext,
//!     today: sigylowire_core::SlotDay, rng: &mut impl rand_core::CryptoRng,
//! ) {
//!     let _ = Session::reply(suite, keys, block, oob, first, today, rng);
//! }
//! ```
//!
//! An invitation serves for a single session. After a refusal its keys come back,
//! and can try the next message:
//!
//! ```no_run
//! use sigylomail_client::session::*;
//! fn next_after_a_refusal<S: SessionSuite>(
//!     suite: &S, keys: InvitationKeys, auth: &AuthHash, oob: &OobSecret,
//!     today: sigylowire_core::SlotDay,
//! ) {
//!     if let Err(refused) = Session::accept(suite, keys, auth, oob, &[1], today) {
//!         let _ = Session::accept(suite, refused.keys, auth, oob, &[2], today);
//!     }
//! }
//! ```
//!
//! After an acceptance they are gone:
//!
//! ```compile_fail,E0382
//! use sigylomail_client::session::*;
//! fn twice<S: SessionSuite>(
//!     suite: &S, keys: InvitationKeys, auth: &AuthHash, oob: &OobSecret,
//!     today: sigylowire_core::SlotDay,
//! ) {
//!     let _ = Session::accept(suite, keys, auth, oob, &[1], today);
//!     let _ = Session::accept(suite, keys, auth, oob, &[2], today);
//! }
//! ```
//!
//! The keys of an envelope encrypt once:
//!
//! ```compile_fail,E0382
//! use sigylomail_client::session::*;
//! fn twice(
//!     cipher: &impl MessageCipher, keys: EnvelopeKeys, th: &TranscriptHash,
//!     head: &[u8; ENVELOPE_HEAD_LEN], text: &Plaintext,
//! ) {
//!     let _ = cipher.seal(keys, th, head, text);
//!     let _ = cipher.seal(keys, th, head, text);
//! }
//! ```
//!
//! No secret has `Clone` or `==`. This compiles only because of that: with either
//! of them, two implementations of `Lacks` would fit and `_` would be ambiguous.
//!
//! ```
//! use sigylomail_client::session::*;
//! trait Lacks<Which> { fn check() {} }
//! struct Cloned;
//! struct Compared;
//! impl<T> Lacks<()> for T {}
//! impl<T: Clone> Lacks<Cloned> for T {}
//! impl<T: PartialEq> Lacks<Compared> for T {}
//! macro_rules! lack_both { ($($name:ty),*) => { $(<$name as Lacks<_>>::check();)* } }
//! lack_both!(
//!     DhSecret, DhShared, KemShared, OobSecret, FlowSeed, RootKey, ChainKey, MessageKey,
//!     FreshRandom, KemSeed, EnvelopeKeys, Plaintext, Record, ReplierKeys, InvitationKeys, Session
//! );
//! ```
//!
//! The same check refuses a public key, which has both:
//!
//! ```compile_fail,E0283
//! use sigylomail_client::session::*;
//! trait Lacks<Which> { fn check() {} }
//! struct Cloned;
//! impl<T> Lacks<()> for T {}
//! impl<T: Clone> Lacks<Cloned> for T {}
//! <DhPublic as Lacks<_>>::check();
//! ```
//!
//! One by one, a chain key is not copied and tags are not compared with `==`
//! (SW-117):
//!
//! ```compile_fail,E0277
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<sigylomail_client::session::ChainKey>();
//! ```
//!
//! ```compile_fail,E0369
//! fn same(a: &sigylomail_client::session::Tag, b: &sigylomail_client::session::Tag) -> bool {
//!     *a == *b
//! }
//! ```

mod handshake;
mod keys;
mod machine;
mod ports;
mod receiving;
mod sending;

#[cfg(test)]
pub(crate) mod fakes;
#[cfg(test)]
mod tests;

pub use crate::core::session::{
    block::{PublicBlock, VerifiedBlock},
    envelope::Envelope,
    layout::{
        BLOCK_LEN, ENVELOPE_HEAD_LEN, ENVELOPE_LEN, KEM_CIPHERTEXT_LEN, KEM_FIELD_LEN,
        KEM_PUBLIC_LEN, KEM_SEED_LEN, MAX_CLOSED_STEPS, MAX_SKIPPED_KEYS, MAX_STEP_MESSAGES,
        PLAINTEXT_LEN, RETENTION_DAYS, SKIP_WINDOW,
    },
    outcome::{
        CorruptRecord, InvalidKemPublic, MalformedBlock, MalformedEnvelope, NonContributory,
        OpenError, ReceiveError, Refusal, ReplyError, Role, SendError, SuiteFailure,
    },
    record::Record,
    values::{
        AuthHash, ChainKey, DhPublic, DhSecret, DhShared, EnvelopeKeys, FlowSeed, Fresh,
        FreshRandom, KemCiphertext, KemField, KemPublic, KemSeed, KemShared, MessageKey, OobSecret,
        Plaintext, RootKey, StepDigest, Tag, TranscriptHash,
    },
};
pub use keys::{InvitationKeys, ReplierKeys};
pub use machine::{Incoming, NewAcceptance, NewReply, NotAccepted, Outgoing, Session};
pub use ports::{
    Change, DiffieHellman, Effect, HandshakeSecrets, MessageCipher, RootContext, RootSecrets,
    SessionKem, SessionKeySchedule, SessionStore, SessionSuite,
};
