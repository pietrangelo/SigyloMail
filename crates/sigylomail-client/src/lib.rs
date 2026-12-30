//! Domain of the SigyloMail client. For now it holds the invitation of RFC 0001,
//! §7.2, in [`invitation`], the contact that it opens, in [`contact`], and the
//! end-to-end session of RFC 0003, in [`session`].
//!
//! This crate does no I/O, reads no clock, owns no random generator and contains
//! no cryptographic primitive. The slot day and randomness come in as arguments;
//! cryptography and durable storage come in through ports.
//!
//! **The ratchet is ours and has not been audited.**
#![forbid(unsafe_code)]

mod application;
mod core;

pub use application::{contact, invitation, session};
