//! The ports of the end-to-end session (RFC 0003).

mod agreement;
mod cipher;
mod schedule;

pub(crate) use schedule::{expand, extract, hash, keyed};

/// The only suite of this version for the end-to-end session, hybrid and
/// post-quantum. There is no negotiation and no fallback to a part of it.
#[derive(Clone, Copy, Debug, Default)]
pub struct ClientSuite;
