use std::fmt;

use sigylowire_core::{Frame, Response, SurbId, UnixTime};
use thiserror::Error;

use super::ports::LayerSuite;
use crate::core::reply::PendingReply;

/// The replies that a client is waiting for, and the only place that holds their
/// keys.
///
/// Keys leave it at the first reply that names them, or when they expire
/// (SW-038), and never come back. Its `Debug` shows nothing.
///
/// ```
/// use sigylowire_mix::{LayerSuite, PendingReplies, PendingReply};
/// fn wait<S: LayerSuite>(replies: &mut PendingReplies<S>, reply: PendingReply) {
///     let _ = replies.expect(reply);
/// }
/// ```
///
/// The keys are in one place only:
///
/// ```compile_fail,E0382
/// use sigylowire_mix::{LayerSuite, PendingReplies, PendingReply};
/// fn wait<S: LayerSuite>(replies: &mut PendingReplies<S>, reply: PendingReply) {
///     let _ = replies.expect(reply);
///     let _ = replies.expect(reply);
/// }
/// ```
///
/// ```compile_fail,E0599
/// use sigylowire_mix::{LayerSuite, PendingReplies, PendingReply};
/// fn wait<S: LayerSuite>(replies: &mut PendingReplies<S>, reply: PendingReply) {
///     let _ = replies.expect(reply.clone());
/// }
/// ```
pub struct PendingReplies<S> {
    // STUB: without a reader until `open` exists. The replies are missing too.
    #[expect(dead_code)]
    suite: S,
}

/// A reply with the same identifier is already pending. The new one is dropped,
/// and its request must not be sent: its answer could not be opened.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
#[error("reply identifier already in use")]
pub struct SurbIdInUse;

impl<S: LayerSuite> PendingReplies<S> {
    /// Waits for nothing yet.
    #[must_use]
    pub const fn new(suite: S) -> Self {
        Self { suite }
    }

    /// Starts waiting for a reply. To be called before its request is sent.
    ///
    /// # Errors
    ///
    /// [`SurbIdInUse`]: the reply already pending stays as it was.
    pub fn expect(&mut self, _reply: PendingReply) -> Result<(), SurbIdInUse> {
        // STUB
        Ok(())
    }

    /// Opens what the gateway delivered at `now`.
    ///
    /// Only a [`Kind::Deliver`](sigylowire_core::Kind::Deliver) frame counts. Of
    /// it only the identifier and the payload do: epoch, reserved bytes and header
    /// are ignored. The keys that it names are removed BEFORE anything is opened,
    /// so they are gone whatever happens next. Expired keys go first of all.
    ///
    /// `None` for every failure, without a cause: unknown, used or expired
    /// identifier, altered payload, malformed response, failing suite. To the
    /// client they are all a lost reply.
    pub fn open(&mut self, now: UnixTime, _frame: &Frame<'_>) -> Option<(SurbId, Response)> {
        // STUB
        self.forget_expired(now);
        None
    }

    /// Destroys the keys of every reply that can no longer arrive: see
    /// [`Epoch::reply_keys_expire_at`](sigylowire_core::Epoch::reply_keys_expire_at).
    ///
    /// [`open`](Self::open) does it too, but a client that receives nothing must
    /// call this, or expired keys stay in memory.
    pub fn forget_expired(&mut self, _now: UnixTime) {
        // STUB
    }
}

impl<S> fmt::Debug for PendingReplies<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PendingReplies(<redacted>)")
    }
}
