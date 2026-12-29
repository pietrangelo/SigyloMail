use std::{
    collections::{BTreeMap, btree_map::Entry},
    fmt,
};

use sigylowire_core::{
    Frame, Kind, PAYLOAD_LEN, Plaintext, Response, SURB_ID_LEN, SurbId, UnixTime,
};
use thiserror::Error;

use super::{
    key_schedule::derive_response_key,
    ports::{LayerSuite, SuiteFailure},
};
use crate::core::{payload::split_check, reply::PendingReply};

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
    suite: S,
    replies: BTreeMap<SurbId, PendingReply>,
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
        Self { suite, replies: BTreeMap::new() }
    }

    /// Starts waiting for a reply. To be called before its request is sent.
    ///
    /// # Errors
    ///
    /// [`SurbIdInUse`]: the reply already pending stays as it was.
    pub fn expect(&mut self, reply: PendingReply) -> Result<(), SurbIdInUse> {
        let Entry::Vacant(vacant) = self.replies.entry(reply.surb_id) else {
            return Err(SurbIdInUse);
        };
        vacant.insert(reply);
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
    pub fn open(&mut self, now: UnixTime, frame: &Frame<'_>) -> Option<(SurbId, Response)> {
        self.forget_expired(now);
        if frame.kind != Kind::Deliver {
            return None;
        }
        let (surb_id, _reserved) = frame.dest.split_first_chunk::<SURB_ID_LEN>()?;
        let reply = self.replies.remove(&SurbId::new(*surb_id))?;
        let payload = self.unwrap_payload(&reply, frame).ok()?;

        // Both judgements are made before either is looked at, so that the time
        // taken does not tell an altered payload from a malformed response.
        let (untouched, cell) = split_check(&payload);
        let response = Response::from_plaintext(cell);
        response.ok().filter(|_| untouched.into()).map(|response| (reply.surb_id, response))
    }

    /// Undoes what the way back did to the payload: every node removed a layer that
    /// nobody had added, and the last one to do so was the gateway.
    fn unwrap_payload(
        &self,
        reply: &PendingReply,
        frame: &Frame<'_>,
    ) -> Result<Plaintext<PAYLOAD_LEN>, SuiteFailure> {
        let key = derive_response_key(&self.suite, &reply.key)?;
        let mut payload = Plaintext::zeroed();
        payload.as_mut_bytes().copy_from_slice(frame.payload);
        for layer in reply.layers.iter().rev() {
            self.suite.encrypt(layer, payload.as_mut_bytes())?;
        }
        self.suite.decrypt(&key, payload.as_mut_bytes())?;
        Ok(payload)
    }

    /// Destroys the keys of every reply that can no longer arrive: see
    /// [`Epoch::reply_keys_expire_at`](sigylowire_core::Epoch::reply_keys_expire_at).
    ///
    /// [`open`](Self::open) does it too, but a client that receives nothing must
    /// call this, or expired keys stay in memory.
    pub fn forget_expired(&mut self, now: UnixTime) {
        self.replies.retain(|_, reply| now < reply.epoch.reply_keys_expire_at());
    }
}

impl<S> fmt::Debug for PendingReplies<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PendingReplies(<redacted>)")
    }
}
