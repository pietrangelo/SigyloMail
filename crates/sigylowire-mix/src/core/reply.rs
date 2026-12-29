use std::fmt;

use sigylowire_core::{Epoch, SurbId};

use super::secrets::{PayloadKey, Prk};

/// What a client keeps of a reply block to open the reply, once.
///
/// Its keys open a single reply, so there is no `Clone`. They are wiped on drop,
/// and `Debug` shows nothing.
// STUB: the fields without a reader wait for `PendingReplies::open`.
#[expect(dead_code)]
pub struct PendingReply {
    pub(crate) surb_id: SurbId,
    /// Epoch of the reply block, which decides how long the keys may live.
    pub(crate) epoch: Epoch,
    /// Keys of the payload layers, in the order of the way back: three mixes, then
    /// the gateway.
    pub(crate) layers: [PayloadKey; 4],
    /// The key inside the reply block, from which the mailbox derives its own.
    pub(crate) key: Prk,
}

impl PendingReply {
    /// The name under which the reply will come back. The client notes next to it
    /// what it asked for.
    #[must_use]
    pub const fn surb_id(&self) -> SurbId {
        self.surb_id
    }
}

impl fmt::Debug for PendingReply {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PendingReply(<redacted>)")
    }
}
