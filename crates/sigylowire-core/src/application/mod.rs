//! Application ring: the ports a node needs and the use case built on them.

mod in_memory_replay_guard;
mod ingress;
mod ports;
#[cfg(test)]
mod tests;

pub use in_memory_replay_guard::InMemoryReplayGuard;
pub use ingress::{Admitted, DiscardReason, Discarded, NodeIngress};
pub use ports::{
    AuthenticationFailed, EpochLog, EpochLogUnavailable, FrameOpener, Opened, ReplayGuard,
};
