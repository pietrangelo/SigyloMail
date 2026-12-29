//! The shape of a domain according to the Rosette: `core` with the values, `application` with ports
//! and use cases, behaviour tests and `adversary` tests. In the real crate every module is a file.
//! Teaching example: only `std`, made-up sizes and no real cryptography.
#![forbid(unsafe_code)]

/// Immutable values and format: deterministic, without ports.
pub mod core {
    #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
    pub struct Epoch(pub u32);

    #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
    pub struct ReplayTag(pub [u8; 4]);

    /// Why a frame was discarded. It stays in the node.
    #[derive(Debug, PartialEq, Eq)]
    pub enum Rejection {
        Malformed,
        OutsideWindow,
        NotAuthentic,
        Replayed,
        GuardFull,
    }

    /// What the network sees: accepted or not, never the reason.
    #[derive(Debug, PartialEq, Eq)]
    pub enum Reply {
        Accepted,
        Dropped,
    }

    impl<T> From<&Result<T, Rejection>> for Reply {
        fn from(outcome: &Result<T, Rejection>) -> Self {
            match outcome {
                Ok(_) => Reply::Accepted,
                Err(_) => Reply::Dropped,
            }
        }
    }

    #[derive(Debug)]
    pub struct Frame {
        pub(crate) epoch: Epoch,
        pub(crate) sealed: [u8; Frame::SEALED],
    }

    impl Frame {
        const SEALED: usize = 5;
        pub const SIZE: usize = 4 + Self::SEALED;

        pub fn parse(bytes: &[u8]) -> Result<Self, Rejection> {
            let bytes: &[u8; Self::SIZE] = bytes.try_into().map_err(|_| Rejection::Malformed)?;
            let [e0, e1, e2, e3, sealed @ ..] = *bytes;
            Ok(Self { epoch: Epoch(u32::from_be_bytes([e0, e1, e2, e3])), sealed })
        }
    }
}

/// Ports and use cases. Depends on `core`, never the other way round.
pub mod application {
    use std::collections::BTreeSet;

    use crate::core::{Epoch, Frame, Rejection, ReplayTag};

    /// Port: authenticates a layer and derives its tag. The domain does not know how.
    pub trait FrameOpener {
        fn open(&self, frame: &Frame) -> Option<ReplayTag>;
    }

    /// Exact tags with a capacity: when the filter is full it refuses, it does not forget.
    pub struct ReplayGuard {
        seen: BTreeSet<(Epoch, ReplayTag)>,
        capacity: usize,
    }

    impl ReplayGuard {
        pub fn with_capacity(capacity: usize) -> Self {
            Self { seen: BTreeSet::new(), capacity }
        }

        /// Check and insertion together: `&mut self` rules out a second copy in between.
        pub fn register(&mut self, epoch: Epoch, tag: ReplayTag) -> Result<(), Rejection> {
            if self.seen.contains(&(epoch, tag)) {
                return Err(Rejection::Replayed);
            }
            if self.seen.len() >= self.capacity {
                return Err(Rejection::GuardFull);
            }
            self.seen.insert((epoch, tag));
            Ok(())
        }
    }

    pub struct NodeIngress<O> {
        opener: O,
        guard: ReplayGuard,
    }

    impl<O: FrameOpener> NodeIngress<O> {
        pub fn new(opener: O, guard: ReplayGuard) -> Self {
            Self { opener, guard }
        }

        pub fn accept(&mut self, now: Epoch, bytes: &[u8]) -> Result<(), Rejection> {
            let frame = Frame::parse(bytes)?;
            if frame.epoch != now {
                return Err(Rejection::OutsideWindow);
            }
            let tag = self.opener.open(&frame).ok_or(Rejection::NotAuthentic)?;
            self.guard.register(frame.epoch, tag)
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::application::{FrameOpener, NodeIngress, ReplayGuard};
    use crate::core::{Epoch, Frame, Rejection, ReplayTag, Reply};

    /// Test double: the last byte is 1 if the frame is authentic.
    struct FakeOpener;

    impl FrameOpener for FakeOpener {
        fn open(&self, frame: &Frame) -> Option<ReplayTag> {
            let [tag @ .., valid] = frame.sealed;
            (valid == 1).then_some(ReplayTag(tag))
        }
    }

    const NOW: Epoch = Epoch(7);

    fn node(capacity: usize) -> NodeIngress<FakeOpener> {
        NodeIngress::new(FakeOpener, ReplayGuard::with_capacity(capacity))
    }

    fn frame(epoch: u32, tag: u8, valid: u8) -> Vec<u8> {
        [&epoch.to_be_bytes()[..], &[tag; 4], &[valid]].concat()
    }

    #[test]
    fn accepts_an_authentic_frame_once() {
        let mut node = node(8);
        assert_eq!(node.accept(NOW, &frame(7, 1, 1)), Ok(()));
        assert_eq!(node.accept(NOW, &frame(7, 1, 1)), Err(Rejection::Replayed));
    }

    mod adversary {
        use super::*;

        /// Trap D01.
        #[test]
        fn a_forged_frame_does_not_burn_the_tag_of_the_real_one() {
            let mut node = node(8);
            assert_eq!(node.accept(NOW, &frame(7, 1, 0)), Err(Rejection::NotAuthentic));
            assert_eq!(node.accept(NOW, &frame(7, 1, 1)), Ok(()));
        }

        /// Trap A02.
        #[test]
        fn a_full_guard_still_remembers_what_it_accepted() {
            let mut node = node(1);
            assert_eq!(node.accept(NOW, &frame(7, 1, 1)), Ok(()));
            assert_eq!(node.accept(NOW, &frame(7, 2, 1)), Err(Rejection::GuardFull));
            assert_eq!(node.accept(NOW, &frame(7, 1, 1)), Err(Rejection::Replayed));
        }

        /// Trap M05.
        #[test]
        fn every_rejection_looks_the_same_from_outside() {
            let mut node = node(1);
            assert_eq!(Reply::from(&node.accept(NOW, &frame(7, 1, 1))), Reply::Accepted);
            let rejected = [
                (vec![0; Frame::SIZE - 1], Rejection::Malformed),
                (frame(6, 3, 1), Rejection::OutsideWindow),
                (frame(7, 3, 0), Rejection::NotAuthentic),
                (frame(7, 1, 1), Rejection::Replayed),
                (frame(7, 3, 1), Rejection::GuardFull),
            ];
            for (bytes, cause) in rejected {
                let outcome = node.accept(NOW, &bytes);
                assert_eq!(Reply::from(&outcome), Reply::Dropped);
                assert_eq!(outcome, Err(cause));
            }
        }
    }
}
