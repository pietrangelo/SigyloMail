//! La forma di un dominio secondo la Rosette: `core` con i valori, `application` con porte e
//! casi d'uso, test di comportamento e test `adversary`. Nel crate vero ogni modulo è un file.
//! Esempio didattico: solo `std`, dimensioni finte e nessuna crittografia vera.
#![forbid(unsafe_code)]

/// Valori immutabili e formato: deterministico, senza porte.
pub mod core {
    #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
    pub struct Epoch(pub u32);

    #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
    pub struct ReplayTag(pub [u8; 4]);

    /// Perché un frame è stato scartato. Resta nel nodo.
    #[derive(Debug, PartialEq, Eq)]
    pub enum Rejection {
        Malformed,
        OutsideWindow,
        NotAuthentic,
        Replayed,
        GuardFull,
    }

    /// Ciò che la rete vede: accettato oppure no, mai il motivo.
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

/// Porte e casi d'uso. Dipende da `core`, mai il contrario.
pub mod application {
    use std::collections::BTreeSet;

    use crate::core::{Epoch, Frame, Rejection, ReplayTag};

    /// Porta: autentica uno strato e ne ricava il tag. Il dominio non sa come.
    pub trait FrameOpener {
        fn open(&self, frame: &Frame) -> Option<ReplayTag>;
    }

    /// Tag esatti con capienza: a filtro pieno si rifiuta, non si dimentica.
    pub struct ReplayGuard {
        seen: BTreeSet<(Epoch, ReplayTag)>,
        capacity: usize,
    }

    impl ReplayGuard {
        pub fn with_capacity(capacity: usize) -> Self {
            Self { seen: BTreeSet::new(), capacity }
        }

        /// Controllo e inserimento insieme: `&mut self` esclude una seconda copia in mezzo.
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

    /// Doppio di test: l'ultimo byte vale 1 se il frame è autentico.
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

        /// Trappola D01.
        #[test]
        fn a_forged_frame_does_not_burn_the_tag_of_the_real_one() {
            let mut node = node(8);
            assert_eq!(node.accept(NOW, &frame(7, 1, 0)), Err(Rejection::NotAuthentic));
            assert_eq!(node.accept(NOW, &frame(7, 1, 1)), Ok(()));
        }

        /// Trappola A02.
        #[test]
        fn a_full_guard_still_remembers_what_it_accepted() {
            let mut node = node(1);
            assert_eq!(node.accept(NOW, &frame(7, 1, 1)), Ok(()));
            assert_eq!(node.accept(NOW, &frame(7, 2, 1)), Err(Rejection::GuardFull));
            assert_eq!(node.accept(NOW, &frame(7, 1, 1)), Err(Rejection::Replayed));
        }

        /// Trappola M05.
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
