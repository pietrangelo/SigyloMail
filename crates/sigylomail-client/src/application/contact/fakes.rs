//! The durable side of one contact, for tests.
#![allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]

use zeroize::Zeroizing;

use super::{ContactChange, ContactEffect, ContactStore, Content, Disposition, Opened};
use crate::application::session::{
    Record,
    fakes::{Crash, Died, DiskFull, Key},
};

/// What a transaction was for. What came in is not said: a pending contact and a
/// confirmed one must leave the same trace (SW-061).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Replied,
    Accepted,
    Sent,
    DepositedAgain,
    Received,
    NewDay,
    Confirmed,
    Closed,
}

/// A clone is a disk image.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct FakeContacts {
    /// Until the contact is closed.
    pub record: Option<Vec<u8>>,
    /// Every envelope closed in blobs and not sent yet, in order.
    pub outbox: Vec<Vec<u8>>,
    /// What the user sees, in order.
    pub inbox: Vec<Vec<u8>>,
    /// What the user must not know of.
    pub held: Vec<Vec<u8>>,
    /// RESEED, confirmations, filler.
    pub protocol: Vec<Vec<u8>>,
    pub dropped: usize,
    /// ACK_DELETEs queued: a closing leaves them (SW-088).
    pub acks: usize,
    /// `th` and `flow_seed`, for the roots of the flows.
    pub flows: Option<(Key, Key)>,
    pub commits: Vec<Kind>,
    /// What goes wrong at the next transaction, once.
    pub crash: Option<Crash>,
}

impl FakeContacts {
    /// The contact after a restart.
    pub fn restart(&self) -> Opened {
        let bytes = self.record.as_ref().unwrap();
        Opened::import(&Record::new(Zeroizing::new(bytes[..].into()))).unwrap()
    }

    fn receive(&mut self, message: Disposition<'_>) {
        let bytes = |content: &Content| content.encode().as_bytes().to_vec();
        match message {
            Disposition::Deliver(content) => self.inbox.push(bytes(content)),
            Disposition::Hold(content) => self.held.push(bytes(content)),
            Disposition::Protocol(content) => self.protocol.push(bytes(content)),
            Disposition::Drop => self.dropped += 1,
        }
        self.acks += 1;
    }

    fn apply(&mut self, effect: ContactEffect<'_>) -> Kind {
        match effect {
            ContactEffect::Replied { envelope, th, flow_seed } => {
                self.outbox.push(envelope.as_bytes().to_vec());
                self.flows = Some((*th.as_bytes(), *flow_seed.as_bytes()));
                Kind::Replied
            }
            ContactEffect::Accepted { message, th, flow_seed } => {
                self.receive(message);
                self.flows = Some((*th.as_bytes(), *flow_seed.as_bytes()));
                Kind::Accepted
            }
            ContactEffect::Sent { envelope } => {
                self.outbox.push(envelope.as_bytes().to_vec());
                Kind::Sent
            }
            ContactEffect::DepositedAgain { envelope } => {
                self.outbox.push(envelope.as_bytes().to_vec());
                Kind::DepositedAgain
            }
            ContactEffect::Received { message } => {
                self.receive(message);
                Kind::Received
            }
            ContactEffect::NewDay => Kind::NewDay,
            ContactEffect::Confirmed => {
                self.inbox.append(&mut self.held);
                Kind::Confirmed
            }
        }
    }
}

impl ContactStore for FakeContacts {
    type Error = DiskFull;

    fn commit(&mut self, change: ContactChange<'_>) -> Result<(), DiskFull> {
        let crash = self.crash.take();
        match crash {
            Some(Crash::Refuses) => return Err(DiskFull),
            Some(Crash::DiesBefore) => die(),
            Some(Crash::DiesAfter) | None => {}
        }
        let kind = match change {
            ContactChange::Saved { contact, effect } => {
                self.record = Some(contact.as_bytes().to_vec());
                self.apply(effect)
            }
            ContactChange::Closed => {
                let (acks, commits) = (self.acks, std::mem::take(&mut self.commits));
                *self = Self { acks, commits, ..Self::default() };
                Kind::Closed
            }
        };
        self.commits.push(kind);
        if crash == Some(Crash::DiesAfter) {
            die();
        }
        Ok(())
    }
}

fn die() -> ! {
    // Unlike `panic!`, it prints nothing.
    std::panic::resume_unwind(Box::new(Died))
}
