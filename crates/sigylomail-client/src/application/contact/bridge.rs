//! The store of a contact, as its session sees it.

use rand_core::CryptoRng;

use super::{
    machine::ContactError,
    ports::{ContactChange, ContactEffect, ContactStore, Disposition},
};
use crate::{
    application::session::{Change, Effect, Session, SessionStore, SessionSuite},
    core::{
        contact::{
            content::{Content, ContentKind},
            status::Status,
        },
        session::{
            codec::{Kind, save},
            envelope::Envelope,
            outcome::SendError,
            record::Record,
        },
    },
};

/// The saved form of a contact: its status, then its session.
pub fn record(status: Status, session: &Record) -> Record {
    save(Kind::Contact, |sink| {
        status.write(sink);
        sink.put(session.as_bytes());
    })
}

/// Turns the transaction of a session into that of its contact. It serves for one.
pub struct Bridge<'a, T> {
    store: &'a mut T,
    /// That of the contact, as saved last.
    pub status: Status,
    /// What came in, if the caller may have it: neither from a pending contact, nor mail,
    /// which only the store can tell from a duplicate (SW-119, SW-143).
    pub released: Option<Content>,
}

impl<'a, T: ContactStore> Bridge<'a, T> {
    pub fn new(store: &'a mut T, status: Status) -> Self {
        Self { store, status, released: None }
    }

    pub fn send<S: SessionSuite>(
        mut self,
        session: &mut Session,
        suite: &S,
        content: &Content,
        rng: &mut impl CryptoRng,
    ) -> Result<Envelope, ContactError<SendError, T::Error>> {
        let outgoing =
            session.send(suite, &content.encode(), rng).map_err(ContactError::Session)?;
        outgoing.commit(&mut self).map_err(ContactError::Store)
    }

    pub fn deposit_again(mut self, session: &mut Session) -> Result<Option<Envelope>, T::Error> {
        session.deposit_again().map(|outgoing| outgoing.commit(&mut self)).transpose()
    }
}

impl<T: ContactStore> SessionStore for Bridge<'_, T> {
    type Error = T::Error;

    fn commit(&mut self, Change { state, effect }: Change<'_>) -> Result<(), T::Error> {
        let content = match &effect {
            Effect::Accepted { plaintext, .. } | Effect::Received { plaintext } => {
                Content::parse(plaintext).ok()
            }
            _ => None,
        };
        let status = self.status.after(content.as_ref());
        let message = Disposition::of(content.as_ref(), status);
        let is_released =
            status == Status::Confirmed && matches!(message, Disposition::Protocol(_));
        let effect = match effect {
            Effect::Replied { envelope, th, flow_seed } => {
                ContactEffect::Replied { envelope, th, flow_seed }
            }
            Effect::Accepted { th, flow_seed, .. } => {
                ContactEffect::Accepted { message, th, flow_seed }
            }
            Effect::Sent { envelope } => ContactEffect::Sent { envelope },
            Effect::DepositedAgain { envelope } => ContactEffect::DepositedAgain { envelope },
            Effect::Received { .. } => ContactEffect::Received { message },
            Effect::NewDay => ContactEffect::NewDay,
        };
        self.store.commit(ContactChange::Saved { contact: &record(status, state), effect })?;
        self.status = status;
        self.released = content.filter(|_| is_released);
        Ok(())
    }
}

impl<'a> Disposition<'a> {
    /// The only place where mail is told to be delivered (SW-143).
    fn of(content: Option<&'a Content>, status: Status) -> Self {
        let Some(content) = content else { return Self::Drop };
        match (content.kind(), status) {
            (ContentKind::Mail, Status::Confirmed) => Self::Deliver { id: content.id(), content },
            (ContentKind::Mail, Status::Pending { .. }) => Self::Hold { id: content.id(), content },
            (ContentKind::Reseed | ContentKind::Confirmations | ContentKind::Filler, _) => {
                Self::Protocol(content)
            }
        }
    }
}
