use super::{
    envelope::Envelope,
    outcome::Refusal,
    state::{OpenChain, Receiving, State},
    values::StepDigest,
};

/// Where the key of an envelope comes from: the accepted rows of the table of
/// SW-120.
pub enum Place<'a> {
    /// It is among the skipped ones.
    Skipped,
    /// The current chain, at its position or further on.
    Ahead(&'a Receiving),
    /// The next step, which answers this chain of ours.
    NextStep(&'a OpenChain),
}

impl State {
    /// Finds the place of an envelope before any derivation (SW-120).
    ///
    /// The parity of `step` (SW-116) needs no check of its own: a step is either
    /// one that we have received, or two after it.
    pub fn place(&self, envelope: &Envelope, digest: &StepDigest) -> Result<Place<'_>, Refusal> {
        let (step, ours) = (envelope.step(), self.open_chain());
        let (next, position) = match &self.receiving {
            // The empty chain -1, at position 0.
            None => (Some(1), 0),
            Some(current) if step < current.step => return self.in_closed(envelope, digest),
            Some(current) if step == current.step => {
                return self.in_current(current, envelope, digest);
            }
            Some(current) => (current.step.checked_add(2), current.position),
        };
        match ours {
            Some(ours) if next == Some(step) && envelope.pn() >= position => {
                Ok(Place::NextStep(ours))
            }
            _ => Err(Refusal::Diverged),
        }
    }

    fn in_closed(&self, envelope: &Envelope, digest: &StepDigest) -> Result<Place<'_>, Refusal> {
        match self.closed.get(envelope.step()) {
            Some(known) if known.matches(digest) => self.in_skipped(envelope, false),
            _ => Err(Refusal::Diverged),
        }
    }

    fn in_current<'a>(
        &'a self,
        current: &'a Receiving,
        envelope: &Envelope,
        digest: &StepDigest,
    ) -> Result<Place<'a>, Refusal> {
        if !current.digest.matches(digest) {
            return Err(Refusal::Diverged);
        }
        if envelope.n() >= current.position {
            return Ok(Place::Ahead(current));
        }
        // With our next step open, perhaps the peer has not seen it (SW-124).
        self.in_skipped(envelope, self.open_chain().is_some())
    }

    fn in_skipped(&self, envelope: &Envelope, deposit_again: bool) -> Result<Place<'_>, Refusal> {
        match self.skipped.get((envelope.step(), envelope.n())) {
            Some(_) => Ok(Place::Skipped),
            None => Err(Refusal::Duplicate { deposit_again }),
        }
    }
}
