use std::fmt;

use thiserror::Error;

use super::{
    epoch::Epoch,
    layout::{REQUEST_BODY_LEN, REQUEST_LEN, SURB_LEN},
    plaintext::Plaintext,
    surb::Surb,
};

/// What a client asks of a mailbox.
///
/// It sits inside the encrypted payload, so forwarding hops cannot see it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Command {
    /// Leave a blob in a slot.
    Deposit = 1,
    /// Read a slot, real or dummy.
    Fetch = 2,
    /// Confirm a read and delete.
    AckDelete = 3,
    /// Learn the network's current epoch.
    EpochSync = 4,
}

impl Command {
    pub(super) const fn from_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::Deposit),
            2 => Some(Self::Fetch),
            3 => Some(Self::AckDelete),
            4 => Some(Self::EpochSync),
            _ => None,
        }
    }
}

/// The command is unknown or the reserved bytes are not zero.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
#[error("malformed request")]
pub struct MalformedRequest;

/// A request, always of the same size:
/// `command (1) | reserved (3) | reply block | body`.
///
/// A mailbox receives it inside a [`Delivery`].
///
/// Its reply block serves for one reply (SW-038), so there is no `Clone`:
///
/// ```
/// use sigylowire_core::Request;
/// fn hand_over(request: Request) -> Request {
///     request
/// }
/// ```
///
/// ```compile_fail,E0599
/// use sigylowire_core::Request;
/// fn hand_over(request: Request) -> Request {
///     request.clone()
/// }
/// ```
#[derive(Debug)]
pub struct Request(Plaintext<REQUEST_LEN>);

impl Request {
    /// Builds a request, which takes its reply block with it.
    #[must_use]
    pub fn new(command: Command, surb: Surb, body: &[u8; REQUEST_BODY_LEN]) -> Self {
        let surb = surb.to_bytes();
        Self(Plaintext::from_parts(&[[command as u8, 0, 0, 0].as_slice(), surb.as_bytes(), body]))
    }

    /// Reads a request from an authenticated payload.
    #[must_use]
    pub const fn from_plaintext(plaintext: Plaintext<REQUEST_LEN>) -> Self {
        Self(plaintext)
    }

    /// The encoded request.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; REQUEST_LEN] {
        self.0.as_bytes()
    }

    /// Epoch of the reply block, and so of the frame that carries the request
    /// (SW-021).
    #[must_use]
    pub fn epoch(&self) -> Epoch {
        let [_, _, _, _, e0, e1, e2, e3, ..] = *self.as_bytes();
        Epoch::new(u32::from_be_bytes([e0, e1, e2, e3]))
    }

    /// What is asked.
    ///
    /// # Errors
    ///
    /// [`MalformedRequest`]: the mailbox refuses it.
    pub fn command(&self) -> Result<Command, MalformedRequest> {
        match self.as_bytes() {
            [code, 0, 0, 0, ..] => Command::from_code(*code).ok_or(MalformedRequest),
            _ => Err(MalformedRequest),
        }
    }

    /// The command's argument.
    #[must_use]
    pub fn body(&self) -> &[u8] {
        self.surb_and_body().1
    }

    fn surb_and_body(&self) -> (&[u8], &[u8]) {
        let [_, _, _, _, rest @ ..] = self.as_bytes();
        // Cannot panic: `rest` is `SURB_LEN + REQUEST_BODY_LEN` long.
        rest.split_at(SURB_LEN)
    }
}

/// A request as a node hands it to its mailbox: still closed.
///
/// Its content is out of reach until the reply block has been checked against the
/// frame (SW-047), so no mailbox can run the command and forget the check:
///
/// ```
/// use sigylowire_core::Delivery;
/// fn run(delivery: Delivery) {
///     if let Ok(parts) = delivery.into_parts() {
///         let _ = parts.command;
///     }
/// }
/// ```
///
/// ```compile_fail,E0599
/// use sigylowire_core::Delivery;
/// fn run(delivery: Delivery) {
///     let _ = delivery.command();
/// }
/// ```
///
/// ```compile_fail,E0616
/// use sigylowire_core::Delivery;
/// fn run(delivery: Delivery) {
///     let _ = delivery.request;
/// }
/// ```
#[derive(Debug)]
pub struct Delivery {
    epoch: Epoch,
    request: Request,
}

impl Delivery {
    /// `epoch` is the authenticated one of the frame that carried `request`.
    pub(crate) const fn new(epoch: Epoch, request: Request) -> Self {
        Self { epoch, request }
    }

    /// Epoch of the frame that carried the request.
    #[must_use]
    pub const fn epoch(&self) -> Epoch {
        self.epoch
    }

    /// Opens the request.
    ///
    /// Before running the command, the mailbox must also check in the document of
    /// this epoch that the first hop of the reply block is a mix of the first
    /// layer. Otherwise it does nothing and stays silent, as after an error here.
    ///
    /// # Errors
    ///
    /// [`SurbOfAnotherEpoch`]: the request is dropped, command included, and must
    /// not be answered. This comes before any judgement on the command.
    pub fn into_parts(self) -> Result<RequestParts, SurbOfAnotherEpoch> {
        let (surb, body) = self.request.surb_and_body();
        let surb = Surb::from_bytes(Plaintext::from_parts(&[surb]).as_bytes());
        if surb.epoch != self.epoch {
            return Err(SurbOfAnotherEpoch);
        }
        let body = Plaintext::from_parts(&[body]);
        Ok(RequestParts { command: self.request.command(), surb, body })
    }
}

/// What a request contains, once its reply block has been checked.
pub struct RequestParts {
    /// What is asked. If malformed, the mailbox runs nothing and answers with
    /// [`Response::refusal_of_malformed_request`](crate::Response::refusal_of_malformed_request).
    pub command: Result<Command, MalformedRequest>,
    /// How to answer, once.
    pub surb: Surb,
    /// The command's argument.
    pub body: Plaintext<REQUEST_BODY_LEN>,
}

impl fmt::Debug for RequestParts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RequestParts(<redacted>)")
    }
}

/// The reply block is not of the epoch of the frame that carried it. It could make
/// the mailbox send in an epoch that singles out the client.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
#[error("reply block of another epoch")]
pub struct SurbOfAnotherEpoch;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::cast_possible_truncation)]
mod tests {
    use super::*;

    /// 251 is prime, so a wrong offset cannot show the right bytes.
    fn numbered() -> Plaintext<REQUEST_LEN> {
        let mut cell = Plaintext::zeroed();
        cell.as_mut_bytes().iter_mut().enumerate().for_each(|(i, byte)| *byte = (i % 251) as u8);
        cell
    }

    /// SW-021. The reply block starts after the command and the reserved bytes.
    #[test]
    fn a_request_has_the_epoch_of_its_reply_block() {
        for number in [1, 1_000, 1_001, 0x0102_0304, u32::MAX] {
            let epoch = Epoch::new(number);
            let mut surb = Surb::from_bytes(&[0x33; SURB_LEN]);
            surb.epoch = epoch;
            let request = Request::new(Command::Fetch, surb, &[0x44; REQUEST_BODY_LEN]);
            assert_eq!(request.epoch(), epoch);
            // SW-047: what the mailbox compares with the epoch of the frame.
            let parts = Delivery::new(request.epoch(), request).into_parts().unwrap();
            assert_eq!(parts.surb.epoch, epoch);
        }
    }

    /// Also in a malformed request, whose first four bytes are not zero here.
    #[test]
    fn only_the_four_bytes_of_the_epoch_decide_it() {
        assert_eq!(Request::from_plaintext(numbered()).epoch(), Epoch::new(0x0405_0607));
        for at in 0..REQUEST_LEN {
            let mut cell = numbered();
            cell.as_mut_bytes()[at] ^= 0x80;
            let expected = match at {
                4 => 0x8405_0607,
                5 => 0x0485_0607,
                6 => 0x0405_8607,
                7 => 0x0405_0687,
                _ => 0x0405_0607,
            };
            assert_eq!(Request::from_plaintext(cell).epoch(), Epoch::new(expected), "byte {at}");
        }
    }
}
