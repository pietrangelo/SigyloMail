use std::fmt;

use thiserror::Error;

use super::{
    layout::{REQUEST_LEN, RESPONSE_BODY_LEN},
    plaintext::Plaintext,
    request::Command,
};

/// Tells the command code of a response from that of a request.
const RESPONSE_BIT: u8 = 0x80;

/// How a mailbox answers a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Status {
    /// Done.
    Ok = 0,
    /// The slot holds nothing.
    Miss = 1,
    /// Not done, without saying why.
    Refused = 2,
}

impl Status {
    const fn from_code(code: u8) -> Option<Self> {
        match code {
            0 => Some(Self::Ok),
            1 => Some(Self::Miss),
            2 => Some(Self::Refused),
            _ => None,
        }
    }
}

/// The bytes are not a response. It does not say what is wrong with them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
#[error("malformed response")]
pub struct MalformedResponse;

/// The answer to one request, of the same size as a request:
/// `command with the high bit set (1) | status (1) | reserved (2) | body`.
///
/// The high bit keeps the two apart: the bytes of a request are never a response.
/// It stands alone, without a command, in the refusal of a malformed request.
///
/// The body is not judged here, because its meaning depends on the command. Nor is
/// the command: whoever sent the request checks that this is an answer to it.
pub struct Response {
    command: Option<Command>,
    status: Status,
    cell: Plaintext<REQUEST_LEN>,
}

impl Response {
    /// Builds a response.
    #[must_use]
    pub fn new(command: Command, status: Status, body: &[u8; RESPONSE_BODY_LEN]) -> Self {
        let codes = [command as u8 | RESPONSE_BIT, status as u8, 0, 0];
        Self { command: Some(command), status, cell: Plaintext::from_parts(&[&codes, body]) }
    }

    /// The answer to a request that is malformed, whatever is wrong with it (SW-037).
    ///
    /// It names no command and its body is zero. The client does not read it as a
    /// response: [`from_plaintext`](Self::from_plaintext) rejects it.
    #[must_use]
    pub fn refusal_of_malformed_request() -> Self {
        let status = Status::Refused;
        let codes = [RESPONSE_BIT, status as u8, 0, 0];
        Self { command: None, status, cell: Plaintext::from_parts(&[&codes]) }
    }

    /// Reads a response from an authenticated payload.
    ///
    /// # Errors
    ///
    /// [`MalformedResponse`] for an unknown command or status, for the code of a
    /// request, for the refusal of a malformed request, and for a reserved byte that
    /// is not zero.
    pub fn from_plaintext(cell: Plaintext<REQUEST_LEN>) -> Result<Self, MalformedResponse> {
        let [command, status, 0, 0, ..] = cell.as_bytes() else {
            return Err(MalformedResponse);
        };
        // The code of a request gains the bit here, and is then unknown. The bit
        // alone becomes zero, which is no command.
        let command = Command::from_code(command ^ RESPONSE_BIT).ok_or(MalformedResponse)?;
        let status = Status::from_code(*status).ok_or(MalformedResponse)?;
        Ok(Self { command: Some(command), status, cell })
    }

    /// The encoded response.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; REQUEST_LEN] {
        self.cell.as_bytes()
    }

    /// The command that is answered. `None` only for
    /// [`refusal_of_malformed_request`](Self::refusal_of_malformed_request).
    #[must_use]
    pub const fn command(&self) -> Option<Command> {
        self.command
    }

    /// How it went.
    #[must_use]
    pub const fn status(&self) -> Status {
        self.status
    }

    /// What the command returns.
    #[must_use]
    pub fn body(&self) -> &[u8] {
        let [_, _, _, _, body @ ..] = self.as_bytes();
        body
    }
}

impl fmt::Debug for Response {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Response(<redacted>)")
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::cast_possible_truncation)]
mod tests {
    use super::*;

    const COMMANDS: [(Command, u8); 4] = [
        (Command::Deposit, 0x81),
        (Command::Fetch, 0x82),
        (Command::AckDelete, 0x83),
        (Command::EpochSync, 0x84),
    ];
    const STATUSES: [(Status, u8); 3] = [(Status::Ok, 0), (Status::Miss, 1), (Status::Refused, 2)];

    /// 251 is prime, so a wrong offset cannot show the right bytes.
    fn body() -> [u8; RESPONSE_BODY_LEN] {
        std::array::from_fn(|i| (i % 251) as u8)
    }

    fn parse(bytes: &[u8]) -> Result<Response, MalformedResponse> {
        let mut plaintext = Plaintext::zeroed();
        plaintext.as_mut_bytes().copy_from_slice(bytes);
        Response::from_plaintext(plaintext)
    }

    /// The table of section 6.4.
    #[test]
    fn a_response_has_the_layout_of_the_specification() {
        for (command, code) in COMMANDS {
            for (status, status_code) in STATUSES {
                let response = Response::new(command, status, &body());
                let expected = [&[code, status_code, 0, 0][..], &body()].concat();
                assert!(response.as_bytes()[..] == expected, "{command:?}, {status:?}");
            }
        }
    }

    #[test]
    fn a_response_survives_a_round_trip() {
        for (command, _) in COMMANDS {
            for (status, _) in STATUSES {
                let sent = Response::new(command, status, &body());
                let received = parse(sent.as_bytes()).unwrap();
                assert_eq!((received.command(), received.status()), (Some(command), status));
                assert!(received.body() == body());
                assert!(received.as_bytes() == sent.as_bytes());
            }
        }
    }

    /// SW-037. A mailbox can say it only this way: there is no command to name.
    #[test]
    fn a_malformed_request_is_refused_with_op_zero_and_nothing_else() {
        let refusal = Response::refusal_of_malformed_request();
        let expected = [&[0x80, 2, 0, 0][..], &[0; RESPONSE_BODY_LEN]].concat();
        assert_eq!(refusal.as_bytes()[..4], expected[..4]);
        assert!(refusal.as_bytes()[..] == expected);
        assert!(refusal.body() == [0; RESPONSE_BODY_LEN]);
        assert_eq!((refusal.command(), refusal.status()), (None, Status::Refused));
    }

    /// Also a refusal: only a malformed request has no command.
    #[test]
    fn a_response_to_a_command_names_it() {
        for (command, _) in COMMANDS {
            for (status, _) in STATUSES {
                assert_eq!(Response::new(command, status, &body()).command(), Some(command));
            }
        }
    }

    /// Trap R03.
    #[test]
    fn debug_output_never_shows_a_response() {
        let response = Response::new(Command::Fetch, Status::Miss, &body());
        assert_eq!(format!("{response:?}"), "Response(<redacted>)");
    }

    mod adversary {
        use super::*;
        use crate::core::{Request, Surb, layout::REQUEST_BODY_LEN, layout::SURB_LEN};

        /// A well-formed response, written by hand, with one byte replaced.
        fn with(at: usize, value: u8) -> Result<Response, MalformedResponse> {
            let mut bytes = [&[0x82, 0, 0, 0][..], &body()].concat();
            bytes[at] = value;
            parse(&bytes)
        }

        #[test]
        fn every_unknown_command_code_is_refused() {
            let accepted: Vec<u8> = (0..=u8::MAX).filter(|code| with(0, *code).is_ok()).collect();
            assert_eq!(accepted, COMMANDS.map(|(_, code)| code));
        }

        #[test]
        fn every_unknown_status_is_refused() {
            let accepted: Vec<u8> = (0..=u8::MAX).filter(|code| with(1, *code).is_ok()).collect();
            assert_eq!(accepted, STATUSES.map(|(_, code)| code));
        }

        /// SW-037.
        #[test]
        fn a_reserved_byte_that_is_not_zero_is_refused() {
            for at in [2, 3] {
                assert!(with(at, 0).is_ok());
                for value in 1..=u8::MAX {
                    assert_eq!(with(at, value).err(), Some(MalformedResponse), "{at}: {value}");
                }
            }
        }

        /// SW-037. An honest client never causes this answer, so to the client it
        /// is a lost response, whatever its status and its body.
        #[test]
        fn a_response_with_op_zero_is_malformed_to_the_client() {
            let refusal = Response::refusal_of_malformed_request();
            assert_eq!(parse(refusal.as_bytes()).err(), Some(MalformedResponse));
            for body in [body(), [0; RESPONSE_BODY_LEN]] {
                for status in 0..=u8::MAX {
                    let bytes = [&[0x80, status, 0, 0][..], &body].concat();
                    assert_eq!(parse(&bytes).err(), Some(MalformedResponse), "status {status}");
                }
            }
        }

        /// A request that comes back to its sender must not look like an answer.
        /// Only the high bit makes the difference.
        #[test]
        fn a_request_is_never_read_as_a_response() {
            for (command, code) in COMMANDS {
                let surb = Surb::from_bytes(&[0; SURB_LEN]);
                let request = Request::new(command, surb, &[0; REQUEST_BODY_LEN]);
                let mut bytes = *request.as_bytes();
                assert_eq!(parse(&bytes).err(), Some(MalformedResponse));
                bytes[0] |= 0x80;
                assert_eq!(bytes[0], code);
                assert_eq!(parse(&bytes).unwrap().command(), Some(command));
            }
        }
    }
}
