//! Secrets, digests and choices of an invitation, one type for each use.

use std::fmt;

use zeroize::Zeroizing;

use super::layout::VERSION;
use crate::core::session::values::{compared, public, secret};

secret!(
    /// `inv`: whoever has it reads and writes the flows of the invitation.
    InvitationSecret,
    32
);
secret!(
    /// `ra`, the random bytes that come before the block (SW-131).
    InviterRandom,
    32
);
secret!(
    /// `conf`, the secret of the reply card. It never crosses the network (SW-140).
    CardSecret,
    32
);
secret!(
    /// `pinv`, from which the slots of the invitation flows come.
    InvitationFlowSecret,
    32
);
public!(
    /// The hash of `IK_B` and `EK_B` in the reply card.
    #[derive(Clone, Debug, PartialEq, Eq)]
    CardDigest,
    32,
    [u8; 32]
);
compared!(CardDigest);

/// How the invitation travels. It is chosen at creation (SW-139).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// Over a channel already trusted.
    Remote,
    /// Each reads a code from the other's screen.
    InPerson,
}

impl Mode {
    /// The mode that these flags carry, if any.
    pub fn from_flags(flags: u8) -> Option<Self> {
        match flags {
            0x00 => Some(Self::Remote),
            0x01 => Some(Self::InPerson),
            _ => None,
        }
    }

    /// The byte of the flags.
    pub fn flags(self) -> u8 {
        match self {
            Self::Remote => 0x00,
            Self::InPerson => 0x01,
        }
    }

    /// The first two bytes of an invitation.
    pub(crate) fn version_and_flags(self) -> [u8; 2] {
        [VERSION, self.flags()]
    }
}

/// Where a code was read (SW-139).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    /// The camera of this device.
    Camera,
    /// A file, a link or text.
    Other,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_value_gives_back_the_bytes_it_took() {
        assert_eq!(InvitationSecret::new(Zeroizing::new([1; 32])).as_bytes(), &[1; 32]);
        assert_eq!(InviterRandom::new(Zeroizing::new([2; 32])).as_bytes(), &[2; 32]);
        assert_eq!(CardSecret::new(Zeroizing::new([3; 32])).as_bytes(), &[3; 32]);
        assert_eq!(InvitationFlowSecret::new(Zeroizing::new([4; 32])).as_bytes(), &[4; 32]);
        assert_eq!(CardDigest::new([5; 32]).as_bytes(), &[5; 32]);
    }

    /// Trap R03.
    #[test]
    fn debug_output_never_shows_a_secret_of_an_invitation() {
        let bytes = || Zeroizing::new([0xab; 32]);
        for (name, shown) in [
            ("InvitationSecret", format!("{:?}", InvitationSecret::new(bytes()))),
            ("InviterRandom", format!("{:?}", InviterRandom::new(bytes()))),
            ("CardSecret", format!("{:?}", CardSecret::new(bytes()))),
            ("InvitationFlowSecret", format!("{:?}", InvitationFlowSecret::new(bytes()))),
        ] {
            assert_eq!(shown, format!("{name}(<redacted>)"));
        }
    }

    /// SW-139.
    #[test]
    fn only_two_values_of_the_flags_are_a_mode() {
        assert_eq!(Mode::from_flags(0x00), Some(Mode::Remote));
        assert_eq!(Mode::from_flags(0x01), Some(Mode::InPerson));
        assert_eq!((Mode::Remote.flags(), Mode::InPerson.flags()), (0x00, 0x01));
        for flags in 0x02..=0xff {
            assert_eq!(Mode::from_flags(flags), None, "{flags:#04x}");
        }
    }
}
