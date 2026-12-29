use sigylowire_core::AuthenticationFailed;
use sigylowire_mix::{HEADER_MAC_LEN, HeaderCipher, HeaderKeys};

use crate::PostQuantumSuite;

impl HeaderCipher for PostQuantumSuite {
    fn seal(&self, _keys: &HeaderKeys, _ad: &[&[u8]], _body: &mut [u8]) -> [u8; HEADER_MAC_LEN] {
        [0; HEADER_MAC_LEN] // STUB
    }

    fn open(
        &self,
        _keys: &HeaderKeys,
        _ad: &[&[u8]],
        _body: &mut [u8],
        _mac: &[u8; HEADER_MAC_LEN],
    ) -> Result<(), AuthenticationFailed> {
        Err(AuthenticationFailed) // STUB
    }
}
