use sigylowire_core::{PAYLOAD_CHECK_LEN, PAYLOAD_LEN, Plaintext, REQUEST_LEN};
use subtle::{Choice, ConstantTimeEq};

/// `cell`, a request or a response, behind the zeros by which whoever opens the
/// last layer recognises an untouched payload.
pub(crate) fn with_check(cell: &[u8; REQUEST_LEN]) -> Plaintext<PAYLOAD_LEN> {
    let mut payload = Plaintext::zeroed();
    // Cannot panic: a payload is the check and then exactly one cell.
    payload.as_mut_bytes().split_at_mut(PAYLOAD_CHECK_LEN).1.copy_from_slice(cell);
    payload
}

/// Whether the zeros are all there, and the cell behind them. The caller must not
/// use the cell without looking at the first.
pub(crate) fn split_check(payload: &Plaintext<PAYLOAD_LEN>) -> (Choice, Plaintext<REQUEST_LEN>) {
    let (check, cell_bytes) = payload.as_bytes().split_at(PAYLOAD_CHECK_LEN);
    let mut cell = Plaintext::zeroed();
    // Cannot panic: a payload is the check and then exactly one cell.
    cell.as_mut_bytes().copy_from_slice(cell_bytes);
    (check.ct_eq(&[0; PAYLOAD_CHECK_LEN]), cell)
}
