//! Sizes and limits of RFC 0003. They are written nowhere else.

/// Version `0x01`, suite `0x01`, two zero bytes: how a block and an envelope begin.
pub const PREFIX: [u8; 4] = [0x01, 0x01, 0, 0];
/// The inviter's public block (§3).
pub const BLOCK_LEN: usize = 1_636;
/// A whole envelope (§6).
pub const ENVELOPE_LEN: usize = 5_840;
/// What comes before the ciphertext in an envelope: `envelope[0..1712]`.
pub const ENVELOPE_HEAD_LEN: usize = 1_712;
/// The plaintext of one envelope, always whole.
pub const PLAINTEXT_LEN: usize = 4_096;
/// HMAC-SHA256 of an envelope, never truncated (SW-117).
pub const TAG_LEN: usize = 32;
/// ML-KEM-1024 encapsulation key.
pub const KEM_PUBLIC_LEN: usize = 1_568;
/// ML-KEM-1024 ciphertext.
pub const KEM_CIPHERTEXT_LEN: usize = 1_568;
/// The field `kem` of an envelope (§2).
pub const KEM_FIELD_LEN: usize = 1_632;
/// ML-KEM private key, kept as its seed `d | z`.
pub const KEM_SEED_LEN: usize = 64;

/// Messages that one step may carry (SW-116, SW-119).
pub const MAX_STEP_MESSAGES: u32 = 2_000;
/// Keys that one skip may store, the last ones below its target (SW-126).
pub const SKIP_WINDOW: u32 = 512;
/// Skipped keys that a session keeps in all (SW-126).
pub const MAX_SKIPPED_KEYS: usize = 2_048;
/// Closed steps that a session remembers (SW-126).
pub const MAX_CLOSED_STEPS: usize = 1_024;
/// Days after which a skipped key or a closed step is deleted (SW-127).
pub const RETENTION_DAYS: u32 = 16;

#[cfg(test)]
mod tests {
    use super::*;

    /// The tables of RFC 0003, §2, §3 and §6.
    #[test]
    fn the_fields_add_up_to_the_sizes_of_the_specification() {
        assert_eq!(BLOCK_LEN, 4 + 32 + 32 + KEM_PUBLIC_LEN);
        assert_eq!(KEM_FIELD_LEN, 32 + 32 + KEM_CIPHERTEXT_LEN);
        assert_eq!(KEM_FIELD_LEN, KEM_PUBLIC_LEN + 64);
        assert_eq!(ENVELOPE_HEAD_LEN, 4 + 4 + 4 + 4 + 32 + 32 + KEM_FIELD_LEN);
        assert_eq!(ENVELOPE_LEN, ENVELOPE_HEAD_LEN + PLAINTEXT_LEN + 32);
    }
}
