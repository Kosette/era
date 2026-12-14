//! Epic Games rolling hash (CRC-64-ECMA polynomial variant).
//!
//! Lookup table is generated at compile time with zero runtime initialization overhead.

const HASH_POLY: u64 = 0xC96C_5795_D787_0F42;

const fn build_table() -> [u64; 256] {
    let mut table = [0u64; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut val = i as u64;
        let mut bit = 0;
        while bit < 8 {
            if (val & 1) != 0 {
                val = (val >> 1) ^ HASH_POLY;
            } else {
                val >>= 1;
            }
            bit += 1;
        }
        table[i] = val;
        i += 1;
    }
    table
}

static HASH_TABLE: [u64; 256] = build_table();

/// Computes Epic's 64-bit rolling hash for a chunk payload.
#[inline]
pub fn rolling_hash(data: &[u8]) -> u64 {
    let mut h: u64 = 0;
    for &b in data {
        h = h.rotate_left(1) ^ HASH_TABLE[b as usize];
    }
    h
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_hash_is_zero() {
        assert_eq!(rolling_hash(b""), 0);
    }

    #[test]
    fn known_vectors_match_python() {
        // Cross-verified bit-for-bit against legendary/utils/rolling_hash.py
        assert_eq!(rolling_hash(b""), 0x0000_0000_0000_0000);
        assert_eq!(rolling_hash(b"\x00"), 0x0000_0000_0000_0000);
        assert_eq!(rolling_hash(b"\x01"), 0xB32E_4CBE_03A7_5F6F);
        assert_eq!(rolling_hash(b"hello world"), 0xD92E_71F5_9DD3_5ED9);
        assert_eq!(
            rolling_hash(b"The quick brown fox jumps over the lazy dog!"),
            0xE448_2788_28C2_41ED
        );
    }
}
