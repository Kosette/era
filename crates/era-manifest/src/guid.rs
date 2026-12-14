use std::fmt;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{ManifestError, Result};

/// Epic Games 128-bit GUID represented as four 32-bit unsigned integers `[u32; 4]`.
///
/// Binary manifests and chunks store each u32 in little-endian order (`<IIII`).
/// JSON manifests store a 32-character hex string unpacked as big-endian u32s (`>IIII`).
#[derive(Copy, Clone, Eq, PartialEq, Hash, Ord, PartialOrd, Default, Serialize, Deserialize)]
pub struct Guid(pub [u32; 4]);

impl Guid {
    pub const ZERO: Self = Self([0, 0, 0, 0]);

    #[inline]
    pub fn is_zero(self) -> bool {
        self.0 == [0, 0, 0, 0]
    }

    /// Generates a new random GUID (for cloud save chunk creation).
    pub fn random() -> Self {
        let b = Uuid::new_v4().into_bytes();
        Self([
            u32::from_be_bytes([b[0], b[1], b[2], b[3]]),
            u32::from_be_bytes([b[4], b[5], b[6], b[7]]),
            u32::from_be_bytes([b[8], b[9], b[10], b[11]]),
            u32::from_be_bytes([b[12], b[13], b[14], b[15]]),
        ])
    }

    /// Parses 16 bytes in `<IIII` little-endian layout (used by binary manifests & chunks).
    #[inline]
    pub fn from_le_bytes(b: [u8; 16]) -> Self {
        Self([
            u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
            u32::from_le_bytes([b[4], b[5], b[6], b[7]]),
            u32::from_le_bytes([b[8], b[9], b[10], b[11]]),
            u32::from_le_bytes([b[12], b[13], b[14], b[15]]),
        ])
    }

    /// Encodes as 16 bytes in `<IIII` little-endian layout.
    #[inline]
    pub fn to_le_bytes(self) -> [u8; 16] {
        let mut out = [0u8; 16];
        out[0..4].copy_from_slice(&self.0[0].to_le_bytes());
        out[4..8].copy_from_slice(&self.0[1].to_le_bytes());
        out[8..12].copy_from_slice(&self.0[2].to_le_bytes());
        out[12..16].copy_from_slice(&self.0[3].to_le_bytes());
        out
    }

    /// Parses a 32-character hex string in `>IIII` layout (used by JSON manifests).
    pub fn from_hex_str(s: &str) -> Result<Self> {
        let clean: String = s.chars().filter(|c| *c != '-').collect();
        let bytes = hex::decode(&clean).map_err(|_| ManifestError::InvalidGuid(s.to_string()))?;
        if bytes.len() != 16 {
            return Err(ManifestError::InvalidGuid(s.to_string()));
        }
        Ok(Self([
            u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
            u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
            u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]),
            u32::from_be_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]),
        ]))
    }

    /// Compact uppercase hex representation without dashes (`{:08X}` x 4).
    /// Used in CDN chunk filenames (v < 22) and manifest secret lookup keys.
    pub fn to_hex_upper(self) -> String {
        format!(
            "{:08X}{:08X}{:08X}{:08X}",
            self.0[0], self.0[1], self.0[2], self.0[3]
        )
    }

    /// Dashed lowercase representation (`{:08x}-{:08x}-{:08x}-{:08x}`).
    pub fn to_dashed_lower(self) -> String {
        format!(
            "{:08x}-{:08x}-{:08x}-{:08x}",
            self.0[0], self.0[1], self.0[2], self.0[3]
        )
    }

    /// Epic's data group number derived from CRC32 of `<IIII` bytes mod 100.
    #[inline]
    pub fn computed_group_num(self) -> u8 {
        (crc32fast::hash(&self.to_le_bytes()) % 100) as u8
    }
}

impl fmt::Display for Guid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:08x}-{:08x}-{:08x}-{:08x}",
            self.0[0], self.0[1], self.0[2], self.0[3]
        )
    }
}

impl fmt::Debug for Guid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Guid({})", self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guid_le_roundtrip() {
        let g = Guid([0x11223344, 0x55667788, 0x99AABBCC, 0xDDEEFF00]);
        assert_eq!(Guid::from_le_bytes(g.to_le_bytes()), g);
        assert_eq!(g.to_hex_upper(), "112233445566778899AABBCCDDEEFF00");
        assert_eq!(g.to_dashed_lower(), "11223344-55667788-99aabbcc-ddeeff00");
    }

    #[test]
    fn guid_hex_parse() {
        let g = Guid::from_hex_str("112233445566778899AABBCCDDEEFF00").unwrap();
        assert_eq!(g.0, [0x11223344, 0x55667788, 0x99AABBCC, 0xDDEEFF00]);
    }
}
