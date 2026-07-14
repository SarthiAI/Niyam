//! # niyam-types
//!
//! Canonical, independently-versioned home for the three contracts the Niyam
//! system shares across its pieces:
//!
//! - the [`audit`] chain format (post-quantum signed, hash-linked records),
//! - the [`principal`] identity contract (who is acting, plus the trust/session
//!   signals drift detection reads), and
//! - the [`policy`] artifact (the TOML policy language Kavach loads and Lipi will
//!   compile to).
//!
//! ## Mirror-and-guard
//!
//! These types are a *faithful mirror* of what shipped **Kavach 0.1.2** already
//! produces and consumes. Kavach is **not** modified, is **not** a dependency of
//! this crate, and is **not** referenced at the code level. The two definitions
//! are kept in lockstep by a conformance suite (`tests/conformance.rs`) that
//! round-trips real Kavach-generated fixtures and verifies real Kavach
//! signatures. As long as that suite is green, this crate mirrors Kavach exactly.
//! See `conformance/SCHEMA-NOTES.md` for the documented source-of-truth schema.
//!
//! ## Verify-only
//!
//! This crate **reads and verifies**; it does not sign. Writing/signing new audit
//! entries is a separate follow-on crate (`niyam-audit`), out of scope here.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod audit;
pub mod crypto;
pub mod policy;
pub mod principal;

mod error;
pub use error::{Error, Result};

// ── Internal, dependency-free helpers ───────────────────────────────────────
// Kept inline so the crate need not pull `hex` or `uuid` (see SCHEMA-NOTES §5).

/// Lowercase hex encoding (two chars per byte), matching Kavach's `hex::encode`
/// used for chain hashes.
pub(crate) fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

/// Parse a canonical UUID string (with or without hyphens) into its 16 raw
/// bytes, in the same order `uuid::Uuid::as_bytes` yields. Used to reconstruct
/// [`crate::audit::PermitToken::canonical_bytes`] without depending on `uuid`.
pub(crate) fn uuid_str_to_bytes(s: &str) -> Result<[u8; 16]> {
    let mut bytes = [0u8; 16];
    let mut idx = 0usize;
    let mut hi: Option<u8> = None;
    for c in s.chars() {
        if c == '-' {
            continue;
        }
        let nib = c
            .to_digit(16)
            .ok_or_else(|| Error::Parse(format!("invalid UUID hex char '{c}' in '{s}'")))?
            as u8;
        match hi {
            None => hi = Some(nib),
            Some(h) => {
                if idx >= 16 {
                    return Err(Error::Parse(format!("UUID has too many bytes: '{s}'")));
                }
                bytes[idx] = (h << 4) | nib;
                idx += 1;
                hi = None;
            }
        }
    }
    if idx != 16 || hi.is_some() {
        return Err(Error::Parse(format!(
            "UUID must decode to 16 bytes, got {idx} (dangling nibble: {}) from '{s}'",
            hi.is_some()
        )));
    }
    Ok(bytes)
}

#[cfg(test)]
mod util_tests {
    use super::*;

    #[test]
    fn hex_encode_matches_reference() {
        assert_eq!(hex_encode(&[0x00, 0x0f, 0xff, 0xa0]), "000fffa0");
        assert_eq!(hex_encode(b""), "");
    }

    #[test]
    fn uuid_roundtrip_bytes() {
        // Known UUID and its big-endian byte layout.
        let s = "67e55044-10b1-426f-9247-bb680e5fe0c8";
        let b = uuid_str_to_bytes(s).unwrap();
        assert_eq!(b[0], 0x67);
        assert_eq!(b[1], 0xe5);
        assert_eq!(b[15], 0xc8);
        // Hyphenless form decodes identically.
        assert_eq!(uuid_str_to_bytes("67e5504410b1426f9247bb680e5fe0c8").unwrap(), b);
    }

    #[test]
    fn uuid_rejects_bad_length_and_chars() {
        assert!(uuid_str_to_bytes("abcd").is_err());
        assert!(uuid_str_to_bytes("zz").is_err());
    }
}
