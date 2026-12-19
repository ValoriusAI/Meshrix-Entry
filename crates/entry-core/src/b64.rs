//! Strict base64url and canonical RFC 4648 §4 standard Base64 helpers.

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;

use crate::error::{entry_error, Result};

const BASE64URL_CHARS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

pub fn b64u_encode(data: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(data)
}

/// Decode base64url — length bounded, character set strict, padding rejected.
pub fn b64u_decode(value: &str, max_len: usize) -> Result<Vec<u8>> {
    if value.is_empty() || value.len() > max_len || value.contains('=') {
        return Err(entry_error(
            "base64_invalid",
            "A base64url value is malformed.",
        ));
    }
    if !value.bytes().all(|b| BASE64URL_CHARS.contains(&b)) {
        return Err(entry_error(
            "base64_invalid",
            "A base64url value is malformed.",
        ));
    }
    URL_SAFE_NO_PAD
        .decode(value)
        .map_err(|_| entry_error("base64_invalid", "A base64url value is malformed."))
}

/// Decode a base64url value expected to produce exactly `N` bytes.
pub fn b64u_decode_exact<const N: usize>(value: &str) -> Result<[u8; N]> {
    let bytes = b64u_decode(value, 64 * 1024)?;
    bytes
        .try_into()
        .map_err(|_| entry_error("base64_invalid", "A base64url value has the wrong length."))
}

fn std_b64_sextet(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Encode raw bytes into canonical RFC 4648 §4 standard Base64 with `=` padding.
pub fn b64_std_encode(data: &[u8]) -> String {
    STANDARD.encode(data)
}

/// Decode canonical RFC 4648 §4 standard Base64, rejecting whitespace,
/// non-standard characters, non-zero trailing pad bits, or length mismatches.
pub fn b64_std_decode_strict(value: &str, expected_byte_len: Option<usize>) -> Result<Vec<u8>> {
    let invalid = || {
        entry_error(
            "base64_invalid",
            "A standard Base64 value failed strict canonical decoding.",
        )
    };
    let raw = value.as_bytes();
    if raw.is_empty() || !raw.len().is_multiple_of(4) {
        return Err(invalid());
    }
    let pad_chars = if raw.ends_with(b"==") {
        2usize
    } else if raw.ends_with(b"=") {
        1usize
    } else {
        0usize
    };
    let data_end = raw.len() - pad_chars;
    for &b in &raw[..data_end] {
        if std_b64_sextet(b).is_none() {
            return Err(invalid());
        }
    }
    let decoded_len = (raw.len() / 4) * 3 - pad_chars;
    if let Some(expected) = expected_byte_len {
        if decoded_len != expected {
            return Err(invalid());
        }
    }
    // Reject non-canonical trailing pad bits to prevent representation malleability.
    if pad_chars == 2 {
        let c1 = std_b64_sextet(raw[raw.len() - 3]).ok_or_else(invalid)?;
        if (c1 & 0x0f) != 0 {
            return Err(invalid());
        }
    } else if pad_chars == 1 {
        let c2 = std_b64_sextet(raw[raw.len() - 2]).ok_or_else(invalid)?;
        if (c2 & 0x03) != 0 {
            return Err(invalid());
        }
    }
    STANDARD.decode(raw).map_err(|_| invalid())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_standard_base64_rejects_malleable_pad_bits_and_whitespace() {
        let encoded = b64_std_encode(&[0xff]);
        assert_eq!(encoded, "/w==");
        assert_eq!(b64_std_decode_strict(&encoded, Some(1)).unwrap(), &[0xff]);
        // Non-zero pad bit in "/x==" decodes to 0xff in permissive decoders; must reject!
        assert!(b64_std_decode_strict("/x==", Some(1)).is_err());
        assert!(b64_std_decode_strict(" /w==", None).is_err());
        assert!(b64_std_decode_strict("/w", None).is_err());
    }
}
