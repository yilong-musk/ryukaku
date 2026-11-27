use std::collections::BTreeMap;

use serde::Serialize;
use serde_json::Value;

use crate::ProtoError;

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";
const B64URL_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

pub fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX_LOWER[(b >> 4) as usize] as char);
        out.push(HEX_LOWER[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn hex_decode(input: &str) -> Result<Vec<u8>, ProtoError> {
    if !input.len().is_multiple_of(2) {
        return Err(ProtoError::InvalidHex("odd length".to_owned()));
    }
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, ProtoError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(ProtoError::InvalidHex(format!("invalid byte 0x{b:02x}"))),
    }
}

/// RFC 4648 URL-safe Base64 without padding.
pub fn b64url_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity((bytes.len() * 4).div_ceil(3));
    let mut chunks = bytes.chunks_exact(3);
    for chunk in chunks.by_ref() {
        let n = ((chunk[0] as u32) << 16) | ((chunk[1] as u32) << 8) | (chunk[2] as u32);
        out.push(B64URL_ALPHABET[((n >> 18) & 0x3f) as usize] as char);
        out.push(B64URL_ALPHABET[((n >> 12) & 0x3f) as usize] as char);
        out.push(B64URL_ALPHABET[((n >> 6) & 0x3f) as usize] as char);
        out.push(B64URL_ALPHABET[(n & 0x3f) as usize] as char);
    }
    let rem = chunks.remainder();
    match rem.len() {
        1 => {
            let n = (rem[0] as u32) << 16;
            out.push(B64URL_ALPHABET[((n >> 18) & 0x3f) as usize] as char);
            out.push(B64URL_ALPHABET[((n >> 12) & 0x3f) as usize] as char);
        }
        2 => {
            let n = ((rem[0] as u32) << 16) | ((rem[1] as u32) << 8);
            out.push(B64URL_ALPHABET[((n >> 18) & 0x3f) as usize] as char);
            out.push(B64URL_ALPHABET[((n >> 12) & 0x3f) as usize] as char);
            out.push(B64URL_ALPHABET[((n >> 6) & 0x3f) as usize] as char);
        }
        _ => {}
    }
    out
}

pub fn b64url_decode(input: &str) -> Result<Vec<u8>, ProtoError> {
    let s = input.trim_end_matches('=');
    let bytes = s.as_bytes();
    if bytes.len() % 4 == 1 {
        return Err(ProtoError::InvalidBase64("invalid length".to_owned()));
    }
    let mut out = Vec::with_capacity((bytes.len() * 3) / 4);
    let mut chunks = bytes.chunks_exact(4);
    for chunk in chunks.by_ref() {
        let a = b64url_val(chunk[0])?;
        let b = b64url_val(chunk[1])?;
        let c = b64url_val(chunk[2])?;
        let d = b64url_val(chunk[3])?;
        let n = ((a as u32) << 18) | ((b as u32) << 12) | ((c as u32) << 6) | (d as u32);
        out.push(((n >> 16) & 0xff) as u8);
        out.push(((n >> 8) & 0xff) as u8);
        out.push((n & 0xff) as u8);
    }
    let rem = chunks.remainder();
    match rem.len() {
        2 => {
            let a = b64url_val(rem[0])?;
            let b = b64url_val(rem[1])?;
            let n = ((a as u32) << 18) | ((b as u32) << 12);
            out.push(((n >> 16) & 0xff) as u8);
        }
        3 => {
            let a = b64url_val(rem[0])?;
            let b = b64url_val(rem[1])?;
            let c = b64url_val(rem[2])?;
            let n = ((a as u32) << 18) | ((b as u32) << 12) | ((c as u32) << 6);
            out.push(((n >> 16) & 0xff) as u8);
            out.push(((n >> 8) & 0xff) as u8);
        }
        0 => {}
        _ => return Err(ProtoError::InvalidBase64("invalid remainder".to_owned())),
    }
    Ok(out)
}

fn b64url_val(b: u8) -> Result<u8, ProtoError> {
    match b {
        b'A'..=b'Z' => Ok(b - b'A'),
        b'a'..=b'z' => Ok(b - b'a' + 26),
        b'0'..=b'9' => Ok(b - b'0' + 52),
        b'-' => Ok(62),
        b'_' => Ok(63),
        _ => Err(ProtoError::InvalidBase64(format!("invalid byte 0x{b:02x}"))),
    }
}

/// Deterministic compact JSON with recursively sorted object keys.
pub fn canonical_json_bytes<T: Serialize>(value: &T) -> Result<Vec<u8>, ProtoError> {
    let val = serde_json::to_value(value).map_err(|e| ProtoError::Json(e.to_string()))?;
    let mut out = Vec::new();
    write_canonical_value(&val, &mut out)?;
    Ok(out)
}

fn write_canonical_value(val: &Value, out: &mut Vec<u8>) -> Result<(), ProtoError> {
    match val {
        Value::Null => out.extend_from_slice(b"null"),
        Value::Bool(true) => out.extend_from_slice(b"true"),
        Value::Bool(false) => out.extend_from_slice(b"false"),
        Value::Number(n) => {
            serde_json::to_writer(&mut *out, n).map_err(|e| ProtoError::Json(e.to_string()))?;
        }
        Value::String(s) => {
            serde_json::to_writer(&mut *out, s).map_err(|e| ProtoError::Json(e.to_string()))?;
        }
        Value::Array(arr) => {
            out.push(b'[');
            for (idx, item) in arr.iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                write_canonical_value(item, out)?;
            }
            out.push(b']');
        }
        Value::Object(map) => {
            let sorted: BTreeMap<&str, &Value> = map.iter().map(|(k, v)| (k.as_str(), v)).collect();
            out.push(b'{');
            for (idx, (k, v)) in sorted.into_iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                serde_json::to_writer(&mut *out, k).map_err(|e| ProtoError::Json(e.to_string()))?;
                out.push(b':');
                write_canonical_value(v, out)?;
            }
            out.push(b'}');
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_roundtrip() {
        let data = [0x00, 0xab, 0xcd, 0xef, 0x10];
        let enc = hex_encode(&data);
        assert_eq!(enc, "00abcdef10");
        assert_eq!(hex_decode(&enc).ok().as_deref(), Some(data.as_slice()));
    }

    #[test]
    fn b64url_roundtrip() {
        for input in [b"".as_slice(), b"a", b"ab", b"abc", b"hello zero-trust!"] {
            let enc = b64url_encode(input);
            let dec = b64url_decode(&enc);
            assert_eq!(dec.ok().as_deref(), Some(input));
        }
    }

    #[test]
    fn canonical_json_sorts_nested_keys() {
        let a = serde_json::json!({"b": 1, "a": {"z": true, "m": [2, 1]}});
        let b = serde_json::json!({"a": {"m": [2, 1], "z": true}, "b": 1});
        let ca = canonical_json_bytes(&a);
        let cb = canonical_json_bytes(&b);
        assert_eq!(ca, cb);
        assert_eq!(
            ca.ok().and_then(|v| String::from_utf8(v).ok()).as_deref(),
            Some(r#"{"a":{"m":[2,1],"z":true},"b":1}"#)
        );
    }
}
