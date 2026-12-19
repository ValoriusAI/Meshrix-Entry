//! Post-quantum `ML-DSA-87` extensible multi-signature envelope and strict
//! RFC 8785 JCS safe-integer canonicalizer (`@meshrix/contracts/crypto`).
//!
//! Signing input:
//! `UTF-8("<domain>\0" + RFC8785_JCS(envelope_core))`
//! where `envelope_core` retains `v`, `cryptoSuite`, and all top-level payload
//! fields while stripping only `signatures`.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::b64::{b64_std_decode_strict, b64_std_encode};
use crate::error::{entry_error, Result};
use crate::keys::{
    constant_time_bytes_eq, verify_mldsa87_bool, MlDsa87Keypair, ML_DSA_87_PUBLIC_KEY_BASE64_CHARS,
    ML_DSA_87_PUBLIC_KEY_BYTES, ML_DSA_87_SIGNATURE_BASE64_CHARS, ML_DSA_87_SIGNATURE_BYTES,
};

pub const PQ_CRYPTO_SUITE_MLDSA87_V1: &str = "pq-mldsa87-v1";
pub const HYBRID_CRYPTO_SUITE_MLDSA87_ED25519_V1: &str = "hybrid-mldsa87-ed25519-v1";
pub const HYBRID_CRYPTO_SUITE_MLDSA87_P384_V1: &str = "hybrid-mldsa87-p384-v1";

pub const SIGNATURE_ALG_ML_DSA_87: &str = "ml-dsa-87";

pub const ENVELOPE_VERSION_V2: i64 = 2;
pub const MIN_ENVELOPE_SIGNATURES: usize = 1;
pub const MAX_ENVELOPE_SIGNATURES: usize = 4;
pub const ENVELOPE_MAX_SERIALIZED_BYTES: usize = 64 * 1024;
pub const JCS_MAX_SAFE_INTEGER: i64 = 9_007_199_254_740_991;
pub const JCS_MIN_SAFE_INTEGER: i64 = -9_007_199_254_740_991;
const JCS_MAX_DEPTH: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EnvelopeSignatureEntry {
    pub alg: String,
    pub key_id: String,
    pub pubkey: String,
    pub sig: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedSignatureMatch {
    pub alg: String,
    pub key_id: String,
    pub public_key_bytes: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct VerifiedEnvelope {
    pub crypto_suite: String,
    pub core: Map<String, Value>,
    pub canonical_core_json: String,
    pub signing_input: Vec<u8>,
    pub verified_signatures: Vec<VerifiedSignatureMatch>,
}

/// Pinned public key returned by the caller's trust store lookup for `(alg, keyId)`.
#[derive(Debug, Clone)]
pub enum PinnedKeyLookup {
    Unpinned,
    Malformed,
    RawBytes(Vec<u8>),
    Base64(String),
}

pub struct VerifyEnvelopeOptions<'a, F>
where
    F: Fn(&str, &str) -> PinnedKeyLookup,
{
    /// Domain separator ending with `\0` (e.g. `"meshrix.policy.v2\0"`).
    pub domain: &'a str,
    /// Allowed `cryptoSuite` values; `None` defaults to `["pq-mldsa87-v1"]`.
    pub allowed_crypto_suites: Option<&'a [&'a str]>,
    /// Required signature algorithms; `None` defaults to the active suite's profile (`["ml-dsa-87"]`).
    pub required_algorithms: Option<&'a [&'a str]>,
    /// Expected `v` integer inside `envelope_core`; `Some(2)` by default.
    pub expected_version: Option<i64>,
    /// Optional closed-object allowlist for top-level keys inside `envelope_core`.
    pub allowed_core_keys: Option<&'a [&'a str]>,
    /// When true, every entry in `signatures` must resolve to a pinned key.
    pub require_all_entries_pinned: bool,
    /// Maximum serialized byte budget (`64 KiB` by default).
    pub max_serialized_bytes: usize,
    /// Caller-owned pinned key resolver; self-attested `entry.pubkey` is never trusted on its own.
    pub resolve_pinned_key: F,
}

impl<'a, F> VerifyEnvelopeOptions<'a, F>
where
    F: Fn(&str, &str) -> PinnedKeyLookup,
{
    pub fn new(domain: &'a str, resolve_pinned_key: F) -> Self {
        Self {
            domain,
            allowed_crypto_suites: None,
            required_algorithms: None,
            expected_version: Some(ENVELOPE_VERSION_V2),
            allowed_core_keys: None,
            require_all_entries_pinned: false,
            max_serialized_bytes: ENVELOPE_MAX_SERIALIZED_BYTES,
            resolve_pinned_key,
        }
    }
}

pub fn valid_signature_algorithm_id(alg: &str) -> bool {
    let bytes = alg.as_bytes();
    (2..=64).contains(&bytes.len())
        && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && bytes[1..].iter().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
}

pub fn valid_signature_key_id(key_id: &str) -> bool {
    let bytes = key_id.as_bytes();
    (2..=160).contains(&bytes.len())
        && bytes[0].is_ascii_alphanumeric()
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
}

pub fn valid_domain_separator(domain: &str) -> bool {
    let Some(prefix) = domain.strip_suffix('\0') else {
        return false;
    };
    let bytes = prefix.as_bytes();
    (2..=127).contains(&bytes.len())
        && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && bytes[1..].iter().all(|b| {
            b.is_ascii_lowercase()
                || b.is_ascii_digit()
                || matches!(b, b'.' | b':' | b'/' | b'_' | b'-')
        })
}

fn compare_utf16_code_units(left: &str, right: &str) -> std::cmp::Ordering {
    left.encode_utf16().cmp(right.encode_utf16())
}

fn write_jcs_string(value: &str, out: &mut String) {
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{0009}' => out.push_str("\\t"),
            '\u{000a}' => out.push_str("\\n"),
            '\u{000c}' => out.push_str("\\f"),
            '\u{000d}' => out.push_str("\\r"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn jcs_serialize_inner(value: &Value, depth: usize, out: &mut String) -> Result<()> {
    if depth > JCS_MAX_DEPTH {
        return Err(entry_error(
            "jcs_max_depth_exceeded",
            "JCS value exceeds maximum nesting depth.",
        ));
    }
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(num) => {
            if num.is_f64() && num.as_i64().is_none() && num.as_u64().is_none() {
                return Err(entry_error(
                    "jcs_unsafe_number",
                    "RFC 8785 JCS envelope profile permits IEEE-754 safe integers only.",
                ));
            }
            let int_val: i64 = if let Some(i) = num.as_i64() {
                i
            } else if let Some(u) = num.as_u64() {
                i64::try_from(u).map_err(|_| {
                    entry_error(
                        "jcs_unsafe_number",
                        "Integer exceeds IEEE-754 safe integer range.",
                    )
                })?
            } else {
                return Err(entry_error(
                    "jcs_unsafe_number",
                    "RFC 8785 JCS envelope profile permits IEEE-754 safe integers only.",
                ));
            };
            if !(JCS_MIN_SAFE_INTEGER..=JCS_MAX_SAFE_INTEGER).contains(&int_val) {
                return Err(entry_error(
                    "jcs_unsafe_number",
                    "Integer exceeds IEEE-754 safe integer range.",
                ));
            }
            out.push_str(&int_val.to_string());
        }
        Value::String(s) => write_jcs_string(s, out),
        Value::Array(items) => {
            out.push('[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                jcs_serialize_inner(item, depth + 1, out)?;
            }
            out.push(']');
        }
        Value::Object(map) => {
            out.push('{');
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort_by(|a, b| compare_utf16_code_units(a, b));
            for (idx, key) in keys.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_jcs_string(key, out);
                out.push(':');
                jcs_serialize_inner(&map[*key], depth + 1, out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

/// Canonicalize a JSON value using RFC 8785 JCS restricted to IEEE-754 safe integers.
pub fn jcs_canonicalize(value: &Value) -> Result<String> {
    let mut out = String::new();
    jcs_serialize_inner(value, 0, &mut out)?;
    Ok(out)
}

/// Strict recursive JSON parser rejecting duplicate object keys, floating-point or
/// exponential numbers, non-safe integers, lone UTF-16 surrogates, and payloads
/// exceeding `max_bytes`.
pub fn parse_strict_envelope_json(json_text: &str, max_bytes: usize) -> Result<Value> {
    let bytes = json_text.as_bytes();
    if bytes.is_empty() || bytes.len() > max_bytes {
        return Err(entry_error(
            "json_byte_budget_exceeded",
            "Envelope JSON is empty or exceeds its byte budget.",
        ));
    }

    struct Parser<'a> {
        src: &'a str,
        bytes: &'a [u8],
        pos: usize,
    }

    impl<'a> Parser<'a> {
        fn skip_ws(&mut self) {
            while self.pos < self.bytes.len() {
                match self.bytes[self.pos] {
                    b' ' | b'\t' | b'\n' | b'\r' => self.pos += 1,
                    _ => break,
                }
            }
        }

        fn parse_string(&mut self) -> Result<String> {
            let start = self.pos;
            if self.bytes.get(self.pos) != Some(&b'"') {
                return Err(entry_error("json_syntax_error", "Expected JSON string."));
            }
            self.pos += 1;
            while self.pos < self.bytes.len() {
                let b = self.bytes[self.pos];
                if b == b'"' {
                    self.pos += 1;
                    let slice = &self.src[start..self.pos];
                    // `serde_json` natively rejects unpaired UTF-16 `\uD800`..`\uDFFF` escapes.
                    return serde_json::from_str::<String>(slice).map_err(|_| {
                        entry_error(
                            "jcs_ill_formed_string",
                            "Malformed JSON string or unpaired surrogate.",
                        )
                    });
                }
                if b == b'\\' {
                    self.pos += 2;
                    continue;
                }
                if b < 0x20 {
                    return Err(entry_error(
                        "json_syntax_error",
                        "Unescaped control character in JSON string.",
                    ));
                }
                self.pos += 1;
            }
            Err(entry_error(
                "json_syntax_error",
                "Unterminated JSON string.",
            ))
        }

        fn parse_value(&mut self, depth: usize) -> Result<Value> {
            if depth > JCS_MAX_DEPTH {
                return Err(entry_error(
                    "jcs_max_depth_exceeded",
                    "Envelope JSON exceeds maximum nesting depth.",
                ));
            }
            self.skip_ws();
            let Some(&b) = self.bytes.get(self.pos) else {
                return Err(entry_error(
                    "json_syntax_error",
                    "Unexpected end of JSON input.",
                ));
            };
            match b {
                b'{' => {
                    self.pos += 1;
                    self.skip_ws();
                    let mut map = Map::new();
                    if self.bytes.get(self.pos) == Some(&b'}') {
                        self.pos += 1;
                        return Ok(Value::Object(map));
                    }
                    loop {
                        self.skip_ws();
                        let key = self.parse_string()?;
                        if map.contains_key(&key) {
                            return Err(entry_error(
                                "json_duplicate_key",
                                format!("Duplicate JSON key rejected: {key}"),
                            ));
                        }
                        self.skip_ws();
                        if self.bytes.get(self.pos) != Some(&b':') {
                            return Err(entry_error(
                                "json_syntax_error",
                                "Expected ':' after JSON key.",
                            ));
                        }
                        self.pos += 1;
                        let val = self.parse_value(depth + 1)?;
                        map.insert(key, val);
                        self.skip_ws();
                        match self.bytes.get(self.pos) {
                            Some(&b'}') => {
                                self.pos += 1;
                                return Ok(Value::Object(map));
                            }
                            Some(&b',') => {
                                self.pos += 1;
                            }
                            _ => {
                                return Err(entry_error(
                                    "json_syntax_error",
                                    "Expected ',' or '}' in JSON object.",
                                ));
                            }
                        }
                    }
                }
                b'[' => {
                    self.pos += 1;
                    self.skip_ws();
                    let mut arr = Vec::new();
                    if self.bytes.get(self.pos) == Some(&b']') {
                        self.pos += 1;
                        return Ok(Value::Array(arr));
                    }
                    loop {
                        arr.push(self.parse_value(depth + 1)?);
                        self.skip_ws();
                        match self.bytes.get(self.pos) {
                            Some(&b']') => {
                                self.pos += 1;
                                return Ok(Value::Array(arr));
                            }
                            Some(&b',') => {
                                self.pos += 1;
                            }
                            _ => {
                                return Err(entry_error(
                                    "json_syntax_error",
                                    "Expected ',' or ']' in JSON array.",
                                ));
                            }
                        }
                    }
                }
                b'"' => Ok(Value::String(self.parse_string()?)),
                b't' if self.bytes[self.pos..].starts_with(b"true") => {
                    self.pos += 4;
                    Ok(Value::Bool(true))
                }
                b'f' if self.bytes[self.pos..].starts_with(b"false") => {
                    self.pos += 5;
                    Ok(Value::Bool(false))
                }
                b'n' if self.bytes[self.pos..].starts_with(b"null") => {
                    self.pos += 4;
                    Ok(Value::Null)
                }
                b'-' | b'0'..=b'9' => {
                    let start = self.pos;
                    if self.bytes[self.pos] == b'-' {
                        self.pos += 1;
                    }
                    let digits_start = self.pos;
                    if self.bytes.get(self.pos) == Some(&b'0') {
                        self.pos += 1;
                        if self.bytes.get(self.pos).is_some_and(u8::is_ascii_digit) {
                            return Err(entry_error(
                                "json_syntax_error",
                                "Leading zeros are forbidden in JSON numbers.",
                            ));
                        }
                    } else {
                        while self.bytes.get(self.pos).is_some_and(u8::is_ascii_digit) {
                            self.pos += 1;
                        }
                        if self.pos == digits_start {
                            return Err(entry_error("json_syntax_error", "Malformed JSON number."));
                        }
                    }
                    if self
                        .bytes
                        .get(self.pos)
                        .is_some_and(|c| matches!(c, b'.' | b'e' | b'E'))
                    {
                        return Err(entry_error(
                            "jcs_unsafe_number",
                            "Floating-point or exponential numbers are forbidden in signed envelopes.",
                        ));
                    }
                    let token = &self.src[start..self.pos];
                    let parsed: i64 = token.parse().map_err(|_| {
                        entry_error(
                            "jcs_unsafe_number",
                            "Integer exceeds IEEE-754 safe integer range.",
                        )
                    })?;
                    if !(JCS_MIN_SAFE_INTEGER..=JCS_MAX_SAFE_INTEGER).contains(&parsed) {
                        return Err(entry_error(
                            "jcs_unsafe_number",
                            "Integer exceeds IEEE-754 safe integer range.",
                        ));
                    }
                    let normalized = if parsed == 0 { 0 } else { parsed };
                    Ok(Value::Number(normalized.into()))
                }
                _ => Err(entry_error(
                    "json_syntax_error",
                    "Unexpected token in JSON.",
                )),
            }
        }
    }

    let mut parser = Parser {
        src: json_text,
        bytes,
        pos: 0,
    };
    let root = parser.parse_value(0)?;
    parser.skip_ws();
    if parser.pos != bytes.len() {
        return Err(entry_error(
            "json_syntax_error",
            "Trailing characters after JSON document.",
        ));
    }
    Ok(root)
}

/// Extract `envelope_core` by copying every top-level property except `signatures`.
pub fn extract_envelope_core(envelope: &Value) -> Result<Map<String, Value>> {
    let obj = envelope.as_object().ok_or_else(|| {
        entry_error(
            "envelope_not_object",
            "Signed envelope must be a plain JSON object.",
        )
    })?;
    let mut core = Map::new();
    for (k, v) in obj {
        if k != "signatures" {
            core.insert(k.clone(), v.clone());
        }
    }
    Ok(core)
}

/// Compute `UTF-8("<domain>\0" + RFC8785_JCS(envelope_core))`.
pub fn encode_envelope_signing_input(
    domain: &str,
    envelope_or_core: &Value,
    strip_signatures: bool,
) -> Result<(Map<String, Value>, String, Vec<u8>)> {
    if !valid_domain_separator(domain) {
        return Err(entry_error(
            "envelope_domain_invalid",
            "Domain separator must be a non-empty ASCII identifier terminated by a single NUL byte.",
        ));
    }
    let core = if strip_signatures {
        extract_envelope_core(envelope_or_core)?
    } else {
        envelope_or_core
            .as_object()
            .cloned()
            .ok_or_else(|| entry_error("envelope_not_object", "Envelope core must be an object."))?
    };
    let canonical_core_json = jcs_canonicalize(&Value::Object(core.clone()))?;
    let mut signing_input = Vec::with_capacity(domain.len() + canonical_core_json.len());
    signing_input.extend_from_slice(domain.as_bytes());
    signing_input.extend_from_slice(canonical_core_json.as_bytes());
    Ok((core, canonical_core_json, signing_input))
}

/// Sign an `envelope_core` JSON object under `domain` using `ML-DSA-87` (`pq-mldsa87-v1`).
pub fn sign_mldsa87_envelope(
    domain: &str,
    mut core: Map<String, Value>,
    key_id: &str,
    keypair: &MlDsa87Keypair,
) -> Result<Value> {
    if !valid_signature_key_id(key_id) {
        return Err(entry_error(
            "signature_key_id_invalid",
            "Signature keyId does not match protocol pattern.",
        ));
    }
    core.entry("v".to_string())
        .or_insert_with(|| Value::Number(ENVELOPE_VERSION_V2.into()));
    core.entry("cryptoSuite".to_string())
        .or_insert_with(|| Value::String(PQ_CRYPTO_SUITE_MLDSA87_V1.to_string()));
    let core_val = Value::Object(core.clone());
    let (_, _, signing_input) = encode_envelope_signing_input(domain, &core_val, true)?;
    let sig_bytes = keypair.sign(&signing_input);
    let entry = EnvelopeSignatureEntry {
        alg: SIGNATURE_ALG_ML_DSA_87.to_string(),
        key_id: key_id.to_string(),
        pubkey: keypair.public_key_b64(),
        sig: b64_std_encode(&sig_bytes),
    };
    core.insert("signatures".to_string(), serde_json::to_value(vec![entry])?);
    Ok(Value::Object(core))
}

fn parse_signature_entry(raw: &Value) -> Result<EnvelopeSignatureEntry> {
    let obj = raw.as_object().ok_or_else(|| {
        entry_error(
            "signature_entry_not_object",
            "Signature entry must be a plain JSON object.",
        )
    })?;
    for key in obj.keys() {
        if !matches!(key.as_str(), "alg" | "keyId" | "pubkey" | "sig") {
            return Err(entry_error(
                "signature_entry_unknown_field",
                format!("Unknown signature entry field: {key}"),
            ));
        }
    }
    let alg = obj
        .get("alg")
        .and_then(Value::as_str)
        .filter(|s| valid_signature_algorithm_id(s))
        .ok_or_else(|| entry_error("signature_alg_invalid", "Signature entry alg is invalid."))?;
    let key_id = obj
        .get("keyId")
        .and_then(Value::as_str)
        .filter(|s| valid_signature_key_id(s))
        .ok_or_else(|| {
            entry_error(
                "signature_key_id_invalid",
                "Signature entry keyId is invalid.",
            )
        })?;
    let pubkey = obj
        .get("pubkey")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            entry_error(
                "signature_pubkey_invalid",
                "Signature entry pubkey must be a Base64 string.",
            )
        })?;
    let sig = obj
        .get("sig")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            entry_error(
                "signature_value_invalid",
                "Signature entry sig must be a Base64 string.",
            )
        })?;
    Ok(EnvelopeSignatureEntry {
        alg: alg.to_string(),
        key_id: key_id.to_string(),
        pubkey: pubkey.to_string(),
        sig: sig.to_string(),
    })
}

fn suite_required_algorithms(suite: &str) -> Option<&'static [&'static str]> {
    match suite {
        PQ_CRYPTO_SUITE_MLDSA87_V1 => Some(&[SIGNATURE_ALG_ML_DSA_87]),
        HYBRID_CRYPTO_SUITE_MLDSA87_ED25519_V1 => Some(&[SIGNATURE_ALG_ML_DSA_87, "ed25519"]),
        HYBRID_CRYPTO_SUITE_MLDSA87_P384_V1 => Some(&[SIGNATURE_ALG_ML_DSA_87, "p-384"]),
        _ => None,
    }
}

/// Fail-closed multi-signature envelope verification matching `@meshrix/contracts/crypto`.
pub fn verify_envelope<F>(
    envelope: &Value,
    options: &VerifyEnvelopeOptions<'_, F>,
) -> Result<VerifiedEnvelope>
where
    F: Fn(&str, &str) -> PinnedKeyLookup,
{
    let obj = envelope.as_object().ok_or_else(|| {
        entry_error(
            "envelope_not_object",
            "Envelope must be a plain JSON object.",
        )
    })?;
    if options.max_serialized_bytes < 256 {
        return Err(entry_error(
            "verifier_budget_invalid",
            "maxSerializedBytes configuration is invalid.",
        ));
    }
    let default_suites = [PQ_CRYPTO_SUITE_MLDSA87_V1];
    let allowed_suites = options.allowed_crypto_suites.unwrap_or(&default_suites);
    if allowed_suites.is_empty() {
        return Err(entry_error(
            "verifier_policy_invalid",
            "allowedCryptoSuites must not be empty.",
        ));
    }
    let crypto_suite = obj
        .get("cryptoSuite")
        .and_then(Value::as_str)
        .filter(|s| allowed_suites.contains(s))
        .ok_or_else(|| {
            entry_error(
                "crypto_suite_disallowed",
                "Envelope cryptoSuite is missing or not allowed by policy.",
            )
        })?;
    if let Some(expected_ver) = options.expected_version {
        let actual_ver = obj.get("v").and_then(Value::as_i64);
        if actual_ver != Some(expected_ver) {
            return Err(entry_error(
                "envelope_version_mismatch",
                format!("Envelope version must equal {expected_ver}."),
            ));
        }
    }
    let suite_required = suite_required_algorithms(crypto_suite).ok_or_else(|| {
        entry_error(
            "crypto_suite_unknown",
            "Envelope cryptoSuite has no registered algorithm profile.",
        )
    })?;
    let required_algs = options.required_algorithms.unwrap_or(suite_required);
    if required_algs.is_empty() {
        return Err(entry_error(
            "verifier_policy_invalid",
            "requiredAlgorithms must not be empty.",
        ));
    }
    for &suite_alg in suite_required {
        if !required_algs.contains(&suite_alg) {
            return Err(entry_error(
                "verifier_policy_downgrade_rejected",
                format!("requiredAlgorithms cannot omit {suite_alg} required by {crypto_suite}."),
            ));
        }
    }
    for &req_alg in required_algs {
        if req_alg != SIGNATURE_ALG_ML_DSA_87 {
            return Err(entry_error(
                "algorithm_verifier_unavailable",
                format!("No verifier registered for required algorithm {req_alg}."),
            ));
        }
    }

    let sig_array = obj
        .get("signatures")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            entry_error(
                "signatures_not_array",
                "Envelope signatures must be an array.",
            )
        })?;
    if !(MIN_ENVELOPE_SIGNATURES..=MAX_ENVELOPE_SIGNATURES).contains(&sig_array.len()) {
        return Err(entry_error(
            "signatures_count_out_of_bounds",
            format!(
                "Envelope signatures must contain between {MIN_ENVELOPE_SIGNATURES} and {MAX_ENVELOPE_SIGNATURES} entries."
            ),
        ));
    }

    if let Some(allowed_keys) = options.allowed_core_keys {
        for key in obj.keys() {
            if key == "signatures" {
                continue;
            }
            if !allowed_keys.contains(&key.as_str()) {
                return Err(entry_error(
                    "envelope_unknown_field",
                    format!("Unknown envelope core field: {key}"),
                ));
            }
        }
    }

    let (core, canonical_core_json, signing_input) =
        encode_envelope_signing_input(options.domain, envelope, true)?;

    let mut estimated_bytes = signing_input.len();
    let mut seen_pairs = BTreeSet::new();
    let mut decoded_entries = Vec::with_capacity(sig_array.len());

    for raw_entry in sig_array {
        let entry = parse_signature_entry(raw_entry)?;
        if !required_algs.contains(&entry.alg.as_str()) {
            return Err(entry_error(
                "disallowed_signature_algorithm",
                format!(
                    "Signature algorithm {} is not permitted under the active policy.",
                    entry.alg
                ),
            ));
        }
        if !seen_pairs.insert((entry.alg.clone(), entry.key_id.clone())) {
            return Err(entry_error(
                "duplicate_signature_key_pair",
                format!(
                    "Duplicate (alg, keyId) in signatures: ({}, {}).",
                    entry.alg, entry.key_id
                ),
            ));
        }
        if entry.pubkey.len() != ML_DSA_87_PUBLIC_KEY_BASE64_CHARS {
            return Err(entry_error(
                "mldsa87_pubkey_encoding_invalid",
                "ML-DSA-87 pubkey must be 3,456 standard Base64 characters.",
            ));
        }
        if entry.sig.len() != ML_DSA_87_SIGNATURE_BASE64_CHARS {
            return Err(entry_error(
                "mldsa87_signature_encoding_invalid",
                "ML-DSA-87 sig must be 6,172 standard Base64 characters.",
            ));
        }
        let presented_pubkey =
            b64_std_decode_strict(&entry.pubkey, Some(ML_DSA_87_PUBLIC_KEY_BYTES)).map_err(
                |_| {
                    entry_error(
                        "signature_pubkey_encoding_invalid",
                        "Signature entry pubkey failed strict Base64 decoding.",
                    )
                },
            )?;
        let signature_bytes = b64_std_decode_strict(&entry.sig, Some(ML_DSA_87_SIGNATURE_BYTES))
            .map_err(|_| {
                entry_error(
                    "signature_encoding_invalid",
                    "Signature entry sig failed strict Base64 decoding.",
                )
            })?;
        estimated_bytes +=
            entry.alg.len() + entry.key_id.len() + entry.pubkey.len() + entry.sig.len() + 64;
        if estimated_bytes > options.max_serialized_bytes {
            return Err(entry_error(
                "envelope_byte_budget_exceeded",
                "Signed envelope exceeds maximum serialized byte budget.",
            ));
        }
        decoded_entries.push((entry, presented_pubkey, signature_bytes));
    }

    let mut satisfied_algs = BTreeSet::new();
    let mut verified_signatures = Vec::new();

    for (entry, presented_pubkey, signature_bytes) in decoded_entries {
        let pinned_bytes = match (options.resolve_pinned_key)(&entry.alg, &entry.key_id) {
            PinnedKeyLookup::Unpinned => {
                if options.require_all_entries_pinned {
                    return Err(entry_error(
                        "unpinned_key_id",
                        format!("Signature keyId {} is not pinned.", entry.key_id),
                    ));
                }
                continue;
            }
            PinnedKeyLookup::Malformed => {
                return Err(entry_error(
                    "pinned_public_key_invalid",
                    format!(
                        "Caller-pinned public key for ({}, {}) is malformed.",
                        entry.alg, entry.key_id
                    ),
                ));
            }
            PinnedKeyLookup::RawBytes(bytes) => {
                if bytes.len() != ML_DSA_87_PUBLIC_KEY_BYTES {
                    return Err(entry_error(
                        "pinned_public_key_invalid",
                        format!(
                            "Caller-pinned public key for ({}, {}) has invalid length.",
                            entry.alg, entry.key_id
                        ),
                    ));
                }
                bytes
            }
            PinnedKeyLookup::Base64(b64) => {
                b64_std_decode_strict(&b64, Some(ML_DSA_87_PUBLIC_KEY_BYTES)).map_err(|_| {
                    entry_error(
                        "pinned_public_key_invalid",
                        format!(
                            "Caller-pinned public key for ({}, {}) failed strict Base64 decoding.",
                            entry.alg, entry.key_id
                        ),
                    )
                })?
            }
        };

        if !constant_time_bytes_eq(&presented_pubkey, &pinned_bytes) {
            return Err(entry_error(
                "pinned_public_key_mismatch",
                format!(
                    "Envelope pubkey for ({}, {}) does not match caller-pinned key.",
                    entry.alg, entry.key_id
                ),
            ));
        }

        if !verify_mldsa87_bool(&pinned_bytes, &signing_input, &signature_bytes) {
            return Err(entry_error(
                "signature_verification_failed",
                format!(
                    "Cryptographic ML-DSA-87 signature verification failed for ({}, {}).",
                    entry.alg, entry.key_id
                ),
            ));
        }

        satisfied_algs.insert(entry.alg.clone());
        verified_signatures.push(VerifiedSignatureMatch {
            alg: entry.alg,
            key_id: entry.key_id,
            public_key_bytes: pinned_bytes,
        });
    }

    for &required_alg in required_algs {
        if !satisfied_algs.contains(required_alg) {
            return Err(entry_error(
                "missing_required_algorithm_signature",
                format!(
                    "No pinned verified signature satisfied required algorithm {required_alg}."
                ),
            ));
        }
    }

    Ok(VerifiedEnvelope {
        crypto_suite: crypto_suite.to_string(),
        core,
        canonical_core_json,
        signing_input,
        verified_signatures,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::{mldsa87_keypair_from_seed, sha256_hex};

    const GOLDEN_VECTORS_JSON: &str =
        include_str!("../tests/fixtures/pq-mldsa87-envelope-vectors.json");

    #[test]
    fn byte_exact_parity_against_cross_language_pq_mldsa87_golden_vectors() {
        let doc: Value =
            parse_strict_envelope_json(GOLDEN_VECTORS_JSON, 256 * 1024).expect("parse vectors");
        assert_eq!(doc["algorithm"], "ml-dsa-87");
        assert_eq!(doc["cryptoSuite"], PQ_CRYPTO_SUITE_MLDSA87_V1);

        let vectors = doc["vectors"].as_array().expect("vectors array");
        assert_eq!(vectors.len(), 2);

        for vec_entry in vectors {
            let id = vec_entry["id"].as_str().unwrap();
            let seed_hex = vec_entry["seedHex"].as_str().unwrap();
            let seed_vec = hex::decode(seed_hex).unwrap();
            let seed: [u8; 32] = seed_vec.try_into().unwrap();
            let kp = mldsa87_keypair_from_seed(&seed).unwrap();

            let expected_pub_b64 = vec_entry["publicKeyBase64"].as_str().unwrap();
            let expected_pub_sha = vec_entry["publicKeySha256"].as_str().unwrap();
            assert_eq!(kp.public_key_b64(), expected_pub_b64, "{id}: pubkey base64");
            assert_eq!(
                sha256_hex(&kp.public_key_raw()),
                expected_pub_sha,
                "{id}: pubkey sha256"
            );

            let domain_bytes = hex::decode(vec_entry["domainHex"].as_str().unwrap()).unwrap();
            let domain = std::str::from_utf8(&domain_bytes).unwrap();
            let envelope = &vec_entry["envelope"];

            let (_, jcs, signing_input) =
                encode_envelope_signing_input(domain, envelope, true).unwrap();
            assert_eq!(
                jcs,
                vec_entry["expectedJcs"].as_str().unwrap(),
                "{id}: expectedJcs"
            );
            assert_eq!(
                sha256_hex(jcs.as_bytes()),
                vec_entry["expectedJcsSha256"].as_str().unwrap(),
                "{id}: expectedJcsSha256"
            );
            assert_eq!(
                sha256_hex(&signing_input),
                vec_entry["signingInputSha256"].as_str().unwrap(),
                "{id}: signingInputSha256"
            );

            // Deterministic FIPS 204 ML-DSA-87 signature must match byte-for-byte!
            let sig_bytes = kp.sign(&signing_input);
            assert_eq!(
                sha256_hex(&sig_bytes),
                vec_entry["signatureSha256"].as_str().unwrap(),
                "{id}: signatureSha256"
            );
            assert_eq!(
                b64_std_encode(&sig_bytes),
                vec_entry["signatureBase64"].as_str().unwrap(),
                "{id}: signatureBase64"
            );

            let expected_kid = vec_entry["keyId"].as_str().unwrap();
            let pub_b64_owned = expected_pub_b64.to_string();
            let opts = VerifyEnvelopeOptions::new(domain, |alg, kid| {
                if alg == SIGNATURE_ALG_ML_DSA_87 && kid == expected_kid {
                    PinnedKeyLookup::Base64(pub_b64_owned.clone())
                } else {
                    PinnedKeyLookup::Unpinned
                }
            });
            let verified = verify_envelope(envelope, &opts).expect("golden vector must verify");
            assert_eq!(verified.verified_signatures.len(), 1);
            assert_eq!(verified.verified_signatures[0].key_id, expected_kid);

            // Self-signed (unpinned) lookup must fail closed!
            let unpinned_opts =
                VerifyEnvelopeOptions::new(domain, |_, _| PinnedKeyLookup::Unpinned);
            assert_eq!(
                verify_envelope(envelope, &unpinned_opts).unwrap_err().code,
                "missing_required_algorithm_signature"
            );

            // Wrong domain separator must fail closed!
            let wrong_domain_opts = VerifyEnvelopeOptions::new("meshrix.other.v2\0", |alg, kid| {
                if alg == SIGNATURE_ALG_ML_DSA_87 && kid == expected_kid {
                    PinnedKeyLookup::Base64(pub_b64_owned.clone())
                } else {
                    PinnedKeyLookup::Unpinned
                }
            });
            assert_eq!(
                verify_envelope(envelope, &wrong_domain_opts)
                    .unwrap_err()
                    .code,
                "signature_verification_failed"
            );

            // Pinned public key mismatch must fail closed via constant-time check!
            let other_kp = mldsa87_keypair_from_seed(&[0x99u8; 32]).unwrap();
            let mismatch_opts = VerifyEnvelopeOptions::new(domain, |_, _| {
                PinnedKeyLookup::RawBytes(other_kp.public_key_raw())
            });
            assert_eq!(
                verify_envelope(envelope, &mismatch_opts).unwrap_err().code,
                "pinned_public_key_mismatch"
            );
        }
    }

    #[test]
    fn strict_json_parser_rejects_duplicate_keys_floats_and_non_safe_integers() {
        assert_eq!(
            parse_strict_envelope_json("{\"a\":1,\"a\":2}", 1024)
                .unwrap_err()
                .code,
            "json_duplicate_key"
        );
        assert_eq!(
            parse_strict_envelope_json("{\"a\":1.5}", 1024)
                .unwrap_err()
                .code,
            "jcs_unsafe_number"
        );
        assert_eq!(
            parse_strict_envelope_json("{\"a\":1e3}", 1024)
                .unwrap_err()
                .code,
            "jcs_unsafe_number"
        );
        assert_eq!(
            parse_strict_envelope_json("{\"a\":9007199254740992}", 1024)
                .unwrap_err()
                .code,
            "jcs_unsafe_number"
        );
    }

    #[test]
    fn jcs_orders_supplementary_unicode_keys_by_utf16_code_units() {
        // U+E000 (UTF-16: 0xE000) vs U+10000 (UTF-16: 0xD800 0xDC00).
        // In UTF-8, U+E000 (0xEE) < U+10000 (0xF0), whereas in RFC 8785 UTF-16
        // code unit order, 0xD800 < 0xE000 so U+10000 MUST come first!
        let mut map = Map::new();
        map.insert("\u{e000}".to_string(), Value::Number(1.into()));
        map.insert("\u{10000}".to_string(), Value::Number(2.into()));
        let canonical = jcs_canonicalize(&Value::Object(map)).unwrap();
        assert_eq!(canonical, "{\"\u{10000}\":2,\"\u{e000}\":1}");
    }
}
