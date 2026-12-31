//! Closed JSON-Schema validation for managed capability input — the native
//! twin of `foundation/security/closed-json-schema.ts`. Only the supported
//! keyword/type/format subset is accepted; `$ref`, network or file schema
//! references and unknown keywords fail at configuration/publication time,
//! never at task delivery. The walker normalizes an object AST for the
//! engine while the caller's original schema stays the published form.

use serde_json::Value;

use crate::error::{entry_error, Result};

const SUPPORTED_TYPES: &[&str] = &[
    "array", "boolean", "integer", "null", "number", "object", "string",
];
const SUPPORTED_FORMATS: &[&str] = &[
    "date",
    "date-time",
    "email",
    "hostname",
    "ipv4",
    "ipv6",
    "time",
    "uri",
    "url",
    "uuid",
];
const SUPPORTED_KEYWORDS: &[&str] = &[
    "additionalProperties",
    "allOf",
    "anyOf",
    "const",
    "enum",
    "format",
    "items",
    "maximum",
    "maxItems",
    "maxLength",
    "maxProperties",
    "minimum",
    "minItems",
    "minLength",
    "minProperties",
    "not",
    "oneOf",
    "pattern",
    "properties",
    "required",
    "type",
    "uniqueItems",
];
const OBJECT_KEYWORDS: &[&str] = &[
    "additionalProperties",
    "maxProperties",
    "minProperties",
    "properties",
    "required",
];
const ARRAY_KEYWORDS: &[&str] = &["items", "maxItems", "minItems", "uniqueItems"];
const STRING_KEYWORDS: &[&str] = &["format", "maxLength", "minLength", "pattern"];
const NUMBER_KEYWORDS: &[&str] = &["maximum", "minimum"];
const UNSAFE_PROPERTY_NAMES: &[&str] = &["__proto__", "constructor", "prototype"];

const MAX_SCHEMA_DEPTH: usize = 8;
const MAX_SCHEMA_NODES: usize = 512;
const MAX_PROPERTIES_PER_SCHEMA: usize = 128;
const MAX_REQUIRED_FIELDS: usize = 128;
const MAX_ENUM_VALUES: usize = 128;
const MAX_COMBINATOR_BRANCHES: usize = 32;
const MAX_PATTERN_LENGTH: usize = 160;
const MAX_PROPERTY_NAME_LENGTH: usize = 256;
pub(super) const MAX_SAFE_INTEGER: u64 = 9_007_199_254_740_991;
pub(super) const MAX_WORK_ID_CHARS: usize = 256;
pub(super) const MAX_WORK_IDS: usize = 128;
const COMMIT_PATTERN: &str = "^[0-9a-f]{40}([0-9a-f]{24})?$";
const INVALID_BRANCH_PATTERN: &str =
    r"^(@|HEAD)$|^-|\.\.|@\{|\.$|[\x00-\x20\x7f~^:?*\[\\]|(^|/)(\.|/|$)|\.lock(/|$)";

fn schema_error(reason: &str) -> crate::error::EntryError {
    entry_error(
        "closed_json_schema_invalid",
        format!("The managed capability schema is invalid: {reason}"),
    )
}

struct Walker {
    nodes: usize,
}

/// Keyword-group inference: typed keywords imply an effective type when
/// none is declared. `number`/`integer` share one numeric group.
fn keyword_group(keyword: &str) -> Option<&'static str> {
    if OBJECT_KEYWORDS.contains(&keyword) {
        Some("object")
    } else if ARRAY_KEYWORDS.contains(&keyword) {
        Some("array")
    } else if STRING_KEYWORDS.contains(&keyword) {
        Some("string")
    } else if NUMBER_KEYWORDS.contains(&keyword) {
        Some("number")
    } else {
        None
    }
}

fn group_types(group: &str) -> &'static [&'static str] {
    match group {
        "object" => &["object"],
        "array" => &["array"],
        "string" => &["string"],
        // `integer` values satisfy numeric constraints — infer `number`.
        "number" => &["integer", "number"],
        _ => &[],
    }
}

impl Walker {
    /// Validate one schema node and return its normalized object form
    /// (inferred `type` inserted for the engine only). `allow_boolean` is
    /// true only for an `additionalProperties` position; `inherited` is
    /// the parent property-name set available to `required` checks inside
    /// combinator/`not` branches only.
    fn walk(
        &mut self,
        schema: &Value,
        depth: usize,
        allow_boolean: bool,
        inherited: Option<&std::collections::BTreeSet<String>>,
    ) -> Result<Value> {
        if depth > MAX_SCHEMA_DEPTH {
            return Err(schema_error("schema nesting exceeds the supported depth."));
        }
        self.nodes += 1;
        if self.nodes > MAX_SCHEMA_NODES {
            return Err(schema_error("schema exceeds the supported size."));
        }
        if schema.is_boolean() {
            if allow_boolean {
                return Ok(schema.clone());
            }
            return Err(schema_error(
                "boolean schema nodes are only supported as 'additionalProperties'.",
            ));
        }
        let object = schema
            .as_object()
            .ok_or_else(|| schema_error("schema nodes must be objects."))?;
        let mut normalized = object.clone();
        let empty = std::collections::BTreeSet::new();
        let inherited = inherited.unwrap_or(&empty);

        let mut declared: Option<Vec<String>> = None;
        for (keyword, value) in object {
            if !SUPPORTED_KEYWORDS.contains(&keyword.as_str()) {
                return Err(schema_error(&format!("unsupported keyword '{keyword}'.")));
            }
            match keyword.as_str() {
                "type" => {
                    // A string or a unique nonempty array of supported type
                    // names — declared unions are allowed.
                    let types = match value {
                        Value::String(name) => vec![name.clone()],
                        Value::Array(names) => {
                            if names.is_empty() {
                                return Err(schema_error("'type' arrays must be nonempty."));
                            }
                            let mut seen = std::collections::BTreeSet::new();
                            let mut out = Vec::new();
                            for name in names {
                                let name = name.as_str().ok_or_else(|| {
                                    schema_error("'type' entries must be strings.")
                                })?;
                                if !seen.insert(name.to_string()) {
                                    return Err(schema_error("'type' entries must be unique."));
                                }
                                out.push(name.to_string());
                            }
                            out
                        }
                        _ => {
                            return Err(schema_error(
                                "'type' must be a supported type name or array.",
                            ))
                        }
                    };
                    for name in &types {
                        if !SUPPORTED_TYPES.contains(&name.as_str()) {
                            return Err(schema_error(&format!("unsupported type '{name}'.")));
                        }
                    }
                    declared = Some(types);
                }
                "format" => {
                    let f = value
                        .as_str()
                        .ok_or_else(|| schema_error("'format' must be a supported format name."))?;
                    if !SUPPORTED_FORMATS.contains(&f) {
                        return Err(schema_error(&format!("unsupported format '{f}'.")));
                    }
                }
                "pattern" => {
                    let pattern = value
                        .as_str()
                        .ok_or_else(|| schema_error("'pattern' must be a string."))?;
                    if pattern.len() > MAX_PATTERN_LENGTH {
                        return Err(schema_error("'pattern' exceeds the supported length."));
                    }
                }
                "properties" => {
                    let properties = value
                        .as_object()
                        .ok_or_else(|| schema_error("'properties' must be an object."))?;
                    if properties.len() > MAX_PROPERTIES_PER_SCHEMA {
                        return Err(schema_error("'properties' exceeds the supported size."));
                    }
                    let mut out = serde_json::Map::new();
                    for (name, child) in properties {
                        if UNSAFE_PROPERTY_NAMES.contains(&name.as_str())
                            || name.len() > MAX_PROPERTY_NAME_LENGTH
                        {
                            return Err(schema_error("a property name is unsafe or too long."));
                        }
                        let child = self.walk(child, depth + 1, false, None)?;
                        out.insert(name.clone(), child);
                    }
                    normalized.insert("properties".to_string(), Value::Object(out));
                }
                "required" => {
                    let required = value
                        .as_array()
                        .ok_or_else(|| schema_error("'required' must be an array."))?;
                    if required.len() > MAX_REQUIRED_FIELDS {
                        return Err(schema_error("'required' exceeds the supported size."));
                    }
                    // Local `properties` replace the inherited set —
                    // including when local properties are empty.
                    let effective: std::collections::BTreeSet<String> =
                        match object.get("properties") {
                            Some(value) => value
                                .as_object()
                                .ok_or_else(|| schema_error("'properties' must be an object."))?
                                .keys()
                                .cloned()
                                .collect(),
                            None => inherited.clone(),
                        };
                    let mut seen = std::collections::BTreeSet::new();
                    for name in required {
                        let name = name
                            .as_str()
                            .ok_or_else(|| schema_error("'required' entries must be strings."))?;
                        if UNSAFE_PROPERTY_NAMES.contains(&name)
                            || name.len() > MAX_PROPERTY_NAME_LENGTH
                        {
                            return Err(schema_error("a required name is unsafe or too long."));
                        }
                        if !seen.insert(name.to_string()) {
                            return Err(schema_error("'required' entries must be unique."));
                        }
                        if !effective.contains(name) {
                            return Err(schema_error(
                                "'required' names must be declared properties.",
                            ));
                        }
                    }
                }
                "enum" => {
                    let variants = value
                        .as_array()
                        .ok_or_else(|| schema_error("'enum' must be an array."))?;
                    if variants.is_empty() || variants.len() > MAX_ENUM_VALUES {
                        return Err(schema_error("'enum' size is out of range."));
                    }
                    let mut seen = std::collections::BTreeSet::new();
                    for variant in variants {
                        if !seen.insert(schema_enum_key(variant)) {
                            return Err(schema_error("'enum' values must be unique."));
                        }
                    }
                }
                "uniqueItems" if !value.is_boolean() => {
                    return Err(schema_error("'uniqueItems' must be a boolean."));
                }
                "items" => {
                    // `items` children receive no inherited properties.
                    normalized.insert(keyword.clone(), self.walk(value, depth + 1, false, None)?);
                }
                "not" => {
                    // `not` is a combinator context — the current effective
                    // property set remains visible to its `required`.
                    let effective: std::collections::BTreeSet<String> =
                        match object.get("properties") {
                            Some(value) => value
                                .as_object()
                                .ok_or_else(|| schema_error("'properties' must be an object."))?
                                .keys()
                                .cloned()
                                .collect(),
                            None => inherited.clone(),
                        };
                    normalized.insert(
                        keyword.clone(),
                        self.walk(value, depth + 1, false, Some(&effective))?,
                    );
                }
                "additionalProperties" => {
                    normalized.insert(keyword.clone(), self.walk(value, depth + 1, true, None)?);
                }
                "allOf" | "anyOf" | "oneOf" => {
                    let branches = value
                        .as_array()
                        .ok_or_else(|| schema_error("combinator branches must be an array."))?;
                    if branches.is_empty() || branches.len() > MAX_COMBINATOR_BRANCHES {
                        return Err(schema_error("combinator branch count is out of range."));
                    }
                    // Combinator children receive the current effective
                    // property set: local `properties` replace the
                    // inherited set, otherwise the inherited set survives.
                    let effective: std::collections::BTreeSet<String> =
                        match object.get("properties") {
                            Some(value) => value
                                .as_object()
                                .ok_or_else(|| schema_error("'properties' must be an object."))?
                                .keys()
                                .cloned()
                                .collect(),
                            None => inherited.clone(),
                        };
                    let mut out = Vec::new();
                    for branch in branches {
                        out.push(self.walk(branch, depth + 1, false, Some(&effective))?);
                    }
                    normalized.insert(keyword.clone(), Value::Array(out));
                }
                "maxLength" | "minLength" | "maxItems" | "minItems" | "maxProperties"
                | "minProperties" => {
                    let size = value.as_u64().ok_or_else(|| {
                        schema_error("size keyword values must be non-negative integers.")
                    })?;
                    if size > MAX_SAFE_INTEGER {
                        return Err(schema_error(
                            "size keyword values exceed the safe-integer bound.",
                        ));
                    }
                }
                "maximum" | "minimum" => {
                    let number = value.as_f64().ok_or_else(|| {
                        schema_error("bound keyword values must be finite numbers.")
                    })?;
                    if !number.is_finite() {
                        return Err(schema_error("bound keyword values must be finite numbers."));
                    }
                }
                "const" => {}
                _ => {}
            }
        }

        // Ordered bounds: each minimum must not exceed its maximum.
        let pair_ok = |min: &str, max: &str, integer: bool| -> Result<bool> {
            let (Some(lo), Some(hi)) = (object.get(min), object.get(max)) else {
                return Ok(true);
            };
            let (lo, hi) = if integer {
                (lo.as_u64().map(|v| v as f64), hi.as_u64().map(|v| v as f64))
            } else {
                (lo.as_f64(), hi.as_f64())
            };
            match (lo, hi) {
                (Some(lo), Some(hi)) if lo <= hi => Ok(true),
                _ => Ok(false),
            }
        };
        for (lo, hi) in [
            ("minLength", "maxLength"),
            ("minItems", "maxItems"),
            ("minProperties", "maxProperties"),
        ] {
            if !pair_ok(lo, hi, true)? {
                return Err(schema_error("ordered bounds are violated."));
            }
        }
        if !pair_ok("minimum", "maximum", false)? {
            return Err(schema_error("ordered bounds are violated."));
        }

        // Effective type: declared types plus every inferred group. A
        // declared union must contain every inferred group — the closed
        // schema never leaves a typed keyword unconstrained.
        let mut inferred: Vec<&'static str> = Vec::new();
        for keyword in object.keys() {
            if let Some(group) = keyword_group(keyword) {
                if !inferred.contains(&group) {
                    inferred.push(group);
                }
            }
        }
        // Multiple inferred groups are valid only when a declared union
        // covers every one of them; undeclared multi-group inference is
        // incompatible.
        if inferred.len() > 1 {
            let covered = declared.as_ref().is_some_and(|types| {
                inferred.iter().all(|group| {
                    group_types(group)
                        .iter()
                        .any(|t| types.iter().any(|d| d == t))
                })
            });
            if !covered {
                return Err(schema_error("keywords imply incompatible value types."));
            }
        }
        match (&declared, inferred.first()) {
            (Some(types), Some(_)) => {
                // The declared union must cover EVERY inferred group; the
                // numeric group is satisfied by `integer` or `number`.
                for group in &inferred {
                    let covered = group_types(group)
                        .iter()
                        .any(|t| types.iter().any(|d| d == t));
                    if !covered {
                        return Err(schema_error(&format!(
                            "the declared type does not cover the '{group}' keywords."
                        )));
                    }
                }
            }
            (None, Some(group)) => {
                // Insert the inferred type into the normalized engine copy
                // only — the published schema stays as configured.
                let inserted = *group;
                normalized.insert("type".to_string(), Value::String(inserted.to_string()));
            }
            _ => {}
        }
        Ok(Value::Object(normalized))
    }
}

/// Schema comparison only, never a signing or digest input. Finite numbers
/// normalize (1 and 1.0 are equal) and object keys sort recursively.
fn schema_enum_key(value: &Value) -> String {
    match value {
        Value::Null => "null".to_string(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n
            .as_f64()
            .map(|f| f.to_string())
            .unwrap_or_else(|| n.to_string()),
        Value::String(text) => serde_json::to_string(text).unwrap_or_default(),
        Value::Array(items) => format!(
            "[{}]",
            items
                .iter()
                .map(schema_enum_key)
                .collect::<Vec<_>>()
                .join(",")
        ),
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            format!(
                "{{{}}}",
                keys.iter()
                    .map(|k| {
                        format!(
                            "{}:{}",
                            serde_json::to_string(k.as_str()).unwrap_or_default(),
                            schema_enum_key(&map[*k])
                        )
                    })
                    .collect::<Vec<_>>()
                    .join(",")
            )
        }
    }
}

/// Compiled closed schema: structural whitelist validation happened at
/// construction; enforcement uses the pinned jsonschema validator (built
/// without network/file $ref resolution).
pub struct CompiledManagedSchema {
    schema: Value,
    validator: jsonschema::Validator,
}

pub fn compile_managed_schema(schema: &Value) -> Result<CompiledManagedSchema> {
    // The root schema must be an object node — a bare boolean schema cannot
    // describe a capability input contract.
    if !schema.is_object() {
        return Err(schema_error("the root schema must be an object."));
    }
    let normalized = Walker { nodes: 0 }.walk(schema, 0, false, None)?;
    let validator = jsonschema::options()
        .with_draft(jsonschema::Draft::Draft7)
        .with_format("url", super::publication::valid_remote_repo_url)
        .build(&normalized)
        .map_err(|_| schema_error("the schema does not compile."))?;
    Ok(CompiledManagedSchema {
        schema: schema.clone(),
        validator,
    })
}

impl CompiledManagedSchema {
    pub fn schema(&self) -> &Value {
        &self.schema
    }

    /// True when `input` satisfies the compiled closed schema.
    pub fn is_valid(&self, input: &Value) -> bool {
        self.validator.is_valid(input)
    }

    pub fn validate(&self, input: &Value) -> Result<()> {
        if self.is_valid(input) {
            return Ok(());
        }
        Err(entry_error(
            "managed_input_invalid",
            "The managed task input does not satisfy the configured schema.",
        ))
    }
}

/// Default capability input schema: a closed object accepting any named
/// fields — callers can never select executable/argv/cwd/env regardless.
pub fn default_object_schema() -> Value {
    serde_json::json!({ "type": "object" })
}

/// Verification and review share a closed, read-only input contract.
pub fn is_evaluator_capability(capability_id: &str) -> bool {
    matches!(capability_id, "agent.task.verify" | "agent.task.review")
}

fn work_context_schema() -> Value {
    let identifier = serde_json::json!({
        "type": "string",
        "minLength": 1,
        "maxLength": MAX_WORK_ID_CHARS,
        "pattern": r"[^\s\uFEFF]",
        "not": { "pattern": r"[\x00-\x1f\x7f]" }
    });
    serde_json::json!({
        "type": "object",
        "required": ["schemaVersion", "bindingId", "generation", "resource", "workIds"],
        "properties": {
            "schemaVersion": { "type": "integer", "const": 1 },
            "bindingId": identifier,
            "generation": { "type": "integer", "minimum": 1, "maximum": MAX_SAFE_INTEGER },
            "resource": {
                "type": "object",
                "required": ["type", "url", "branch"],
                "properties": {
                    "type": { "type": "string", "const": "git" },
                    "url": {
                        "type": "string",
                        "format": "url",
                        "pattern": r"^https?://[^\x00-\x20\x7f\s\uFEFF\\/?#@]+([/?#][^\x00-\x20\x7f\s\uFEFF\\]*)?$"
                    },
                    "branch": {
                        "type": "string",
                        "minLength": 1,
                        "not": { "pattern": INVALID_BRANCH_PATTERN }
                    },
                    "baseCommit": { "type": "string", "pattern": COMMIT_PATTERN }
                },
                "additionalProperties": false
            },
            "workIds": {
                "type": "array",
                "minItems": 1,
                "maxItems": MAX_WORK_IDS,
                "uniqueItems": true,
                "items": identifier
            }
        },
        "additionalProperties": false
    })
}

fn common_agent_input_schema() -> Value {
    serde_json::json!({
        "type": "object",
        "required": ["prompt"],
        "properties": {
            "prompt": { "type": "string", "pattern": "\\S" },
            "model": { "type": "string" },
            "effort": { "type": "string" },
        },
        "additionalProperties": false,
    })
}

/// Verification and review derive their read-only policy from the capability ID.
pub fn evaluator_input_schema() -> Value {
    let mut schema = common_agent_input_schema();
    let url = serde_json::json!({
        "type": "string", "maxLength": 2048,
        "pattern": r"^https?://[^:/@?#\\\s]+(?:/[^\\\s?#]*)?$"
    });
    schema["properties"]["candidate"] = serde_json::json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["commitSha"],
        "anyOf": [{"required": ["pullRequestUrl"]}, {"required": ["repositoryUrl", "branch"]}],
        "properties": {
            "repositoryUrl": url,
            "pullRequestUrl": url,
            "commitSha": {"type": "string", "pattern": COMMIT_PATTERN},
            "branch": {
                "type": "string", "minLength": 1, "maxLength": 256,
                "not": {"pattern": INVALID_BRANCH_PATTERN}
            },
            "evidenceSummary": {"type": "string", "pattern": r"\S", "maxLength": 4096}
        }
    });
    schema
}

pub(super) fn control_or_format(ch: char) -> bool {
    // Rust's is_control covers Cc but not Unicode format characters (Cf).
    ch.is_control()
        || matches!(ch as u32,
            0xad | 0x600..=0x605 | 0x61c | 0x6dd | 0x70f | 0x890..=0x891 | 0x8e2 |
            0x180e | 0x200b..=0x200f | 0x202a..=0x202e | 0x2060..=0x206f | 0xfeff |
            0xfff9..=0xfffb | 0x110bd | 0x110cd | 0x13430..=0x1343f | 0x1bca0..=0x1bca3 |
            0x1d173..=0x1d17a | 0xe0001 | 0xe0020..=0xe007f
        )
}

fn decode_candidate_url(value: &str) -> Option<String> {
    let mut bytes = value.bytes();
    let mut decoded = Vec::with_capacity(value.len());
    while let Some(byte) = bytes.next() {
        decoded.push(if byte == b'%' {
            let high = char::from(bytes.next()?).to_digit(16)?;
            let low = char::from(bytes.next()?).to_digit(16)?;
            (high * 16 + low) as u8
        } else {
            byte
        });
    }
    String::from_utf8(decoded).ok()
}

fn valid_candidate_url(value: &str) -> bool {
    if value.len() > 2048 || value.chars().any(char::is_whitespace) {
        return false;
    }
    let Ok(parsed) = url::Url::parse(value) else {
        return false;
    };
    let Some(url::Host::Domain(domain)) = parsed.host() else {
        return false;
    };
    let host = domain.trim_end_matches('.');
    if !host.contains('.')
        || ["localhost", "local", "internal", "home.arpa", "lan"]
            .iter()
            .any(|suffix| {
                host == *suffix || host.strip_suffix(suffix).is_some_and(|s| s.ends_with('.'))
            })
    {
        return false;
    }
    // URL normalization can discard both format characters in the host
    // and entire dot segments in the path.
    decode_candidate_url(value)
        .is_some_and(|decoded| !decoded.contains('\\') && !decoded.chars().any(control_or_format))
}

fn valid_candidate(candidate: &Value) -> bool {
    candidate.as_object().is_some_and(|fields| {
        fields.iter().all(|(key, value)| {
            value.as_str().is_some_and(|text| {
                !text.trim().is_empty()
                    && !text.chars().any(control_or_format)
                    && match key.as_str() {
                        "repositoryUrl" | "pullRequestUrl" => valid_candidate_url(text),
                        "branch" => super::publication::valid_git_branch_name(text),
                        "evidenceSummary" => text.len() <= 4096,
                        "commitSha" => true,
                        _ => false,
                    }
            })
        })
    })
}

fn native_agent_input_schema() -> Value {
    let mut schema = common_agent_input_schema();
    schema["properties"]["resume"] = serde_json::json!({ "type": "string", "pattern": "\\S" });
    schema["properties"]["workContext"] = work_context_schema();
    schema
}

/// Only the signed dispatch capability can request publication without a turn.
pub fn agent_input_schema() -> Value {
    let mut schema = native_agent_input_schema();
    schema["properties"]["publicationOnlyCommit"] = serde_json::json!({
        "type": "string", "pattern": COMMIT_PATTERN, "not": {"pattern": "^0+$"}
    });
    schema["anyOf"] = serde_json::json!([
        {"not": {"required": ["publicationOnlyCommit"]}},
        {"required": ["prompt", "workContext", "publicationOnlyCommit"], "maxProperties": 3}
    ]);
    schema
}

/// Return the published closed input schema for an Agent capability.
pub fn agent_input_schema_for(capability_id: &str) -> Value {
    if capability_id == "agent.task.dispatch" {
        agent_input_schema()
    } else if is_evaluator_capability(capability_id) {
        evaluator_input_schema()
    } else {
        native_agent_input_schema()
    }
}

/// Validate Agent task input against the closed contract — no arbitrary
/// profile, path or environment selection.
pub fn validate_agent_input(input: &Value) -> Result<()> {
    validate_agent_input_for("agent.task.dispatch", input)
}

/// Validate Agent task input against the closed contract for `capability_id`.
pub fn validate_agent_input_for(capability_id: &str, input: &Value) -> Result<()> {
    validated_work_context(capability_id, input).map(drop)
}

pub(super) fn validated_work_context(
    capability_id: &str,
    input: &Value,
) -> Result<Option<super::publication::DispatchRepoHeader>> {
    use std::sync::LazyLock;

    static DISPATCH: LazyLock<Result<CompiledManagedSchema>> =
        LazyLock::new(|| compile_managed_schema(&agent_input_schema()));
    static EVALUATOR: LazyLock<Result<CompiledManagedSchema>> =
        LazyLock::new(|| compile_managed_schema(&evaluator_input_schema()));
    static NATIVE: LazyLock<Result<CompiledManagedSchema>> =
        LazyLock::new(|| compile_managed_schema(&native_agent_input_schema()));
    let schema = if capability_id == "agent.task.dispatch" {
        &DISPATCH
    } else if is_evaluator_capability(capability_id) {
        &EVALUATOR
    } else {
        &NATIVE
    };
    schema.as_ref().map_err(Clone::clone)?.validate(input)?;
    if input
        .get("candidate")
        .is_some_and(|value| !valid_candidate(value))
    {
        return Err(entry_error(
            "managed_input_invalid",
            "The managed task candidate must identify a valid Git target.",
        ));
    }
    if input.get("workContext").is_none() {
        return Ok(None);
    }
    super::publication::parse_dispatch_repo_header_from_input(input)
        .map(Some)
        .ok_or_else(|| {
            entry_error(
                "managed_input_invalid",
                "The managed task workContext must identify a valid Git resource and work IDs.",
            )
        })
}

#[cfg(all(test, feature = "local-agent-runtime"))]
mod tests {
    use super::*;
    use crate::managed::tests::{evaluation_input, work_context};
    use serde_json::json;

    #[test]
    fn verification_and_review_accept_selectors_but_not_dispatch_fields() {
        for capability in ["agent.task.verify", "agent.task.review"] {
            let mut input = evaluation_input();
            validate_agent_input_for(capability, &input).unwrap();
            input["model"] = json!("example-model");
            input["effort"] = json!("high");
            validate_agent_input_for(capability, &input).unwrap();
            for (key, value) in [
                ("workContext", work_context()),
                ("resume", json!("sess_1")),
                ("unexpected", json!(true)),
                ("model", json!(123)),
                ("effort", json!(false)),
            ] {
                let mut invalid = input.clone();
                invalid[key] = value;
                assert!(validate_agent_input_for(capability, &invalid).is_err());
            }
        }
    }

    #[test]
    fn all_agent_tasks_require_a_nonblank_prompt() {
        for capability in [
            "agent.task.dispatch",
            "agent.task.verify",
            "agent.task.review",
        ] {
            for input in [json!({}), json!({"prompt": ""}), json!({"prompt": " \t\n"})] {
                assert!(validate_agent_input_for(capability, &input).is_err());
            }
        }
    }

    #[test]
    fn dispatch_validates_work_context_even_without_publication() {
        validate_agent_input(&json!({"prompt": "Start work."})).unwrap();
        let mut input = json!({
            "prompt": "Continue work.",
            "workContext": work_context(),
            "resume": "native-session-1",
        });
        validate_agent_input_for("agent.task.dispatch", &input).unwrap();
        let mut invalid = input.clone();
        invalid["resume"] = json!(" ");
        assert!(validate_agent_input(&invalid).is_err());
        input["workContext"]["resource"]["branch"] = json!("invalid..branch");
        assert_eq!(
            validate_agent_input(&input).unwrap_err().code,
            "managed_input_invalid"
        );
    }
}
