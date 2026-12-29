use crate::vault::secret_fingerprint;
use http::HeaderMap;
use serde_json::Value;
use std::collections::BTreeMap;

const SENSITIVE_HEADER_NAMES: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "x-api-key",
    "api-key",
    "cookie",
    "set-cookie",
    "x-auth-token",
    "x-karyon-token",
];

const SENSITIVE_JSON_KEYS: &[&str] = &[
    "api_key",
    "apikey",
    "api-key",
    "authorization",
    "access_token",
    "refresh_token",
    "client_secret",
    "secret",
    "password",
    "token",
    "private_key",
];

const SECRET_PREFIXES: &[&str] = &[
    "kry_cap_",
    "sk-ant-",
    "sk-proj-",
    "sk-",
    "ghp_",
    "gho_",
    "ghs_",
    "github_pat_",
    "xoxb-",
    "xoxp-",
];

/// Redacts sensitive HTTP headers, secret-like JSON keys/values, and any explicit known host
/// secret values (replacing exact secret matches with their non-reversible `fp-<8hex>` audit
/// fingerprint or `[REDACTED]`) before writing logs or audit trails.
pub fn redact_headers_and_json(
    headers: &HeaderMap,
    json_body: Option<&Value>,
    known_secrets: &[&str],
) -> (BTreeMap<String, String>, Option<Value>) {
    let mut safe_headers = BTreeMap::new();
    for (k, v) in headers {
        let name_lower = k.as_str().to_ascii_lowercase();
        let raw_val = v.to_str().unwrap_or("<non-utf8>");
        if SENSITIVE_HEADER_NAMES.contains(&name_lower.as_str()) {
            let trimmed = raw_val
                .strip_prefix("Bearer ")
                .or_else(|| raw_val.strip_prefix("bearer "))
                .unwrap_or(raw_val);
            safe_headers.insert(
                name_lower,
                format!("[REDACTED:{}]", secret_fingerprint(trimmed)),
            );
        } else {
            safe_headers.insert(name_lower, scrub_string(raw_val, known_secrets));
        }
    }

    let safe_json = json_body.map(|v| redact_json_value(v, known_secrets));
    (safe_headers, safe_json)
}

pub fn redact_json_value(val: &Value, known_secrets: &[&str]) -> Value {
    match val {
        Value::Object(map) => {
            let mut out = serde_json::Map::with_capacity(map.len());
            for (k, v) in map {
                let lower = k.to_ascii_lowercase();
                let is_sensitive_key = SENSITIVE_JSON_KEYS
                    .iter()
                    .any(|s| lower == *s || lower.ends_with(&format!("_{s}")));
                if is_sensitive_key {
                    match v {
                        Value::String(s) if !s.is_empty() => {
                            out.insert(
                                k.clone(),
                                Value::String(format!("[REDACTED:{}]", secret_fingerprint(s))),
                            );
                        }
                        Value::Null => {
                            out.insert(k.clone(), Value::Null);
                        }
                        _ => {
                            out.insert(k.clone(), Value::String("[REDACTED]".to_owned()));
                        }
                    }
                } else {
                    out.insert(k.clone(), redact_json_value(v, known_secrets));
                }
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(
            items
                .iter()
                .map(|i| redact_json_value(i, known_secrets))
                .collect(),
        ),
        Value::String(s) => Value::String(scrub_string(s, known_secrets)),
        other => other.clone(),
    }
}

pub fn scrub_string(input: &str, known_secrets: &[&str]) -> String {
    let mut out = input.to_owned();
    for secret in known_secrets {
        if secret.len() >= 4 && out.contains(secret) {
            let replacement = format!("[REDACTED:{}]", secret_fingerprint(secret));
            out = out.replace(secret, &replacement);
        }
    }
    // Also scrub token-like substrings matching known provider prefixes (only at token boundaries)
    for prefix in SECRET_PREFIXES {
        let mut cursor = 0;
        while cursor < out.len() {
            let Some(rel) = out[cursor..].find(prefix) else {
                break;
            };
            let start = cursor + rel;
            let at_boundary = start == 0
                || !out.as_bytes()[start - 1].is_ascii_alphanumeric()
                    && out.as_bytes()[start - 1] != b'_';
            if !at_boundary {
                cursor = start + prefix.len();
                continue;
            }
            let end = out[start..]
                .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ';' | ')' | '}'))
                .map(|r| start + r)
                .unwrap_or(out.len());
            if end <= start + prefix.len() {
                cursor = start + prefix.len();
                continue;
            }
            let token_slice = &out[start..end];
            let replacement = format!("[REDACTED:{}]", secret_fingerprint(token_slice));
            out.replace_range(start..end, &replacement);
            cursor = start + replacement.len();
        }
    }
    out
}
