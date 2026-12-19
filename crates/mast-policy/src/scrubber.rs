use std::sync::LazyLock;

use mast_core::AuditRedactionMode;
use regex::Regex;
use serde_json::Value;

const REDACTED: &str = "[REDACTED]";
const MAX_CHARS: usize = 160;

static CAMEL_CASE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"([a-z0-9])([A-Z])").expect("valid camel case pattern"));
static SENSITIVE_KEY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:^|[^a-z0-9])(?:password|passwd|secret|token|api[^a-z0-9]*key|authorization|cookie|private[^a-z0-9]*key|credential)(?:$|[^a-z0-9])")
        .expect("valid sensitive key pattern")
});
static SECRET_VALUE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?i:\bbearer)[ \t]+\S",
        r"|\b(?:mast_ag_|sk-|ghp_|gho_|xox[bpas]-)[A-Za-z0-9_-]+",
        r"|\bAKIA[0-9A-Z]{16}\b",
        r"|-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----",
        r"|\beyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*",
    ))
    .expect("valid secret value pattern")
});

/// Produces a redacted copy of the arguments for Audit Events.
pub fn scrub_arguments(args: &Value, mode: AuditRedactionMode) -> Value {
    match args {
        Value::Object(fields) => Value::Object(
            fields
                .iter()
                .map(|(key, value)| {
                    let value = if mode == AuditRedactionMode::TruncatedScrubbed
                        && SENSITIVE_KEY.is_match(&CAMEL_CASE.replace_all(key, "${1}_${2}"))
                    {
                        REDACTED.into()
                    } else {
                        scrub_arguments(value, mode)
                    };
                    (key.clone(), value)
                })
                .collect(),
        ),
        Value::Array(items) => Value::Array(
            items
                .iter()
                .map(|item| scrub_arguments(item, mode))
                .collect(),
        ),
        _ if mode == AuditRedactionMode::KeysOnly => REDACTED.into(),
        Value::String(value) if SECRET_VALUE.is_match(value) => REDACTED.into(),
        Value::String(value) => match value.char_indices().nth(MAX_CHARS) {
            Some((end, _)) => format!("{}…[truncated]", &value[..end]).into(),
            None => args.clone(),
        },
        _ => args.clone(),
    }
}
