//! Summaries of a call that are safe to keep for good or to send out of MAST.
//!
//! The Agent chooses both the names and the values of a call's arguments, so a summary shows
//! only values of well-known, low-sensitivity fields that also look like identifiers. Everything
//! else is described by type and size. Approvers read the exact arguments elsewhere.

use std::collections::HashSet;
use std::sync::LazyLock;

use mast_core::AuditRedactionMode;
use regex::Regex;
use serde_json::{Map, Value};

use crate::args_inspect::escape;

const REDACTED: &str = "[REDACTED]";
/// Stands in for all fields whose names are not well known.
const OTHER_FIELDS: &str = "[other fields]";
/// How many fields a summary lists.
const MAX_FIELDS: usize = 24;
/// The longest single value a summary shows, and the most characters of values in total.
const MAX_VALUE_CHARS: usize = 64;
const MAX_SHOWN_CHARS: usize = 200;
/// The longest capability shown outside of MAST.
const MAX_CAPABILITY_CHARS: usize = 120;

/// Fields that route or shape a call. Their values are shown if they look like identifiers.
#[rustfmt::skip]
const ROUTING_FIELDS: &[&str] = &[
    "account_id", "action", "branch", "calendar_id", "channel_id", "count", "cursor", "database",
    "dataset", "direction", "document_id", "domain", "draft_id", "dry_run", "environment",
    "event_id", "file_id", "folder_id", "format", "host", "id", "index", "issue_number", "key_id",
    "kind", "label_id", "language", "limit", "locale", "message_id", "method", "mode", "name",
    "namespace", "number", "offset", "order", "order_by", "org", "organization", "owner", "page",
    "page_size", "page_token", "path", "per_page", "port", "priority", "project", "project_id",
    "proxied", "pull_number", "query_type", "range", "reason_length", "record_id", "ref",
    "region", "repo", "repository", "resource_id", "schema", "service", "sha", "sheet_id",
    "slug", "sort", "sort_by", "spreadsheet_id", "stage", "state", "status", "table", "tag",
    "task_id", "team_id", "thread_id", "timezone", "ttl", "type", "unit", "user_id", "version",
    "visibility", "workspace", "workspace_id", "zone", "zone_id",
];

/// Fields with content. Only their names are shown, never what is in them.
#[rustfmt::skip]
const CONTENT_FIELDS: &[&str] = &[
    "address", "amount", "api_key", "arguments", "attachments", "attendees", "authorization",
    "bcc", "blocks", "body", "caption", "cc", "code", "command", "comment", "comments", "content",
    "contents", "cookie", "credential", "credentials", "data", "date", "description", "document",
    "email", "end", "events", "expression", "fields", "file", "files", "filter", "from",
    "headers", "html", "input", "instructions", "items", "labels", "location", "markdown",
    "message", "messages", "metadata", "note", "notes", "options", "params", "parameters",
    "password", "patch", "payload", "phone", "private_key", "prompt", "properties", "q", "query",
    "reason", "recipient", "recipients", "records", "reply", "rows", "script", "search",
    "secret", "snippet", "source", "sql", "start", "subject", "summary", "tags", "target",
    "text", "time", "title", "to", "token", "topic", "uri", "url", "value", "values",
];

static ROUTING: LazyLock<HashSet<&str>> =
    LazyLock::new(|| ROUTING_FIELDS.iter().copied().collect());
static CONTENT: LazyLock<HashSet<&str>> =
    LazyLock::new(|| CONTENT_FIELDS.iter().copied().collect());
static CAMEL_CASE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"([a-z0-9])([A-Z])").expect("valid camel case pattern"));
static SENSITIVE_KEY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?:^|_)(?:password|secret|token|api_key|authorization|cookie|private_key|credentials?)$",
    )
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
/// No whitespace, so no prose, and nothing that starts a query string or an email address.
static IDENTIFIER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9_./:!+*=,-]+$").expect("valid identifier pattern"));

/// Summarizes the arguments of a call for Audit Events, history and alerts. The result is
/// bounded whatever the arguments are.
pub fn scrub_arguments(args: &Value, mode: AuditRedactionMode) -> Value {
    let Value::Object(fields) = args else {
        return describe(args, mode);
    };
    let mut summary = Map::new();
    let mut other = 0_usize;
    let mut shown_chars = 0;
    for (key, value) in fields {
        // Longer names cannot be known ones.
        let name = if key.len() <= 32 {
            CAMEL_CASE.replace_all(key, "${1}_${2}").to_lowercase()
        } else {
            String::new()
        };
        let routing = ROUTING.contains(name.as_str());
        if summary.len() == MAX_FIELDS || !(routing || CONTENT.contains(name.as_str())) {
            other += 1;
            continue;
        }
        let shown = (routing && mode == AuditRedactionMode::TruncatedScrubbed)
            .then(|| identifier(value))
            .flatten()
            .filter(|(_, chars)| shown_chars + chars <= MAX_SHOWN_CHARS);
        let value = match shown {
            Some((value, chars)) => {
                shown_chars += chars;
                value
            }
            None if SENSITIVE_KEY.is_match(&name) => REDACTED.into(),
            None => describe(value, mode),
        };
        summary.insert(key.clone(), value);
    }
    if other > 0 {
        summary.insert(OTHER_FIELDS.into(), other.into());
    }
    Value::Object(summary)
}

/// `value` with its length, if it is a scalar that cannot be content.
fn identifier(value: &Value) -> Option<(Value, usize)> {
    let chars = match value {
        Value::String(text)
            if text.len() <= MAX_VALUE_CHARS
                && IDENTIFIER.is_match(text)
                && !SECRET_VALUE.is_match(text) =>
        {
            text.len()
        }
        Value::Number(number) => number.to_string().len(),
        Value::Bool(_) | Value::Null => 0,
        _ => return None,
    };
    Some((value.clone(), chars))
}

fn describe(value: &Value, mode: AuditRedactionMode) -> Value {
    if mode == AuditRedactionMode::KeysOnly {
        return REDACTED.into();
    }
    let count =
        |count: usize, what: &str| format!("{count} {what}{}", if count == 1 { "" } else { "s" });
    match value {
        Value::Null => "[null]".into(),
        Value::Bool(_) => "[boolean]".into(),
        Value::Number(_) => "[number]".into(),
        Value::String(text) if SECRET_VALUE.is_match(text) => REDACTED.into(),
        Value::String(text) => format!("[string: {}]", count(text.chars().count(), "char")).into(),
        Value::Array(items) => format!("[array: {}]", count(items.len(), "item")).into(),
        Value::Object(fields) => format!("[object: {}]", count(fields.len(), "key")).into(),
    }
}

/// The form of a capability for Audit Events and alerts. Tool and prompt names keep their
/// printable ASCII, with everything else escaped, and are cut if they are very long. A
/// resource is identified only by scheme and, for the web, host: the rest of its URI can hold
/// document names, queries and tokens.
///
/// Policy Rules, Leases and the approver always use the exact capability.
pub fn safe_capability(capability: &str) -> String {
    let safe = match capability.strip_prefix("resource:") {
        Some(uri) => format!("resource:{}", safe_uri(uri)),
        None => capability.to_owned(),
    };
    let mut safe = escape(&safe, |c| !matches!(c, ' '..='~'));
    if safe.len() > MAX_CAPABILITY_CHARS {
        safe.truncate(MAX_CAPABILITY_CHARS - 1);
        safe.push('…');
    }
    safe
}

fn safe_uri(uri: &str) -> String {
    let scheme = uri.split_once(':').map(|(scheme, _)| scheme).filter(|s| {
        s.len() <= 16
            && s.starts_with(|c: char| c.is_ascii_alphabetic())
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"+-.".contains(&b))
    });
    let Some(scheme) = scheme else {
        return "[redacted]".into();
    };
    let web = matches!(scheme.to_ascii_lowercase().as_str(), "http" | "https");
    let host = uri[scheme.len() + 1..]
        .strip_prefix("//")
        .filter(|_| web)
        .and_then(|rest| rest.split(['/', '?', '#', '\\']).next())
        // Without user name and password.
        .and_then(|authority| authority.rsplit('@').next())
        .filter(|host| {
            !host.is_empty()
                && host
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-.:[]".contains(&b))
        });
    match host {
        Some(host) => format!("{scheme}://{host}/[redacted]"),
        None => format!("{scheme}:[redacted]"),
    }
}
