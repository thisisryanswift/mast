//! Summaries of a call that are safe to keep for good or to send out of MAST.
//!
//! The Agent chooses both the names and the values of a call's arguments, and even a single
//! word can be a document title or an opaque token. So a summary shows only values that cannot
//! be either: flags, small counts, HTTP methods and DNS zones, each under a well-known name.
//! Everything else is described by type and size. Approvers read the exact arguments elsewhere.

use std::collections::HashMap;
use std::sync::LazyLock;

use mast_core::AuditRedactionMode;
use regex::Regex;
use serde_json::{Map, Value};

const REDACTED: &str = "[REDACTED]";
/// Stands in for all fields whose names are not well known.
const OTHER_FIELDS: &str = "[other fields]";
/// How many fields a summary lists.
const MAX_FIELDS: usize = 24;
/// The longest DNS zone a summary shows.
const MAX_ZONE_CHARS: usize = 64;
/// The largest number a summary shows.
const MAX_COUNT: u64 = 1_000_000;
/// The longest tool or prompt name that MCP recommends.
const MAX_NAME_CHARS: usize = 128;

/// Counts and positions, shown if they are small whole numbers.
#[rustfmt::skip]
const COUNT_FIELDS: &[&str] = &[
    "count", "depth", "index", "issue_number", "limit", "max_results", "number", "offset", "page",
    "page_size", "per_page", "port", "priority", "pull_number", "reason_length", "ttl",
];

/// Other well-known fields. Their names are shown, and their values if they are flags.
#[rustfmt::skip]
const NAMED_FIELDS: &[&str] = &[
    "access_token", "account_id", "action", "address", "amount", "api_key", "api_token", "archived",
    "arguments", "attachments", "attendees", "authorization", "bcc", "blocks", "body", "branch",
    "calendar_id", "caption", "cc", "channel_id", "code", "command", "comment", "comments",
    "content", "contents", "cookie", "credential", "credentials", "cursor", "data", "database",
    "dataset", "date", "description", "direction", "document", "document_id", "domain", "draft",
    "draft_id", "dry_run", "email", "end", "environment", "event_id", "events", "expression",
    "fields", "file", "file_id", "files", "filter", "folder_id", "force", "format", "from",
    "headers", "host", "html", "id", "input", "instructions", "items", "key_id", "kind",
    "label_id", "labels", "language", "locale", "location", "markdown", "message", "message_id",
    "messages", "metadata", "mode", "name", "namespace", "note", "notes", "options", "order",
    "order_by", "org", "organization", "owner", "page_token", "parameters", "params", "password",
    "patch", "path", "payload", "phone", "private", "private_key", "project", "project_id",
    "prompt", "properties", "proxied", "q", "query", "query_type", "range", "reason", "recipient",
    "recipients", "record_id", "records", "recursive", "ref", "refresh_token", "region", "reply",
    "repo", "repository", "resource_id", "rows", "schema", "script", "search", "secret", "service",
    "sha", "sheet_id", "slug", "snippet", "sort", "sort_by", "source", "spreadsheet_id", "sql",
    "stage", "start", "state", "status", "subject", "summary", "table", "tag", "tags", "target",
    "task_id", "team_id", "text", "thread_id", "time", "timezone", "title", "to", "token",
    "topic", "type", "unit", "uri", "url", "user_id", "value", "values", "version", "visibility",
    "workspace", "workspace_id", "zone_id",
];

/// How the value of a well-known field may be shown.
#[derive(Clone, Copy)]
enum Field {
    Count,
    Method,
    Zone,
    Named,
}

static FIELDS: LazyLock<HashMap<&str, Field>> = LazyLock::new(|| {
    let mut fields = HashMap::from([("method", Field::Method), ("zone", Field::Zone)]);
    fields.extend(COUNT_FIELDS.iter().map(|name| (*name, Field::Count)));
    fields.extend(NAMED_FIELDS.iter().map(|name| (*name, Field::Named)));
    fields
});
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
static DNS_ZONE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:[a-z0-9_](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$")
        .expect("valid DNS zone pattern")
});

/// Summarizes the arguments of a call for Audit Events, history and alerts. The result is
/// bounded whatever the arguments are.
pub fn scrub_arguments(args: &Value, mode: AuditRedactionMode) -> Value {
    let Value::Object(fields) = args else {
        return describe(args, mode);
    };
    let mut summary = Map::new();
    let mut other = 0_usize;
    for (key, value) in fields {
        // Longer names cannot be known ones.
        let name = if key.len() <= 32 {
            CAMEL_CASE.replace_all(key, "${1}_${2}").to_lowercase()
        } else {
            String::new()
        };
        let field = FIELDS
            .get(name.as_str())
            .filter(|_| summary.len() < MAX_FIELDS);
        let Some(field) = field else {
            other += 1;
            continue;
        };
        // Before anything else, whatever the value looks like.
        let value = if SENSITIVE_KEY.is_match(&name) {
            REDACTED.into()
        } else if mode == AuditRedactionMode::TruncatedScrubbed && is_harmless(*field, value) {
            value.clone()
        } else {
            describe(value, mode)
        };
        summary.insert(key.clone(), value);
    }
    if other > 0 {
        summary.insert(OTHER_FIELDS.into(), other.into());
    }
    Value::Object(summary)
}

/// Whether `value` can be shown, because `field` leaves no room for content in it.
fn is_harmless(field: Field, value: &Value) -> bool {
    match (field, value) {
        (_, Value::Bool(_) | Value::Null) => true,
        (Field::Count, Value::Number(number)) => number.as_u64().is_some_and(|n| n <= MAX_COUNT),
        (Field::Method, Value::String(method)) => matches!(
            method.as_str(),
            "GET" | "HEAD" | "OPTIONS" | "POST" | "PUT" | "PATCH" | "DELETE"
        ),
        (Field::Zone, Value::String(zone)) => {
            zone.len() <= MAX_ZONE_CHARS && DNS_ZONE.is_match(zone) && !SECRET_VALUE.is_match(zone)
        }
        _ => false,
    }
}

fn describe(value: &Value, mode: AuditRedactionMode) -> Value {
    if mode == AuditRedactionMode::KeysOnly {
        return REDACTED.into();
    }
    match value {
        Value::Null => "[null]".into(),
        Value::Bool(_) => "[boolean]".into(),
        Value::Number(_) => "[number]".into(),
        Value::String(text) if SECRET_VALUE.is_match(text) => REDACTED.into(),
        Value::String(text) => {
            format!("[string: {}]", counted(text.chars().count(), "char")).into()
        }
        Value::Array(items) => format!("[array: {}]", counted(items.len(), "item")).into(),
        Value::Object(fields) => format!("[object: {}]", counted(fields.len(), "key")).into(),
    }
}

/// The form of a capability for storage, Audit Events and alerts.
///
/// A resource is identified only by scheme and, for the web, host: the rest of its URI can hold
/// document names, queries and tokens. Tool and prompt names stay as they are if they follow
/// MCP's recommendation and do not look like a credential. Any other name could hold anything,
/// so it is only described.
///
/// Policy Rules, Leases and the approver always use the exact capability.
pub fn safe_capability(capability: &str) -> String {
    if let Some(uri) = capability.strip_prefix("resource:") {
        return format!("resource:{}", safe_uri(uri));
    }
    let (prefix, name) = match capability.strip_prefix("prompt:") {
        Some(name) => ("prompt:", name),
        None => ("", capability),
    };
    let ordinary = name.len() <= MAX_NAME_CHARS
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-./:".contains(&b));
    if SECRET_VALUE.is_match(name) {
        format!("{prefix}{REDACTED}")
    } else if ordinary {
        capability.to_owned()
    } else {
        format!(
            "{prefix}[unusual name: {}]",
            counted(name.chars().count(), "char")
        )
    }
}

fn counted(count: usize, what: &str) -> String {
    format!("{count} {what}{}", if count == 1 { "" } else { "s" })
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
