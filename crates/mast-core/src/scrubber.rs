//! Summaries of a call that are safe to keep for good or to send out of MAST.
//!
//! The Agent chooses both the names and the values of a call's arguments, and even a single
//! word can be a document title or an opaque token. So a summary shows only values that cannot
//! be either: flags, small counts, HTTP methods and DNS zones, each under a well-known name.
//! Everything else is described by type and size. Approvers read the exact arguments elsewhere.

use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::LazyLock;

use base64::alphabet;
use base64::engine::{DecodePaddingMode, Engine, GeneralPurpose, GeneralPurposeConfig};
use regex::Regex;
use serde_json::{Map, Value, json};

use crate::capability_pattern::escaped_literal;
use crate::domain::AuditRedactionMode;
use crate::secret::CREDENTIAL_PREFIXES;

const REDACTED: &str = "[REDACTED]";
/// Stands in for all fields whose names are not well known.
const OTHER_FIELDS: &str = "[other fields]";
/// How many fields a summary lists.
const MAX_FIELDS: usize = 24;
/// The longest DNS zone a summary shows.
const MAX_ZONE_CHARS: usize = 64;
/// The largest number a summary shows.
const MAX_COUNT: u64 = 1_000_000;
/// The longest web host a summary shows, with its port.
const MAX_HOST_CHARS: usize = 100;
/// The longest tool or prompt name that MCP recommends.
const MAX_NAME_CHARS: usize = 128;
/// Maximum Unicode scalar values kept in a stored or notified Agent token label.
const MAX_TOKEN_LABEL_CHARS: usize = 64;
/// Maximum ASCII characters kept in a stored or notified Agent token prefix.
const MAX_TOKEN_PREFIX_CHARS: usize = 20;
const HTTP_METHODS: [&str; 7] = ["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"];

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
    let own = CREDENTIAL_PREFIXES.map(regex::escape).join("|");
    let known = [
        &own,
        r"(?i:\bbearer)[ \t]+\S",
        // Also after an underscore, as part of a longer name.
        r"(?:\b|_)(?:sk-|gh[oprsu]_|github_pat_|xox[bpas]-)[A-Za-z0-9_-]+",
        r"(?:\b|_)AKIA[0-9A-Z]{16}\b",
        r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----",
        r"\beyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*",
    ];
    Regex::new(&known.join("|")).expect("valid secret value pattern")
});
/// What may be HTTP Basic credentials, or another word after "basic".
static BASIC: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i:\bbasic)[ \t]+([A-Za-z0-9+/=_-]{8,})").expect("valid basic pattern")
});
/// A URL, or part of one that can hold a credential, in a text for people. Harmless URLs match,
/// too: what looks like a path or a query can still be a secret.
static URL_OR_CREDENTIAL: LazyLock<Regex> = LazyLock::new(|| {
    let known = [
        r"://",
        r"(?i:https?(?::|%3a))",
        // User name and password.
        r"[^\s:@]:[^\s@]*@\S",
        // A host with a path of several segments.
        r"\b(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}(?::[0-9]+)?/[^\s/]+/\S",
        r"[?&][^\s=&?]+=\S",
        concat!(
            r"(?i:token|passw(?:or)?d|secret|api[_-]?key|private[_-]?key|authorization|cookie",
            r"|credentials?)\s*[=:]\s*\S",
        ),
    ];
    Regex::new(&known.join("|")).expect("valid URL or credential pattern")
});
/// What stands in for a value or name in a summary.
static DESCRIPTION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"^\[(?:REDACTED|null|boolean|number|string: \d+ chars?|array: \d+ items?",
        r"|object: \d+ keys?|unusual name: \d+ chars?)\]$",
    ))
    .expect("valid description pattern")
});
/// A host name or IPv4 address, or an IPv6 address in brackets, and maybe a port.
static WEB_HOST: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"^(?:(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*",
        r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?|\[[0-9A-Fa-f:.]{2,45}\])(?::[0-9]{1,5})?$",
    ))
    .expect("valid web host pattern")
});
static DNS_ZONE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:[a-z0-9_](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$")
        .expect("valid DNS zone pattern")
});

/// What an Agent chose, reduced to what may be kept for good.
///
/// Only the scrubber makes one, so whoever holds one knows that it ran:
///
/// ```compile_fail,E0423
/// use mast_core::Scrubbed;
/// let args = serde_json::json!({ "body": "private" });
/// Scrubbed(args);
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Scrubbed<T>(T);

impl Scrubbed<String> {
    /// See [`safe_capability`].
    pub fn capability(exact: &str) -> Self {
        Self(safe_capability(exact))
    }
}

impl Scrubbed<Value> {
    /// See [`scrub_arguments`].
    pub fn arguments(args: &Value, mode: AuditRedactionMode) -> Self {
        Self(scrub_arguments(args, mode))
    }
}

impl<T> Scrubbed<T> {
    pub fn get(&self) -> &T {
        &self.0
    }
}

/// The configured ID of an OIDC provider in the form of [`safe_text`]. The Admin can choose any
/// text, and Audit Events outlive the configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OidcProviderId(String);

impl OidcProviderId {
    pub fn from_config(id: &str) -> Self {
        Self(safe_text(id).to_owned())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Summarizes the arguments of a call for Audit Events, history and alerts. The result is
/// bounded whatever the arguments are.
pub fn scrub_arguments(args: &Value, mode: AuditRedactionMode) -> Value {
    summarize(args, |_, _| None, |field, value| show(field, value, mode))
        .unwrap_or_else(|| describe(args, mode))
}

/// Summarizes what an Agent asks to have in an SSH certificate. These fields are well known only
/// here: in other calls they stay among the other fields.
pub(crate) fn scrub_ssh_request(
    principals: &[String],
    ttl_seconds: u64,
    mode: AuditRedactionMode,
) -> Value {
    json!({
        "principals": show(Field::Named, &json!(principals), mode),
        "ttl_seconds": show(Field::Count, &json!(ttl_seconds), mode),
    })
}

/// Applies today's rules to a stored summary, which older rules may have made. Leaves the
/// results of [`scrub_arguments`] as they are.
pub fn rescrub_summary(summary: &Value) -> Value {
    let keep = |value: &Value| {
        if value
            .as_str()
            .is_some_and(|text| DESCRIPTION.is_match(text))
        {
            value.clone()
        } else {
            describe(value, AuditRedactionMode::TruncatedScrubbed)
        }
    };
    let other_fields = |key: &str, value: &Value| {
        value
            .as_u64()
            .filter(|count| key == OTHER_FIELDS && *count <= MAX_COUNT)
    };
    summarize(summary, other_fields, |field, value| {
        if is_harmless(field, value) {
            value.clone()
        } else {
            keep(value)
        }
    })
    .unwrap_or_else(|| keep(summary))
}

/// The well-known fields of an object as `show` presents them, and the number of other ones.
/// `counted` tells for how many of those a field already stands, which only a summary has: whoever
/// makes a call can use any name. `None` if `args` is not an object.
fn summarize(
    args: &Value,
    counted: impl Fn(&str, &Value) -> Option<u64>,
    show: impl Fn(Field, &Value) -> Value,
) -> Option<Value> {
    let mut summary = Map::new();
    let mut other = 0;
    for (key, value) in args.as_object()? {
        if let Some(count) = counted(key, value) {
            other += count;
            continue;
        }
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
        } else {
            show(*field, value)
        };
        summary.insert(key.clone(), value);
    }
    if other > 0 {
        summary.insert(OTHER_FIELDS.into(), other.into());
    }
    Some(Value::Object(summary))
}

/// Whether `text` has something in it that looks like a credential.
pub(crate) fn has_credential(text: &str) -> bool {
    SECRET_VALUE.is_match(text)
        || BASIC
            .captures_iter(text)
            .any(|found| is_basic_credential(&found[1]))
}

/// Words can be valid base64, too, so apart from mixed case this looks for the colon between user
/// name and password. Tokens without one count if they are padded, or long and as mixed as no word
/// is. `token` is not empty.
fn is_basic_credential(token: &str) -> bool {
    let letters = token.as_bytes();
    if letters[1..].iter().all(u8::is_ascii_lowercase) || letters.iter().all(u8::is_ascii_uppercase)
    {
        return false;
    }
    let has = |of: fn(&u8) -> bool| letters.iter().any(of);
    let mixed =
        has(u8::is_ascii_digit) && has(u8::is_ascii_lowercase) && has(u8::is_ascii_uppercase);
    if token.ends_with('=') || (token.len() >= 16 && mixed) {
        return true;
    }
    let config = GeneralPurposeConfig::new()
        .with_decode_allow_trailing_bits(true)
        .with_decode_padding_mode(DecodePaddingMode::Indifferent);
    let mut token = token.replace('-', "+").replace('_', "/");
    if token.len() % 4 == 1 {
        // No base64 has this length, so what follows the credentials is still attached to them.
        token.pop();
    }
    let Ok(pair) = GeneralPurpose::new(&alphabet::STANDARD, config).decode(token) else {
        return false;
    };
    // The password can be in any encoding.
    let user = pair.split(|byte| *byte == b':').next().unwrap_or_default();
    user.len() < pair.len()
        && std::str::from_utf8(user).is_ok_and(|user| !user.contains(char::is_control))
}

fn show(field: Field, value: &Value, mode: AuditRedactionMode) -> Value {
    if mode == AuditRedactionMode::TruncatedScrubbed && is_harmless(field, value) {
        value.clone()
    } else {
        describe(value, mode)
    }
}

/// Whether `value` can be shown, because `field` leaves no room for content in it.
fn is_harmless(field: Field, value: &Value) -> bool {
    match (field, value) {
        (_, Value::Bool(_) | Value::Null) => true,
        (Field::Count, Value::Number(number)) => number.as_u64().is_some_and(|n| n <= MAX_COUNT),
        (Field::Method, Value::String(method)) => HTTP_METHODS.contains(&method.as_str()),
        (Field::Zone, Value::String(zone)) => {
            zone.len() <= MAX_ZONE_CHARS && DNS_ZONE.is_match(zone) && !has_credential(zone)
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
        Value::String(text) if has_credential(text) => REDACTED.into(),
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
/// so it is only described. A name that is a URL is shown like a resource.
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
    if has_credential(name) {
        format!("{prefix}{REDACTED}")
    } else if is_url(name) {
        let origin = web_origin(name).map(|origin| format!("{origin}/[redacted]"));
        format!("{prefix}{}", origin.unwrap_or_else(|| unusual_name(name)))
    } else if ordinary {
        capability.to_owned()
    } else {
        format!("{prefix}{}", unusual_name(name))
    }
}

/// The form of a Policy Rule's capability for Audit Events. A rule can name a private resource,
/// above all one that was promoted from an approved call.
///
/// A rule for one name has the form of [`safe_capability`] for that name. A pattern stays as it
/// is if it is made of ordinary names, but not if it could spell out part of a URI. HTTP rules
/// keep their method, and their path only if it is all wildcards.
pub fn safe_rule_capability(pattern: &str) -> String {
    let only_wildcards = |text: &str| text.bytes().all(|b| b == b'*' || b == b'/');
    if let Some((method, path)) = pattern.split_once(' ')
        && path.starts_with('/')
        && HTTP_METHODS.contains(&method)
    {
        return if only_wildcards(path) {
            pattern.to_owned()
        } else {
            format!("{method} /[redacted]")
        };
    }
    if let Some(name) = escaped_literal(pattern) {
        return safe_capability(&name);
    }
    if let Some(uri) = pattern.strip_prefix("resource:") {
        return if only_wildcards(uri) {
            pattern.to_owned()
        } else {
            safe_capability(pattern)
        };
    }
    let (prefix, names) = match pattern.strip_prefix("prompt:") {
        Some(names) => ("prompt:", names),
        None => ("", pattern),
    };
    let ordinary = names.len() <= MAX_NAME_CHARS
        && names
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-.*?[]{},!".contains(&b));
    if has_credential(names) {
        format!("{prefix}{REDACTED}")
    } else if ordinary {
        pattern.to_owned()
    } else {
        format!("{prefix}{}", unusual_name(names))
    }
}

/// Applies today's rules to a stored capability, which older versions stored as it was. Leaves
/// the results of [`safe_capability`] as they are.
pub fn rescrub_capability(stored: &str) -> String {
    let name = stored.strip_prefix("prompt:").unwrap_or(stored);
    if DESCRIPTION.is_match(name) {
        stored.to_owned()
    } else {
        safe_capability(stored)
    }
}

/// The form of a short text for Audit Events that someone chose for people to read, such as a
/// label. It stays as it is unless it has a URL in it or looks like a credential. Then nothing
/// of it is kept, as there is no telling where the credential ends.
pub fn safe_text(text: &str) -> &str {
    if has_credential(text) || URL_OR_CREDENTIAL.is_match(text) {
        REDACTED
    } else {
        text
    }
}

/// The form of an inbound OAuth client's ID for Audit Events. Those that MAST generated stay as
/// they are. The URL of a metadata document only shows its host, like a resource.
pub fn safe_client_id(client_id: &str) -> Cow<'_, str> {
    // Generated ones are unpadded base64url after a prefix, so have no colon.
    if client_id.contains(':') {
        safe_uri(client_id).into()
    } else {
        client_id.into()
    }
}

/// Sanitizes an [`crate::AgentToken`] label for Audit Events, Approval Requests, and Notification
/// payloads. Collapses line breaks, tabs, and unusual spaces to single ASCII spaces, strips
/// control, bidirectional, zero-width, tag, variation-selector, and default-ignorable code points,
/// redacts anything looking like a URL or credential before truncating, and returns `None` when
/// empty.
pub fn sanitize_token_label(label: &str) -> Option<String> {
    let mut cleaned = String::with_capacity(label.len().min(MAX_TOKEN_LABEL_CHARS));
    let mut pending_space = false;
    for c in label.chars() {
        if c.is_whitespace() || c == '\u{2800}' {
            if !cleaned.is_empty() {
                pending_space = true;
            }
        } else if c.is_control() || is_invisible_or_bidi(c) {
            continue;
        } else {
            if pending_space {
                cleaned.push(' ');
                pending_space = false;
            }
            cleaned.push(c);
        }
    }
    if cleaned.is_empty() {
        return None;
    }
    if safe_text(&cleaned) != cleaned {
        return Some(REDACTED.to_owned());
    }
    let truncated: String = cleaned.chars().take(MAX_TOKEN_LABEL_CHARS).collect();
    let trimmed = truncated.trim_end();
    if trimmed.is_empty() {
        None
    } else {
        Some(safe_text(trimmed).to_owned())
    }
}

/// Sanitizes an [`crate::AgentToken`] prefix for Audit Events, Approval Requests, and Notification
/// payloads. Keeps only ASCII alphanumeric, `_`, and `-` characters, strips any secret suffix if a
/// full `mast_ag_<prefix>_<secret>` string was ever supplied, caps length, and returns `None` when
/// empty.
pub fn sanitize_token_prefix(prefix: &str) -> Option<String> {
    let cleaned: String = prefix
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
        .collect();
    if cleaned.is_empty() {
        return None;
    }
    let without_secret = match cleaned.strip_prefix("mast_ag_") {
        Some(rest) => {
            let head = rest.split('_').next().unwrap_or_default();
            if head.is_empty() {
                return None;
            }
            format!("mast_ag_{head}")
        }
        None => cleaned,
    };
    let capped: String = without_secret
        .chars()
        .take(MAX_TOKEN_PREFIX_CHARS)
        .collect();
    (!capped.is_empty()).then_some(capped)
}

fn is_invisible_or_bidi(c: char) -> bool {
    matches!(
        c,
        '\u{ad}'
            | '\u{34f}'
            | '\u{61c}'
            | '\u{115f}'..='\u{1160}'
            | '\u{17b4}'..='\u{17b5}'
            | '\u{180b}'..='\u{180f}'
            | '\u{200b}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}'
            | '\u{3164}'
            | '\u{fe00}'..='\u{fe0f}'
            | '\u{feff}'
            | '\u{ffa0}'
            | '\u{fff0}'..='\u{fffb}'
            | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d173}'..='\u{1d17a}'
            | '\u{e0000}'..='\u{e0fff}'
    )
}

fn unusual_name(name: &str) -> String {
    format!("[unusual name: {}]", counted(name.chars().count(), "char"))
}

fn counted(count: usize, what: &str) -> String {
    format!("{count} {what}{}", if count == 1 { "" } else { "s" })
}

fn is_url(name: &str) -> bool {
    let scheme = name.split_once(':').map_or("", |(scheme, _)| scheme);
    name.contains("://") || matches!(scheme.to_ascii_lowercase().as_str(), "http" | "https")
}

fn safe_uri(uri: &str) -> String {
    if let Some(origin) = web_origin(uri) {
        return format!("{origin}/[redacted]");
    }
    let scheme = uri.split_once(':').map(|(scheme, _)| scheme).filter(|s| {
        s.len() <= 16
            && s.starts_with(|c: char| c.is_ascii_alphabetic())
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"+-.".contains(&b))
    });
    let Some(scheme) = scheme else {
        return "[redacted]".into();
    };
    format!("{scheme}:[redacted]")
}

/// Scheme, host and port of `url`, if it is for the web and they are fit to be shown.
fn web_origin(url: &str) -> Option<String> {
    let (scheme, _) = url.split_once("://")?;
    let host = authority(url)?;
    let shown = matches!(scheme.to_ascii_lowercase().as_str(), "http" | "https")
        && host.len() <= MAX_HOST_CHARS
        && WEB_HOST.is_match(host)
        && !has_credential(host);
    shown.then(|| format!("{scheme}://{host}"))
}

/// Host and port of `url` as they are written, without user name and password.
pub(crate) fn authority(url: &str) -> Option<&str> {
    let (_, rest) = url.split_once("://")?;
    let authority = rest.split(['/', '?', '#', '\\']).next()?;
    authority.rsplit('@').next()
}
