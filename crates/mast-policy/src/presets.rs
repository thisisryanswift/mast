//! Grant Presets: static Policy Rule suggestions for a User to review, and coverage of a
//! Service's tools by a Grant's rules.
//!
//! Tool names and annotations come from the upstream and are untrusted. They only decide
//! which rule is *suggested*; [`crate::evaluate_policy`] never sees them.

use std::collections::HashSet;

use mast_core::{
    DiscoveredTool, Grant, MastError, MastResult, PolicyEffect, PolicyRule, ServiceKind,
};
use serde::{Deserialize, Serialize};

use crate::evaluator::{
    escape_capability, escaped_literal, is_unconditional, precedence, rule_covers,
};

/// Longest capability a Policy Rule may hold, in bytes.
pub const MAX_CAPABILITY_BYTES: usize = 256;

/// Every preset leaves `unknown_tool_action` at `deny`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GrantPreset {
    /// Allow reads, deny everything else.
    ReadOnly,
    /// Allow reads, ask before writes, deny destructive tools.
    ReadAsk,
    /// Ask before every call.
    AskAll,
}

impl GrantPreset {
    pub const ALL: [Self; 3] = [Self::ReadOnly, Self::ReadAsk, Self::AskAll];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::ReadOnly => "read_only",
            Self::ReadAsk => "read_ask",
            Self::AskAll => "ask_all",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|preset| preset.as_str() == raw)
    }

    /// The presets that work on a kind of Service, or why there are none.
    pub fn supported_by(kind: ServiceKind) -> MastResult<&'static [Self]> {
        match kind {
            ServiceKind::McpRemote => Ok(&Self::ALL),
            // The HTTP broker refuses `ask` outright: there are no HTTP approvals yet.
            ServiceKind::HttpUpstream => Ok(&[Self::ReadOnly]),
            ServiceKind::SshTarget | ServiceKind::GenericSecret => Err(MastError::Validation(
                "Grant Presets are available for mcp_remote and http_upstream Services only".into(),
            )),
        }
    }

    /// Refuses a preset that would not do what it says on this kind of Service.
    pub fn require_supported_by(self, kind: ServiceKind) -> MastResult<()> {
        if Self::supported_by(kind)?.contains(&self) {
            return Ok(());
        }
        Err(MastError::Validation(format!(
            "The {} preset needs approvals, which HTTP Services do not support yet; use read_only",
            self.as_str()
        )))
    }
}

/// `read_only` for `http_upstream`. `**` crosses `/`; `GET /*` would miss `/v1/items`.
pub const HTTP_READ_ONLY_RULES: [(&str, PolicyEffect); 2] = [
    ("GET /**", PolicyEffect::Allow),
    ("HEAD /**", PolicyEffect::Allow),
];

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolCategory {
    Read,
    Write,
    Destructive,
    Unknown,
}

/// What decided the category.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ClassificationSource {
    Annotation,
    /// The tool's name.
    Heuristic,
    /// Neither annotations nor the name said anything.
    Unannotated,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReviewFlag {
    /// Annotations contradict each other or the name. The stricter reading was used.
    AnnotationConflict,
    /// The name suggests the result contains secrets or card data.
    SensitiveName,
    /// Declared as not read-only without saying whether it is destructive. MCP says to assume
    /// it is; MAST treats it as a write, so `read_ask` asks instead of hiding the tool.
    DestructiveUnspecified,
    /// No preset rule can be written safely: surrounding whitespace, control or invisible
    /// characters, or too long.
    UnsupportedName,
    /// Shares the `prompt:` / `resource:` capability namespace. MAST never calls such a tool.
    ReservedNamespace,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ToolAssessment {
    pub category: ToolCategory,
    pub source: ClassificationSource,
    pub flags: Vec<ReviewFlag>,
}

impl ToolAssessment {
    /// Whether presets may write a rule for the tool. Others follow `unknown_tool_action`.
    pub fn supported(&self) -> bool {
        !self.flags.iter().any(|flag| {
            matches!(
                flag,
                ReviewFlag::UnsupportedName | ReviewFlag::ReservedNamespace
            )
        })
    }

    /// The rule `preset` suggests, or `None` for an unsupported tool.
    pub fn effect(&self, preset: GrantPreset) -> Option<PolicyEffect> {
        use PolicyEffect::{Allow, Ask, Deny};
        if !self.supported() {
            return None;
        }
        let sensitive = self.flags.contains(&ReviewFlag::SensitiveName);
        Some(match (preset, self.category) {
            (GrantPreset::AskAll, _) => Ask,
            // "Read-only" is about side effects. Disclosing a secret cannot be undone either.
            (_, ToolCategory::Read) if !sensitive => Allow,
            (GrantPreset::ReadOnly, _) | (_, ToolCategory::Destructive) => Deny,
            (GrantPreset::ReadAsk, _) => Ask,
        })
    }
}

/// Classifies a tool, always choosing the stricter reading when signals disagree.
pub fn assess_tool(tool: &DiscoveredTool) -> ToolAssessment {
    use ClassificationSource::*;
    use ToolCategory::*;

    let name = Name::parse(&tool.name);
    let hints = tool.annotations.unwrap_or_default();
    let implied = name.implied_category();
    let mut flags = Vec::new();
    let (category, source) = match (hints.read_only_hint, hints.destructive_hint) {
        (read_only, Some(true)) => {
            if read_only == Some(true) {
                flags.push(ReviewFlag::AnnotationConflict);
            }
            (Destructive, Annotation)
        }
        // Look-alike letters could hide a verb from every check below.
        _ if !tool.name.is_ascii() => (Unknown, Heuristic),
        (Some(true), _) => match name.contradicts_read_only() {
            Some(stricter) => {
                flags.push(ReviewFlag::AnnotationConflict);
                (stricter, Annotation)
            }
            None => (Read, Annotation),
        },
        (Some(false), _) | (None, Some(false)) if implied == Some(Destructive) => {
            if hints.destructive_hint == Some(false) {
                flags.push(ReviewFlag::AnnotationConflict);
            }
            (Destructive, Heuristic)
        }
        // Only `readOnlyHint: true` claims a tool is a read, whatever its name.
        (Some(false), _) | (None, Some(false)) => (Write, Annotation),
        (None, None) => implied.map_or((Unknown, Unannotated), |category| (category, Heuristic)),
    };
    if hints.read_only_hint == Some(false) && hints.destructive_hint.is_none() {
        flags.push(ReviewFlag::DestructiveUnspecified);
    }
    if name.is_sensitive() {
        flags.push(ReviewFlag::SensitiveName);
    }
    if is_reserved_tool_name(&tool.name) {
        flags.push(ReviewFlag::ReservedNamespace);
    }
    if tool.name.trim() != tool.name
        || tool.name.is_empty()
        || tool.name.chars().any(is_unprintable)
        || escape_capability(&tool.name).len() > MAX_CAPABILITY_BYTES
    {
        flags.push(ReviewFlag::UnsupportedName);
    }
    ToolAssessment {
        category,
        source,
        flags,
    }
}

/// Whether a tool name collides with the capabilities of MCP prompts and resources.
pub fn is_reserved_tool_name(name: &str) -> bool {
    name.starts_with("prompt:") || name.starts_with("resource:")
}

/// Control, bidirectional and invisible characters, which can make one name look like another
/// or, in a terminal, rewrite the text around it.
pub fn is_unprintable(c: char) -> bool {
    c.is_control()
        || matches!(c,
            '\u{ad}' | '\u{61c}' | '\u{180e}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}' | '\u{feff}' | '\u{fff9}'..='\u{fffb}'
            | '\u{e0000}'..='\u{e007f}')
}

/// Renders an untrusted name for a terminal or log, escaping what [`assess_tool`] flags as
/// unprintable.
pub fn printable_name(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for c in name.chars() {
        if is_unprintable(c) {
            out.extend(c.escape_unicode());
        } else {
            out.push(c);
        }
    }
    out
}

const READ_VERBS: &[&str] = &[
    "get", "list", "search", "find", "fetch", "read", "describe", "inspect", "show", "view",
    "count", "check", "status", "whoami", "lookup", "ping", "health", "info", "preview",
];

const DESTRUCTIVE_VERBS: &[&str] = &[
    "delete",
    "destroy",
    "remove",
    "drop",
    "purge",
    "revoke",
    "terminate",
    "cancel",
    "wipe",
    "reset",
    "deactivate",
    "suspend",
    "transfer",
    "wire",
    "payout",
    "charge",
    "refund",
    "exec",
    "execute",
    "eval",
    "shell",
    "sudo",
    "sql",
    "truncate",
    "erase",
    "kill",
    "uninstall",
];

const WRITE_VERBS: &[&str] = &[
    "create",
    "add",
    "update",
    "edit",
    "set",
    "put",
    "post",
    "patch",
    "write",
    "send",
    "invite",
    "assign",
    "approve",
    "reject",
    "attach",
    "upload",
    "merge",
    "publish",
    "deploy",
    "enable",
    "disable",
    "lock",
    "unlock",
    "rotate",
    "mint",
    "move",
    "rename",
    "close",
    "reopen",
    "comment",
    "reply",
    "submit",
    "pay",
    "issue",
    "freeze",
    "unfreeze",
    "replace",
    "archive",
    "import",
    "sync",
    "apply",
    "grant",
    "sign",
    "mark",
    "subscribe",
    "trigger",
    "run",
    "start",
    "stop",
    "restart",
    "insert",
    "upsert",
    "append",
    "save",
];

/// Verbs above that are as often nouns: `get_issue` and `list_refunds` are reads.
const NOUN_LIKE: &[&str] = &[
    "issue", "comment", "post", "run", "charge", "refund", "transfer", "payout", "lock", "set",
    "reply", "grant", "start", "stop",
];

const SENSITIVE_WORDS: &[&str] = &[
    "secret",
    "token",
    "credential",
    "password",
    "passphrase",
    "pan",
    "cvv",
    "cvc",
];
const SENSITIVE_PAIRS: &[(&str, &str)] = &[
    ("api", "key"),
    ("private", "key"),
    ("secret", "key"),
    ("access", "key"),
    ("card", "number"),
];

/// A tool name as lowercase words, grouped by `:` `.` `/` namespace segments.
struct Name {
    segments: Vec<Vec<String>>,
}

impl Name {
    fn parse(name: &str) -> Self {
        Self {
            segments: name
                .split([':', '.', '/'])
                .map(split_words)
                .filter(|words| !words.is_empty())
                .collect(),
        }
    }

    fn words(&self) -> impl Iterator<Item = &str> {
        self.segments.iter().flatten().map(String::as_str)
    }

    /// The verb the tool performs: the first word of the last segment (`cards:read_x`), or
    /// the last word where a noun comes first (`issue_read`).
    fn action(&self) -> Option<&str> {
        let words = self.segments.last()?;
        let (first, last) = (words.first()?.as_str(), words.last()?.as_str());
        let noun_first = matches!(first, "issue" | "comment")
            && matches!(last, "read" | "get" | "list" | "search" | "find");
        Some(if noun_first { last } else { first })
    }

    fn starts_with_read_verb(&self) -> bool {
        self.action().is_some_and(|verb| READ_VERBS.contains(&verb))
    }

    /// `search_and_replace` does two things, and `check_out` is not a check.
    fn is_compound(&self) -> bool {
        self.words().any(is_conjunction)
            || self.segments.iter().any(|words| {
                matches!(words.as_slice(), [first, second, ..]
                    if first == "check" && (second == "in" || second == "out"))
            })
    }

    /// Whether the name says the tool does one of `verbs`. Noun-like verbs count only where
    /// the action belongs: leading the name, or right after a conjunction.
    fn mentions(&self, verbs: &[&str]) -> bool {
        self.words()
            .any(|word| verbs.contains(&word) && !NOUN_LIKE.contains(&word))
            || self.action().is_some_and(|verb| verbs.contains(&verb))
            || self.segments.iter().any(|words| {
                words
                    .windows(2)
                    .any(|pair| is_conjunction(&pair[0]) && verbs.contains(&pair[1].as_str()))
            })
    }

    fn sounds_destructive(&self) -> bool {
        self.mentions(DESTRUCTIVE_VERBS)
            // `bulk_refund`: without a leading read verb the noun may well be the verb.
            || (!self.starts_with_read_verb()
                && self.words().any(|word| DESTRUCTIVE_VERBS.contains(&word)))
    }

    /// The category the name alone suggests.
    fn implied_category(&self) -> Option<ToolCategory> {
        if self.sounds_destructive() {
            Some(ToolCategory::Destructive)
        } else if self.is_compound() {
            Some(ToolCategory::Unknown)
        } else if self.mentions(WRITE_VERBS) {
            Some(ToolCategory::Write)
        } else if self.starts_with_read_verb() {
            Some(ToolCategory::Read)
        } else {
            None
        }
    }

    /// The stricter category of a tool that claims to be read-only but whose name says
    /// otherwise. A leading read verb is believed: `list_cancel_reasons` stays a read.
    fn contradicts_read_only(&self) -> Option<ToolCategory> {
        if self.starts_with_read_verb() && !self.is_compound() {
            None
        } else if self.sounds_destructive() {
            Some(ToolCategory::Destructive)
        } else if self.mentions(WRITE_VERBS) {
            Some(ToolCategory::Write)
        } else {
            None
        }
    }

    fn is_sensitive(&self) -> bool {
        let words: Vec<_> = self.words().collect();
        words.iter().any(|word| {
            SENSITIVE_WORDS.iter().any(|w| is_word(word, w))
                || SENSITIVE_PAIRS.iter().any(|(first, second)| {
                    word.strip_prefix(first)
                        .is_some_and(|rest| is_word(rest, second))
                })
        }) || words.windows(2).any(|pair| {
            SENSITIVE_PAIRS
                .iter()
                .any(|(first, second)| pair[0] == *first && is_word(pair[1], second))
        })
    }
}

fn is_conjunction(word: &str) -> bool {
    matches!(word, "and" | "or" | "then")
}

/// Whether `word` is `singular` or its plural. Whole words only: `company` is not `pan`.
fn is_word(word: &str, singular: &str) -> bool {
    word == singular || word.strip_suffix('s') == Some(singular)
}

/// Splits on punctuation and on `camelCase` and `ACRONYMWord` boundaries, lowercased. A plural
/// acronym (`listPANs`) stays one word.
fn split_words(segment: &str) -> Vec<String> {
    let mut words = Vec::new();
    for part in segment.split(|c: char| !c.is_alphanumeric()) {
        let chars: Vec<char> = part.chars().collect();
        let mut word = String::new();
        for (i, &c) in chars.iter().enumerate() {
            if c.is_uppercase() && i > 0 {
                let rest = &chars[i + 1..];
                let plural_acronym =
                    rest.first() == Some(&'s') && !rest.get(1).is_some_and(|c| c.is_lowercase());
                let starts_word = !chars[i - 1].is_uppercase()
                    || (rest.first().is_some_and(|c| c.is_lowercase()) && !plural_acronym);
                if starts_word {
                    words.push(std::mem::take(&mut word));
                }
            }
            word.extend(c.to_lowercase());
        }
        words.push(word);
    }
    words.retain(|word| !word.is_empty());
    words
}

/// The Policy Rule that decides ordinary calls to `tool`, or `None` exactly when the tool is
/// uncovered. A rule with constraints is reported only if no unconditional rule applies.
pub fn covering_rule<'a>(rules: &'a [PolicyRule], tool: &str) -> Option<&'a PolicyRule> {
    rules
        .iter()
        .filter(|rule| rule_covers(rule, tool))
        .min_by_key(|rule| (!is_unconditional(rule), precedence(rule)))
}

/// The tools no Policy Rule on the Grant addresses, so `unknown_tool_action` decides them. A
/// rule with constraints counts, because a User wrote it for that tool. Nothing is uncovered
/// on a revoked or expired Grant, where no rule applies anyway.
pub fn uncovered_tools<'a>(
    grant: &Grant,
    rules: &[PolicyRule],
    tools: impl IntoIterator<Item = &'a str>,
    now_ms: i64,
) -> Vec<&'a str> {
    if grant.revoked_at.is_some() || grant.expires_at.is_some_and(|expiry| expiry <= now_ms) {
        return Vec::new();
    }
    // Presets write one literal rule per tool, so look those up instead of scanning them.
    let mut literals = HashSet::new();
    let mut patterns = Vec::new();
    for rule in rules {
        match escaped_literal(&rule.capability) {
            Some(literal) if literal == rule.capability || rule.effect != PolicyEffect::Deny => {
                literals.insert(literal);
            }
            _ => patterns.push(rule),
        }
    }
    tools
        .into_iter()
        .filter(|tool| {
            !literals.contains(*tool) && !patterns.iter().any(|rule| rule_covers(rule, tool))
        })
        .collect()
}
