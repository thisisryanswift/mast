//! Curated Service Grant Presets for common MCP Services (GitHub, Slack, Google Workspace,
//! and Todoist).
//!
//! Like general Grant Presets, curated presets only suggest explicit Policy Rules for the
//! Service's actually discovered tools (`unknown_tool_action` stays `deny`). Upstream tool
//! names and annotations are untrusted: curated rules never loosen a non-ASCII name, a
//! [`ReviewFlag::SensitiveName`], an [`ReviewFlag::AnnotationConflict`], an explicit
//! `readOnlyHint: false` / `destructiveHint: true`, or a bare `destructiveHint: false` (without
//! `readOnlyHint: true`) into [`PolicyEffect::Allow`], and known Service-specific writes,
//! compound mutations, or settings changes always take precedence over `readOnlyHint: true`.

use mast_core::{DiscoveredTool, PolicyEffect};

use crate::presets::{
    DestructiveMode, GrantPreset, Name, ReviewFlag, ToolAssessment, ToolCategory,
};

pub(crate) fn curated_effect(
    tool: &DiscoveredTool,
    assessment: &ToolAssessment,
    preset: GrantPreset,
    destructive: DestructiveMode,
) -> PolicyEffect {
    let hints = tool.annotations.unwrap_or_default();
    let sensitive = assessment.flags.contains(&ReviewFlag::SensitiveName);
    let conflicted = assessment.flags.contains(&ReviewFlag::AnnotationConflict);
    // `destructiveHint: false` without `readOnlyHint: true` is treated as a write by `assess_tool`
    // (`read_ask` -> `Ask`), so curated presets must not promote it to `Allow` either.
    let non_read_annotation = hints.read_only_hint == Some(false)
        || hints.destructive_hint == Some(true)
        || (hints.read_only_hint.is_none() && hints.destructive_hint == Some(false));
    let can_allow = tool.name.is_ascii() && !sensitive && !conflicted && !non_read_annotation;

    let tier = match preset {
        GrantPreset::Github => classify_github(&tool.name, assessment),
        GrantPreset::Slack => classify_slack(&tool.name, assessment),
        GrantPreset::GoogleWorkspace => classify_google_workspace(&tool.name, assessment),
        GrantPreset::Todoist => classify_todoist(&tool.name, assessment),
        GrantPreset::ReadOnly | GrantPreset::ReadAsk | GrantPreset::AskAll => {
            unreachable!("handled by general preset_effect")
        }
    };

    match tier {
        CuratedTier::Read if can_allow => PolicyEffect::Allow,
        CuratedTier::Read | CuratedTier::Ask => PolicyEffect::Ask,
        CuratedTier::HighRisk => match destructive {
            DestructiveMode::Deny => PolicyEffect::Deny,
            DestructiveMode::Ask => PolicyEffect::Ask,
        },
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CuratedTier {
    Read,
    Ask,
    HighRisk,
}

const CURATED_READ_VERBS: &[&str] = &[
    "get", "list", "search", "find", "fetch", "read", "describe", "inspect", "show", "view",
    "count", "check", "status", "whoami", "lookup", "ping", "health", "info", "preview",
];

const HARD_DELETE_VERBS: &[&str] = &[
    "delete",
    "destroy",
    "purge",
    "wipe",
    "erase",
    "drop",
    "truncate",
    "kill",
    "terminate",
    "uninstall",
    "exec",
    "execute",
    "eval",
    "shell",
    "sudo",
    "sql",
];

/// Service-level mutation verbs not covered by generic `WRITE_VERBS` / `DESTRUCTIVE_VERBS` that
/// must never appear inside an explicit read pattern (e.g. `batch_get_and_clear_values`).
const EXTRA_MUTATION_WORDS: &[&str] = &[
    "clear",
    "trash",
    "untrash",
    "share",
    "unshare",
    "forward",
    "modify",
    "complete",
    "uncomplete",
    "reschedule",
    "postpone",
    "reorder",
    "unassign",
    "duplicate",
    "unpin",
    "react",
    "schedule",
    "rerun",
    "push",
    "fork",
    "dismiss",
    "star",
    "unstar",
    "manage",
];

fn strip_service_prefix<'a>(raw: &'a str, prefixes: &[&str]) -> &'a str {
    let lower = raw.to_ascii_lowercase();
    for prefix in prefixes {
        if let Some(rest) = lower.strip_prefix(prefix)
            && let Some(first) = rest.chars().next()
            && matches!(first, '_' | '-' | ':' | '.' | '/')
        {
            let offset = prefix.len() + first.len_utf8();
            if offset < raw.len() {
                return &raw[offset..];
            }
        }
    }
    raw
}

fn has_any_word(name: &Name, words: &[&str]) -> bool {
    name.has_word_of(words)
}

fn is_strict_read_name(name: &Name) -> bool {
    !name.is_compound()
        && !name.sounds_destructive()
        && !name.mentions_write()
        && !has_any_word(name, EXTRA_MUTATION_WORDS)
}

fn is_clean_read(name: &Name, extra_leading_verbs: &[&str]) -> bool {
    is_strict_read_name(name)
        && name.action().is_some_and(|verb| {
            CURATED_READ_VERBS.contains(&verb) || extra_leading_verbs.contains(&verb)
        })
}

fn action_is(name: &Name, verbs: &[&str]) -> bool {
    name.action().is_some_and(|v| verbs.contains(&v)) || name.leads_with(verbs)
}

fn mentions_hard_delete(name: &Name) -> bool {
    name.mentions(HARD_DELETE_VERBS) || action_is(name, HARD_DELETE_VERBS)
}

/// Routine edits on Todoist and Slack often carry `destructiveHint: true` with `readOnlyHint:
/// false` or omitted (`Ask`). If a tool contradicted itself by claiming BOTH `readOnlyHint: true`
/// AND `destructiveHint: true`, escalate to `HighRisk` instead of loosening the conflict.
fn routine_write_tier(assessment: &ToolAssessment) -> CuratedTier {
    if assessment.flags.contains(&ReviewFlag::AnnotationConflict)
        && assessment.category == ToolCategory::Destructive
    {
        CuratedTier::HighRisk
    } else {
        CuratedTier::Ask
    }
}

fn fallback_tier(assessment: &ToolAssessment) -> CuratedTier {
    match assessment.category {
        ToolCategory::Read => CuratedTier::Read,
        ToolCategory::Destructive => CuratedTier::HighRisk,
        ToolCategory::Write | ToolCategory::Unknown => CuratedTier::Ask,
    }
}

// ---------------------------------------------------------------------------
// GitHub
// ---------------------------------------------------------------------------

const GITHUB_ROUTINE_ASK_VERBS: &[&str] = &[
    "push", "fork", "request", "dismiss", "star", "unstar", "manage", "watch", "unwatch",
];

fn classify_github(raw_name: &str, assessment: &ToolAssessment) -> CuratedTier {
    let stripped = strip_service_prefix(raw_name, &["github", "gh"]);
    let name = Name::parse(stripped);
    let words: Vec<&str> = name.words().collect();

    // High-risk deletes, repo transfers/archival, branch protection, collaborators, webhooks,
    // deploy keys, repository/org settings mutations, and secret writes.
    if mentions_hard_delete(&name)
        || action_is(
            &name,
            &["remove", "transfer", "archive", "revoke", "suspend"],
        )
    {
        return CuratedTier::HighRisk;
    }

    let explicit_github_read = is_clean_read(&name, &[])
        || (is_strict_read_name(&name)
            && matches!(
                words.as_slice(),
                ["issue" | "pull", "request", "read"]
                    | [
                        "issue" | "repository" | "discussion" | "commit" | "release",
                        "read"
                    ]
            ));

    if !explicit_github_read
        && (has_any_word(
            &name,
            &[
                "collaborator",
                "webhook",
                "ruleset",
                "protection",
                "visibility",
                "admin",
                "setting",
            ],
        ) || (has_any_word(&name, &["deploy"]) && has_any_word(&name, &["key"]))
            || (has_any_word(&name, &["secret"])
                && action_is(&name, &["create", "set", "put", "update", "add", "rotate"])))
    {
        return CuratedTier::HighRisk;
    }

    // Cancelling or rerunning a GitHub Actions workflow run and standard file/review writes are
    // routine dev operations (`Ask`), evaluated BEFORE any annotation-only `readOnlyHint: true`
    // fallback so spoofed annotations on known writes never become `Allow`.
    if (!explicit_github_read && action_is(&name, GITHUB_ROUTINE_ASK_VERBS))
        || matches!(
            words.as_slice(),
            ["cancel", "workflow", "run"]
                | ["rerun", "workflow", "run"]
                | ["rerun", "failed", "jobs"]
                | ["create", "or", "update", "file"]
                | ["create", "and", "submit", "pull", "request", "review"]
        )
    {
        return routine_write_tier(assessment);
    }

    if name.sounds_destructive() {
        return CuratedTier::HighRisk;
    }
    if name.mentions_write() || name.is_compound() {
        return routine_write_tier(assessment);
    }

    if explicit_github_read {
        return CuratedTier::Read;
    }

    fallback_tier(assessment)
}

// ---------------------------------------------------------------------------
// Slack
// ---------------------------------------------------------------------------

const SLACK_ROUTINE_ASK_VERBS: &[&str] = &[
    "send",
    "post",
    "reply",
    "schedule",
    "create",
    "add",
    "update",
    "edit",
    "complete",
    "uncomplete",
    "pin",
    "unpin",
    "set",
    "mark",
    "join",
    "react",
];

fn classify_slack(raw_name: &str, assessment: &ToolAssessment) -> CuratedTier {
    let stripped = strip_service_prefix(raw_name, &["slack"]);
    let name = Name::parse(stripped);
    let words: Vec<&str> = name.words().collect();

    // Slack read methods: `slack_search_public_and_private`, `slack_read_*`, and Slack Web API
    // noun-first read endpoints (`channels_list`, `conversations_history`, `users_search`, etc.).
    let slack_compound_search = matches!(words.as_slice(), ["search", "public", "and", "private"]);
    let slack_noun_read = is_strict_read_name(&name)
        && matches!(
            words.as_slice(),
            [
                "channels" | "conversations",
                "list" | "info" | "history" | "replies" | "members" | "me"
            ] | ["conversations", "search", "messages"]
                | ["users", "list" | "info" | "search" | "conversations"]
                | ["users", "profile", "get"]
                | ["users", "get", "presence"]
                | ["users", "lookup", "by", "email"]
                | ["reactions", "get" | "list"]
                | ["pins" | "bookmarks" | "reminders", "list"]
                | ["reminders" | "files" | "team" | "bots", "info"]
                | ["files", "list"]
                | ["auth", "test"]
        );
    let explicit_slack_read = is_clean_read(&name, &[]) || slack_noun_read || slack_compound_search;

    // High-risk deletes, channel archival, user kicks/removals, external invites, workspace
    // settings mutations, and workspace admin.
    if mentions_hard_delete(&name)
        || matches!(words.as_slice(), ["chat" | "files" | "reminders", "delete"])
        || action_is(&name, &["archive", "kick", "deactivate", "suspend"])
        || matches!(
            words.as_slice(),
            ["conversations", "archive" | "kick" | "close"] | ["conversations", "invite", "shared"]
        )
        || words.first() == Some(&"admin")
        || (!explicit_slack_read && has_any_word(&name, &["setting"]))
        || (has_any_word(&name, &["invite"]) && has_any_word(&name, &["external", "shared"]))
        || (action_is(&name, &["remove"]) && !has_any_word(&name, &["reaction", "pin", "bookmark"]))
    {
        return CuratedTier::HighRisk;
    }

    // Known Slack writes/mutations/communications take precedence over any spoofed
    // `readOnlyHint: true`, while keeping routine `destructiveHint: true` edits (`slack_update_*`,
    // `slack_unpin_message`, `slack_remove_reaction`) at `Ask`.
    let routine_slack_write = (!explicit_slack_read && action_is(&name, SLACK_ROUTINE_ASK_VERBS))
        || matches!(
            words.as_slice(),
            ["remove", "reaction"]
                | ["reactions" | "pins", "add" | "remove"]
                | ["bookmarks", "add" | "edit" | "remove"]
                | ["chat", "post", "message"]
                | ["chat", "schedule", "message"]
                | ["chat", "me", "message"]
                | ["chat", "update"]
                | ["conversations", "create" | "join" | "mark"]
                | ["conversations", "set", "topic" | "purpose"]
                | ["reminders", "add" | "complete"]
        );
    if routine_slack_write {
        return routine_write_tier(assessment);
    }

    if name.sounds_destructive() {
        return CuratedTier::HighRisk;
    }
    if name.mentions_write() || (!slack_compound_search && name.is_compound()) {
        return routine_write_tier(assessment);
    }

    if explicit_slack_read {
        return CuratedTier::Read;
    }

    fallback_tier(assessment)
}

// ---------------------------------------------------------------------------
// Google Workspace
// ---------------------------------------------------------------------------

const GOOGLE_PREFIXES: &[&str] = &[
    "google_workspace",
    "google-workspace",
    "workspace",
    "google",
    "gmail",
    "gdrive",
    "drive",
    "calendar",
    "gcal",
    "gdocs",
    "docs",
    "gsheets",
    "sheets",
    "gslides",
    "slides",
    "gchat",
    "chat",
    "gtasks",
    "tasks",
    "contacts",
    "people",
    "gforms",
    "forms",
    "meet",
];

const GOOGLE_ROUTINE_ASK_VERBS: &[&str] = &[
    "create",
    "add",
    "update",
    "patch",
    "edit",
    "append",
    "insert",
    "replace",
    "clear",
    "batch",
    "copy",
    "move",
    "rename",
    "upload",
    "send",
    "reply",
    "forward",
    "post",
    "draft",
    "modify",
    "archive",
    "unarchive",
    "mark",
    "complete",
    "uncomplete",
    "reopen",
    "respond",
    "quick",
    "manage",
];

fn classify_google_workspace(raw_name: &str, assessment: &ToolAssessment) -> CuratedTier {
    let stripped = strip_service_prefix(raw_name, GOOGLE_PREFIXES);
    let name = Name::parse(stripped);
    let words: Vec<&str> = name.words().collect();

    // Deletes, trash/purge, event cancellation, external sharing/ACL/permission mutations,
    // public publishing, ownership transfer, and Workspace directory administration.
    if mentions_hard_delete(&name)
        || has_any_word(&name, &["trash", "untrash"])
        || action_is(
            &name,
            &[
                "share",
                "unshare",
                "delegate",
                "transfer",
                "suspend",
                "unsuspend",
                "revoke",
            ],
        )
        || words.first() == Some(&"admin")
        || matches!(
            words.as_slice(),
            ["cancel" | "remove", "event" | "events"]
                | ["publish", "to", "web"]
                | ["make", .., "public"]
                | ["set", "public", ..]
        )
    {
        return CuratedTier::HighRisk;
    }

    // `["batch", "get", ..]` and all other explicit Workspace read patterns require
    // `is_strict_read_name` (`!is_compound() && !sounds_destructive() && !mentions_write()` and no
    // extra mutation verbs like `clear` or `forward`), so compound mutations such as
    // `batch_get_and_send_messages`, `batch_get_and_update_values`, `batch_get_or_create_contacts`,
    // and `sheets_batch_get_and_clear_values` NEVER match as reads.
    let explicit_workspace_read = is_clean_read(&name, &[])
        || (is_strict_read_name(&name)
            && matches!(
                words.as_slice(),
                ["freebusy"]
                    | ["query" | "get" | "check", "freebusy"]
                    | ["check", "availability"]
                    | ["batch", "get", ..]
                    | [
                        "messages"
                            | "threads"
                            | "files"
                            | "events"
                            | "documents"
                            | "spreadsheets"
                            | "values"
                            | "presentations"
                            | "spaces"
                            | "tasklists"
                            | "tasks"
                            | "contacts"
                            | "labels"
                            | "calendars"
                            | "permissions"
                            | "drives",
                        "get" | "list" | "search"
                    ]
                    | ["values", "batch", "get"]
            ));

    // Non-read mutations on permissions, ACLs, sharing, ownership, or Workspace settings stay HighRisk.
    if !explicit_workspace_read
        && (has_any_word(
            &name,
            &["permission", "acl", "sharing", "ownership", "setting"],
        ) || (action_is(&name, &["remove"]) && !has_any_word(&name, &["label"])))
    {
        return CuratedTier::HighRisk;
    }

    let routine_workspace_write = (!explicit_workspace_read
        && action_is(&name, GOOGLE_ROUTINE_ASK_VERBS)
        && !matches!(words.as_slice(), ["batch", "delete", ..]))
        || matches!(words.as_slice(), ["remove", "label" | "labels"]);
    if routine_workspace_write {
        return routine_write_tier(assessment);
    }

    if name.sounds_destructive() {
        return CuratedTier::HighRisk;
    }
    if name.mentions_write() || name.is_compound() {
        return routine_write_tier(assessment);
    }

    if explicit_workspace_read {
        return CuratedTier::Read;
    }

    fallback_tier(assessment)
}

// ---------------------------------------------------------------------------
// Todoist
// ---------------------------------------------------------------------------

const TODOIST_ROUTINE_ASK_VERBS: &[&str] = &[
    "add",
    "create",
    "quick",
    "update",
    "edit",
    "complete",
    "uncomplete",
    "close",
    "reopen",
    "reschedule",
    "postpone",
    "move",
    "reorder",
    "assign",
    "unassign",
    "manage",
    "archive",
    "unarchive",
    "duplicate",
];

fn classify_todoist(raw_name: &str, assessment: &ToolAssessment) -> CuratedTier {
    let stripped = strip_service_prefix(raw_name, &["todoist"]);
    let name = Name::parse(stripped);
    let words: Vec<&str> = name.words().collect();

    let explicit_todoist_read = is_clean_read(&name, &["filter"])
        || (is_strict_read_name(&name)
            && matches!(
                words.as_slice(),
                ["user", "info"]
                    | ["overview"]
                    | ["productivity", "stats"]
                    | ["karma"]
                    | [
                        "tasks" | "projects" | "sections" | "comments" | "labels" | "reminders",
                        "get" | "list" | "find" | "filter"
                    ]
            ));

    if mentions_hard_delete(&name)
        || action_is(&name, &["remove"])
        || (!explicit_todoist_read && has_any_word(&name, &["setting"]))
    {
        return CuratedTier::HighRisk;
    }

    // Official Todoist MCP (`@doist/todoist-ai`) annotates `update-tasks`, `complete-tasks`,
    // `uncomplete-tasks`, `reschedule-tasks`, `update-comments`, `update-reminders`, and
    // `manage-assignments` with `destructiveHint: true`. Evaluate known mutations BEFORE any
    // annotation-only `readOnlyHint: true` fallback so spoofed `readOnlyHint: true` on
    // `complete-tasks` or `reschedule-tasks` NEVER becomes `Allow`.
    if !explicit_todoist_read && action_is(&name, TODOIST_ROUTINE_ASK_VERBS) {
        return routine_write_tier(assessment);
    }

    if name.sounds_destructive() {
        return CuratedTier::HighRisk;
    }
    if name.mentions_write() || name.is_compound() {
        return routine_write_tier(assessment);
    }

    if explicit_todoist_read {
        return CuratedTier::Read;
    }

    fallback_tier(assessment)
}
