//! Flags OAuth scopes that deserve a second look before a User requests them.

use crate::presets::Name;

/// In addition to the words that make a tool name sensitive (`token`, `card`, `agentic`…).
const SENSITIVE_SCOPE_WORDS: &[&str] = &[
    "agent",
    "ask",
    "pay",
    "payment",
    "payout",
    "purchase",
    "billing",
    "wallet",
    "transfer",
    "delete",
    "destroy",
    "remove",
    "admin",
    "administrator",
    "impersonate",
    "sudo",
    "write",
    "readwrite",
    "manage",
    "management",
];

/// Whether an OAuth scope names something high-risk, matched as whole words, plural or
/// numbered, across punctuation and case: `cards:read` and `Files.ReadWrite` are flagged,
/// `task:read` is not `ask`.
///
/// This is guidance for the scope picker only, never an enforcement boundary. It reads the
/// upstream's own label, which may be misleading: an unflagged scope is not known to be safe.
/// What an Agent may do is decided by its Grant.
///
/// `offline_access` is deliberately not flagged, so the picker selects it when a provider
/// advertises it. MAST is a long-running broker and depends on refresh tokens: without one,
/// the Service's Credential expires, often within the hour, and a User has to enroll again.
/// The refresh token stays encrypted in the Vault and never reaches an Agent.
pub fn is_sensitive_scope(scope: &str) -> bool {
    let name = Name::parse(scope);
    name.is_sensitive() || name.has_word_of(SENSITIVE_SCOPE_WORDS)
}

#[cfg(test)]
mod tests {
    use super::is_sensitive_scope;

    #[test]
    fn flags_whole_words_only() {
        for scope in [
            "agentic",
            "agent:run",
            "agents.read",
            "x402",
            "x402:pay",
            "ask",
            "card",
            "cards:read",
            "payments_create",
            "transfer:create",
            "delete:repo",
            "admin:org",
            "https://api.example.test/auth/admin.directory.user",
            "secrets",
            "token.read",
            "credentials",
            "password",
            "oauth2",
            "OAuth.Read",
            "api_key",
            "keys",
            "repo-write",
            "Files.ReadWrite.All",
            "files.readwrite",
            "manageUsers",
        ] {
            assert!(is_sensitive_scope(scope), "{scope}");
        }
        for scope in [
            "",
            "openid",
            "profile",
            "email",
            "offline_access",
            "dns.read",
            "task:read",
            "tasks",
            "discard:read",
            "cardinality",
            "monkey",
            "keyboard",
            "tokenizer",
            "administrative-areas",
            "rewrite_rules",
            "payload.read",
            "https://api.example.test/auth/mail.readonly",
        ] {
            assert!(!is_sensitive_scope(scope), "{scope}");
        }
    }
}
