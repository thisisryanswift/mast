//! Fail-closed 3-state policy engine, argument scrubber, canonical call_hash, and tools/list filter.
pub mod access;
pub mod args_inspect;
mod curated;
pub mod evaluator;
pub mod mcp_filter;
mod predicate;
pub mod presets;
pub mod scopes;

pub use access::{
    Change, Limits, PolicyAccess, PolicyDiff, PolicyView, RuleChange, RuleEntry, RuleIndex,
    RuleRef, TooExpensive, ToolAccess, ToolChange, compare_policies, json_text_len,
    uncovered_tools,
};
pub use args_inspect::{ArgsInspection, escape_hidden_chars, inspect_call, inspect_call_args};
pub use evaluator::{
    PolicyDecision, PolicyInput, capability_matches, constraints_match, effective_ask_mode,
    escape_capability, evaluate_policy, is_glob, validate_constraints_json,
};
pub use mast_core::compute_call_hash;
pub use mast_core::scrubber;
pub use mcp_filter::filter_tools_for_grant;
pub use presets::{
    ClassificationSource, DestructiveMode, GrantPreset, HTTP_READ_ONLY_RULES, MAX_CAPABILITY_BYTES,
    ReviewFlag, ToolAssessment, ToolCategory, assess_tool, is_reserved_tool_name, is_unprintable,
    preset_effect, printable_name,
};
pub use scopes::is_sensitive_scope;
pub use scrubber::{
    rescrub_capability, rescrub_summary, safe_capability, safe_rule_capability, scrub_arguments,
};

#[cfg(test)]
mod access_tests;
#[cfg(test)]
mod presets_tests;
#[cfg(test)]
mod tests;
