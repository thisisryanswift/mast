//! Fail-closed 3-state policy engine, argument scrubber, canonical call_hash, and tools/list filter.
pub mod evaluator;
pub mod mcp_filter;
pub mod presets;
pub mod scrubber;

pub use evaluator::{
    PolicyDecision, PolicyInput, capability_matches, constraints_match, escape_capability,
    evaluate_policy, is_glob, validate_constraints_json,
};
pub use mast_core::compute_call_hash;
pub use mcp_filter::filter_tools_for_grant;
pub use presets::{
    ClassificationSource, GrantPreset, HTTP_READ_ONLY_RULES, MAX_CAPABILITY_BYTES, ReviewFlag,
    ToolAssessment, ToolCategory, assess_tool, covering_rule, is_reserved_tool_name,
    is_unprintable, printable_name, uncovered_tools,
};
pub use scrubber::scrub_arguments;

#[cfg(test)]
mod presets_tests;
#[cfg(test)]
mod tests;
