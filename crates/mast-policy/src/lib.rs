//! Fail-closed 3-state policy engine, argument scrubber, canonical call_hash, and tools/list filter.
pub mod evaluator;
pub mod mcp_filter;
pub mod scrubber;

pub use evaluator::{
    PolicyDecision, PolicyInput, capability_matches, constraints_match, escape_capability,
    evaluate_policy, validate_constraints_json,
};
pub use mast_core::compute_call_hash;
pub use mcp_filter::filter_tools_for_grant;
pub use scrubber::scrub_arguments;

#[cfg(test)]
mod tests;
