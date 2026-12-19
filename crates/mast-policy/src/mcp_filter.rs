use mast_core::{DiscoveredTool, Grant, PolicyRule};
use serde_json::json;

use crate::evaluator::{PolicyDecision, PolicyInput, evaluate};

const APPROVAL_ANNOTATION: &str = "[Requires human approval via MAST]";

/// Lists tools the Grant makes visible. Argument predicates are enforced when a tool is called.
pub fn filter_tools_for_grant(
    tools: &[DiscoveredTool],
    grant: Option<&Grant>,
    rules: &[PolicyRule],
    now_ms: i64,
) -> Vec<DiscoveredTool> {
    let args = json!({});
    tools
        .iter()
        .filter_map(|tool| {
            let decision = evaluate(
                PolicyInput {
                    grant,
                    rules,
                    active_lease: None,
                    capability: &tool.name,
                    args: &args,
                    now_ms,
                },
                true,
            );
            match decision {
                PolicyDecision::Allow { .. } => Some(tool.clone()),
                PolicyDecision::Ask { .. } => {
                    let mut tool = tool.clone();
                    let description = tool.description.get_or_insert_with(String::new);
                    if !description.contains(APPROVAL_ANNOTATION) {
                        if !description.is_empty() {
                            description.push(' ');
                        }
                        description.push_str(APPROVAL_ANNOTATION);
                    }
                    Some(tool)
                }
                PolicyDecision::Deny { .. } => None,
            }
        })
        .collect()
}
