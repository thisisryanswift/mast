//! OAuth scope lists: bounded when an upstream advertises them, refused when a User sends
//! an invalid one. Both sides share the limits, so every advertised scope can be requested.

use std::collections::HashSet;

use mast_core::{MastError, MastResult};
use serde::{Deserialize, Deserializer};

pub const MAX_SCOPES: usize = 256;
pub const MAX_SCOPE_BYTES: usize = 256;
/// Length of the space-separated `scope` parameter, which has to fit in a URL.
pub const MAX_SCOPE_PARAMETER_BYTES: usize = 8 * 1024;

/// RFC 6749 section 3.3 `scope-token`: visible ASCII except `"` and `\`.
fn is_scope_token(scope: &str) -> bool {
    (1..=MAX_SCOPE_BYTES).contains(&scope.len())
        && scope
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && !matches!(byte, b'"' | b'\\'))
}

/// Keeps the valid scopes of an untrusted list in order, without duplicates, up to the limits.
pub(crate) fn bounded_scopes<'a>(raw: impl IntoIterator<Item = &'a str>) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut length = 0;
    raw.into_iter()
        .map(str::trim)
        .filter(|scope| is_scope_token(scope) && seen.insert(*scope))
        .take(MAX_SCOPES)
        .take_while(|scope| {
            length += scope.len() + 1;
            length <= MAX_SCOPE_PARAMETER_BYTES
        })
        .map(str::to_owned)
        .collect()
}

/// Reads `scopes_supported`. It is only guidance for Users, so a malformed list counts as
/// missing instead of failing discovery, which enrollment depends on.
pub(crate) fn advertised_scopes<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: Deserializer<'de>,
{
    let value = serde_json::Value::deserialize(deserializer)?;
    let scopes = value.as_array().into_iter().flatten();
    Ok(bounded_scopes(scopes.filter_map(|scope| scope.as_str())))
}

/// Validates scopes a User asked for. One bad entry refuses the request, because dropping it
/// would authorize something else than what was chosen.
pub(crate) fn requested_scopes(scopes: &[String]) -> MastResult<Vec<String>> {
    if scopes.len() > MAX_SCOPES {
        return Err(MastError::Validation(format!(
            "At most {MAX_SCOPES} OAuth scopes can be requested"
        )));
    }
    let mut requested: Vec<String> = Vec::with_capacity(scopes.len());
    let mut seen = HashSet::new();
    let mut length = 0;
    for scope in scopes {
        let scope = scope.trim();
        if !is_scope_token(scope) {
            return Err(MastError::Validation(format!(
                "Each OAuth scope must be 1 to {MAX_SCOPE_BYTES} visible ASCII characters \
                 without spaces, quotes or backslashes"
            )));
        }
        if seen.insert(scope) {
            length += scope.len() + 1;
            requested.push(scope.to_owned());
        }
    }
    if length > MAX_SCOPE_PARAMETER_BYTES {
        return Err(MastError::Validation(format!(
            "The requested OAuth scopes exceed {MAX_SCOPE_PARAMETER_BYTES} bytes in total"
        )));
    }
    Ok(requested)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn owned(scopes: &[&str]) -> Vec<String> {
        scopes.iter().map(|&scope| scope.to_owned()).collect()
    }

    #[test]
    fn advertised_scopes_are_cleaned_deduplicated_and_kept_in_order() {
        let long = "x".repeat(MAX_SCOPE_BYTES + 1);
        let raw = [
            "write",
            "read",
            " read ",
            "",
            "two words",
            "line\nbreak",
            "bell\u{7}",
            "quo\"te",
            "back\\slash",
            "\u{202e}txet",
            &long,
            "a:b/c.d",
        ];
        assert_eq!(bounded_scopes(raw), ["write", "read", "a:b/c.d"]);
    }

    #[test]
    fn everything_advertised_can_be_requested() {
        let many: Vec<String> = (0..10_000).map(|i| format!("s{i}")).collect();
        let kept = bounded_scopes(many.iter().map(String::as_str));
        assert_eq!(kept, many[..MAX_SCOPES]);
        assert_eq!(requested_scopes(&kept).unwrap(), kept);

        let wide: Vec<String> = (0..MAX_SCOPES)
            .map(|i| format!("{i:0>width$}", width = MAX_SCOPE_BYTES))
            .collect();
        let kept = bounded_scopes(wide.iter().map(String::as_str));
        assert!(!kept.is_empty() && kept.join(" ").len() <= MAX_SCOPE_PARAMETER_BYTES);
        assert_eq!(requested_scopes(&kept).unwrap(), kept);
        assert!(requested_scopes(&wide).is_err());
    }

    #[test]
    fn a_malformed_advertised_list_counts_as_missing() {
        #[derive(Deserialize)]
        struct Metadata {
            #[serde(default, deserialize_with = "advertised_scopes")]
            scopes_supported: Vec<String>,
        }
        for (raw, expected) in [
            (r#"{}"#, vec![]),
            (r#"{"scopes_supported":null}"#, vec![]),
            (r#"{"scopes_supported":"read write"}"#, vec![]),
            (r#"{"scopes_supported":{"read":true}}"#, vec![]),
            (
                r#"{"scopes_supported":["read",7,null,["x"],"write"]}"#,
                vec!["read", "write"],
            ),
        ] {
            let metadata: Metadata = serde_json::from_str(raw).unwrap();
            assert_eq!(metadata.scopes_supported, expected, "{raw}");
        }
    }

    #[test]
    fn one_invalid_requested_scope_refuses_the_request() {
        assert_eq!(
            requested_scopes(&owned(&["read", " write ", "read"])).unwrap(),
            ["read", "write"]
        );
        assert!(requested_scopes(&[]).unwrap().is_empty());
        for bad in [
            "", "  ", "a b", "a\tb", "a\r\nb", "a\0", "é", "a\"b", "a\\b",
        ] {
            let result = requested_scopes(&owned(&["read", bad]));
            assert!(matches!(result, Err(MastError::Validation(_))), "{bad:?}");
        }
        assert!(requested_scopes(&owned(&[&"x".repeat(MAX_SCOPE_BYTES + 1)])).is_err());
        assert!(requested_scopes(&vec!["same".into(); MAX_SCOPES + 1]).is_err());
    }
}
