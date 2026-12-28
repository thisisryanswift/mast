//! OAuth scope lists: bounded when an upstream advertises them, refused when a User sends
//! an invalid one. Both sides share the limits, so every advertised scope can be requested.

use std::collections::HashSet;
use std::fmt;

use mast_core::{MastError, MastResult};
use serde::Deserializer;
use serde::de::{DeserializeSeed, IgnoredAny, MapAccess, SeqAccess, Visitor};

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

/// Distinct valid scopes in order, within the limits.
#[derive(Default)]
struct ScopeList {
    scopes: Vec<String>,
    seen: HashSet<String>,
    /// Of the `scope` parameter: the scopes and one space between each two.
    parameter_bytes: usize,
}

impl ScopeList {
    /// Adds a scope unless it is there already. Returns whether there was room.
    fn push(&mut self, scope: &str) -> bool {
        if self.seen.contains(scope) {
            return true;
        }
        let separator = usize::from(!self.scopes.is_empty());
        let parameter_bytes = self.parameter_bytes + separator + scope.len();
        if self.scopes.len() == MAX_SCOPES || parameter_bytes > MAX_SCOPE_PARAMETER_BYTES {
            return false;
        }
        self.parameter_bytes = parameter_bytes;
        self.seen.insert(scope.to_owned());
        self.scopes.push(scope.to_owned());
        true
    }
}

/// Reads `scopes_supported`: the valid scopes in order, up to the limits. It is only guidance
/// for Users, so a malformed list counts as missing instead of failing discovery, which
/// enrollment depends on. Whatever is not kept is skipped without being stored.
pub(crate) fn advertised_scopes<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: Deserializer<'de>,
{
    let mut list = ScopeList::default();
    let field = Advertised {
        list: &mut list,
        in_array: false,
    };
    field.deserialize(deserializer)?;
    Ok(list.scopes)
}

/// Visits the field itself or, with `in_array`, one of its elements. Returns whether there
/// is room for more.
struct Advertised<'a> {
    list: &'a mut ScopeList,
    in_array: bool,
}

impl<'de> DeserializeSeed<'de> for Advertised<'_> {
    type Value = bool;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<bool, D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Advertised<'_> {
    type Value = bool;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a list of OAuth scopes")
    }

    fn visit_str<E>(self, scope: &str) -> Result<bool, E> {
        let scope = scope.trim();
        Ok(!self.in_array || !is_scope_token(scope) || self.list.push(scope))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<bool, A::Error> {
        if !self.in_array {
            while let Some(room) = seq.next_element_seed(Advertised {
                list: &mut *self.list,
                in_array: true,
            })? {
                if !room {
                    break;
                }
            }
        }
        while seq.next_element::<IgnoredAny>()?.is_some() {}
        Ok(true)
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<bool, A::Error> {
        while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
        Ok(true)
    }

    fn visit_unit<E>(self) -> Result<bool, E> {
        Ok(true)
    }

    fn visit_bool<E>(self, _: bool) -> Result<bool, E> {
        Ok(true)
    }

    fn visit_i64<E>(self, _: i64) -> Result<bool, E> {
        Ok(true)
    }

    fn visit_u64<E>(self, _: u64) -> Result<bool, E> {
        Ok(true)
    }

    fn visit_f64<E>(self, _: f64) -> Result<bool, E> {
        Ok(true)
    }
}

/// Validates scopes a User asked for. One bad entry refuses the request, because dropping it
/// would authorize something else than what was chosen.
pub(crate) fn requested_scopes(scopes: &[String]) -> MastResult<Vec<String>> {
    if scopes.len() > MAX_SCOPES {
        return Err(MastError::Validation(format!(
            "At most {MAX_SCOPES} OAuth scopes are allowed"
        )));
    }
    let mut list = ScopeList::default();
    for scope in scopes {
        let scope = scope.trim();
        if !is_scope_token(scope) {
            return Err(MastError::Validation(format!(
                "Each OAuth scope must be 1 to {MAX_SCOPE_BYTES} visible ASCII characters \
                 without spaces, quotes or backslashes"
            )));
        }
        if !list.push(scope) {
            return Err(MastError::Validation(format!(
                "The OAuth scopes exceed {MAX_SCOPE_PARAMETER_BYTES} bytes in total"
            )));
        }
    }
    Ok(list.scopes)
}

/// Validates the scopes of a static OAuth client before they are stored, one per entry. An
/// entry may still be a space-separated group, as manifests have always allowed.
pub fn static_client_scopes(scopes: &[String]) -> MastResult<Vec<String>> {
    if scopes.iter().any(|entry| entry.trim().is_empty()) {
        return Err(MastError::Validation(
            "OAuth scopes cannot be blank; omit them for the provider default".into(),
        ));
    }
    requested_scopes(&split_scopes(scopes))
}

/// The distinct scopes in stored entries, which may be groups or invalid if they are older
/// than [`static_client_scopes`]. Joined, they mean the same as the entries: nothing is
/// dropped but blanks and repetitions.
pub fn split_scopes(entries: &[String]) -> Vec<String> {
    let mut seen = HashSet::new();
    entries
        .iter()
        .flat_map(|entry| entry.split(' '))
        .filter(|scope| !scope.is_empty() && seen.insert(*scope))
        .map(str::to_owned)
        .collect()
}

/// The stored entries as scopes that can be shown and requested by name, and whether any had
/// to be left out.
pub(crate) fn presentable_scopes(entries: &[String]) -> (Vec<String>, bool) {
    let stored = split_scopes(entries);
    let mut list = ScopeList::default();
    for scope in &stored {
        if is_scope_token(scope) && !list.push(scope) {
            break;
        }
    }
    let blank = stored.is_empty() && !entries.is_empty();
    let truncated = blank || list.scopes.len() < stored.len();
    (list.scopes, truncated)
}

#[cfg(test)]
mod tests {
    use serde::Deserialize;
    use serde_json::json;

    use super::*;

    fn owned(scopes: &[&str]) -> Vec<String> {
        scopes.iter().map(|&scope| scope.to_owned()).collect()
    }

    fn advertised(list: impl serde::Serialize) -> Vec<String> {
        advertised_json(&json!({ "scopes_supported": list }).to_string())
    }

    fn advertised_json(raw: &str) -> Vec<String> {
        #[derive(Deserialize)]
        struct Metadata {
            #[serde(default, deserialize_with = "advertised_scopes")]
            scopes_supported: Vec<String>,
        }
        serde_json::from_str::<Metadata>(raw)
            .unwrap()
            .scopes_supported
    }

    /// Distinct scopes whose `scope` parameter is exactly `bytes` long.
    fn filling(bytes: usize) -> Vec<String> {
        // 31 of 255 bytes with a space each, and the rest in the last one.
        let mut scopes: Vec<String> = (0..31).map(|i| format!("{i:0>255}")).collect();
        scopes.push("z".repeat(bytes - 31 * 256));
        assert_eq!(scopes.join(" ").len(), bytes);
        scopes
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
        assert_eq!(advertised(raw), ["write", "read", "a:b/c.d"]);
    }

    #[test]
    fn everything_advertised_can_be_requested() {
        let many: Vec<String> = (0..10_000).map(|i| format!("s{i}")).collect();
        let kept = advertised(&many);
        assert_eq!(kept, many[..MAX_SCOPES]);
        assert_eq!(requested_scopes(&kept).unwrap(), kept);

        let wide: Vec<String> = (0..MAX_SCOPES).map(|i| format!("{i:0>256}")).collect();
        let kept = advertised(&wide);
        assert_eq!(kept, wide[..31]);
        assert_eq!(requested_scopes(&kept).unwrap(), kept);
        assert!(requested_scopes(&wide).is_err());
    }

    #[test]
    fn the_byte_limit_counts_spaces_only_between_scopes() {
        for (bytes, fits) in [(8191, true), (8192, true), (8193, false)] {
            let mut scopes = filling(bytes);
            assert_eq!(requested_scopes(&scopes).is_ok(), fits, "{bytes}");
            assert_eq!(advertised(&scopes) == scopes, fits, "{bytes}");
            assert_eq!(presentable_scopes(&scopes).1, !fits, "{bytes}");
            // Repetitions are not sent, so they do not count.
            scopes.push(scopes[0].clone());
            assert_eq!(requested_scopes(&scopes).is_ok(), fits, "{bytes}");
        }
    }

    #[test]
    fn a_malformed_advertised_list_counts_as_missing() {
        for raw in [
            r#"{}"#,
            r#"{"scopes_supported":null}"#,
            r#"{"scopes_supported":true}"#,
            r#"{"scopes_supported":-1}"#,
            r#"{"scopes_supported":1.5}"#,
            r#"{"scopes_supported":"read"}"#,
            r#"{"scopes_supported":{"read":["write"]}}"#,
        ] {
            assert!(advertised_json(raw).is_empty(), "{raw}");
        }
        let mixed = json!(["read", 7, -7, 0.5, null, true, ["x"], {"y": ["z"]}, "write"]);
        assert_eq!(advertised(mixed), ["read", "write"]);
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

    #[test]
    fn stored_scopes_are_split_validated_and_never_silently_cut() {
        let grouped = owned(&["read  write", "read", "admin"]);
        assert_eq!(split_scopes(&grouped), ["read", "write", "admin"]);
        assert_eq!(
            static_client_scopes(&grouped).unwrap(),
            ["read", "write", "admin"]
        );
        assert!(static_client_scopes(&[]).unwrap().is_empty());
        for bad in ["", " ", "a\tb", "a\nb", "a\"b"] {
            assert!(static_client_scopes(&owned(&["read", bad])).is_err());
        }

        assert_eq!(presentable_scopes(&[]), (vec![], false));
        assert_eq!(
            presentable_scopes(&grouped),
            (owned(&["read", "write", "admin"]), false)
        );
        assert_eq!(presentable_scopes(&owned(&[" "])), (vec![], true));
        assert_eq!(
            presentable_scopes(&owned(&["read", "a\"b", "write"])),
            (owned(&["read", "write"]), true)
        );
        let mut many: Vec<String> = (0..MAX_SCOPES).map(|i| format!("s{i}")).collect();
        assert_eq!(presentable_scopes(&many), (many.clone(), false));
        many.push("admin".into());
        assert_eq!(
            presentable_scopes(&many),
            (many[..MAX_SCOPES].to_vec(), true)
        );
        assert_eq!(split_scopes(&many), many);
        assert!(static_client_scopes(&many).is_err());
    }
}
