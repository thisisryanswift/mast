use serde_json::{Map, Value};
use std::collections::BTreeMap;

/// Produces deterministic RFC 8785-compatible canonical JSON for hashing
/// (audit events and JIT call_hash binding).
pub fn canonical_json_string(value: &Value) -> String {
    let mut out = String::new();
    write_canonical(value, &mut out);
    out
}

fn write_canonical(value: &Value, out: &mut String) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                out.push_str(&i.to_string());
            } else if let Some(u) = n.as_u64() {
                out.push_str(&u.to_string());
            } else if let Some(f) = n.as_f64() {
                if f == 0.0 {
                    out.push('0');
                } else {
                    out.push_str(&serde_json::to_string(&f).unwrap_or_else(|_| n.to_string()));
                }
            } else {
                out.push_str(&n.to_string());
            }
        }
        Value::String(s) => {
            out.push_str(&serde_json::to_string(s).expect("string JSON encoding never fails"));
        }
        Value::Array(items) => {
            out.push('[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_canonical(item, out);
            }
            out.push(']');
        }
        Value::Object(map) => write_canonical_map(map, out),
    }
}

fn write_canonical_map(map: &Map<String, Value>, out: &mut String) {
    // RFC 8785 sorts object keys lexicographically by UTF-16 code units.
    let mut sorted: BTreeMap<Vec<u16>, (&str, &Value)> = BTreeMap::new();
    for (k, v) in map {
        let utf16_key: Vec<u16> = k.encode_utf16().collect();
        sorted.insert(utf16_key, (k.as_str(), v));
    }
    out.push('{');
    for (idx, (_, (k, v))) in sorted.into_iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(&serde_json::to_string(k).expect("key JSON encoding never fails"));
        out.push(':');
        write_canonical(v, out);
    }
    out.push('}');
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn canonical_json_is_independent_of_object_key_order() {
        let a = json!({
            "z": 1,
            "a": { "d": true, "b": [3, 2, 1], "c": null }
        });
        let b = json!({
            "a": { "c": null, "b": [3, 2, 1], "d": true },
            "z": 1
        });
        assert_eq!(canonical_json_string(&a), canonical_json_string(&b));
        assert_eq!(
            canonical_json_string(&a),
            r#"{"a":{"b":[3,2,1],"c":null,"d":true},"z":1}"#
        );
    }

    #[test]
    fn secret_string_debug_redacts_value() {
        let s = crate::SecretString::new("super-secret-oauth-refresh-token");
        let dbg = format!("{s:?}");
        assert!(!dbg.contains("super-secret"));
        assert!(dbg.contains("REDACTED"));
    }
}
