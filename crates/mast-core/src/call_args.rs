//! The exact, canonical form of a call's arguments: what is hashed into `call_hash`, sealed for
//! the approver, and shown to them.
//!
//! Unlike [`canonical_json_string`](crate::canonical_json_string), which existing Audit Events
//! depend on, it writes numbers just as they are forwarded upstream: `0`, `0.0` and `-0.0` are
//! three different arguments.

use std::fmt;

use serde_json::{Map, Value};

use crate::hashing::hash_call;

/// Largest canonical JSON of a call that can be put up for approval.
pub const MAX_CALL_ARGS_BYTES: usize = 2 * 1024 * 1024;
/// Most objects and arrays around any value of such a call.
pub const MAX_CALL_ARGS_DEPTH: usize = 64;
/// Most values in such a call, counting objects and arrays themselves.
pub const MAX_CALL_ARGS_NODES: usize = 50_000;

/// Which limit the arguments of a call exceed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CallArgsLimit {
    Bytes,
    Depth,
    Nodes,
}

impl fmt::Display for CallArgsLimit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bytes => write!(f, "larger than {MAX_CALL_ARGS_BYTES} bytes"),
            Self::Depth => write!(f, "nested deeper than {MAX_CALL_ARGS_DEPTH} levels"),
            Self::Nodes => write!(f, "more than {MAX_CALL_ARGS_NODES} values"),
        }
    }
}

/// The arguments of one call with their canonical text, which is written only once. Not
/// scrubbed: never log or audit them.
#[derive(Clone)]
pub struct CallArgs {
    value: Value,
    canonical: Result<String, CallArgsLimit>,
}

impl CallArgs {
    pub fn new(value: Value) -> Self {
        let mut writer = Writer {
            out: String::new(),
            bytes: MAX_CALL_ARGS_BYTES,
            depth: MAX_CALL_ARGS_DEPTH,
            nodes: MAX_CALL_ARGS_NODES,
        };
        let canonical = writer.value(&value).map(|()| writer.out);
        Self { value, canonical }
    }

    pub fn value(&self) -> &Value {
        &self.value
    }

    /// The text `call_hash` covers, if it is within the limits for an approval.
    pub fn canonical_json(&self) -> Result<&str, CallArgsLimit> {
        self.canonical.as_deref().map_err(|limit| *limit)
    }

    /// The `call_hash` of a call with these arguments. There is none beyond the limits: such a
    /// call can neither be approved nor match a Lease for one exact call.
    pub fn hash(
        &self,
        agent_id: &str,
        service_id: &str,
        capability: &str,
    ) -> Result<Vec<u8>, CallArgsLimit> {
        let canonical = self.canonical_json()?;
        Ok(hash_call(agent_id, service_id, capability, canonical))
    }

    pub fn into_value_and_json(self) -> Result<(Value, String), CallArgsLimit> {
        Ok((self.value, self.canonical?))
    }
}

impl fmt::Debug for CallArgs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CallArgs([REDACTED])")
    }
}

/// The canonical text of a call's arguments: keys sorted by UTF-16 code units (RFC 8785), no
/// whitespace, and numbers as `serde_json` forwards them. Without limits, so only for arguments
/// that MAST made itself or already accepted; [`CallArgs`] is for those of an Agent.
pub fn canonical_call_json_string(value: &Value) -> String {
    let mut writer = Writer {
        out: String::new(),
        bytes: usize::MAX,
        depth: usize::MAX,
        nodes: usize::MAX,
    };
    writer.value(value).expect("no limits to exceed");
    writer.out
}

struct Writer {
    out: String,
    /// The most `out` may hold.
    bytes: usize,
    /// How many more levels and values are allowed.
    depth: usize,
    nodes: usize,
}

impl Writer {
    fn push(&mut self, text: &str) -> Result<(), CallArgsLimit> {
        if text.len() > self.bytes - self.out.len() {
            return Err(CallArgsLimit::Bytes);
        }
        self.out.push_str(text);
        Ok(())
    }

    /// Escapes like `serde_json`, straight into `out`, so that nothing beyond the limit is ever
    /// written anywhere.
    fn string(&mut self, text: &str) -> Result<(), CallArgsLimit> {
        // Escaping never makes a text shorter.
        if text.len() > self.bytes - self.out.len() {
            return Err(CallArgsLimit::Bytes);
        }
        self.push("\"")?;
        let mut plain = 0;
        for (at, byte) in text.bytes().enumerate() {
            let mut unicode = *b"\\u0000";
            let escaped = match byte {
                b'"' => "\\\"",
                b'\\' => "\\\\",
                b'\n' => "\\n",
                b'\r' => "\\r",
                b'\t' => "\\t",
                0x08 => "\\b",
                0x0c => "\\f",
                0..=0x1f => {
                    unicode[4] += byte >> 4;
                    unicode[5] = b"0123456789abcdef"[usize::from(byte & 0xf)];
                    std::str::from_utf8(&unicode).expect("ASCII")
                }
                _ => continue,
            };
            self.push(&text[plain..at])?;
            self.push(escaped)?;
            plain = at + 1;
        }
        self.push(&text[plain..])?;
        self.push("\"")
    }

    fn value(&mut self, value: &Value) -> Result<(), CallArgsLimit> {
        self.nodes = self.nodes.checked_sub(1).ok_or(CallArgsLimit::Nodes)?;
        match value {
            Value::Null => self.push("null"),
            Value::Bool(true) => self.push("true"),
            Value::Bool(false) => self.push("false"),
            Value::Number(number) => self.push(&number.to_string()),
            Value::String(text) => self.string(text),
            Value::Array(items) => self.nested(|writer| {
                writer.push("[")?;
                for (index, item) in items.iter().enumerate() {
                    if index > 0 {
                        writer.push(",")?;
                    }
                    writer.value(item)?;
                }
                writer.push("]")
            }),
            Value::Object(fields) => self.nested(|writer| writer.object(fields)),
        }
    }

    fn nested(
        &mut self,
        write: impl FnOnce(&mut Self) -> Result<(), CallArgsLimit>,
    ) -> Result<(), CallArgsLimit> {
        self.depth = self.depth.checked_sub(1).ok_or(CallArgsLimit::Depth)?;
        write(self)?;
        self.depth += 1;
        Ok(())
    }

    fn object(&mut self, fields: &Map<String, Value>) -> Result<(), CallArgsLimit> {
        // Before sorting them.
        if fields.len() > self.nodes {
            return Err(CallArgsLimit::Nodes);
        }
        let mut sorted: Vec<_> = fields.iter().collect();
        sorted.sort_unstable_by(|(a, _), (b, _)| a.encode_utf16().cmp(b.encode_utf16()));
        self.push("{")?;
        for (index, (key, value)) in sorted.into_iter().enumerate() {
            if index > 0 {
                self.push(",")?;
            }
            self.string(key)?;
            self.push(":")?;
            self.value(value)?;
        }
        self.push("}")
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::compute_call_hash;

    #[test]
    fn numbers_are_written_as_they_are_forwarded() {
        for text in [
            "0",
            "0.0",
            "-0.0",
            "1",
            "1.0",
            "-1.5",
            "0.1",
            "1e+300",
            "5e-324",
            "18446744073709551615",
            "-9223372036854775808",
        ] {
            let args = format!(r#"{{"n":{text}}}"#);
            let value: Value = serde_json::from_str(&args).unwrap();
            let canonical = canonical_call_json_string(&value);
            assert_eq!(canonical, value.to_string());
            let again: Value = serde_json::from_str(&canonical).unwrap();
            assert_eq!(canonical_call_json_string(&again), canonical, "{text}");
        }
        let hash =
            |text: &str| compute_call_hash("a", "s", "c", &serde_json::from_str(text).unwrap());
        let zeros = ["0", "0.0", "-0.0"].map(hash);
        assert_ne!(zeros[0], zeros[1]);
        assert_ne!(zeros[1], zeros[2]);
        assert_ne!(zeros[0], zeros[2]);
    }

    #[test]
    fn keys_are_sorted_by_utf16_and_text_is_escaped_like_the_audit_form() {
        // U+FF5E sorts after U+1F600 in UTF-16, but before it in UTF-8.
        let value =
            json!({"b": ["x\n\u{1}", null, true], "\u{ff5e}": 1, "\u{1f600}": {}, "a": "\""});
        let canonical = canonical_call_json_string(&value);
        assert_eq!(canonical, crate::canonical_json_string(&value));
        assert!(canonical.find('\u{1f600}') < canonical.find('\u{ff5e}'));
    }

    #[test]
    fn each_limit_is_exact() {
        let limit = |value: Value| CallArgs::new(value).canonical_json().err();
        let text = |len: usize| Value::String("x".repeat(len - 2));
        assert_eq!(limit(text(MAX_CALL_ARGS_BYTES)), None);
        assert_eq!(
            limit(text(MAX_CALL_ARGS_BYTES + 1)),
            Some(CallArgsLimit::Bytes)
        );
        // Escaping counts.
        assert_eq!(
            limit(Value::String("\n".repeat(MAX_CALL_ARGS_BYTES / 2))),
            Some(CallArgsLimit::Bytes)
        );
        let nested = |depth: usize| (0..depth).fold(json!(1), |inner, _| json!([inner]));
        assert_eq!(limit(nested(MAX_CALL_ARGS_DEPTH)), None);
        assert_eq!(
            limit(nested(MAX_CALL_ARGS_DEPTH + 1)),
            Some(CallArgsLimit::Depth)
        );
        let wide = |items: usize| json!(vec![1; items]);
        assert_eq!(limit(wide(MAX_CALL_ARGS_NODES - 1)), None);
        assert_eq!(limit(wide(MAX_CALL_ARGS_NODES)), Some(CallArgsLimit::Nodes));
        // Siblings do not add up to depth.
        assert_eq!(limit(json!([nested(63), nested(63)])), None);
    }

    #[test]
    fn strings_are_escaped_like_serde_json_does() {
        let every: String = ('\0'..='\u{2100}')
            .chain(['\u{ffff}', '🚀', '\u{e0061}'])
            .collect();
        for text in ["", "\"", "\\", "a\nb", "\u{1f}", &every] {
            let value = Value::String(text.to_owned());
            assert_eq!(canonical_call_json_string(&value), value.to_string());
        }
    }

    #[test]
    fn nothing_is_written_or_visited_beyond_a_limit() {
        // Each of these characters is written as six.
        let escaped = Value::String("\u{1}".repeat(MAX_CALL_ARGS_BYTES));
        let mut writer = Writer {
            out: String::new(),
            bytes: 100,
            depth: 10,
            nodes: 10,
        };
        assert_eq!(
            writer.string("ab\u{1}".repeat(20).as_str()),
            Err(CallArgsLimit::Bytes)
        );
        assert!(writer.out.len() <= 100 && writer.out.len() > 90);
        assert_eq!(
            CallArgs::new(escaped).canonical_json(),
            Err(CallArgsLimit::Bytes)
        );

        let mut writer = Writer {
            out: String::new(),
            bytes: usize::MAX,
            depth: 10,
            nodes: 10,
        };
        assert_eq!(
            writer.value(&json!(vec![1; 1_000])),
            Err(CallArgsLimit::Nodes)
        );
        assert_eq!(writer.out, "[1,1,1,1,1,1,1,1,1,");
    }

    #[test]
    fn there_is_no_hash_beyond_the_limits() {
        let value = json!([1, "a"]);
        let args = CallArgs::new(value.clone());
        assert_eq!(
            args.hash("a", "s", "c").unwrap(),
            compute_call_hash("a", "s", "c", &value)
        );
        let args = CallArgs::new(json!(vec![1; MAX_CALL_ARGS_NODES]));
        assert_eq!(args.hash("a", "s", "c"), Err(CallArgsLimit::Nodes));
        assert!(!format!("{:?}", CallArgs::new(json!("secret"))).contains("secret"));
    }
}
