//! Finds characters and layout tricks that can hide part of a call from the User approving it.

use serde::Serialize;
use serde_json::Value;

/// This many line breaks with nothing visible between them can push text out of view.
const MIN_LINE_BREAKS: usize = 4;

/// How often each kind of hidden or misleading content occurs in a call's arguments, counted
/// over every key and string value.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct ArgsInspection {
    pub has_warnings: bool,
    pub right_to_left_overrides: usize,
    /// Every other bidirectional embedding, override, isolate and mark.
    pub bidi_controls: usize,
    pub zero_width_chars: usize,
    /// Unicode tag characters, which can spell out invisible ASCII text.
    pub tag_chars: usize,
    /// Other characters that render as nothing.
    pub invisible_chars: usize,
    /// Control characters other than tab and newline, and line or paragraph separators.
    pub control_chars: usize,
    /// Whitespace that looks like, but is not, an ordinary space.
    pub unusual_spaces: usize,
    pub blank_line_runs: usize,
    pub longest_blank_line_run: usize,
    /// One readable line per kind found, such as `2 right-to-left overrides`.
    pub summary: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HiddenChar {
    RightToLeftOverride,
    Bidi,
    ZeroWidth,
    Tag,
    Invisible,
    Control,
    Space,
}

/// The Web UI marks the same characters inline: keep `web/apps/ui/src/lib/argsInspect.ts` in
/// step.
fn classify(c: char) -> Option<HiddenChar> {
    Some(match c {
        '\u{202e}' => HiddenChar::RightToLeftOverride,
        '\u{202a}'..='\u{202d}' | '\u{2066}'..='\u{2069}' | '\u{200e}' | '\u{200f}' | '\u{61c}' => {
            HiddenChar::Bidi
        }
        '\u{200b}'..='\u{200d}' | '\u{2060}' | '\u{feff}' => HiddenChar::ZeroWidth,
        '\u{e0000}'..='\u{e007f}' => HiddenChar::Tag,
        // The last four ranges are invisible operators, deprecated format characters,
        // annotation marks, and variation selectors that can encode arbitrary bytes.
        '\u{ad}'
        | '\u{34f}'
        | '\u{180e}'
        | '\u{115f}'
        | '\u{1160}'
        | '\u{3164}'
        | '\u{ffa0}'
        | '\u{2061}'..='\u{2065}'
        | '\u{206a}'..='\u{206f}'
        | '\u{fff9}'..='\u{fffb}'
        | '\u{e0100}'..='\u{e01ef}' => HiddenChar::Invisible,
        '\u{2028}'
        | '\u{2029}'
        | '\0'..='\u{8}'
        | '\u{b}'
        | '\u{c}'
        | '\u{e}'..='\u{1f}'
        | '\u{7f}'..='\u{9f}' => HiddenChar::Control,
        '\u{a0}' | '\u{2000}'..='\u{200a}' | '\u{202f}' | '\u{205f}' | '\u{3000}' => {
            HiddenChar::Space
        }
        _ => return None,
    })
}

/// Inspects every key and string value of `args`.
pub fn inspect_call_args(args: &Value) -> ArgsInspection {
    let mut found = ArgsInspection::default();
    found.visit(args);
    found.summarize();
    found
}

/// Writes hidden and misleading characters as visible `\u{...}` escapes.
pub fn escape_hidden_chars(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if classify(c).is_some() {
            out.extend(c.escape_unicode());
        } else {
            out.push(c);
        }
    }
    out
}

impl ArgsInspection {
    fn visit(&mut self, value: &Value) {
        match value {
            Value::String(text) => self.scan(text),
            Value::Array(items) => items.iter().for_each(|item| self.visit(item)),
            Value::Object(fields) => {
                for (key, value) in fields {
                    self.scan(key);
                    self.visit(value);
                }
            }
            Value::Null | Value::Bool(_) | Value::Number(_) => {}
        }
    }

    fn scan(&mut self, text: &str) {
        let mut previous = None;
        let mut line_breaks = 0;
        // Whether only blank lines came before this run.
        let mut at_start = true;
        for c in text.chars() {
            let hidden = classify(c);
            if let Some(kind) = hidden {
                *self.count_mut(kind) += 1;
            }
            match c {
                '\n' if previous == Some('\r') => {}
                '\n' | '\r' | '\u{b}' | '\u{c}' | '\u{85}' | '\u{2028}' | '\u{2029}' => {
                    line_breaks += 1;
                }
                _ if hidden.is_some() || c.is_whitespace() => {}
                _ => {
                    self.end_run(line_breaks, usize::from(at_start));
                    line_breaks = 0;
                    at_start = false;
                }
            }
            previous = Some(c);
        }
        self.end_run(line_breaks, usize::from(at_start) + 1);
    }

    /// `n` line breaks between two visible lines enclose `n - 1` blank ones; at either end of
    /// the text there is one more.
    fn end_run(&mut self, line_breaks: usize, open_ends: usize) {
        if line_breaks >= MIN_LINE_BREAKS {
            self.blank_line_runs += 1;
            self.longest_blank_line_run =
                self.longest_blank_line_run.max(line_breaks - 1 + open_ends);
        }
    }

    fn count_mut(&mut self, kind: HiddenChar) -> &mut usize {
        match kind {
            HiddenChar::RightToLeftOverride => &mut self.right_to_left_overrides,
            HiddenChar::Bidi => &mut self.bidi_controls,
            HiddenChar::ZeroWidth => &mut self.zero_width_chars,
            HiddenChar::Tag => &mut self.tag_chars,
            HiddenChar::Invisible => &mut self.invisible_chars,
            HiddenChar::Control => &mut self.control_chars,
            HiddenChar::Space => &mut self.unusual_spaces,
        }
    }

    fn summarize(&mut self) {
        let counts = [
            (self.right_to_left_overrides, "right-to-left override"),
            (self.bidi_controls, "bidirectional control character"),
            (self.zero_width_chars, "zero-width character"),
            (self.tag_chars, "invisible Unicode tag character"),
            (self.invisible_chars, "other invisible character"),
            (self.control_chars, "unexpected control character"),
            (self.unusual_spaces, "unusual whitespace character"),
        ];
        self.summary = counts
            .into_iter()
            .filter(|(count, _)| *count > 0)
            .map(|(count, what)| format!("{count} {what}{}", if count == 1 { "" } else { "s" }))
            .collect();
        let longest = self.longest_blank_line_run;
        match self.blank_line_runs {
            0 => {}
            1 => self
                .summary
                .push(format!("{longest} consecutive blank lines")),
            runs => self.summary.push(format!(
                "{runs} runs of blank lines (longest: {longest} consecutive blank lines)"
            )),
        }
        self.has_warnings = !self.summary.is_empty();
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn summary(args: Value) -> Vec<String> {
        let found = inspect_call_args(&args);
        assert_eq!(found.has_warnings, !found.summary.is_empty());
        found.summary
    }

    /// Every code point of `ranges`, each between two visible letters.
    fn all(ranges: &[(u32, u32)]) -> (String, usize) {
        let chars: Vec<char> = ranges
            .iter()
            .flat_map(|&(first, last)| first..=last)
            .map(|c| char::from_u32(c).unwrap())
            .collect();
        let text = chars.iter().flat_map(|&c| ['a', c, 'b']).collect();
        (text, chars.len())
    }

    #[test]
    fn ordinary_text_has_no_warnings() {
        for text in [
            "",
            "Hi Sam,\n\nThe report is attached.\n\n\nBest,\r\n\r\n\r\nAlex\t(on the move)\n",
            "Ship it 🚀🎉 ❤️ 👍🏽 🇩🇪",
            "你好,世界。こんにちは、カタカナ。안녕하세요",
            "Grüße, café, naïve, Ελλάδα, Привет",
            "שלום עולם مرحبا بالعالم",
        ] {
            let found = inspect_call_args(&json!({ "body": text, "n": 1, "ok": true, "x": null }));
            assert_eq!(found, ArgsInspection::default(), "{text:?}");
        }
    }

    #[test]
    fn every_listed_character_is_counted_under_its_kind() {
        type Ranges = &'static [(u32, u32)];
        type Count = fn(&ArgsInspection) -> usize;
        let kinds: [(Ranges, Count, &str); 7] = [
            (
                &[(0x202e, 0x202e)],
                |f| f.right_to_left_overrides,
                "1 right-to-left override",
            ),
            (
                &[
                    (0x202a, 0x202d),
                    (0x2066, 0x2069),
                    (0x200e, 0x200f),
                    (0x61c, 0x61c),
                ],
                |f| f.bidi_controls,
                "11 bidirectional control characters",
            ),
            (
                &[(0x200b, 0x200d), (0x2060, 0x2060), (0xfeff, 0xfeff)],
                |f| f.zero_width_chars,
                "5 zero-width characters",
            ),
            (
                &[(0xe0000, 0xe007f)],
                |f| f.tag_chars,
                "128 invisible Unicode tag characters",
            ),
            (
                &[
                    (0xad, 0xad),
                    (0x34f, 0x34f),
                    (0x180e, 0x180e),
                    (0x115f, 0x1160),
                    (0x3164, 0x3164),
                    (0xffa0, 0xffa0),
                ],
                |f| f.invisible_chars,
                "7 other invisible characters",
            ),
            (
                &[
                    (0x2028, 0x2029),
                    (0, 8),
                    (0xb, 0xc),
                    (0xe, 0x1f),
                    (0x7f, 0x9f),
                ],
                |f| f.control_chars,
                "64 unexpected control characters",
            ),
            (
                &[
                    (0xa0, 0xa0),
                    (0x2000, 0x200a),
                    (0x202f, 0x202f),
                    (0x205f, 0x205f),
                    (0x3000, 0x3000),
                ],
                |f| f.unusual_spaces,
                "15 unusual whitespace characters",
            ),
        ];
        for (ranges, count, expected) in kinds {
            let (text, len) = all(ranges);
            let found = inspect_call_args(&json!(text));
            assert_eq!(count(&found), len, "{expected}");
            assert_eq!(found.summary, [expected]);
        }
    }

    #[test]
    fn invisible_data_carriers_beyond_the_common_ones_are_found() {
        let (text, len) = all(&[
            (0x2061, 0x2065),
            (0x206a, 0x206f),
            (0xfff9, 0xfffb),
            (0xe0100, 0xe01ef),
        ]);
        assert_eq!(inspect_call_args(&json!(text)).invisible_chars, len);
    }

    #[test]
    fn keys_and_nested_values_are_inspected() {
        let args = json!({
            "to\u{202e}": ["a@example.com", { "deep": [["x\u{202e}y"]] }],
            "outer": { "in\u{200b}ner": "z\u{e0061}\u{e0062}" },
        });
        assert_eq!(
            summary(args),
            [
                "2 right-to-left overrides",
                "1 zero-width character",
                "2 invisible Unicode tag characters",
            ]
        );
    }

    #[test]
    fn long_runs_of_blank_lines_are_measured() {
        let lines = |n: usize| format!("top{}bottom", "\n".repeat(n));
        assert!(summary(json!(lines(3))).is_empty());
        assert_eq!(summary(json!(lines(4))), ["3 consecutive blank lines"]);
        assert_eq!(summary(json!(lines(15))), ["14 consecutive blank lines"]);
        assert_eq!(
            summary(json!({ "a": lines(9), "b": [lines(5)] })),
            ["2 runs of blank lines (longest: 8 consecutive blank lines)"]
        );
        // `\r\n` is one line break, a lone `\r` too.
        assert!(summary(json!("a\r\n\r\n\r\nb")).is_empty());
        assert_eq!(
            summary(json!("a\r\n\r\n\r\n\r\nb")),
            ["3 consecutive blank lines"]
        );
        assert_eq!(summary(json!("a\r\r\r\rb")), ["3 consecutive blank lines"]);
        // Blank lines at either end count in full.
        assert_eq!(summary(json!("\n\n\n\nb")), ["4 consecutive blank lines"]);
        assert_eq!(summary(json!("a\n\n\n\n")), ["4 consecutive blank lines"]);
    }

    #[test]
    fn lines_that_only_look_blank_do_not_break_a_run() {
        assert_eq!(
            summary(json!("a\n  \n\t\n   \n\nb")),
            ["4 consecutive blank lines"]
        );
        assert_eq!(
            summary(json!("a\n\u{200b}\n\u{a0}\n\u{e0061}\nb")),
            [
                "1 zero-width character",
                "1 invisible Unicode tag character",
                "1 unusual whitespace character",
                "3 consecutive blank lines",
            ]
        );
        assert_eq!(
            summary(json!("a\u{2028}\u{2028}\u{2029}\u{2029}b")),
            [
                "4 unexpected control characters",
                "3 consecutive blank lines"
            ]
        );
        assert!(summary(json!("a\n\n.\n\nb")).is_empty());
    }

    #[test]
    fn escaping_makes_hidden_characters_visible_and_keeps_the_rest() {
        assert_eq!(
            escape_hidden_chars("pay\u{202e}lla\u{e0061} 你好 🚀"),
            "pay\\u{202e}lla\\u{e0061} 你好 🚀"
        );
    }
}
