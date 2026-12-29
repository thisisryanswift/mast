//! Finds characters and layout tricks that can hide part of a call from the User approving it.

use serde::Serialize;
use serde_json::Value;

/// This many line breaks with nothing visible between them can push text out of view.
const MIN_LINE_BREAKS: usize = 4;

/// How often each kind of hidden or misleading content occurs in a call: in its capability, and
/// in every key and string value of its arguments.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct ArgsInspection {
    pub has_warnings: bool,
    pub right_to_left_overrides: usize,
    /// Every other bidirectional embedding, override, isolate and mark.
    pub bidi_controls: usize,
    /// Except zero-width joiners.
    pub zero_width_chars: usize,
    /// U+200D, which also joins emoji.
    pub zero_width_joiners: usize,
    /// These also pick the look of an emoji, but can encode arbitrary bytes.
    pub variation_selectors: usize,
    /// Unicode tag characters, which can spell out invisible ASCII text.
    pub tag_chars: usize,
    /// Other characters that render as nothing.
    pub invisible_chars: usize,
    /// Control characters other than tab and newline, and line or paragraph separators. In a
    /// capability, tabs and newlines too.
    pub control_chars: usize,
    /// U+3000, the ordinary space of Chinese and Japanese text.
    pub ideographic_spaces: usize,
    /// Other whitespace that looks like, but is not, an ordinary space.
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
    Joiner,
    VariationSelector,
    Tag,
    Invisible,
    Control,
    IdeographicSpace,
    Space,
}

/// Sorted. All of Unicode's `Default_Ignorable_Code_Point`, plus controls, separators, unusual
/// whitespace and annotation marks. `tests/fixtures/hidden_chars.json` keeps this in step with
/// `web/apps/ui/src/lib/argsInspect.ts`, which marks the same characters.
#[rustfmt::skip]
const HIDDEN_CHARS: &[(char, char, HiddenChar)] = &[
    ('\u{0}', '\u{8}', HiddenChar::Control),
    ('\u{b}', '\u{c}', HiddenChar::Control),
    ('\u{e}', '\u{1f}', HiddenChar::Control),
    ('\u{7f}', '\u{9f}', HiddenChar::Control),
    ('\u{a0}', '\u{a0}', HiddenChar::Space),
    ('\u{ad}', '\u{ad}', HiddenChar::Invisible),
    ('\u{34f}', '\u{34f}', HiddenChar::Invisible),
    ('\u{61c}', '\u{61c}', HiddenChar::Bidi),
    ('\u{115f}', '\u{1160}', HiddenChar::Invisible),
    ('\u{1680}', '\u{1680}', HiddenChar::Space),
    ('\u{17b4}', '\u{17b5}', HiddenChar::Invisible),
    ('\u{180b}', '\u{180d}', HiddenChar::VariationSelector),
    ('\u{180e}', '\u{180e}', HiddenChar::Invisible),
    ('\u{180f}', '\u{180f}', HiddenChar::VariationSelector),
    ('\u{2000}', '\u{200a}', HiddenChar::Space),
    ('\u{200b}', '\u{200c}', HiddenChar::ZeroWidth),
    ('\u{200d}', '\u{200d}', HiddenChar::Joiner),
    ('\u{200e}', '\u{200f}', HiddenChar::Bidi),
    ('\u{2028}', '\u{2029}', HiddenChar::Control),
    ('\u{202a}', '\u{202d}', HiddenChar::Bidi),
    ('\u{202e}', '\u{202e}', HiddenChar::RightToLeftOverride),
    ('\u{202f}', '\u{202f}', HiddenChar::Space),
    ('\u{205f}', '\u{205f}', HiddenChar::Space),
    ('\u{2060}', '\u{2060}', HiddenChar::ZeroWidth),
    ('\u{2061}', '\u{2065}', HiddenChar::Invisible),
    ('\u{2066}', '\u{2069}', HiddenChar::Bidi),
    ('\u{206a}', '\u{206f}', HiddenChar::Invisible),
    ('\u{2800}', '\u{2800}', HiddenChar::Space),
    ('\u{3000}', '\u{3000}', HiddenChar::IdeographicSpace),
    ('\u{3164}', '\u{3164}', HiddenChar::Invisible),
    ('\u{fe00}', '\u{fe0f}', HiddenChar::VariationSelector),
    ('\u{feff}', '\u{feff}', HiddenChar::ZeroWidth),
    ('\u{ffa0}', '\u{ffa0}', HiddenChar::Invisible),
    ('\u{fff0}', '\u{fffb}', HiddenChar::Invisible),
    ('\u{1bca0}', '\u{1bca3}', HiddenChar::Invisible),
    ('\u{1d173}', '\u{1d17a}', HiddenChar::Invisible),
    ('\u{e0000}', '\u{e007f}', HiddenChar::Tag),
    ('\u{e0080}', '\u{e00ff}', HiddenChar::Invisible),
    ('\u{e0100}', '\u{e01ef}', HiddenChar::VariationSelector),
    ('\u{e01f0}', '\u{e0fff}', HiddenChar::Invisible),
];

fn classify(c: char) -> Option<HiddenChar> {
    // Printable ASCII is by far the most common.
    if matches!(c, ' '..='~') {
        return None;
    }
    let after = HIDDEN_CHARS.partition_point(|(first, _, _)| *first <= c);
    let (_, last, kind) = HIDDEN_CHARS[..after].last()?;
    (c <= *last).then_some(*kind)
}

/// Inspects everything a User is shown of a call.
pub fn inspect_call(capability: &str, args: &Value) -> ArgsInspection {
    let mut found = ArgsInspection::default();
    // One line, so that even an ordinary line break is out of place.
    for c in capability.chars() {
        let kind = classify(c).or(c.is_control().then_some(HiddenChar::Control));
        if let Some(kind) = kind {
            *found.count_mut(kind) += 1;
        }
    }
    found.visit(args);
    found.summarize();
    found
}

/// Inspects every key and string value of `args`.
pub fn inspect_call_args(args: &Value) -> ArgsInspection {
    inspect_call("", args)
}

/// Writes hidden and misleading characters as visible `\u{...}` escapes.
pub fn escape_hidden_chars(text: &str) -> String {
    escape(text, |c| classify(c).is_some())
}

pub(crate) fn escape(text: &str, hide: impl Fn(char) -> bool) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if hide(c) {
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
            HiddenChar::Joiner => &mut self.zero_width_joiners,
            HiddenChar::VariationSelector => &mut self.variation_selectors,
            HiddenChar::Tag => &mut self.tag_chars,
            HiddenChar::Invisible => &mut self.invisible_chars,
            HiddenChar::Control => &mut self.control_chars,
            HiddenChar::IdeographicSpace => &mut self.ideographic_spaces,
            HiddenChar::Space => &mut self.unusual_spaces,
        }
    }

    fn summarize(&mut self) {
        // The notes keep ordinary emoji and CJK text from looking like an attack.
        let counts = [
            (self.right_to_left_overrides, "right-to-left override", ""),
            (self.bidi_controls, "bidirectional control character", ""),
            (self.zero_width_chars, "zero-width character", ""),
            (
                self.zero_width_joiners,
                "zero-width joiner",
                " (normal inside joined emoji)",
            ),
            (
                self.variation_selectors,
                "variation selector",
                " (normal after some emoji)",
            ),
            (self.tag_chars, "invisible Unicode tag character", ""),
            (self.invisible_chars, "other invisible character", ""),
            (self.control_chars, "unexpected control character", ""),
            (
                self.ideographic_spaces,
                "ideographic space",
                " (normal in Chinese and Japanese text)",
            ),
            (self.unusual_spaces, "unusual whitespace character", ""),
        ];
        self.summary = counts
            .into_iter()
            .filter(|(count, _, _)| *count > 0)
            .map(|(count, what, note)| {
                let plural = if count == 1 { "" } else { "s" };
                format!("{count} {what}{plural}{note}")
            })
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

    #[derive(serde::Deserialize)]
    struct Fixture {
        default_ignorable: Vec<(String, String)>,
        hidden: Vec<(String, String, String)>,
    }

    fn hex(text: &str) -> u32 {
        u32::from_str_radix(text, 16).unwrap()
    }

    #[test]
    fn every_code_point_is_classified_as_the_shared_fixture_says() {
        let fixture: Fixture =
            serde_json::from_str(include_str!("../tests/fixtures/hidden_chars.json")).unwrap();
        for c in '\0'..=char::MAX {
            let code = u32::from(c);
            let expected = fixture
                .hidden
                .iter()
                .find(|(first, last, _)| (hex(first)..=hex(last)).contains(&code))
                .map(|(_, _, kind)| kind.as_str());
            let actual = classify(c).map(|kind| match kind {
                HiddenChar::RightToLeftOverride => "right_to_left_override",
                HiddenChar::Bidi => "bidi",
                HiddenChar::ZeroWidth => "zero_width",
                HiddenChar::Joiner => "joiner",
                HiddenChar::VariationSelector => "variation_selector",
                HiddenChar::Tag => "tag",
                HiddenChar::Invisible => "invisible",
                HiddenChar::Control => "control",
                HiddenChar::IdeographicSpace => "ideographic_space",
                HiddenChar::Space => "space",
            });
            assert_eq!(actual, expected, "U+{code:04X}");
        }
        for (first, last) in &fixture.default_ignorable {
            for code in hex(first)..=hex(last) {
                let c = char::from_u32(code).unwrap();
                assert!(classify(c).is_some(), "U+{code:04X}");
            }
        }
    }

    #[test]
    fn each_kind_is_counted_and_described() {
        for (text, expected) in [
            ("\u{202e}", "1 right-to-left override"),
            (
                "\u{202a}\u{2066}\u{200e}\u{61c}",
                "4 bidirectional control characters",
            ),
            (
                "\u{200b}\u{200c}\u{2060}\u{feff}",
                "4 zero-width characters",
            ),
            (
                "👩\u{200d}💻",
                "1 zero-width joiner (normal inside joined emoji)",
            ),
            (
                "❤\u{fe0f}\u{fe00}",
                "2 variation selectors (normal after some emoji)",
            ),
            ("\u{e0061}\u{e0062}", "2 invisible Unicode tag characters"),
            (
                "\u{ad}\u{17b4}\u{3164}\u{e0fff}",
                "4 other invisible characters",
            ),
            ("\0\u{7f}\u{2028}", "3 unexpected control characters"),
            (
                "你\u{3000}好",
                "1 ideographic space (normal in Chinese and Japanese text)",
            ),
            ("\u{a0}\u{202f}", "2 unusual whitespace characters"),
        ] {
            assert_eq!(summary(json!(format!("a{text}b"))), [expected]);
        }
    }

    #[test]
    fn a_capability_is_inspected_as_a_single_line() {
        let found = |capability| inspect_call(capability, &json!({})).summary;
        assert!(found("resource:https://example.com/a").is_empty());
        assert_eq!(found("send\u{202e}liam"), ["1 right-to-left override"]);
        assert_eq!(found("a\nb\tc\rd"), ["3 unexpected control characters"]);
        assert_eq!(found("a\u{17b4}"), ["1 other invisible character"]);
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
            summary(json!("a\n\u{fe00}\n\u{17b4}\n\n\nb")),
            [
                "1 variation selector (normal after some emoji)",
                "1 other invisible character",
                "4 consecutive blank lines",
            ]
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
