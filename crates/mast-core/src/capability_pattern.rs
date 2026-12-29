//! How a Policy Rule spells one exact capability among glob patterns.

pub const GLOB_METACHARACTERS: &[char] = &['*', '?', '[', ']', '{', '}', '!', '\\'];

/// The one capability `pattern` stands for, if it has no metacharacter that is not escaped with
/// a backslash.
pub fn escaped_literal(pattern: &str) -> Option<String> {
    let mut literal = String::with_capacity(pattern.len());
    let mut chars = pattern.chars();
    while let Some(c) = chars.next() {
        literal.push(match c {
            '\\' => chars.next().filter(|c| GLOB_METACHARACTERS.contains(c))?,
            c if GLOB_METACHARACTERS.contains(&c) => return None,
            c => c,
        });
    }
    Some(literal)
}
