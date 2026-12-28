use mast_core::{MastError, MastResult};

pub use mast_egress::{EgressPolicy, is_blocked_ip, validate_outbound_url};

/// Canonicalize an origin-form path. Reject encodings that can change path
/// boundaries after a second decode, including encoded percent signs.
pub fn canonicalize_request_path(raw_path: &str) -> MastResult<String> {
    let invalid = || MastError::Validation("unsafe HTTP request path".into());
    if !raw_path.starts_with('/') {
        return Err(invalid());
    }
    let mut output = String::with_capacity(raw_path.len());
    let mut trailing_slash = false;
    for segment in raw_path.split('/') {
        let mut normalized = String::with_capacity(segment.len());
        let mut bytes = segment.bytes();
        while let Some(byte) = bytes.next() {
            if byte == b'%' {
                let mut digit = || bytes.next().and_then(|b| char::from(b).to_digit(16));
                let byte =
                    ((digit().ok_or_else(invalid)? << 4) | digit().ok_or_else(invalid)?) as u8;
                if byte.is_ascii_control()
                    || matches!(byte, b'/' | b'\\' | b'%' | b'?' | b'#' | b';')
                {
                    return Err(invalid());
                }
                if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
                    normalized.push(char::from(byte));
                } else {
                    use std::fmt::Write;
                    write!(normalized, "%{byte:02X}").expect("writing to String");
                }
            } else if byte.is_ascii_alphanumeric() || b"-._~!$&'()*+,:=@".contains(&byte) {
                normalized.push(char::from(byte));
            } else {
                return Err(invalid());
            }
        }
        match normalized.as_str() {
            "" | "." => trailing_slash = true,
            ".." => return Err(invalid()),
            _ => {
                trailing_slash = false;
                output.push('/');
                output.push_str(&normalized);
            }
        }
    }
    if output.is_empty() || trailing_slash {
        output.push('/');
    }
    Ok(output)
}
