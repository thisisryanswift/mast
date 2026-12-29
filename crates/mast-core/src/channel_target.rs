//! Where a Notification Channel delivers to, as far as that may be shown.

use std::fmt;

use url::Url;

use crate::scrubber::{authority, has_credential};

/// Shorter ntfy topics are hidden completely: a prefix would give away too much of them.
const MIN_PREVIEWED_TOPIC: usize = 12;

/// Names a channel's target by scheme and host. Paths, queries and user information of its URL can
/// all be credentials, so every constructor drops them, whatever it is given. So it does with a
/// host that looks like a credential.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChannelTargetPreview(String);

impl ChannelTargetPreview {
    /// Topics act as shared secrets, so only the start of a long one is shown.
    pub fn ntfy(base_url: &str, topic: &str) -> Self {
        let shown = topic
            .get(..3)
            .filter(|_| topic.len() >= MIN_PREVIEWED_TOPIC)
            .unwrap_or_default();
        Self(format!("ntfy {}/{shown}…", origin(base_url)))
    }

    pub fn matrix(webhook_url: &str) -> Self {
        Self(format!("matrix {}/…", origin(webhook_url)))
    }

    pub fn slack(webhook_url: &str) -> Self {
        Self(format!("slack {}/…", origin(webhook_url)))
    }

    pub fn webhook(url: &str, signed: bool) -> Self {
        let signed = if signed { " (signed)" } else { "" };
        Self(format!("webhook {}/…{signed}", origin(url)))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ChannelTargetPreview {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

fn origin(raw: &str) -> String {
    match Url::parse(raw) {
        Ok(url) => match (url.host_str(), url.port()) {
            // Parsing changes the case, so the host is checked as it was written, too.
            (Some(host), _)
                if has_credential(host) || authority(raw).is_some_and(has_credential) =>
            {
                format!("{}://[redacted]", url.scheme())
            }
            (Some(host), Some(port)) => format!("{}://{host}:{port}", url.scheme()),
            (Some(host), None) => format!("{}://{host}", url.scheme()),
            _ => "[invalid url]".into(),
        },
        Err(_) => "[invalid url]".into(),
    }
}
