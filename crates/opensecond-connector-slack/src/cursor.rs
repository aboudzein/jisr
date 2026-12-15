//! Versioned multi-channel Slack `ts` watermark cursor codec.

use std::collections::BTreeMap;

use opensecond_connector_core::{ConnectorError, Cursor, Timestamp};
use serde::{Deserialize, Serialize};

/// Current serialization format version for [`SlackCursor`].
pub const SLACK_CURSOR_VERSION: u16 = 1;

/// Multi-channel Slack watermark checkpoint tracking per-channel highest `ts` and pagination.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlackCursor {
    /// Cursor format version.
    pub version: u16,
    /// Committed highest Slack `ts` watermark per `channel_id`.
    #[serde(default)]
    pub channels: BTreeMap<String, String>,
    /// Channel currently mid-pagination, if `next_cursor` is non-empty.
    #[serde(default)]
    pub pending_channel: Option<String>,
    /// Slack `response_metadata.next_cursor` for `pending_channel`.
    #[serde(default)]
    pub pending_next_cursor: Option<String>,
    /// Highest `ts` seen across pages already emitted for `pending_channel`.
    #[serde(default)]
    pub pending_max_ts: Option<String>,
}

impl SlackCursor {
    /// Creates an empty version-1 [`SlackCursor`].
    pub fn new() -> Self {
        Self {
            version: SLACK_CURSOR_VERSION,
            ..Self::default()
        }
    }

    /// Encodes this checkpoint into a [`opensecond_connector_core::Cursor`].
    ///
    /// # Errors
    ///
    /// Returns [`ConnectorError::fatal`] if `JSON` serialization fails.
    pub fn encode(&self, now: Timestamp) -> Result<Cursor, ConnectorError> {
        let token = serde_json::to_string(self).map_err(|err| {
            ConnectorError::fatal(format!("failed to serialize Slack cursor: {err}"))
        })?;
        Ok(Cursor::new(token, now))
    }

    /// Decodes an optional persisted [`opensecond_connector_core::Cursor`].
    ///
    /// # Errors
    ///
    /// Returns [`ConnectorError::fatal`] on corrupt `JSON` or unsupported versions.
    pub fn decode(cursor: Option<&Cursor>) -> Result<Self, ConnectorError> {
        let Some(raw) = cursor else {
            return Ok(Self::new());
        };
        let parsed: Self = serde_json::from_str(&raw.token)
            .map_err(|err| ConnectorError::fatal(format!("corrupt Slack cursor: {err}")))?;
        if parsed.version != SLACK_CURSOR_VERSION {
            return Err(ConnectorError::fatal(format!(
                "unsupported Slack cursor version {}",
                parsed.version
            )));
        }
        Ok(parsed)
    }
}
