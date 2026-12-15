//! Versioned incremental Gmail `historyId` + `pageToken` cursor codec.

use opensecond_connector_core::{ConnectorError, Cursor, Timestamp};
use serde::{Deserialize, Serialize};

/// Current serialization format version for [`GmailCursor`].
pub const GMAIL_CURSOR_VERSION: u16 = 1;

/// Durable Gmail synchronization checkpoint storing `historyId` and in-flight page continuation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GmailCursor {
    /// Cursor schema version.
    pub version: u16,
    /// Mailbox `historyId` watermark to pass as `startHistoryId`.
    pub history_id: String,
    /// Optional `users.history.list` `pageToken` when continuing a multi-page history window.
    #[serde(default)]
    pub pending_page_token: Option<String>,
}

impl GmailCursor {
    /// Creates a version-1 [`GmailCursor`] at `history_id`.
    pub fn new(history_id: impl Into<String>) -> Self {
        Self {
            version: GMAIL_CURSOR_VERSION,
            history_id: history_id.into(),
            pending_page_token: None,
        }
    }

    /// Attaches an in-progress `pageToken` for multi-page `history.list` pagination.
    #[must_use]
    pub fn with_pending_page_token(mut self, token: Option<String>) -> Self {
        self.pending_page_token = token;
        self
    }

    /// Encodes this checkpoint into a [`opensecond_connector_core::Cursor`].
    ///
    /// # Errors
    ///
    /// Returns [`ConnectorError::fatal`] if `JSON` serialization fails.
    pub fn encode(&self, now: Timestamp) -> Result<Cursor, ConnectorError> {
        let token = serde_json::to_string(self).map_err(|err| {
            ConnectorError::fatal(format!("failed to serialize Gmail cursor: {err}"))
        })?;
        Ok(Cursor::new(token, now))
    }

    /// Decodes an optional persisted [`opensecond_connector_core::Cursor`].
    ///
    /// # Errors
    ///
    /// Returns [`ConnectorError::fatal`] if the stored cursor is corrupted or has an unsupported version.
    pub fn decode(cursor: Option<&Cursor>) -> Result<Option<Self>, ConnectorError> {
        let Some(raw) = cursor else {
            return Ok(None);
        };
        let parsed: Self = serde_json::from_str(&raw.token)
            .map_err(|err| ConnectorError::fatal(format!("corrupt Gmail cursor: {err}")))?;
        if parsed.version != GMAIL_CURSOR_VERSION {
            return Err(ConnectorError::fatal(format!(
                "unsupported Gmail cursor version {}",
                parsed.version
            )));
        }
        if parsed.history_id.trim().is_empty() {
            return Err(ConnectorError::fatal("Gmail cursor history_id is empty"));
        }
        Ok(Some(parsed))
    }
}
