//! Versioned Google Calendar `syncToken` + `pageToken` cursor codec.

use opensecond_connector_core::{ConnectorError, Cursor, Timestamp};
use serde::{Deserialize, Serialize};

/// Current serialization format version for [`CalendarCursor`].
pub const CALENDAR_CURSOR_VERSION: u16 = 1;

/// Durable checkpoint for incremental Google Calendar synchronization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CalendarCursor {
    /// Cursor format version.
    pub version: u16,
    /// Incremental Google Calendar `nextSyncToken` once initial pagination completes.
    #[serde(default)]
    pub sync_token: Option<String>,
    /// In-flight `nextPageToken` while draining a multi-page result set.
    #[serde(default)]
    pub pending_page_token: Option<String>,
}

impl CalendarCursor {
    /// Creates a checkpoint holding a completed `sync_token` or an in-flight `pending_page_token`.
    pub const fn new(sync_token: Option<String>, pending_page_token: Option<String>) -> Self {
        Self {
            version: CALENDAR_CURSOR_VERSION,
            sync_token,
            pending_page_token,
        }
    }

    /// Encodes this checkpoint into a [`opensecond_connector_core::Cursor`].
    ///
    /// # Errors
    ///
    /// Returns [`ConnectorError::fatal`] if `JSON` serialization fails.
    pub fn encode(&self, now: Timestamp) -> Result<Cursor, ConnectorError> {
        let token = serde_json::to_string(self).map_err(|err| {
            ConnectorError::fatal(format!("failed to serialize Calendar cursor: {err}"))
        })?;
        Ok(Cursor::new(token, now))
    }

    /// Decodes an optional persisted [`opensecond_connector_core::Cursor`].
    ///
    /// # Errors
    ///
    /// Returns [`ConnectorError::fatal`] on corrupt `JSON` or unsupported cursor versions.
    pub fn decode(cursor: Option<&Cursor>) -> Result<Option<Self>, ConnectorError> {
        let Some(raw) = cursor else {
            return Ok(None);
        };
        let parsed: Self = serde_json::from_str(&raw.token)
            .map_err(|err| ConnectorError::fatal(format!("corrupt Calendar cursor: {err}")))?;
        if parsed.version != CALENDAR_CURSOR_VERSION {
            return Err(ConnectorError::fatal(format!(
                "unsupported Calendar cursor version {}",
                parsed.version
            )));
        }
        Ok(Some(parsed))
    }
}
