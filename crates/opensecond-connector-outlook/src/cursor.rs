//! Versioned Microsoft Graph `@odata.deltaLink` / `@odata.nextLink` cursor codec.

use opensecond_connector_core::{ConnectorError, Cursor, Timestamp};
use serde::{Deserialize, Serialize};

/// Current serialization format version for [`OutlookCursor`].
pub const OUTLOOK_CURSOR_VERSION: u16 = 1;

/// Durable Microsoft Graph delta checkpoint across mail and optional calendar streams.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutlookCursor {
    /// Cursor schema version.
    pub version: u16,
    /// Persisted `@odata.deltaLink` for the mail delta query.
    #[serde(default)]
    pub mail_delta_url: Option<String>,
    /// In-flight `@odata.nextLink` while paging mail delta responses.
    #[serde(default)]
    pub mail_next_link: Option<String>,
    /// Persisted `@odata.deltaLink` for the calendar delta query.
    #[serde(default)]
    pub calendar_delta_url: Option<String>,
    /// In-flight `@odata.nextLink` while paging calendar delta responses.
    #[serde(default)]
    pub calendar_next_link: Option<String>,
}

impl OutlookCursor {
    /// Creates an empty version-1 [`OutlookCursor`].
    pub fn new() -> Self {
        Self {
            version: OUTLOOK_CURSOR_VERSION,
            ..Self::default()
        }
    }

    /// Returns `true` when either mail or calendar still has a pending `@odata.nextLink`.
    pub const fn has_more(&self) -> bool {
        self.mail_next_link.is_some() || self.calendar_next_link.is_some()
    }

    /// Encodes this checkpoint into a [`opensecond_connector_core::Cursor`].
    ///
    /// # Errors
    ///
    /// Returns [`ConnectorError::fatal`] if `JSON` serialization fails.
    pub fn encode(&self, now: Timestamp) -> Result<Cursor, ConnectorError> {
        let token = serde_json::to_string(self).map_err(|err| {
            ConnectorError::fatal(format!("failed to serialize Outlook cursor: {err}"))
        })?;
        Ok(Cursor::new(token, now))
    }

    /// Decodes an optional persisted [`opensecond_connector_core::Cursor`].
    ///
    /// # Errors
    ///
    /// Returns [`ConnectorError::fatal`] if `JSON` is corrupt or version is unsupported.
    pub fn decode(cursor: Option<&Cursor>) -> Result<Self, ConnectorError> {
        let Some(raw) = cursor else {
            return Ok(Self::new());
        };
        let parsed: Self = serde_json::from_str(&raw.token)
            .map_err(|err| ConnectorError::fatal(format!("corrupt Outlook cursor: {err}")))?;
        if parsed.version != OUTLOOK_CURSOR_VERSION {
            return Err(ConnectorError::fatal(format!(
                "unsupported Outlook cursor version {}",
                parsed.version
            )));
        }
        Ok(parsed)
    }
}
