//! Versioned Google Drive Changes API cursor codec.

use opensecond_connector_core::{ConnectorError, Cursor, Timestamp};
use serde::{Deserialize, Serialize};

/// Current serialization format version for [`DriveCursor`].
pub const DRIVE_CURSOR_VERSION: u16 = 1;

/// Durable checkpoint for incremental Google Drive synchronization.
///
/// `page_token` is either a `startPageToken` / `newStartPageToken` (caught up) or an
/// in-flight `nextPageToken` (more changes are immediately available). Both are passed
/// to `changes.list` as `pageToken`, so a single field is enough.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriveCursor {
    /// Cursor format version.
    pub version: u16,
    /// Opaque Drive `pageToken` to resume `changes.list` from.
    pub page_token: String,
}

impl DriveCursor {
    /// Creates a checkpoint resuming from `page_token`.
    pub fn new(page_token: impl Into<String>) -> Self {
        Self {
            version: DRIVE_CURSOR_VERSION,
            page_token: page_token.into(),
        }
    }

    /// Encodes this checkpoint into a [`opensecond_connector_core::Cursor`].
    ///
    /// # Errors
    ///
    /// Returns [`ConnectorError::fatal`] if `JSON` serialization fails.
    pub fn encode(&self, now: Timestamp) -> Result<Cursor, ConnectorError> {
        let token = serde_json::to_string(self).map_err(|err| {
            ConnectorError::fatal(format!("failed to serialize Drive cursor: {err}"))
        })?;
        Ok(Cursor::new(token, now))
    }

    /// Decodes an optional persisted [`opensecond_connector_core::Cursor`].
    ///
    /// # Errors
    ///
    /// Returns [`ConnectorError::fatal`] on corrupt `JSON`, a blank token, or an unsupported version.
    pub fn decode(cursor: Option<&Cursor>) -> Result<Option<Self>, ConnectorError> {
        let Some(raw) = cursor else {
            return Ok(None);
        };
        let parsed: Self = serde_json::from_str(&raw.token)
            .map_err(|err| ConnectorError::fatal(format!("corrupt Drive cursor: {err}")))?;
        if parsed.version != DRIVE_CURSOR_VERSION {
            return Err(ConnectorError::fatal(format!(
                "unsupported Drive cursor version {}",
                parsed.version
            )));
        }
        if parsed.page_token.trim().is_empty() {
            return Err(ConnectorError::fatal(
                "Drive cursor has an empty page token",
            ));
        }
        Ok(Some(parsed))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_and_rejects_bad_versions() {
        let now = Timestamp::from_ymdhms(2026, 12, 1, 8, 0, 0);
        let encoded = DriveCursor::new("tok-42").encode(now).expect("encode");
        let decoded = DriveCursor::decode(Some(&encoded)).expect("decode");
        assert_eq!(decoded, Some(DriveCursor::new("tok-42")));
        assert_eq!(DriveCursor::decode(None).expect("none"), None);

        let bad = Cursor::new(r#"{"version":9,"page_token":"x"}"#, now);
        assert!(DriveCursor::decode(Some(&bad)).is_err());
        let blank = Cursor::new(r#"{"version":1,"page_token":" "}"#, now);
        assert!(DriveCursor::decode(Some(&blank)).is_err());
    }
}
