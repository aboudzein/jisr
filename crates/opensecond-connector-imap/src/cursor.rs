//! Versioned per-folder `(UIDVALIDITY, last UID)` cursor codec.
//!
//! `IMAP` UIDs only grow inside one `UIDVALIDITY` epoch. When a server reports a new
//! `UIDVALIDITY` for a folder, every stored UID for it is meaningless, so the connector
//! drops that folder's checkpoint and backfills it again (events keyed by `Message-ID`
//! deduplicate the replay).

use std::collections::BTreeMap;

use opensecond_connector_core::{ConnectorError, Cursor, Timestamp};
use serde::{Deserialize, Serialize};

/// Current serialization format version for [`ImapCursor`].
pub const IMAP_CURSOR_VERSION: u16 = 1;

/// Checkpoint for one folder.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FolderCursor {
    /// The folder's `UIDVALIDITY` when `last_uid` was recorded.
    pub uidvalidity: u32,
    /// Highest `UID` already emitted (`0` when nothing has been emitted yet).
    pub last_uid: u32,
}

/// Durable checkpoint for incremental `IMAP` synchronization across folders.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ImapCursor {
    /// Cursor format version.
    pub version: u16,
    /// Per-folder checkpoints keyed by folder name.
    #[serde(default)]
    pub folders: BTreeMap<String, FolderCursor>,
}

impl ImapCursor {
    /// Creates an empty checkpoint.
    pub fn new() -> Self {
        Self {
            version: IMAP_CURSOR_VERSION,
            folders: BTreeMap::new(),
        }
    }

    /// Returns the checkpoint for `folder` only if it belongs to the current `uidvalidity` epoch.
    pub fn resume_point(&self, folder: &str, uidvalidity: u32) -> Option<u32> {
        self.folders
            .get(folder)
            .filter(|fc| fc.uidvalidity == uidvalidity)
            .map(|fc| fc.last_uid)
    }

    /// Encodes this checkpoint into a [`opensecond_connector_core::Cursor`].
    ///
    /// # Errors
    ///
    /// Returns [`ConnectorError::fatal`] if `JSON` serialization fails.
    pub fn encode(&self, now: Timestamp) -> Result<Cursor, ConnectorError> {
        let token = serde_json::to_string(self).map_err(|err| {
            ConnectorError::fatal(format!("failed to serialize IMAP cursor: {err}"))
        })?;
        Ok(Cursor::new(token, now))
    }

    /// Decodes an optional persisted [`opensecond_connector_core::Cursor`].
    ///
    /// # Errors
    ///
    /// Returns [`ConnectorError::fatal`] on corrupt `JSON` or an unsupported version.
    pub fn decode(cursor: Option<&Cursor>) -> Result<Option<Self>, ConnectorError> {
        let Some(raw) = cursor else {
            return Ok(None);
        };
        let parsed: Self = serde_json::from_str(&raw.token)
            .map_err(|err| ConnectorError::fatal(format!("corrupt IMAP cursor: {err}")))?;
        if parsed.version != IMAP_CURSOR_VERSION {
            return Err(ConnectorError::fatal(format!(
                "unsupported IMAP cursor version {}",
                parsed.version
            )));
        }
        Ok(Some(parsed))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_epoch_check() {
        let mut cp = ImapCursor::new();
        cp.folders.insert(
            "INBOX".to_owned(),
            FolderCursor {
                uidvalidity: 7,
                last_uid: 42,
            },
        );
        let encoded = cp.encode(Timestamp::from_unix_secs(1)).expect("encode");
        let decoded = ImapCursor::decode(Some(&encoded))
            .expect("decode")
            .expect("some");
        assert_eq!(decoded, cp);
        assert_eq!(decoded.resume_point("INBOX", 7), Some(42));
        assert_eq!(decoded.resume_point("INBOX", 8), None);
        assert_eq!(decoded.resume_point("Archive", 7), None);
        assert!(ImapCursor::decode(None).expect("none").is_none());
        let bad = Cursor::new("{\"version\":99}", Timestamp::from_unix_secs(1));
        assert!(ImapCursor::decode(Some(&bad)).is_err());
    }
}
