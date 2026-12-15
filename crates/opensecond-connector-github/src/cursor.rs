//! Versioned per-stream GitHub checkpoint state serialized inside [`opensecond_connector_core::Cursor`].

use std::collections::BTreeMap;

use opensecond_connector_core::{ConnectorError, Cursor, Timestamp};
use serde::{Deserialize, Serialize};

use crate::config::RepoRef;

/// Wire schema version for serialized [`GitHubCursor`] tokens.
pub const GITHUB_CURSOR_VERSION: u8 = 1;

/// Stream key used inside [`GitHubCursor::streams`] for `/notifications`.
pub const STREAM_KEY_NOTIFICATIONS: &str = "notifications";

/// In-flight pagination state saved when a GitHub endpoint advertises `Link: rel="next"`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingPage {
    /// 1-based GitHub page number to fetch on the next `pull`.
    pub page: u32,
    /// Stable `since` filter captured on page 1 so subsequent pages iterate one consistent snapshot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub query_since_utc: Option<Timestamp>,
    /// Highest `occurred_at_utc` seen across earlier pages of this multi-page sweep.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_seen_utc: Option<Timestamp>,
}

/// Persisted HTTP caching and timestamp watermark for one GitHub REST stream.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamCheckpoint {
    /// Strong or weak `ETag` sent back via `If-None-Match` on page 1.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub etag: Option<String>,
    /// `Last-Modified` HTTP date sent back via `If-Modified-Since` on page 1.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_modified: Option<String>,
    /// High-water UTC timestamp of the newest committed item on this stream.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since_utc: Option<Timestamp>,
    /// Unfinished multi-page pagination state, if `Link: rel="next"` was returned.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_page: Option<PendingPage>,
}

/// Multi-stream GitHub checkpoint encoded into [`Cursor::token`](opensecond_connector_core::Cursor::token).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitHubCursor {
    /// Checkpoint format version (currently [`GITHUB_CURSOR_VERSION`]).
    pub version: u8,
    /// Per-stream conditional caching headers and `since` watermarks.
    #[serde(default)]
    pub streams: BTreeMap<String, StreamCheckpoint>,
    /// Optional proactive `X-RateLimit-Reset` timestamp persisted when quota runs dry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate_limit_reset_utc: Option<Timestamp>,
}

impl Default for GitHubCursor {
    fn default() -> Self {
        Self {
            version: GITHUB_CURSOR_VERSION,
            streams: BTreeMap::new(),
            rate_limit_reset_utc: None,
        }
    }
}

impl GitHubCursor {
    /// Creates an empty version-1 GitHub cursor checkpoint.
    pub fn new() -> Self {
        Self::default()
    }

    /// Decodes an optional [`Cursor`] produced by `opensecond-connector-github`.
    ///
    /// # Errors
    ///
    /// Returns [`ConnectorError::fatal`] if the persisted token is malformed JSON or
    /// carries an unsupported schema version.
    pub fn decode(cursor: Option<&Cursor>) -> Result<Self, ConnectorError> {
        let Some(cursor) = cursor else {
            return Ok(Self::default());
        };
        if cursor.token.trim().is_empty() {
            return Err(ConnectorError::fatal(
                "persisted GitHub cursor token must not be empty",
            ));
        }
        let parsed: Self = serde_json::from_str(&cursor.token)
            .map_err(|err| ConnectorError::fatal(format!("invalid GitHub cursor JSON: {err}")))?;
        if parsed.version != GITHUB_CURSOR_VERSION {
            return Err(ConnectorError::fatal(format!(
                "unsupported GitHub cursor version {}; expected {}",
                parsed.version, GITHUB_CURSOR_VERSION
            )));
        }
        Ok(parsed)
    }

    /// Encodes this checkpoint into a canonical [`Cursor`] stamped at `updated_at_utc`.
    ///
    /// # Errors
    ///
    /// Returns [`ConnectorError::fatal`] if JSON serialization fails.
    pub fn encode(&self, updated_at_utc: Timestamp) -> Result<Cursor, ConnectorError> {
        let token = serde_json::to_string(self).map_err(|err| {
            ConnectorError::fatal(format!("failed to serialize GitHub cursor: {err}"))
        })?;
        Ok(Cursor::new(token, updated_at_utc))
    }

    /// Returns a mutable reference to `stream_key`, inserting a default checkpoint if absent.
    pub fn stream_mut(&mut self, stream_key: &str) -> &mut StreamCheckpoint {
        self.streams.entry(stream_key.to_owned()).or_default()
    }
}

/// Returns the stream checkpoint key for `/repos/{owner}/{repo}/issues`.
pub fn stream_key_issues(repo: &RepoRef) -> String {
    format!("repo:{}:issues", repo.canonical_account())
}

/// Returns the stream checkpoint key for `/repos/{owner}/{repo}/pulls`.
pub fn stream_key_pulls(repo: &RepoRef) -> String {
    format!("repo:{}:pulls", repo.canonical_account())
}

/// Returns the stream checkpoint key for `/repos/{owner}/{repo}/issues/comments`.
pub fn stream_key_comments(repo: &RepoRef) -> String {
    format!("repo:{}:issue_comments", repo.canonical_account())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cursor_round_trips_streams_and_rejects_bad_versions() {
        let repo = RepoRef::parse("Acme-Org/Widget-API").unwrap();
        let t0 = Timestamp::from_ymdhms(2026, 12, 6, 12, 0, 0);

        let mut cursor = GitHubCursor::new();
        cursor.rate_limit_reset_utc = Some(t0.plus_secs(60));
        let cp = cursor.stream_mut(&stream_key_issues(&repo));
        cp.etag = Some("\"abc-123\"".to_owned());
        cp.last_modified = Some("Sun, 06 Dec 2026 12:00:00 GMT".to_owned());
        cp.since_utc = Some(t0);
        cp.pending_page = Some(PendingPage {
            page: 2,
            query_since_utc: None,
            max_seen_utc: Some(t0),
        });

        let encoded = cursor.encode(t0).expect("encode");
        let decoded = GitHubCursor::decode(Some(&encoded)).expect("decode");
        assert_eq!(decoded, cursor);

        let empty = GitHubCursor::decode(None).expect("none yields default");
        assert_eq!(empty, GitHubCursor::new());

        let bad_ver = Cursor::new(r#"{"version":99,"streams":{}}"#, t0);
        assert!(GitHubCursor::decode(Some(&bad_ver)).is_err());

        let bad_json = Cursor::new("not-json", t0);
        assert!(GitHubCursor::decode(Some(&bad_json)).is_err());
    }
}
