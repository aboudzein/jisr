//! # `opensecond-connector-github`
//!
//! **Inbound-only GitHub connector** for the OpenSecond Connectors ingestion ecosystem.
//!
//! Combines:
//! - **Webhook push verification & normalization** (`X-Hub-Signature-256` constant-time
//!   HMAC-SHA256 verification before parsing `issues`, `issue_comment`, `pull_request`,
//!   `pull_request_review`, `check_run`, and `workflow_run` events).
//! - **Cursor-checkpointed GitHub REST API v3 polling** ([`GitHubConnector`] implementing
//!   [`opensecond_connector_core::IngestConnector`]) for repository issues, pull requests, issue comments,
//!   and notifications with `ETag` (`If-None-Match`), `If-Modified-Since`, `since`,
//!   `Link: rel="next"` pagination, and `X-RateLimit-*` / `Retry-After` compliance.
//!
//! By design, `opensecond-connector-github` implements **only** [`opensecond_connector_core::IngestConnector`] (never
//! [`opensecond_connector_core::ActionConnector`]) and performs strictly read-only HTTP `GET` calls.
//!
//! ---
//!
//! ## Reading Tour (Recommended Order)
//!
//! 1. [`error`] (`src/error.rs`) — Typed [`GitHubError`], [`WebhookError`], and
//!    [`WebhookIngestError`].
//! 2. [`time`] (`src/time.rs`) — Dependency-free RFC 3339 / ISO-8601 UTC parser
//!    ([`parse_iso8601_utc`]) and [`GitHubClock`] ([`SystemGitHubClock`], [`ManualGitHubClock`]).
//! 3. [`config`] (`src/config.rs`) — [`github_manifest`], [`RepoRef`],
//!    [`GitHubTargetConfig`], and [`GitHubConnectorConfig`].
//! 4. [`normalize`] (`src/normalize.rs`) — Shared canonical event normalization across
//!    webhook push and REST pull streams.
//! 5. [`webhook`] (`src/webhook.rs`) — Constant-time [`verify_signature_256`],
//!    [`verify_and_parse_webhook`], and [`ingest_webhook`].
//! 6. [`cursor`] (`src/cursor.rs`) — Multi-stream [`GitHubCursor`] checkpoint codec.
//! 7. [`rate_limit`] (`src/rate_limit.rs`) — `Retry-After`, `X-RateLimit-*`, and `Link`
//!    pagination parsing plus HTTP status classification.
//! 8. [`connector`] (`src/connector.rs`) — [`GitHubConnector`] implementing
//!    [`opensecond_connector_core::IngestConnector`].
//!
//! ---
//!
//! ## Quick Example
//!
//! ```rust
//! use opensecond_connector_core::{SignalKind, TenantKey, Timestamp};
//! use opensecond_connector_github::{
//!     WebhookHeaders, WebhookOutcome, compute_signature_256, verify_and_parse_webhook,
//! };
//!
//! let tenant = TenantKey::owner("github-acme");
//! let secret = b"test-webhook-secret";
//! let now = Timestamp::from_ymdhms(2026, 12, 6, 12, 0, 0);
//!
//! let payload = br#"{
//!   "action": "opened",
//!   "issue": {
//!     "id": 1001,
//!     "number": 42,
//!     "title": "Add ETag support",
//!     "body": "Respect 304 Not Modified",
//!     "state": "open",
//!     "html_url": "https://github.com/acme-org/widget-api/issues/42",
//!     "user": { "login": "alice-dev" },
//!     "labels": [{ "name": "enhancement" }],
//!     "created_at": "2026-12-06T12:00:00Z",
//!     "updated_at": "2026-12-06T12:00:00Z"
//!   },
//!   "repository": { "full_name": "acme-org/widget-api" },
//!   "sender": { "login": "alice-dev" }
//! }"#;
//!
//! let signature = compute_signature_256(secret, payload)?;
//! let headers = WebhookHeaders::new(Some("issues"), Some(&signature), Some("deliv-42"));
//!
//! match verify_and_parse_webhook(secret, &tenant, headers, payload, now)? {
//!     WebhookOutcome::Signal { event, hint } => {
//!         assert_eq!(event.kind, SignalKind::Task);
//!         assert_eq!(event.account, "acme-org/widget-api");
//!         assert_eq!(event.thread_key.as_deref(), Some("acme-org/widget-api#42"));
//!         assert_eq!(hint.hint_token.as_deref(), Some("deliv-42"));
//!     }
//!     WebhookOutcome::Ignored { .. } => unreachable!("issues event produces a signal"),
//! }
//! # Ok::<(), opensecond_connector_github::WebhookError>(())
//! ```

pub mod config;
pub mod connector;
pub mod cursor;
pub mod error;
pub mod normalize;
pub mod rate_limit;
pub mod time;
pub mod webhook;

pub use config::{
    DEFAULT_API_BASE_URL, DEFAULT_API_VERSION, DEFAULT_PER_PAGE, DEFAULT_REQUEST_TIMEOUT_SECS,
    DEFAULT_TOKEN_SECRET_KEY, DEFAULT_USER_AGENT, DEFAULT_WEBHOOK_SECRET_KEY, GITHUB_SOURCE,
    GitHubConnectorConfig, GitHubTargetConfig, RepoRef, github_manifest,
};
pub use connector::GitHubConnector;
pub use cursor::{
    GITHUB_CURSOR_VERSION, GitHubCursor, PendingPage, STREAM_KEY_NOTIFICATIONS, StreamCheckpoint,
    stream_key_comments, stream_key_issues, stream_key_pulls,
};
pub use error::{GitHubError, WebhookError, WebhookIngestError};
pub use normalize::IngestChannel;
pub use rate_limit::{
    RateLimitSnapshot, classify_error_response, compute_rate_limit_delay_secs, extract_rate_limit,
    parse_next_page_from_link, parse_retry_after,
};
pub use time::{GitHubClock, ManualGitHubClock, SystemGitHubClock, parse_iso8601_utc};
pub use webhook::{
    WebhookHeaders, WebhookIngestResult, WebhookOutcome, compute_signature_256, ingest_webhook,
    parse_webhook_event, verify_and_parse_webhook, verify_signature_256,
};
