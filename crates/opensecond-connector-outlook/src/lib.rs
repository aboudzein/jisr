//! # `opensecond-connector-outlook`
//!
//! Microsoft Graph Outlook Mail and Calendar connector implementing delta
//! cursor pulls, constant-time webhook verification, `/subscriptions`
//! `WatchConnector` lifecycle renewal, and idempotent draft-then-send actions.

pub mod config;
pub mod connector;
pub mod cursor;
pub mod error;
pub mod normalize;
pub mod webhook;

pub use config::{
    DEFAULT_GRAPH_BASE_URL, DEFAULT_REQUEST_TIMEOUT_SECS, DEFAULT_SUBSCRIPTION_TTL_SECS,
    DEFAULT_TOKEN_SECRET_KEY, DEFAULT_USER_AGENT, INLINE_ATTACHMENT_MAX_BYTES, OUTLOOK_SOURCE,
    OutlookConnectorConfig, OutlookTargetConfig, UPLOAD_CHUNK_BYTES, outlook_manifest,
};
pub use connector::{ManualOutlookClock, OutlookClock, OutlookConnector, SystemOutlookClock};
pub use cursor::{OUTLOOK_CURSOR_VERSION, OutlookCursor};
pub use error::OutlookError;
pub use webhook::{
    OutlookNotificationKind, OutlookWebhookEvent, parse_notifications, validate_handshake,
};
