//! # `opensecond-connector-gmail`
//!
//! Multi-tenant Gmail connector supporting `History API` incremental pulls,
//! Cloud `Pub/Sub` push hints, `WatchConnector` lifecycle renewal, lazy attachment
//! downloads, and `RFC 2822` `MIME` outbound actions.

pub mod config;
pub mod connector;
pub mod cursor;
pub mod error;
pub mod normalize;
pub mod webhook;

pub use config::{
    DEFAULT_API_BASE_URL, DEFAULT_INITIAL_MAX_RESULTS, DEFAULT_REQUEST_TIMEOUT_SECS,
    DEFAULT_TOKEN_SECRET_KEY, DEFAULT_USER_AGENT, GMAIL_SOURCE, GmailConnectorConfig,
    GmailTargetConfig, gmail_manifest,
};
pub use connector::{GmailClock, GmailConnector, ManualGmailClock, SystemGmailClock};
pub use cursor::{GMAIL_CURSOR_VERSION, GmailCursor};
pub use error::GmailError;
pub use webhook::{GmailPubSubPush, parse_pubsub_push};
