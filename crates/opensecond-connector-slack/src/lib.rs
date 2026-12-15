//! # `opensecond-connector-slack`
//!
//! Slack Web `API` and Events `API` connector with constant-time `v0` `HMAC-SHA256`
//! webhook verification, multi-channel watermark pulls, thread reply hydration,
//! and outbound chat/reaction actions.

pub mod config;
pub mod connector;
pub mod cursor;
pub mod error;
pub mod normalize;
pub mod webhook;

pub use config::{
    DEFAULT_API_BASE_URL, DEFAULT_HISTORY_LIMIT, DEFAULT_REPLAY_WINDOW_SECS,
    DEFAULT_REQUEST_TIMEOUT_SECS, DEFAULT_SIGNING_SECRET_KEY, DEFAULT_TOKEN_SECRET_KEY,
    DEFAULT_USER_AGENT, SLACK_SOURCE, SlackConnectorConfig, SlackTargetConfig, slack_manifest,
};
pub use connector::SlackConnector;
pub use cursor::{SLACK_CURSOR_VERSION, SlackCursor};
pub use error::SlackError;
pub use webhook::{
    SlackWebhookHeaders, SlackWebhookOutcome, compute_slack_signature, verify_and_parse_webhook,
    verify_slack_signature,
};
