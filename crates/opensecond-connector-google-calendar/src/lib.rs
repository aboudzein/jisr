//! # `opensecond-connector-google-calendar`
//!
//! Multi-tenant Google Calendar v3 connector supporting `syncToken` incremental sync,
//! `410 Gone` automatic full-resync recovery, and idempotent meeting lifecycle mutations.

pub mod config;
pub mod connector;
pub mod cursor;
pub mod error;
pub mod normalize;

pub use config::{
    DEFAULT_API_BASE_URL, DEFAULT_MAX_RESULTS, DEFAULT_REQUEST_TIMEOUT_SECS,
    DEFAULT_TOKEN_SECRET_KEY, DEFAULT_USER_AGENT, GOOGLE_CALENDAR_SOURCE,
    GoogleCalendarConnectorConfig, GoogleCalendarTargetConfig, google_calendar_manifest,
};
pub use connector::GoogleCalendarConnector;
pub use cursor::{CALENDAR_CURSOR_VERSION, CalendarCursor};
pub use error::GoogleCalendarError;
