//! # `opensecond-connector-google-drive`
//!
//! Multi-tenant Google Drive v3 connector: incremental Changes `API` sync with folder
//! scopes, post-connect discovery, and file read/export plus document create, update,
//! share, and trash actions.
//!
//! Access tokens are read from the [`opensecond_connector_core::SecretStore`] key
//! `oauth_access_token`, the key an [`opensecond_connector_oauth::OAuthSecretStore`]
//! serves. Pairing the connector with the same [`opensecond_connector_oauth::OAuthManager`]
//! used for Gmail and Google Calendar gives Drive the same lock-fenced, single-flight
//! token refresh.
//!
//! ---
//!
//! ## Reading Tour (Recommended Order)
//!
//! 1. [`error`] (`src/error.rs`) — construction-time [`GoogleDriveError`].
//! 2. [`config`] (`src/config.rs`) — [`GoogleDriveConnectorConfig`],
//!    [`GoogleDriveTargetConfig`] (folder scope, page sizes, byte caps), the
//!    [`google_drive_manifest`] with action groups, [`action_group_for`], and the
//!    [`google_drive_oauth_provider`] preset.
//! 3. [`cursor`] (`src/cursor.rs`) — versioned [`DriveCursor`] wrapping the Drive
//!    `startPageToken` / `nextPageToken`.
//! 4. [`normalize`] (`src/normalize.rs`) — Drive `File` / `Change` to
//!    [`opensecond_connector_core::SignalEvent`] (`SignalKind::Document`) and
//!    [`parse_rfc3339`].
//! 5. [`connector`] (`src/connector.rs`) — [`GoogleDriveConnector`] implementing
//!    [`opensecond_connector_core::IngestConnector`],
//!    [`opensecond_connector_core::ActionConnector`], and
//!    [`opensecond_connector_core::DiscoveryConnector`].
//!
//! ---
//!
//! ## Quick Example
//!
//! ```rust
//! use opensecond_connector_google_drive::{
//!     GoogleDriveConnector, GoogleDriveConnectorConfig, GoogleDriveTargetConfig,
//!     action_group_for,
//! };
//!
//! let connector = GoogleDriveConnector::new(
//!     GoogleDriveConnectorConfig::new().with_default_target(
//!         GoogleDriveTargetConfig::new().with_folders(["Documents", "Receipts"]),
//!     ),
//! )?;
//! assert_eq!(action_group_for("create_doc"), Some("write_files"));
//! # drop(connector);
//! # Ok::<(), opensecond_connector_google_drive::GoogleDriveError>(())
//! ```

pub mod config;
pub mod connector;
pub mod cursor;
pub mod error;
pub mod normalize;

pub use config::{
    DEFAULT_API_BASE_URL, DEFAULT_INITIAL_BACKFILL, DEFAULT_MAX_CONTENT_BYTES, DEFAULT_PAGE_SIZE,
    DEFAULT_REQUEST_TIMEOUT_SECS, DEFAULT_TOKEN_SECRET_KEY, DEFAULT_UPLOAD_BASE_URL,
    DEFAULT_USER_AGENT, DELETE_FILES_GROUP, DRIVE_FILE_SCOPE, DRIVE_FULL_SCOPE,
    DRIVE_READONLY_SCOPE, GOOGLE_DRIVE_SCOPES, GOOGLE_DRIVE_SOURCE, GoogleDriveConnectorConfig,
    GoogleDriveTargetConfig, MAX_CONTENT_BYTES_LIMIT, MAX_INITIAL_BACKFILL, MAX_SCOPE_FOLDERS,
    READ_FILES_GROUP, SHARE_FILES_GROUP, WRITE_FILES_GROUP, action_group_for,
    google_drive_manifest, google_drive_oauth_provider,
};
pub use connector::{DISCOVERY_FOLDER_SAMPLE, GoogleDriveConnector, IDEMPOTENCY_APP_PROPERTY};
pub use cursor::{DRIVE_CURSOR_VERSION, DriveCursor};
pub use error::GoogleDriveError;
pub use normalize::{FOLDER_MIME_TYPE, GOOGLE_DOC_MIME_TYPE, parse_rfc3339};
