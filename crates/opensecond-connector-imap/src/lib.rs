//! # `opensecond-connector-imap`
//!
//! App-password email over `IMAP` and `SMTP` for the OpenSecond Connectors ecosystem:
//! Gmail ("Gmail Quick"), iCloud Mail, Fastmail, or any `IMAP`/`SMTP` host.
//!
//! - [`IngestConnector`](opensecond_connector_core::IngestConnector) — incremental sync per
//!   folder with a `(UIDVALIDITY, last UID)` cursor, bounded backfill, and `RFC 5322`
//!   normalization into [`SignalKind::Message`](opensecond_connector_core::SignalKind::Message).
//! - [`ActionConnector`](opensecond_connector_core::ActionConnector) — `send_email` (`SMTP`),
//!   `create_draft` (`IMAP APPEND`, idempotent), and `search_mail` (read-only).
//! - [`DiscoveryConnector`](opensecond_connector_core::DiscoveryConnector) — folders with
//!   message and unread counts.
//!
//! The connector talks to a [`MailTransport`] port. [`NetworkMailTransport`] speaks the
//! protocols over `TLS` (implicit or `STARTTLS`, never plaintext); [`MockMailTransport`] is an
//! in-memory mail server so every test runs offline.
//!
//! ---
//!
//! ## Reading Tour (Recommended Order)
//!
//! 1. [`config`] — [`ImapConfig`], [`ImapPreset`], [`TlsMode`], limits, and [`imap_manifest`].
//! 2. [`cursor`] — the per-folder [`ImapCursor`] and why `UIDVALIDITY` matters.
//! 3. [`transport`] — the [`MailTransport`], [`ImapSession`], and [`SmtpSession`] ports.
//! 4. [`normalize`] and [`compose`] — pure message parsing and rendering.
//! 5. [`connector`] — [`ImapConnector`] tying it together.
//! 6. [`mock`] and [`net`] — the offline and network transports.
//!
//! ---
//!
//! ## Quick Example
//!
//! ```rust
//! use std::sync::Arc;
//!
//! use opensecond_connector_imap::{
//!     ImapConfig, ImapConnector, ImapConnectorConfig, ImapPreset, MockMailTransport,
//! };
//!
//! let mailbox = ImapConfig::preset(ImapPreset::Fastmail, "alice@example.com")
//!     .with_display_name("Alice Martin")
//!     .with_folders(["INBOX", "Receipts"]);
//! let transport = MockMailTransport::new().with_account("alice@example.com", "app-password");
//! let connector = ImapConnector::with_transport(
//!     ImapConnectorConfig::new().with_default_target(mailbox),
//!     Arc::new(transport),
//! )?;
//! assert_eq!(
//!     opensecond_connector_core::IngestConnector::manifest(&connector).id,
//!     "imap"
//! );
//! # Ok::<(), opensecond_connector_imap::ImapError>(())
//! ```

pub mod compose;
pub mod config;
pub mod connector;
pub mod cursor;
pub mod error;
mod imap_proto;
pub mod mock;
pub mod net;
pub mod normalize;
mod smtp_proto;
pub mod transport;
mod wire;

pub use compose::{OutgoingMessage, deterministic_message_id};
pub use config::{
    ACTION_CREATE_DRAFT, ACTION_SEARCH_MAIL, ACTION_SEND_EMAIL, DEFAULT_PASSWORD_SECRET_KEY,
    GROUP_DRAFT_MAIL, GROUP_READ_MAIL, GROUP_SEND_MAIL, IMAP_SOURCE, ImapConfig,
    ImapConnectorConfig, ImapPreset, ServerEndpoint, TlsMode, action_group_for, imap_manifest,
};
pub use connector::ImapConnector;
pub use cursor::{FolderCursor, IMAP_CURSOR_VERSION, ImapCursor};
pub use error::ImapError;
pub use mock::{MockMailTransport, MockMessage, SentMail};
pub use net::NetworkMailTransport;
pub use transport::{
    FetchedMessage, ImapSession, MailCredentials, MailTransport, MailboxInfo, MailboxStatus,
    SearchQuery, SessionLimits, SmtpSession,
};
