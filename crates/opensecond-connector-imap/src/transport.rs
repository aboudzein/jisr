//! The pluggable mail transport port.
//!
//! [`crate::ImapConnector`] never opens sockets itself. It talks to a [`MailTransport`],
//! which opens [`ImapSession`]s and [`SmtpSession`]s. Production code uses
//! [`crate::NetworkMailTransport`] (`TLS` over `TCP`); tests use
//! [`crate::MockMailTransport`], an in-memory mail server, so the whole connector runs
//! offline.

use std::fmt;
use std::time::Duration;

use opensecond_connector_core::{BoxFuture, ConnectorError};

use crate::config::ServerEndpoint;

/// Login credentials for one session. `Debug` never prints the password.
#[derive(Clone, PartialEq, Eq)]
pub struct MailCredentials {
    /// Login name.
    pub username: String,
    /// App password.
    pub password: String,
}

impl fmt::Debug for MailCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MailCredentials")
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .finish()
    }
}

/// Hard limits applied to every session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionLimits {
    /// `TCP` connect + `TLS` handshake deadline.
    pub connect_timeout: Duration,
    /// Deadline for each protocol read or write.
    pub io_timeout: Duration,
    /// Largest server literal (message body) accepted, in bytes.
    pub max_literal_bytes: usize,
}

impl SessionLimits {
    /// Largest protocol line accepted (outside literals), in bytes.
    pub const MAX_LINE_BYTES: usize = 64 * 1024;
}

/// Folder returned by `LIST`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MailboxInfo {
    /// Decoded (`UTF-8`) folder name.
    pub name: String,
    /// Hierarchy delimiter, if any.
    pub delimiter: Option<String>,
    /// Folder attributes such as `\Noselect` or `\Drafts`.
    pub attributes: Vec<String>,
}

impl MailboxInfo {
    /// Whether the folder can be opened (no `\Noselect` / `\NonExistent` attribute).
    pub fn is_selectable(&self) -> bool {
        !self.attributes.iter().any(|a| {
            a.eq_ignore_ascii_case("\\Noselect") || a.eq_ignore_ascii_case("\\NonExistent")
        })
    }
}

/// Folder counters from `EXAMINE` or `STATUS`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MailboxStatus {
    /// Number of messages in the folder.
    pub messages: u32,
    /// Current `UIDVALIDITY` epoch.
    pub uidvalidity: u32,
    /// Predicted next `UID`, if reported.
    pub uidnext: Option<u32>,
    /// Unseen message count, if reported (`STATUS` only).
    pub unseen: Option<u32>,
}

/// A message fetched with `UID FETCH`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchedMessage {
    /// Message `UID`.
    pub uid: u32,
    /// Server `INTERNALDATE` (for example `"14-Dec-2026 09:30:00 -0500"`), if returned.
    pub internal_date: Option<String>,
    /// Full message size (`RFC822.SIZE`), if returned.
    pub size: Option<u32>,
    /// Raw `RFC 5322` bytes, possibly cut at the session's byte cap.
    pub raw: Vec<u8>,
}

impl FetchedMessage {
    /// Whether `raw` holds fewer bytes than the full message.
    pub fn is_truncated(&self) -> bool {
        self.size
            .is_some_and(|size| usize::try_from(size).is_ok_and(|s| s > self.raw.len()))
    }
}

/// Read criteria for [`ImapSession::search`] (all present criteria must match).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SearchQuery {
    /// Free text anywhere in the message.
    pub text: Option<String>,
    /// Text in the `From` header.
    pub from: Option<String>,
    /// Text in the `Subject` header.
    pub subject: Option<String>,
    /// Messages on or after this date, as an `IMAP` date (`"1-Dec-2026"`).
    pub since: Option<String>,
    /// Exact `Message-ID` header value.
    pub message_id: Option<String>,
}

/// One authenticated `IMAP` session.
pub trait ImapSession: Send {
    /// Lists every folder (`LIST "" "*"`).
    fn list_mailboxes(&mut self) -> BoxFuture<'_, Result<Vec<MailboxInfo>, ConnectorError>>;

    /// Reads folder counters without opening it (`STATUS`).
    fn status<'a>(
        &'a mut self,
        mailbox: &'a str,
    ) -> BoxFuture<'a, Result<MailboxStatus, ConnectorError>>;

    /// Opens `mailbox` read-only (`EXAMINE`) for the following calls.
    fn examine<'a>(
        &'a mut self,
        mailbox: &'a str,
    ) -> BoxFuture<'a, Result<MailboxStatus, ConnectorError>>;

    /// Returns the `UID`s of messages with sequence numbers `start..=end` in the open folder.
    fn uids_in_range(
        &mut self,
        start: u32,
        end: u32,
    ) -> BoxFuture<'_, Result<Vec<u32>, ConnectorError>>;

    /// Returns `UID`s strictly greater than `last_uid` in the open folder, ascending.
    fn uids_after(&mut self, last_uid: u32) -> BoxFuture<'_, Result<Vec<u32>, ConnectorError>>;

    /// Returns `UID`s matching `query` in the open folder, ascending.
    fn search<'a>(
        &'a mut self,
        query: &'a SearchQuery,
    ) -> BoxFuture<'a, Result<Vec<u32>, ConnectorError>>;

    /// Fetches up to `max_bytes` of each message in `uids` without setting `\Seen`.
    fn fetch<'a>(
        &'a mut self,
        uids: &'a [u32],
        max_bytes: u32,
    ) -> BoxFuture<'a, Result<Vec<FetchedMessage>, ConnectorError>>;

    /// Appends `raw` to `mailbox` with `flags`, returning the new `UID` when the server reports it.
    fn append<'a>(
        &'a mut self,
        mailbox: &'a str,
        flags: &'a [&'a str],
        raw: &'a [u8],
    ) -> BoxFuture<'a, Result<Option<u32>, ConnectorError>>;

    /// Ends the session (`LOGOUT`).
    fn logout(&mut self) -> BoxFuture<'_, Result<(), ConnectorError>>;
}

/// One authenticated `SMTP` submission session.
pub trait SmtpSession: Send {
    /// Sends `raw` from `envelope_from` to every address in `recipients`.
    fn send<'a>(
        &'a mut self,
        envelope_from: &'a str,
        recipients: &'a [String],
        raw: &'a [u8],
    ) -> BoxFuture<'a, Result<(), ConnectorError>>;

    /// Ends the session (`QUIT`).
    fn quit(&mut self) -> BoxFuture<'_, Result<(), ConnectorError>>;
}

/// Opens authenticated mail sessions. Implementations must be cheap to share.
pub trait MailTransport: Send + Sync + fmt::Debug {
    /// Connects and logs in to an `IMAP` server.
    fn connect_imap<'a>(
        &'a self,
        endpoint: &'a ServerEndpoint,
        credentials: &'a MailCredentials,
        limits: SessionLimits,
    ) -> BoxFuture<'a, Result<Box<dyn ImapSession>, ConnectorError>>;

    /// Connects and authenticates to an `SMTP` submission server.
    fn connect_smtp<'a>(
        &'a self,
        endpoint: &'a ServerEndpoint,
        credentials: &'a MailCredentials,
        limits: SessionLimits,
    ) -> BoxFuture<'a, Result<Box<dyn SmtpSession>, ConnectorError>>;
}
