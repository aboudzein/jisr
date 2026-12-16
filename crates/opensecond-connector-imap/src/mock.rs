//! In-memory [`MailTransport`] for offline tests of [`crate::ImapConnector`] and of host code.
//!
//! [`MockMailTransport`] behaves like a tiny mail server: folders with `UIDVALIDITY`
//! epochs and growing `UID`s, password checks, `APPEND`, and an outbox recording every
//! `SMTP` submission. It never touches the network.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};

use opensecond_connector_core::{BoxFuture, ConnectorError};

use crate::config::ServerEndpoint;
use crate::transport::{
    FetchedMessage, ImapSession, MailCredentials, MailTransport, MailboxInfo, MailboxStatus,
    SearchQuery, SessionLimits, SmtpSession,
};

/// A message stored in a [`MockMailTransport`] folder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MockMessage {
    /// Message `UID`.
    pub uid: u32,
    /// Flags (for example `\Draft`).
    pub flags: Vec<String>,
    /// Raw `RFC 5322` bytes.
    pub raw: Vec<u8>,
}

/// A message submitted through a mock `SMTP` session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SentMail {
    /// Envelope sender.
    pub envelope_from: String,
    /// Envelope recipients.
    pub recipients: Vec<String>,
    /// Raw `RFC 5322` bytes.
    pub raw: Vec<u8>,
}

#[derive(Debug, Clone)]
struct MockFolder {
    uidvalidity: u32,
    uidnext: u32,
    messages: Vec<MockMessage>,
    attributes: Vec<String>,
}

#[derive(Debug, Default)]
struct MockState {
    passwords: BTreeMap<String, String>,
    folders: BTreeMap<String, MockFolder>,
    sent: Vec<SentMail>,
    imap_logins: usize,
    smtp_logins: usize,
    fail_next_connect: Option<ConnectorError>,
}

/// In-memory mail server implementing [`MailTransport`].
#[derive(Debug, Clone, Default)]
pub struct MockMailTransport {
    state: Arc<Mutex<MockState>>,
}

impl MockMailTransport {
    /// Creates an empty server with an `INBOX` (`UIDVALIDITY` 1).
    pub fn new() -> Self {
        let mock = Self::default();
        mock.add_folder("INBOX", 1);
        mock
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, MockState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Accepts `password` for `username` (any other password is rejected).
    #[must_use]
    pub fn with_account(self, username: &str, password: &str) -> Self {
        self.lock()
            .passwords
            .insert(username.to_owned(), password.to_owned());
        self
    }

    /// Creates (or resets) a folder with the given `UIDVALIDITY`.
    pub fn add_folder(&self, name: &str, uidvalidity: u32) {
        self.lock().folders.insert(
            name.to_owned(),
            MockFolder {
                uidvalidity,
                uidnext: 1,
                messages: Vec::new(),
                attributes: Vec::new(),
            },
        );
    }

    /// Adds a non-selectable container folder (`\Noselect`).
    pub fn add_container(&self, name: &str) {
        self.lock().folders.insert(
            name.to_owned(),
            MockFolder {
                uidvalidity: 0,
                uidnext: 1,
                messages: Vec::new(),
                attributes: vec!["\\Noselect".to_owned()],
            },
        );
    }

    /// Delivers `raw` into `folder` (created with `UIDVALIDITY` 1 if missing), returning its `UID`.
    pub fn deliver(&self, folder: &str, raw: impl Into<Vec<u8>>) -> u32 {
        let mut state = self.lock();
        let entry = state
            .folders
            .entry(folder.to_owned())
            .or_insert_with(|| MockFolder {
                uidvalidity: 1,
                uidnext: 1,
                messages: Vec::new(),
                attributes: Vec::new(),
            });
        let uid = entry.uidnext;
        entry.uidnext += 1;
        entry.messages.push(MockMessage {
            uid,
            flags: Vec::new(),
            raw: raw.into(),
        });
        uid
    }

    /// Simulates a server-side rebuild: bumps `UIDVALIDITY` and renumbers every message.
    pub fn reset_uidvalidity(&self, folder: &str, uidvalidity: u32) {
        let mut state = self.lock();
        if let Some(entry) = state.folders.get_mut(folder) {
            entry.uidvalidity = uidvalidity;
            let mut next = 1;
            for msg in &mut entry.messages {
                msg.uid = next;
                next += 1;
            }
            entry.uidnext = next;
        }
    }

    /// Makes the next `connect_imap` / `connect_smtp` call fail with `err`.
    pub fn fail_next_connect(&self, err: ConnectorError) {
        self.lock().fail_next_connect = Some(err);
    }

    /// Messages currently stored in `folder`.
    pub fn messages(&self, folder: &str) -> Vec<MockMessage> {
        self.lock()
            .folders
            .get(folder)
            .map(|f| f.messages.clone())
            .unwrap_or_default()
    }

    /// Every message submitted over `SMTP`.
    pub fn sent(&self) -> Vec<SentMail> {
        self.lock().sent.clone()
    }

    /// Successful `(IMAP, SMTP)` login counts.
    pub fn login_counts(&self) -> (usize, usize) {
        let state = self.lock();
        (state.imap_logins, state.smtp_logins)
    }

    fn authenticate(
        &self,
        credentials: &MailCredentials,
        proto: &str,
    ) -> Result<(), ConnectorError> {
        let mut state = self.lock();
        if let Some(err) = state.fail_next_connect.take() {
            return Err(err);
        }
        match state.passwords.get(&credentials.username) {
            Some(expected) if *expected == credentials.password => {
                if proto == "IMAP" {
                    state.imap_logins += 1;
                } else {
                    state.smtp_logins += 1;
                }
                Ok(())
            }
            _ => Err(ConnectorError::auth_expired(format!(
                "{proto} login rejected for `{}`: check the app password",
                credentials.username
            ))),
        }
    }
}

impl MailTransport for MockMailTransport {
    fn connect_imap<'a>(
        &'a self,
        _endpoint: &'a ServerEndpoint,
        credentials: &'a MailCredentials,
        limits: SessionLimits,
    ) -> BoxFuture<'a, Result<Box<dyn ImapSession>, ConnectorError>> {
        let result = self.authenticate(credentials, "IMAP").map(|()| {
            Box::new(MockImapSession {
                server: self.clone(),
                selected: None,
                limits,
            }) as Box<dyn ImapSession>
        });
        Box::pin(std::future::ready(result))
    }

    fn connect_smtp<'a>(
        &'a self,
        _endpoint: &'a ServerEndpoint,
        credentials: &'a MailCredentials,
        _limits: SessionLimits,
    ) -> BoxFuture<'a, Result<Box<dyn SmtpSession>, ConnectorError>> {
        let result = self.authenticate(credentials, "SMTP").map(|()| {
            Box::new(MockSmtpSession {
                server: self.clone(),
            }) as Box<dyn SmtpSession>
        });
        Box::pin(std::future::ready(result))
    }
}

struct MockImapSession {
    server: MockMailTransport,
    selected: Option<String>,
    limits: SessionLimits,
}

impl MockImapSession {
    fn folder_status(&self, mailbox: &str) -> Result<MailboxStatus, ConnectorError> {
        let state = self.server.lock();
        let folder = state
            .folders
            .get(mailbox)
            .filter(|f| f.attributes.is_empty())
            .ok_or_else(|| {
                ConnectorError::fatal(format!("IMAP NO [NONEXISTENT] no folder `{mailbox}`"))
            })?;
        Ok(MailboxStatus {
            messages: u32::try_from(folder.messages.len()).unwrap_or(u32::MAX),
            uidvalidity: folder.uidvalidity,
            uidnext: Some(folder.uidnext),
            unseen: Some(
                u32::try_from(
                    folder
                        .messages
                        .iter()
                        .filter(|m| !m.flags.iter().any(|f| f == "\\Seen"))
                        .count(),
                )
                .unwrap_or(u32::MAX),
            ),
        })
    }

    fn selected_messages(&self) -> Result<Vec<MockMessage>, ConnectorError> {
        let name = self
            .selected
            .as_deref()
            .ok_or_else(|| ConnectorError::fatal("IMAP BAD no folder selected"))?;
        Ok(self.server.messages(name))
    }
}

fn header_matches(raw: &[u8], header: &str, needle: &str) -> bool {
    let text = String::from_utf8_lossy(raw);
    let head = text.split("\r\n\r\n").next().unwrap_or_default();
    let needle = needle.to_ascii_lowercase();
    head.lines().any(|line| {
        line.split_once(':').is_some_and(|(name, value)| {
            name.trim().eq_ignore_ascii_case(header) && value.to_ascii_lowercase().contains(&needle)
        })
    })
}

impl ImapSession for MockImapSession {
    fn list_mailboxes(&mut self) -> BoxFuture<'_, Result<Vec<MailboxInfo>, ConnectorError>> {
        let list = self
            .server
            .lock()
            .folders
            .iter()
            .map(|(name, folder)| MailboxInfo {
                name: name.clone(),
                delimiter: Some("/".to_owned()),
                attributes: folder.attributes.clone(),
            })
            .collect();
        Box::pin(std::future::ready(Ok(list)))
    }

    fn status<'a>(
        &'a mut self,
        mailbox: &'a str,
    ) -> BoxFuture<'a, Result<MailboxStatus, ConnectorError>> {
        Box::pin(std::future::ready(self.folder_status(mailbox)))
    }

    fn examine<'a>(
        &'a mut self,
        mailbox: &'a str,
    ) -> BoxFuture<'a, Result<MailboxStatus, ConnectorError>> {
        let result = self.folder_status(mailbox).map(|mut status| {
            status.unseen = None;
            self.selected = Some(mailbox.to_owned());
            status
        });
        Box::pin(std::future::ready(result))
    }

    fn uids_in_range(
        &mut self,
        start: u32,
        end: u32,
    ) -> BoxFuture<'_, Result<Vec<u32>, ConnectorError>> {
        let result = self.selected_messages().map(|msgs| {
            msgs.iter()
                .enumerate()
                .filter(|(i, _)| u32::try_from(*i + 1).is_ok_and(|seq| seq >= start && seq <= end))
                .map(|(_, m)| m.uid)
                .collect()
        });
        Box::pin(std::future::ready(result))
    }

    fn uids_after(&mut self, last_uid: u32) -> BoxFuture<'_, Result<Vec<u32>, ConnectorError>> {
        let result = self.selected_messages().map(|msgs| {
            msgs.iter()
                .map(|m| m.uid)
                .filter(|u| *u > last_uid)
                .collect()
        });
        Box::pin(std::future::ready(result))
    }

    fn search<'a>(
        &'a mut self,
        query: &'a SearchQuery,
    ) -> BoxFuture<'a, Result<Vec<u32>, ConnectorError>> {
        let result = self.selected_messages().map(|msgs| {
            msgs.iter()
                .filter(|m| {
                    let body = String::from_utf8_lossy(&m.raw).to_ascii_lowercase();
                    query
                        .text
                        .as_deref()
                        .is_none_or(|t| body.contains(&t.to_ascii_lowercase()))
                        && query
                            .from
                            .as_deref()
                            .is_none_or(|f| header_matches(&m.raw, "From", f))
                        && query
                            .subject
                            .as_deref()
                            .is_none_or(|s| header_matches(&m.raw, "Subject", s))
                        && query
                            .message_id
                            .as_deref()
                            .is_none_or(|id| header_matches(&m.raw, "Message-ID", id))
                })
                .map(|m| m.uid)
                .collect()
        });
        Box::pin(std::future::ready(result))
    }

    fn fetch<'a>(
        &'a mut self,
        uids: &'a [u32],
        max_bytes: u32,
    ) -> BoxFuture<'a, Result<Vec<FetchedMessage>, ConnectorError>> {
        let cap = usize::try_from(max_bytes)
            .unwrap_or(usize::MAX)
            .min(self.limits.max_literal_bytes);
        let result = self.selected_messages().map(|msgs| {
            uids.iter()
                .filter_map(|uid| msgs.iter().find(|m| m.uid == *uid))
                .map(|m| FetchedMessage {
                    uid: m.uid,
                    internal_date: None,
                    size: u32::try_from(m.raw.len()).ok(),
                    raw: m.raw[..m.raw.len().min(cap)].to_vec(),
                })
                .collect()
        });
        Box::pin(std::future::ready(result))
    }

    fn append<'a>(
        &'a mut self,
        mailbox: &'a str,
        flags: &'a [&'a str],
        raw: &'a [u8],
    ) -> BoxFuture<'a, Result<Option<u32>, ConnectorError>> {
        let mut state = self.server.lock();
        let result = match state.folders.get_mut(mailbox) {
            Some(folder) if folder.attributes.is_empty() => {
                let uid = folder.uidnext;
                folder.uidnext += 1;
                folder.messages.push(MockMessage {
                    uid,
                    flags: flags.iter().map(|f| (*f).to_owned()).collect(),
                    raw: raw.to_vec(),
                });
                Ok(Some(uid))
            }
            _ => Err(ConnectorError::fatal(format!(
                "IMAP NO [TRYCREATE] no folder `{mailbox}`"
            ))),
        };
        drop(state);
        Box::pin(std::future::ready(result))
    }

    fn logout(&mut self) -> BoxFuture<'_, Result<(), ConnectorError>> {
        self.selected = None;
        Box::pin(std::future::ready(Ok(())))
    }
}

struct MockSmtpSession {
    server: MockMailTransport,
}

impl SmtpSession for MockSmtpSession {
    fn send<'a>(
        &'a mut self,
        envelope_from: &'a str,
        recipients: &'a [String],
        raw: &'a [u8],
    ) -> BoxFuture<'a, Result<(), ConnectorError>> {
        let result = if recipients.is_empty() {
            Err(ConnectorError::fatal(
                "SMTP send requires at least one recipient",
            ))
        } else {
            self.server.lock().sent.push(SentMail {
                envelope_from: envelope_from.to_owned(),
                recipients: recipients.to_vec(),
                raw: raw.to_vec(),
            });
            Ok(())
        };
        Box::pin(std::future::ready(result))
    }

    fn quit(&mut self) -> BoxFuture<'_, Result<(), ConnectorError>> {
        Box::pin(std::future::ready(Ok(())))
    }
}
