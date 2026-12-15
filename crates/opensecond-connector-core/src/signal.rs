//! Canonical inbound [`SignalEvent`] envelope and identity keys.
//!
//! Connectors normalize provider-specific payloads (Gmail messages, Slack events,
//! `WhatsApp` chats, Calendar invites, local Mail/Notes) into [`SignalEvent`].
//! Each event carries an [`ExternalIdentity`] (`source`, `account`, `external_id`)
//! designed to map directly to `opensecond-ground`'s `ExternalKey` and `opensecond-wake`
//! correlation keys without provider-specific glue.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::CoreError;
use crate::tenant::TenantKey;
use crate::time::Timestamp;

/// Semantic category of an ingested external signal.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignalKind {
    /// Email, chat message, SMS, or direct message.
    Message,
    /// Meeting invite, update, or cancellation.
    CalendarEvent,
    /// Shared document, note, wiki page, or file change.
    Document,
    /// External issue, ticket, or task item.
    Task,
    /// Presence, read-receipt, or connection status notification.
    Status,
    /// Provider-specific signal kind outside the built-in categories.
    Custom(String),
}

/// Canonical deduplication and provenance identity `(source, account, external_id)`.
///
/// Within a [`TenantKey`], `ExternalIdentity` uniquely identifies one external
/// record across replays, overlapping page windows, and concurrent push+pull
/// convergence. It also maps one-to-one to `opensecond-ground`'s `ExternalKey`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ExternalIdentity {
    /// Provider/connector family (for example `"gmail"`, `"slack"`, `"whatsapp"`).
    pub source: String,
    /// Provider account identifier (for example `"alice@example.com"` or `"T012345"`).
    pub account: String,
    /// Upstream immutable item identifier within `(source, account)`.
    pub external_id: String,
}

impl ExternalIdentity {
    /// Constructs a new [`ExternalIdentity`].
    pub fn new(
        source: impl Into<String>,
        account: impl Into<String>,
        external_id: impl Into<String>,
    ) -> Self {
        Self {
            source: source.into(),
            account: account.into(),
            external_id: external_id.into(),
        }
    }

    /// Validates that `source`, `account`, and `external_id` are all non-empty.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::EmptyField`] if any component is blank.
    pub fn validate(&self) -> Result<(), CoreError> {
        if self.source.trim().is_empty() {
            return Err(CoreError::EmptyField("external_identity.source"));
        }
        if self.account.trim().is_empty() {
            return Err(CoreError::EmptyField("external_identity.account"));
        }
        if self.external_id.trim().is_empty() {
            return Err(CoreError::EmptyField("external_identity.external_id"));
        }
        Ok(())
    }
}

/// Lightweight pointer to a binary or external attachment without forcing eager blob download.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttachmentRef {
    /// Provider-local or content-addressed attachment identifier.
    pub id: String,
    /// Optional filename reported by the upstream provider.
    pub filename: Option<String>,
    /// MIME media type (for example `"application/pdf"`).
    pub mime_type: String,
    /// Optional byte size if reported in upstream metadata.
    pub size_bytes: Option<u64>,
    /// Optional fetch URI or opaque handle used for lazy download.
    pub locator: Option<String>,
}

impl AttachmentRef {
    /// Creates an attachment reference with required `id` and `mime_type`.
    pub fn new(id: impl Into<String>, mime_type: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            filename: None,
            mime_type: mime_type.into(),
            size_bytes: None,
            locator: None,
        }
    }

    /// Attaches an original filename.
    #[must_use]
    pub fn with_filename(mut self, filename: impl Into<String>) -> Self {
        self.filename = Some(filename.into());
        self
    }

    /// Attaches an optional byte size.
    #[must_use]
    pub const fn with_size_bytes(mut self, size_bytes: u64) -> Self {
        self.size_bytes = Some(size_bytes);
        self
    }

    /// Attaches an opaque download locator or handle.
    #[must_use]
    pub fn with_locator(mut self, locator: impl Into<String>) -> Self {
        self.locator = Some(locator.into());
        self
    }
}

/// Canonical inbound signal emitted by connectors into downstream sinks.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SignalEvent {
    /// Multi-tenant scope and connection binding that produced this signal.
    pub tenant: TenantKey,
    /// Provider family (for example `"gmail"` or `"slack"`).
    pub source: String,
    /// Account identifier within the provider (for example `"alice@example.com"`).
    pub account: String,
    /// Provider-assigned stable item identifier.
    pub external_id: String,
    /// Optional conversation, thread, or issue grouping key.
    pub thread_key: Option<String>,
    /// Optional normalized sender identifier (email, user ID, phone number).
    pub sender_key: Option<String>,
    /// Timestamp when the event originally occurred upstream (UTC).
    pub occurred_at_utc: Timestamp,
    /// Timestamp when `connectors` ingested the event (UTC).
    pub received_at_utc: Timestamp,
    /// Semantic event kind.
    pub kind: SignalKind,
    /// Structured header fields (for example `"subject"`, `"channel"`, `"reply_to"`).
    pub headers: BTreeMap<String, String>,
    /// Canonical plain-text or markdown body.
    pub body: String,
    /// Referenced attachments without eager inline payload bloat.
    pub attachments: Vec<AttachmentRef>,
    /// Provider-specific structured metadata preserved losslessly as JSON values.
    pub metadata: BTreeMap<String, Value>,
}

impl SignalEvent {
    /// Constructs a canonical [`SignalEvent`] with empty headers, attachments, and metadata.
    #[expect(clippy::too_many_arguments)]
    pub fn new(
        tenant: TenantKey,
        source: impl Into<String>,
        account: impl Into<String>,
        external_id: impl Into<String>,
        occurred_at_utc: Timestamp,
        received_at_utc: Timestamp,
        kind: SignalKind,
        body: impl Into<String>,
    ) -> Self {
        Self {
            tenant,
            source: source.into(),
            account: account.into(),
            external_id: external_id.into(),
            thread_key: None,
            sender_key: None,
            occurred_at_utc,
            received_at_utc,
            kind,
            headers: BTreeMap::new(),
            body: body.into(),
            attachments: Vec::new(),
            metadata: BTreeMap::new(),
        }
    }

    /// Sets the conversation or thread correlation key.
    #[must_use]
    pub fn with_thread_key(mut self, thread_key: impl Into<String>) -> Self {
        self.thread_key = Some(thread_key.into());
        self
    }

    /// Sets the normalized sender key.
    #[must_use]
    pub fn with_sender_key(mut self, sender_key: impl Into<String>) -> Self {
        self.sender_key = Some(sender_key.into());
        self
    }

    /// Inserts a canonical header key/value pair.
    #[must_use]
    pub fn with_header(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.insert(key.into(), value.into());
        self
    }

    /// Appends an [`AttachmentRef`].
    #[must_use]
    pub fn with_attachment(mut self, attachment: AttachmentRef) -> Self {
        self.attachments.push(attachment);
        self
    }

    /// Inserts a structured metadata entry.
    #[must_use]
    pub fn with_metadata(mut self, key: impl Into<String>, value: Value) -> Self {
        self.metadata.insert(key.into(), value);
        self
    }

    /// Extracts the canonical [`ExternalIdentity`] used for deduplication and `opensecond-ground` mapping.
    pub fn external_identity(&self) -> ExternalIdentity {
        ExternalIdentity::new(&self.source, &self.account, &self.external_id)
    }

    /// Validates that tenant coordinates and external identity fields are well-formed.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::EmptyField`] if `tenant` or [`ExternalIdentity`] fields are blank.
    pub fn validate(&self) -> Result<(), CoreError> {
        self.tenant.validate()?;
        self.external_identity().validate()?;
        Ok(())
    }
}
