//! Configuration, provider presets, and the declarative manifest for `opensecond-connector-imap`.
//!
//! An [`ImapConfig`] describes one mailbox: which `IMAP` and `SMTP` servers to reach, how to
//! secure them ([`TlsMode`]), which folders to sync, and the hard limits that keep every pull
//! bounded. [`ImapPreset`] fills in the well-known hosts for Gmail, iCloud Mail, and Fastmail;
//! [`ImapPreset::Custom`] takes any host and port.

use std::collections::BTreeMap;

use opensecond_connector_core::{
    ActionGroupSpec, AuthFlow, Capabilities, ConnectorManifest, TenantKey,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::ImapError;

/// Canonical source identifier (and manifest `id`) stamped onto emitted [`opensecond_connector_core::SignalEvent`] items.
pub const IMAP_SOURCE: &str = "imap";

/// Default [`opensecond_connector_core::SecretStore`] key holding the tenant's app password.
pub const DEFAULT_PASSWORD_SECRET_KEY: &str = "imap_app_password";

/// Default folder synced when no scope is configured.
pub const DEFAULT_FOLDER: &str = "INBOX";

/// Default `TCP` connect + `TLS` handshake deadline in seconds.
pub const DEFAULT_CONNECT_TIMEOUT_SECS: u64 = 15;

/// Default deadline in seconds for a single protocol read or write.
pub const DEFAULT_IO_TIMEOUT_SECS: u64 = 30;

/// Default number of messages fetched per [`opensecond_connector_core::IngestConnector::pull`].
pub const DEFAULT_MAX_MESSAGES_PER_PULL: u32 = 50;

/// Default number of most recent messages backfilled per folder on first sync.
pub const DEFAULT_INITIAL_BACKFILL: u32 = 25;

/// Default cap on raw message bytes fetched per message (larger messages are truncated).
pub const DEFAULT_MAX_MESSAGE_BYTES: u32 = 1024 * 1024;

/// Default cap on normalized body characters stored on a [`opensecond_connector_core::SignalEvent`].
pub const DEFAULT_MAX_BODY_CHARS: u32 = 32 * 1024;

/// Upper bound for [`ImapConfig::max_messages_per_pull`] and [`ImapConfig::initial_backfill`].
pub const MAX_MESSAGES_LIMIT: u32 = 500;

/// Upper bound for [`ImapConfig::max_message_bytes`] (25 MiB).
pub const MAX_MESSAGE_BYTES_LIMIT: u32 = 25 * 1024 * 1024;

/// Upper bound for every timeout setting, in seconds.
pub const MAX_TIMEOUT_SECS: u64 = 300;

/// Action verb sending a message over `SMTP`.
pub const ACTION_SEND_EMAIL: &str = "send_email";

/// Action verb appending a draft to the drafts folder over `IMAP`.
pub const ACTION_CREATE_DRAFT: &str = "create_draft";

/// Action verb searching a folder over `IMAP` (read-only).
pub const ACTION_SEARCH_MAIL: &str = "search_mail";

/// Action group for read-only mail access.
pub const GROUP_READ_MAIL: &str = "read_mail";

/// Action group for saving drafts.
pub const GROUP_DRAFT_MAIL: &str = "draft_mail";

/// Action group for sending mail.
pub const GROUP_SEND_MAIL: &str = "send_mail";

/// Maps an action verb to its manifest action group `id`.
///
/// Hosts use this to apply the per-group permission policy (`Allow`, `Ask`, `Never`)
/// before calling [`opensecond_connector_core::ActionConnector::execute`].
pub fn action_group_for(action: &str) -> Option<&'static str> {
    match action {
        ACTION_SEARCH_MAIL => Some(GROUP_READ_MAIL),
        ACTION_CREATE_DRAFT => Some(GROUP_DRAFT_MAIL),
        ACTION_SEND_EMAIL => Some(GROUP_SEND_MAIL),
        _ => None,
    }
}

/// Returns the declarative onboarding manifest for app-password `IMAP`/`SMTP` email.
pub fn imap_manifest() -> ConnectorManifest {
    ConnectorManifest::new(
        IMAP_SOURCE,
        "Email (IMAP/SMTP)",
        "App-password email for Gmail, iCloud Mail, Fastmail, or any IMAP/SMTP host: incremental inbox sync, drafts, and sending",
        AuthFlow::ApiKey,
    )
    .with_capabilities(Capabilities {
        read: true,
        watch: false,
        act: true,
    })
    .with_category("mail_chat")
    .with_setup_steps([
        "Pick your provider (Gmail, iCloud Mail, Fastmail) or enter your IMAP and SMTP hosts",
        "Turn on two-step verification and create an app-specific password",
        "Enter your email address and the app password",
    ])
    .with_action_group(ActionGroupSpec::read(
        GROUP_READ_MAIL,
        "Read mail",
        "Sync new messages from the folders you choose and search them.",
    ))
    .with_action_group(ActionGroupSpec::mutating(
        GROUP_DRAFT_MAIL,
        "Save drafts",
        "Save a message to your Drafts folder without sending it.",
    ))
    .with_action_group(ActionGroupSpec::mutating(
        GROUP_SEND_MAIL,
        "Send email",
        "Send a message from your address over SMTP.",
    ))
    .with_starter_prompt("Summarize the unread email in my inbox from today")
    .with_starter_prompt("Find the receipt for the furnace repair from last month")
    .with_starter_prompt("Draft a reply to the Chicago contractor confirming Thursday at 9 AM")
    .with_starter_prompt("Email my landlord in Toronto that December rent went out by e-Transfer")
}

/// How the connection to a mail server is secured. Plaintext is deliberately not offered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TlsMode {
    /// `TLS` from the first byte (`IMAPS` 993, `SMTPS` 465).
    Implicit,
    /// Plaintext greeting upgraded with `STARTTLS` before any credential is sent (`SMTP` 587, `IMAP` 143).
    StartTls,
}

/// A mail server address with its security mode.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ServerEndpoint {
    /// Hostname (also used for `TLS` server-name verification).
    pub host: String,
    /// `TCP` port.
    pub port: u16,
    /// Security mode.
    pub tls: TlsMode,
}

impl ServerEndpoint {
    /// Creates an endpoint.
    pub fn new(host: impl Into<String>, port: u16, tls: TlsMode) -> Self {
        Self {
            host: host.into(),
            port,
            tls,
        }
    }

    /// Validates the host and port.
    ///
    /// # Errors
    ///
    /// Returns [`ImapError::InvalidConfig`] for an empty host, a host with whitespace or
    /// control characters, or port `0`.
    pub fn validate(&self, label: &str) -> Result<(), ImapError> {
        let host = self.host.trim();
        if host.is_empty() {
            return Err(ImapError::InvalidConfig(format!(
                "{label} host must not be empty"
            )));
        }
        if host
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '/' || c == '@')
        {
            return Err(ImapError::InvalidConfig(format!(
                "{label} host `{host}` is not a valid hostname"
            )));
        }
        if self.port == 0 {
            return Err(ImapError::InvalidConfig(format!(
                "{label} port must not be 0"
            )));
        }
        Ok(())
    }
}

/// Well-known provider presets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImapPreset {
    /// Gmail with an app password ("Gmail Quick"): `imap.gmail.com:993`, `smtp.gmail.com:465`.
    Gmail,
    /// iCloud Mail: `imap.mail.me.com:993`, `smtp.mail.me.com:587` (`STARTTLS`).
    ICloud,
    /// Fastmail: `imap.fastmail.com:993`, `smtp.fastmail.com:465`.
    Fastmail,
    /// Any other `IMAP`/`SMTP` host supplied by the user.
    Custom,
}

impl ImapPreset {
    /// Stable machine name (`"gmail"`, `"icloud"`, `"fastmail"`, `"custom"`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Gmail => "gmail",
            Self::ICloud => "icloud",
            Self::Fastmail => "fastmail",
            Self::Custom => "custom",
        }
    }

    /// The preset's `IMAP` endpoint (`None` for [`ImapPreset::Custom`]).
    pub fn imap_endpoint(self) -> Option<ServerEndpoint> {
        match self {
            Self::Gmail => Some(ServerEndpoint::new(
                "imap.gmail.com",
                993,
                TlsMode::Implicit,
            )),
            Self::ICloud => Some(ServerEndpoint::new(
                "imap.mail.me.com",
                993,
                TlsMode::Implicit,
            )),
            Self::Fastmail => Some(ServerEndpoint::new(
                "imap.fastmail.com",
                993,
                TlsMode::Implicit,
            )),
            Self::Custom => None,
        }
    }

    /// The preset's `SMTP` submission endpoint (`None` for [`ImapPreset::Custom`]).
    pub fn smtp_endpoint(self) -> Option<ServerEndpoint> {
        match self {
            Self::Gmail => Some(ServerEndpoint::new(
                "smtp.gmail.com",
                465,
                TlsMode::Implicit,
            )),
            Self::ICloud => Some(ServerEndpoint::new(
                "smtp.mail.me.com",
                587,
                TlsMode::StartTls,
            )),
            Self::Fastmail => Some(ServerEndpoint::new(
                "smtp.fastmail.com",
                465,
                TlsMode::Implicit,
            )),
            Self::Custom => None,
        }
    }

    /// The preset's drafts folder name.
    pub const fn drafts_folder(self) -> &'static str {
        match self {
            Self::Gmail => "[Gmail]/Drafts",
            Self::ICloud | Self::Fastmail | Self::Custom => "Drafts",
        }
    }
}

/// Per-tenant mailbox configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImapConfig {
    /// Provider preset this configuration was built from.
    pub preset: ImapPreset,
    /// `IMAP` server.
    pub imap: ServerEndpoint,
    /// `SMTP` submission server (`None` disables `send_email`).
    pub smtp: Option<ServerEndpoint>,
    /// Login name (usually the full email address).
    pub username: String,
    /// Sender address used in `From:` and `MAIL FROM` (defaults to `username`).
    pub from_address: Option<String>,
    /// Optional sender display name (for example `"Alice Martin"`).
    pub display_name: Option<String>,
    /// Folders synced by the ingest connector, in order (default `["INBOX"]`).
    pub folders: Vec<String>,
    /// Folder receiving `create_draft` messages.
    pub drafts_folder: String,
    /// [`opensecond_connector_core::SecretStore`] key holding the app password.
    pub password_secret_key: String,
    /// `TCP` connect + `TLS` handshake deadline in seconds.
    pub connect_timeout_secs: u64,
    /// Deadline in seconds for each protocol read or write.
    pub io_timeout_secs: u64,
    /// Maximum messages fetched per pull across all folders (`1..=500`).
    pub max_messages_per_pull: u32,
    /// Most recent messages backfilled per folder on first sync (`0..=500`; `0` starts from now).
    pub initial_backfill: u32,
    /// Maximum raw bytes fetched per message (`1 KiB..=25 MiB`); larger messages are truncated.
    pub max_message_bytes: u32,
    /// Maximum characters of normalized body text kept per event.
    pub max_body_chars: u32,
}

impl ImapConfig {
    /// Creates a configuration for a well-known provider.
    ///
    /// For [`ImapPreset::Custom`] the endpoints are left blank and must be set with
    /// [`ImapConfig::with_imap_endpoint`] / [`ImapConfig::with_smtp_endpoint`]
    /// (or use [`ImapConfig::custom`]).
    pub fn preset(preset: ImapPreset, username: impl Into<String>) -> Self {
        Self {
            preset,
            imap: preset
                .imap_endpoint()
                .unwrap_or_else(|| ServerEndpoint::new("", 993, TlsMode::Implicit)),
            smtp: preset.smtp_endpoint(),
            username: username.into(),
            from_address: None,
            display_name: None,
            folders: vec![DEFAULT_FOLDER.to_owned()],
            drafts_folder: preset.drafts_folder().to_owned(),
            password_secret_key: DEFAULT_PASSWORD_SECRET_KEY.to_owned(),
            connect_timeout_secs: DEFAULT_CONNECT_TIMEOUT_SECS,
            io_timeout_secs: DEFAULT_IO_TIMEOUT_SECS,
            max_messages_per_pull: DEFAULT_MAX_MESSAGES_PER_PULL,
            initial_backfill: DEFAULT_INITIAL_BACKFILL,
            max_message_bytes: DEFAULT_MAX_MESSAGE_BYTES,
            max_body_chars: DEFAULT_MAX_BODY_CHARS,
        }
    }

    /// Creates a configuration for any `IMAP` host, with an optional `SMTP` host.
    pub fn custom(
        username: impl Into<String>,
        imap: ServerEndpoint,
        smtp: Option<ServerEndpoint>,
    ) -> Self {
        let mut config = Self::preset(ImapPreset::Custom, username);
        config.imap = imap;
        config.smtp = smtp;
        config
    }

    /// Overrides the `IMAP` endpoint.
    #[must_use]
    pub fn with_imap_endpoint(mut self, endpoint: ServerEndpoint) -> Self {
        self.imap = endpoint;
        self
    }

    /// Overrides (or sets) the `SMTP` endpoint.
    #[must_use]
    pub fn with_smtp_endpoint(mut self, endpoint: ServerEndpoint) -> Self {
        self.smtp = Some(endpoint);
        self
    }

    /// Sets the sender address (defaults to `username`).
    #[must_use]
    pub fn with_from_address(mut self, from: impl Into<String>) -> Self {
        self.from_address = Some(from.into());
        self
    }

    /// Sets the sender display name.
    #[must_use]
    pub fn with_display_name(mut self, name: impl Into<String>) -> Self {
        self.display_name = Some(name.into());
        self
    }

    /// Replaces the synced folders.
    #[must_use]
    pub fn with_folders<I, S>(mut self, folders: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.folders = folders.into_iter().map(Into::into).collect();
        self
    }

    /// Overrides the drafts folder.
    #[must_use]
    pub fn with_drafts_folder(mut self, folder: impl Into<String>) -> Self {
        self.drafts_folder = folder.into();
        self
    }

    /// Overrides the [`opensecond_connector_core::SecretStore`] key holding the app password.
    #[must_use]
    pub fn with_password_secret_key(mut self, key: impl Into<String>) -> Self {
        self.password_secret_key = key.into();
        self
    }

    /// Overrides the connect and per-operation timeouts (seconds).
    #[must_use]
    pub const fn with_timeouts(mut self, connect_secs: u64, io_secs: u64) -> Self {
        self.connect_timeout_secs = connect_secs;
        self.io_timeout_secs = io_secs;
        self
    }

    /// Overrides the per-pull message budget.
    #[must_use]
    pub const fn with_max_messages_per_pull(mut self, max: u32) -> Self {
        self.max_messages_per_pull = max;
        self
    }

    /// Overrides the first-sync backfill window per folder.
    #[must_use]
    pub const fn with_initial_backfill(mut self, count: u32) -> Self {
        self.initial_backfill = count;
        self
    }

    /// Overrides the per-message raw byte cap.
    #[must_use]
    pub const fn with_max_message_bytes(mut self, bytes: u32) -> Self {
        self.max_message_bytes = bytes;
        self
    }

    /// Overrides the per-event body character cap.
    #[must_use]
    pub const fn with_max_body_chars(mut self, chars: u32) -> Self {
        self.max_body_chars = chars;
        self
    }

    /// Applies a connection `scope` (see [`opensecond_connector_core::ConnectionMeta::scope`]).
    ///
    /// Accepted shapes: `{"folders": ["INBOX", "Receipts"]}` or `["INBOX", "Receipts"]`.
    /// `null`, an empty list, or a missing `folders` key resets to `["INBOX"]`.
    ///
    /// # Errors
    ///
    /// Returns [`ImapError::InvalidConfig`] if the scope has another shape or a non-string entry.
    pub fn apply_scope(&mut self, scope: &Value) -> Result<(), ImapError> {
        let folders = parse_scope_folders(scope)?;
        self.folders = if folders.is_empty() {
            vec![DEFAULT_FOLDER.to_owned()]
        } else {
            folders
        };
        Ok(())
    }

    /// Returns the sender address (`from_address`, falling back to `username`).
    pub fn sender_address(&self) -> &str {
        self.from_address
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(&self.username)
            .trim()
    }

    /// Validates every setting.
    ///
    /// # Errors
    ///
    /// Returns [`ImapError::InvalidConfig`] describing the first invalid field.
    pub fn validate(&self) -> Result<(), ImapError> {
        self.imap.validate("imap")?;
        if let Some(smtp) = &self.smtp {
            smtp.validate("smtp")?;
        }
        if self.username.trim().is_empty() {
            return Err(invalid("username must not be empty"));
        }
        if has_line_break(&self.username) {
            return Err(invalid("username must not contain line breaks"));
        }
        if !is_plausible_address(self.sender_address()) {
            return Err(invalid(
                "from_address (or username) must be an email address",
            ));
        }
        if let Some(name) = &self.display_name {
            if has_line_break(name) {
                return Err(invalid("display_name must not contain line breaks"));
            }
        }
        if self.folders.is_empty() {
            return Err(invalid("folders must not be empty"));
        }
        for folder in self
            .folders
            .iter()
            .chain(std::iter::once(&self.drafts_folder))
        {
            if folder.trim().is_empty() || folder.chars().any(char::is_control) {
                return Err(invalid(
                    "folder names must be non-empty and free of control characters",
                ));
            }
        }
        if self.password_secret_key.trim().is_empty() {
            return Err(invalid("password_secret_key must not be empty"));
        }
        for (name, secs) in [
            ("connect_timeout_secs", self.connect_timeout_secs),
            ("io_timeout_secs", self.io_timeout_secs),
        ] {
            if secs == 0 || secs > MAX_TIMEOUT_SECS {
                return Err(invalid(&format!(
                    "{name} must be within 1..={MAX_TIMEOUT_SECS}"
                )));
            }
        }
        if self.max_messages_per_pull == 0 || self.max_messages_per_pull > MAX_MESSAGES_LIMIT {
            return Err(invalid(&format!(
                "max_messages_per_pull must be within 1..={MAX_MESSAGES_LIMIT}"
            )));
        }
        if self.initial_backfill > MAX_MESSAGES_LIMIT {
            return Err(invalid(&format!(
                "initial_backfill must be within 0..={MAX_MESSAGES_LIMIT}"
            )));
        }
        if self.max_message_bytes < 1024 || self.max_message_bytes > MAX_MESSAGE_BYTES_LIMIT {
            return Err(invalid(&format!(
                "max_message_bytes must be within 1024..={MAX_MESSAGE_BYTES_LIMIT}"
            )));
        }
        if self.max_body_chars == 0 {
            return Err(invalid("max_body_chars must be greater than zero"));
        }
        Ok(())
    }
}

/// Top-level configuration for [`crate::ImapConnector`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ImapConnectorConfig {
    /// Optional fallback mailbox used for tenants without an explicit binding.
    pub default_target: Option<ImapConfig>,
    /// Per-tenant mailbox bindings.
    pub targets: BTreeMap<TenantKey, ImapConfig>,
}

impl ImapConnectorConfig {
    /// Creates an empty configuration (bind tenants later with [`crate::ImapConnector::bind_tenant_target`]).
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the fallback mailbox.
    #[must_use]
    pub fn with_default_target(mut self, target: ImapConfig) -> Self {
        self.default_target = Some(target);
        self
    }

    /// Binds a per-tenant mailbox.
    #[must_use]
    pub fn with_tenant_target(mut self, tenant: TenantKey, target: ImapConfig) -> Self {
        self.targets.insert(tenant, target);
        self
    }

    /// Validates every mailbox configuration.
    ///
    /// # Errors
    ///
    /// Returns [`ImapError::InvalidConfig`] on the first invalid tenant or mailbox.
    pub fn validate(&self) -> Result<(), ImapError> {
        if let Some(default) = &self.default_target {
            default.validate()?;
        }
        for (tenant, target) in &self.targets {
            tenant
                .validate()
                .map_err(|err| ImapError::InvalidConfig(err.to_string()))?;
            target.validate()?;
        }
        Ok(())
    }
}

fn invalid(message: &str) -> ImapError {
    ImapError::InvalidConfig(message.to_owned())
}

pub(crate) fn has_line_break(value: &str) -> bool {
    value.contains(['\r', '\n'])
}

/// Minimal structural check for a bare `local@domain` address (no display name, no brackets).
pub(crate) fn is_plausible_address(value: &str) -> bool {
    let Some((local, domain)) = value.rsplit_once('@') else {
        return false;
    };
    !local.is_empty()
        && !domain.is_empty()
        && !domain.starts_with('.')
        && !domain.ends_with('.')
        && !value
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '<' | '>' | ',' | ';'))
}

fn parse_scope_folders(scope: &Value) -> Result<Vec<String>, ImapError> {
    let list = match scope {
        Value::Null => return Ok(Vec::new()),
        Value::Array(items) => items,
        Value::Object(map) => match map.get("folders") {
            None | Some(Value::Null) => return Ok(Vec::new()),
            Some(Value::Array(items)) => items,
            Some(_) => return Err(invalid("scope.folders must be an array of strings")),
        },
        _ => {
            return Err(invalid(
                "scope must be {\"folders\": [...]} or an array of folder names",
            ));
        }
    };
    let mut folders = Vec::with_capacity(list.len());
    for item in list {
        let Some(name) = item.as_str() else {
            return Err(invalid("scope folders must be strings"));
        };
        let name = name.trim();
        if !name.is_empty() && !folders.iter().any(|f: &String| f == name) {
            folders.push(name.to_owned());
        }
    }
    Ok(folders)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn presets_are_tls_and_valid() {
        for preset in [ImapPreset::Gmail, ImapPreset::ICloud, ImapPreset::Fastmail] {
            let cfg = ImapConfig::preset(preset, "alice@example.com");
            cfg.validate().expect("preset validates");
            assert_eq!(cfg.folders, vec!["INBOX".to_owned()]);
        }
        let icloud = ImapConfig::preset(ImapPreset::ICloud, "alice@example.com");
        assert_eq!(icloud.smtp.as_ref().map(|s| s.tls), Some(TlsMode::StartTls));
        assert_eq!(
            ImapConfig::preset(ImapPreset::Gmail, "a@example.com").drafts_folder,
            "[Gmail]/Drafts"
        );
    }

    #[test]
    fn custom_requires_host_and_bounds() {
        let blank = ImapConfig::preset(ImapPreset::Custom, "alice@example.com");
        assert!(blank.validate().is_err());

        let cfg = ImapConfig::custom(
            "alice@example.com",
            ServerEndpoint::new("mail.example.com", 993, TlsMode::Implicit),
            Some(ServerEndpoint::new(
                "mail.example.com",
                587,
                TlsMode::StartTls,
            )),
        );
        cfg.validate().expect("custom validates");
        assert!(
            cfg.clone()
                .with_max_messages_per_pull(0)
                .validate()
                .is_err()
        );
        assert!(cfg.clone().with_max_message_bytes(10).validate().is_err());
        assert!(cfg.clone().with_timeouts(0, 10).validate().is_err());
        assert!(cfg.clone().with_folders(["IN\r\nBOX"]).validate().is_err());
        assert!(
            ImapConfig::custom(
                "alice",
                ServerEndpoint::new("mail.example.com", 993, TlsMode::Implicit),
                None
            )
            .validate()
            .is_err(),
            "username without @ needs an explicit from_address"
        );
    }

    #[test]
    fn scope_shapes() {
        let mut cfg = ImapConfig::preset(ImapPreset::Fastmail, "alice@example.com");
        cfg.apply_scope(&json!({"folders": ["INBOX", "Receipts", "INBOX"]}))
            .expect("object scope");
        assert_eq!(cfg.folders, vec!["INBOX", "Receipts"]);
        cfg.apply_scope(&json!(["Archive"])).expect("array scope");
        assert_eq!(cfg.folders, vec!["Archive"]);
        cfg.apply_scope(&Value::Null).expect("reset");
        assert_eq!(cfg.folders, vec!["INBOX"]);
        assert!(cfg.apply_scope(&json!({"folders": [1]})).is_err());
        assert!(cfg.apply_scope(&json!("INBOX")).is_err());
    }

    #[test]
    fn manifest_validates_with_groups() {
        let manifest = imap_manifest();
        manifest.validate().expect("valid manifest");
        assert_eq!(manifest.id, "imap");
        assert_eq!(manifest.category.as_deref(), Some("mail_chat"));
        let ids: Vec<_> = manifest
            .action_groups
            .iter()
            .map(|g| g.id.as_str())
            .collect();
        assert_eq!(ids, ["read_mail", "draft_mail", "send_mail"]);
        assert!(!manifest.action_groups[0].mutating);
        assert!(manifest.action_groups[2].mutating);
        assert_eq!(action_group_for("send_email"), Some("send_mail"));
        assert_eq!(action_group_for("create_draft"), Some("draft_mail"));
        assert_eq!(action_group_for("delete_everything"), None);
    }
}
