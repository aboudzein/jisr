//! Configuration, `OAuth` presets, action groups, and manifest metadata for
//! `opensecond-connector-google-drive`.

use std::collections::BTreeMap;

use opensecond_connector_core::{
    ActionGroupSpec, ActionPolicyDefault, AuthFlow, Capabilities, ConnectorManifest, TenantKey,
};
use opensecond_connector_oauth::{DEFAULT_OAUTH_ACCESS_TOKEN_KEY, OAuthProviderConfig};
use serde_json::Value;

use crate::error::GoogleDriveError;

/// Canonical source identifier stamped onto Google Drive [`opensecond_connector_core::SignalEvent`] items.
pub const GOOGLE_DRIVE_SOURCE: &str = "google-drive";

/// Default Google Drive `REST` v3 metadata base `URL`.
pub const DEFAULT_API_BASE_URL: &str = "https://www.googleapis.com/drive/v3";

/// Default Google Drive `REST` v3 media upload base `URL`.
pub const DEFAULT_UPLOAD_BASE_URL: &str = "https://www.googleapis.com/upload/drive/v3";

/// Default [`opensecond_connector_core::SecretStore`] key used to read the `OAuth` bearer token.
///
/// Equal to [`opensecond_connector_oauth::DEFAULT_OAUTH_ACCESS_TOKEN_KEY`], so an
/// [`opensecond_connector_oauth::OAuthSecretStore`] serves lock-fenced refreshed tokens.
pub const DEFAULT_TOKEN_SECRET_KEY: &str = DEFAULT_OAUTH_ACCESS_TOKEN_KEY;

/// Default `HTTP` timeout per request in seconds.
pub const DEFAULT_REQUEST_TIMEOUT_SECS: u64 = 30;

/// Default `pageSize` passed to `changes.list` and `files.list`.
pub const DEFAULT_PAGE_SIZE: u32 = 100;

/// Default number of recently modified files emitted on the very first pull.
pub const DEFAULT_INITIAL_BACKFILL: u32 = 25;

/// Upper bound for [`GoogleDriveTargetConfig::initial_backfill`].
pub const MAX_INITIAL_BACKFILL: u32 = 1000;

/// Default cap on bytes returned by `read_file` (1 MiB).
pub const DEFAULT_MAX_CONTENT_BYTES: usize = 1024 * 1024;

/// Upper bound for [`GoogleDriveTargetConfig::max_content_bytes`] (10 MiB).
pub const MAX_CONTENT_BYTES_LIMIT: usize = 10 * 1024 * 1024;

/// Upper bound on scoped folders per tenant.
pub const MAX_SCOPE_FOLDERS: usize = 50;

/// Default `User-Agent` header.
pub const DEFAULT_USER_AGENT: &str = "opensecond-connector-google-drive/0.1";

/// Read-only Drive `OAuth` scope (list, read, export, changes).
pub const DRIVE_READONLY_SCOPE: &str = "https://www.googleapis.com/auth/drive.readonly";

/// Per-file Drive `OAuth` scope (files created or opened by this app).
pub const DRIVE_FILE_SCOPE: &str = "https://www.googleapis.com/auth/drive.file";

/// Full Drive `OAuth` scope (required for updating, sharing, or trashing arbitrary files).
pub const DRIVE_FULL_SCOPE: &str = "https://www.googleapis.com/auth/drive";

/// All Drive `OAuth` scopes understood by this connector, narrowest first.
pub const GOOGLE_DRIVE_SCOPES: [&str; 3] =
    [DRIVE_READONLY_SCOPE, DRIVE_FILE_SCOPE, DRIVE_FULL_SCOPE];

/// Action group for non-mutating reads (`list_files`, `search_files`, `get_file`, `read_file`).
pub const READ_FILES_GROUP: &str = "read_files";

/// Action group for document writes (`create_doc`, `update_doc`).
pub const WRITE_FILES_GROUP: &str = "write_files";

/// Action group for permission grants (`share_file`).
pub const SHARE_FILES_GROUP: &str = "share_files";

/// Action group for moving files to the trash (`trash_file`).
pub const DELETE_FILES_GROUP: &str = "delete_files";

/// Builds the shared Google `OAuth2` provider preset with Drive scopes.
///
/// Register the result on an [`opensecond_connector_oauth::OAuthManager`] (the same manager
/// used for Gmail and Google Calendar) and wrap it in an
/// [`opensecond_connector_oauth::OAuthSecretStore`]: the connector then always reads a fresh
/// token under the manager's single-flight refresh lock.
pub fn google_drive_oauth_provider(
    client_id: impl Into<String>,
    client_secret: impl Into<String>,
    redirect_uri: impl Into<String>,
    scopes: impl IntoIterator<Item = impl Into<String>>,
) -> OAuthProviderConfig {
    OAuthProviderConfig::google(client_id, client_secret, redirect_uri, scopes)
}

/// Maps an action verb to its manifest action group id, or `None` if unsupported.
pub fn action_group_for(action: &str) -> Option<&'static str> {
    match action {
        "list_files" | "search_files" | "get_file" | "read_file" => Some(READ_FILES_GROUP),
        "create_doc" | "update_doc" => Some(WRITE_FILES_GROUP),
        "share_file" => Some(SHARE_FILES_GROUP),
        "trash_file" => Some(DELETE_FILES_GROUP),
        _ => None,
    }
}

/// Returns the declarative onboarding manifest for Google Drive.
pub fn google_drive_manifest() -> ConnectorManifest {
    ConnectorManifest::new(
        GOOGLE_DRIVE_SOURCE,
        "Google Drive",
        "Incremental Google Drive Changes API bridge with folder scopes, file read/export, and document actions",
        AuthFlow::OAuth2Pkce,
    )
    .with_capabilities(Capabilities {
        read: true,
        watch: false,
        act: true,
    })
    .with_setup_steps([
        "Connect Google Drive via Google OAuth2 authorization",
        "Grant drive.readonly for reading, or drive for document edits and sharing",
        "Optionally pick the folders to follow (for example Documents and Receipts)",
    ])
    .with_category("files_docs")
    .with_action_group(ActionGroupSpec::read(
        READ_FILES_GROUP,
        "Read files",
        "List, search, and read or export the contents of Drive files.",
    ))
    .with_action_group(ActionGroupSpec::mutating(
        WRITE_FILES_GROUP,
        "Create and edit documents",
        "Create new Google Docs or update the name and contents of existing files.",
    ))
    .with_action_group(ActionGroupSpec::mutating(
        SHARE_FILES_GROUP,
        "Share files",
        "Grant another person reader, commenter, or writer access to a file.",
    ))
    .with_action_group(
        ActionGroupSpec::mutating(
            DELETE_FILES_GROUP,
            "Move files to trash",
            "Move a file to the Drive trash (never permanently deletes).",
        )
        .with_default_policy(ActionPolicyDefault::Never),
    )
    .with_starter_prompt("Find my 2026 W-2 and 1099 forms in Drive")
    .with_starter_prompt("Summarize the latest doc in my Receipts folder")
    .with_starter_prompt("Draft a packing list doc for our Vancouver trip")
    .with_starter_prompt("Which files in Documents changed this week?")
}

/// Per-tenant Google Drive settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GoogleDriveTargetConfig {
    /// Account email stamped on events (`None` discovers it from `about.get`).
    pub account_email: Option<String>,
    /// Folder IDs or exact folder names to follow (empty follows the whole Drive).
    ///
    /// Only direct children of each folder (and the folder itself) are emitted.
    pub folders: Vec<String>,
    /// Page size for `changes.list` and `files.list` (`1..=1000`).
    pub page_size: u32,
    /// Recently modified files emitted on the first pull (`0..=1000`).
    pub initial_backfill: u32,
    /// Maximum bytes returned by `read_file` (`1..=10 MiB`).
    pub max_content_bytes: usize,
    /// Logical key in [`opensecond_connector_core::SecretStore`] holding the `OAuth` access token.
    pub token_secret_key: String,
}

impl Default for GoogleDriveTargetConfig {
    fn default() -> Self {
        Self {
            account_email: None,
            folders: Vec::new(),
            page_size: DEFAULT_PAGE_SIZE,
            initial_backfill: DEFAULT_INITIAL_BACKFILL,
            max_content_bytes: DEFAULT_MAX_CONTENT_BYTES,
            token_secret_key: DEFAULT_TOKEN_SECRET_KEY.to_owned(),
        }
    }
}

impl GoogleDriveTargetConfig {
    /// Creates a target following the whole Drive with default limits.
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the account email stamped on emitted events.
    #[must_use]
    pub fn with_account_email(mut self, email: impl Into<String>) -> Self {
        self.account_email = Some(email.into());
        self
    }

    /// Replaces the followed folders (IDs or exact names).
    #[must_use]
    pub fn with_folders<I, S>(mut self, folders: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.folders = folders.into_iter().map(Into::into).collect();
        self
    }

    /// Overrides the page size.
    #[must_use]
    pub const fn with_page_size(mut self, page_size: u32) -> Self {
        self.page_size = page_size;
        self
    }

    /// Overrides the first-pull backfill size.
    #[must_use]
    pub const fn with_initial_backfill(mut self, count: u32) -> Self {
        self.initial_backfill = count;
        self
    }

    /// Overrides the `read_file` byte cap.
    #[must_use]
    pub const fn with_max_content_bytes(mut self, bytes: usize) -> Self {
        self.max_content_bytes = bytes;
        self
    }

    /// Overrides the [`opensecond_connector_core::SecretStore`] key used for `OAuth` bearer tokens.
    #[must_use]
    pub fn with_token_secret_key(mut self, key: impl Into<String>) -> Self {
        self.token_secret_key = key.into();
        self
    }

    /// Replaces [`Self::folders`] from a `ConnectionMeta.scope` value.
    ///
    /// Accepted shapes: `{"folders": ["Documents", "1AbC..."]}`, `["Documents"]`,
    /// or `null` / `{}` (follow the whole Drive).
    ///
    /// # Errors
    ///
    /// Returns [`GoogleDriveError::InvalidConfig`] for any other shape, non-string or blank
    /// entries, or more than [`MAX_SCOPE_FOLDERS`] folders.
    pub fn apply_scope(&mut self, scope: &Value) -> Result<(), GoogleDriveError> {
        let list = match scope {
            Value::Null => {
                self.folders.clear();
                return Ok(());
            }
            Value::Array(items) => items,
            Value::Object(map) => match map.get("folders") {
                None | Some(Value::Null) => {
                    self.folders.clear();
                    return Ok(());
                }
                Some(Value::Array(items)) => items,
                Some(_) => {
                    return Err(GoogleDriveError::InvalidConfig(
                        "scope.folders must be an array of strings".to_owned(),
                    ));
                }
            },
            _ => {
                return Err(GoogleDriveError::InvalidConfig(
                    "scope must be an object with `folders` or an array of strings".to_owned(),
                ));
            }
        };
        let mut folders = Vec::with_capacity(list.len());
        for item in list {
            match item.as_str().map(str::trim) {
                Some(name) if !name.is_empty() => {
                    if !folders.iter().any(|f: &String| f == name) {
                        folders.push(name.to_owned());
                    }
                }
                _ => {
                    return Err(GoogleDriveError::InvalidConfig(
                        "scope folders must be non-empty strings".to_owned(),
                    ));
                }
            }
        }
        if folders.len() > MAX_SCOPE_FOLDERS {
            return Err(GoogleDriveError::InvalidConfig(format!(
                "scope may list at most {MAX_SCOPE_FOLDERS} folders"
            )));
        }
        self.folders = folders;
        Ok(())
    }

    /// Validates target settings.
    ///
    /// # Errors
    ///
    /// Returns [`GoogleDriveError::InvalidConfig`] if any field is out of range or blank.
    pub fn validate(&self) -> Result<(), GoogleDriveError> {
        let invalid = |msg: &str| Err(GoogleDriveError::InvalidConfig(msg.to_owned()));
        if self.token_secret_key.trim().is_empty() {
            return invalid("token_secret_key must not be empty");
        }
        if self.page_size == 0 || self.page_size > 1000 {
            return invalid("page_size must be within 1..=1000");
        }
        if self.initial_backfill > MAX_INITIAL_BACKFILL {
            return invalid("initial_backfill must be within 0..=1000");
        }
        if self.max_content_bytes == 0 || self.max_content_bytes > MAX_CONTENT_BYTES_LIMIT {
            return invalid("max_content_bytes must be within 1..=10485760");
        }
        if self.folders.len() > MAX_SCOPE_FOLDERS {
            return invalid("too many scoped folders");
        }
        if self.folders.iter().any(|f| f.trim().is_empty()) {
            return invalid("scoped folder entries must not be empty");
        }
        if self
            .account_email
            .as_deref()
            .is_some_and(|e| e.trim().is_empty())
        {
            return invalid("account_email must not be blank when set");
        }
        Ok(())
    }
}

/// Top-level configuration for [`crate::GoogleDriveConnector`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GoogleDriveConnectorConfig {
    /// Metadata `API` base `URL` (override for mock servers in tests).
    pub api_base_url: String,
    /// Media upload `API` base `URL` (override for mock servers in tests).
    pub upload_base_url: String,
    /// `HTTP` timeout per request in seconds.
    pub request_timeout_secs: u64,
    /// `User-Agent` header value.
    pub user_agent: String,
    /// Optional fallback target configuration.
    pub default_target: Option<GoogleDriveTargetConfig>,
    /// Per-tenant target overrides.
    pub targets: BTreeMap<TenantKey, GoogleDriveTargetConfig>,
}

impl Default for GoogleDriveConnectorConfig {
    fn default() -> Self {
        Self {
            api_base_url: DEFAULT_API_BASE_URL.to_owned(),
            upload_base_url: DEFAULT_UPLOAD_BASE_URL.to_owned(),
            request_timeout_secs: DEFAULT_REQUEST_TIMEOUT_SECS,
            user_agent: DEFAULT_USER_AGENT.to_owned(),
            default_target: Some(GoogleDriveTargetConfig::default()),
            targets: BTreeMap::new(),
        }
    }
}

impl GoogleDriveConnectorConfig {
    /// Creates a configuration with default Google Drive v3 endpoints.
    pub fn new() -> Self {
        Self::default()
    }

    /// Overrides both the metadata and upload base `URL`s with one root.
    ///
    /// Metadata calls go to `{root}` and uploads to `{root}/upload`, which keeps a
    /// single mock server sufficient for offline tests.
    #[must_use]
    pub fn with_base_url(mut self, root: impl Into<String>) -> Self {
        let root = root.into();
        let trimmed = root.trim().trim_end_matches('/');
        self.upload_base_url = format!("{trimmed}/upload");
        trimmed.clone_into(&mut self.api_base_url);
        self
    }

    /// Overrides the metadata `API` base `URL`.
    #[must_use]
    pub fn with_api_base_url(mut self, url: impl Into<String>) -> Self {
        self.api_base_url = url.into();
        self
    }

    /// Overrides the media upload base `URL`.
    #[must_use]
    pub fn with_upload_base_url(mut self, url: impl Into<String>) -> Self {
        self.upload_base_url = url.into();
        self
    }

    /// Overrides the request timeout.
    #[must_use]
    pub const fn with_request_timeout_secs(mut self, secs: u64) -> Self {
        self.request_timeout_secs = secs;
        self
    }

    /// Overrides the default target configuration.
    #[must_use]
    pub fn with_default_target(mut self, target: GoogleDriveTargetConfig) -> Self {
        self.default_target = Some(target);
        self
    }

    /// Binds a per-tenant target override.
    #[must_use]
    pub fn with_tenant_target(
        mut self,
        tenant: TenantKey,
        target: GoogleDriveTargetConfig,
    ) -> Self {
        self.targets.insert(tenant, target);
        self
    }

    /// Validates connector and tenant target settings.
    ///
    /// # Errors
    ///
    /// Returns [`GoogleDriveError::InvalidConfig`] on invalid settings.
    pub fn validate(&self) -> Result<(), GoogleDriveError> {
        for (name, url) in [
            ("api_base_url", &self.api_base_url),
            ("upload_base_url", &self.upload_base_url),
        ] {
            let parsed = url::Url::parse(url.trim()).map_err(|err| {
                GoogleDriveError::InvalidConfig(format!("{name} is not a valid URL: {err}"))
            })?;
            if !matches!(parsed.scheme(), "https" | "http") {
                return Err(GoogleDriveError::InvalidConfig(format!(
                    "{name} must use http or https"
                )));
            }
        }
        if self.request_timeout_secs == 0 {
            return Err(GoogleDriveError::InvalidConfig(
                "request_timeout_secs must be greater than zero".to_owned(),
            ));
        }
        if let Some(default) = &self.default_target {
            default.validate()?;
        }
        for (tenant, target) in &self.targets {
            tenant
                .validate()
                .map_err(|err| GoogleDriveError::InvalidConfig(err.to_string()))?;
            target.validate()?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn manifest_is_valid_and_declares_groups() {
        let manifest = google_drive_manifest();
        manifest.validate().expect("valid manifest");
        assert_eq!(manifest.id, "google-drive");
        assert_eq!(manifest.category.as_deref(), Some("files_docs"));
        let policy = |id: &str| {
            manifest
                .action_groups
                .iter()
                .find(|g| g.id == id)
                .map(|g| (g.default_policy, g.mutating))
        };
        assert_eq!(
            policy("read_files"),
            Some((ActionPolicyDefault::Allow, false))
        );
        assert_eq!(
            policy("write_files"),
            Some((ActionPolicyDefault::Ask, true))
        );
        assert_eq!(
            policy("share_files"),
            Some((ActionPolicyDefault::Ask, true))
        );
        assert_eq!(
            policy("delete_files"),
            Some((ActionPolicyDefault::Never, true))
        );
        assert_eq!(manifest.starter_prompts.len(), 4);
    }

    #[test]
    fn every_action_maps_to_a_declared_group() {
        let manifest = google_drive_manifest();
        for action in [
            "list_files",
            "search_files",
            "get_file",
            "read_file",
            "create_doc",
            "update_doc",
            "share_file",
            "trash_file",
        ] {
            let group = action_group_for(action).expect("mapped");
            assert!(manifest.action_groups.iter().any(|g| g.id == group));
        }
        assert_eq!(action_group_for("delete_forever"), None);
    }

    #[test]
    fn apply_scope_accepts_object_array_and_null() {
        let mut target = GoogleDriveTargetConfig::new();
        target
            .apply_scope(&json!({"folders": ["Documents", "Receipts", "Documents"]}))
            .expect("object");
        assert_eq!(target.folders, vec!["Documents", "Receipts"]);
        target.apply_scope(&json!(["1AbCfolder"])).expect("array");
        assert_eq!(target.folders, vec!["1AbCfolder"]);
        target.apply_scope(&Value::Null).expect("null");
        assert_eq!(target.folders, Vec::<String>::new());
        assert!(target.apply_scope(&json!({"folders": [1]})).is_err());
        assert!(target.apply_scope(&json!("Documents")).is_err());
        assert!(target.apply_scope(&json!([" "])).is_err());
    }

    #[test]
    fn validation_bounds() {
        assert!(GoogleDriveTargetConfig::new().validate().is_ok());
        assert!(
            GoogleDriveTargetConfig::new()
                .with_page_size(0)
                .validate()
                .is_err()
        );
        assert!(
            GoogleDriveTargetConfig::new()
                .with_initial_backfill(5000)
                .validate()
                .is_err()
        );
        assert!(
            GoogleDriveTargetConfig::new()
                .with_max_content_bytes(0)
                .validate()
                .is_err()
        );
        assert!(
            GoogleDriveConnectorConfig::new()
                .with_api_base_url("not a url")
                .validate()
                .is_err()
        );
        let cfg = GoogleDriveConnectorConfig::new().with_base_url("http://127.0.0.1:9/");
        assert_eq!(cfg.api_base_url, "http://127.0.0.1:9");
        assert_eq!(cfg.upload_base_url, "http://127.0.0.1:9/upload");
    }
}
