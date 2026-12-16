//! [`GoogleDriveConnector`] implementing [`IngestConnector`], [`ActionConnector`], and
//! [`DiscoveryConnector`] over the Google Drive `REST` v3 `API`.

use std::collections::BTreeMap;
use std::fmt;
use std::fmt::Write as _;
use std::sync::{PoisonError, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use opensecond_connector_core::{
    ActionConnector, ActionReceipt, ActionRequest, BoxFuture, ConnectorError, ConnectorManifest,
    Cursor, DiscoveredResource, DiscoveryConnector, DiscoverySummary, IngestConnector, SecretError,
    SecretStore, SyncBatch, TenantKey, Timestamp,
};
use reqwest::header::{CONTENT_TYPE, HeaderMap, RETRY_AFTER};
use reqwest::{Client, Method, RequestBuilder, StatusCode};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::config::{
    GoogleDriveConnectorConfig, GoogleDriveTargetConfig, action_group_for, google_drive_manifest,
};
use crate::cursor::DriveCursor;
use crate::error::GoogleDriveError;
use crate::normalize::{
    ChangeType, DriveChange, DriveFile, FILE_FIELDS, FOLDER_MIME_TYPE, GOOGLE_DOC_MIME_TYPE,
    normalize_file, normalize_removed,
};

/// `appProperties` key recording the hashed idempotency key of documents created by `create_doc`.
pub const IDEMPOTENCY_APP_PROPERTY: &str = "opensecond_idem";

/// Maximum number of top-level folders whose children are counted during discovery.
pub const DISCOVERY_FOLDER_SAMPLE: usize = 10;

const MAX_ERROR_BODY_CHARS: usize = 512;

#[derive(Debug, Clone)]
struct ResolvedScope {
    folders: Vec<String>,
    ids: Vec<String>,
}

/// Google Drive `REST` v3 connector supporting Changes `API` pulls, discovery, and file actions.
pub struct GoogleDriveConnector {
    manifest: ConnectorManifest,
    client: Client,
    api_base_url: String,
    upload_base_url: String,
    default_target: Option<GoogleDriveTargetConfig>,
    targets: RwLock<BTreeMap<TenantKey, GoogleDriveTargetConfig>>,
    scope_cache: RwLock<BTreeMap<TenantKey, ResolvedScope>>,
    account_cache: RwLock<BTreeMap<TenantKey, String>>,
}

impl fmt::Debug for GoogleDriveConnector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let count = self
            .targets
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .len();
        f.debug_struct("GoogleDriveConnector")
            .field("manifest_id", &self.manifest.id)
            .field("api_base_url", &self.api_base_url)
            .field("upload_base_url", &self.upload_base_url)
            .field("target_count", &count)
            .finish_non_exhaustive()
    }
}

impl GoogleDriveConnector {
    /// Constructs a [`GoogleDriveConnector`] from a validated configuration.
    ///
    /// # Errors
    ///
    /// Returns [`GoogleDriveError`] if validation or `HTTP` client construction fails.
    pub fn new(config: GoogleDriveConnectorConfig) -> Result<Self, GoogleDriveError> {
        config.validate()?;
        let client = Client::builder()
            .timeout(Duration::from_secs(config.request_timeout_secs))
            .user_agent(config.user_agent.clone())
            .build()
            .map_err(|err| GoogleDriveError::HttpClient(err.to_string()))?;
        Ok(Self {
            manifest: google_drive_manifest(),
            client,
            api_base_url: config.api_base_url.trim().trim_end_matches('/').to_owned(),
            upload_base_url: config
                .upload_base_url
                .trim()
                .trim_end_matches('/')
                .to_owned(),
            default_target: config.default_target,
            targets: RwLock::new(config.targets),
            scope_cache: RwLock::new(BTreeMap::new()),
            account_cache: RwLock::new(BTreeMap::new()),
        })
    }

    /// Binds or replaces a per-tenant [`GoogleDriveTargetConfig`].
    ///
    /// # Errors
    ///
    /// Returns [`GoogleDriveError::InvalidConfig`] if `tenant` or `target` fails validation.
    pub fn bind_tenant_target(
        &self,
        tenant: TenantKey,
        target: GoogleDriveTargetConfig,
    ) -> Result<(), GoogleDriveError> {
        tenant
            .validate()
            .map_err(|err| GoogleDriveError::InvalidConfig(err.to_string()))?;
        target.validate()?;
        self.scope_cache
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&tenant);
        self.targets
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(tenant, target);
        Ok(())
    }

    /// Applies a `ConnectionMeta.scope` value (`{"folders": [...]}` or `[...]`) to `tenant`.
    ///
    /// Starts from the tenant's current target (or the default target) and replaces its folders.
    ///
    /// # Errors
    ///
    /// Returns [`GoogleDriveError::InvalidConfig`] for an invalid tenant, scope shape, or
    /// when no target exists for `tenant`.
    pub fn bind_tenant_scope(
        &self,
        tenant: TenantKey,
        scope: &Value,
    ) -> Result<(), GoogleDriveError> {
        let mut target = self
            .resolve_target(&tenant)
            .map_err(|err| GoogleDriveError::InvalidConfig(err.message))?;
        target.apply_scope(scope)?;
        self.bind_tenant_target(tenant, target)
    }

    fn resolve_target(
        &self,
        tenant: &TenantKey,
    ) -> Result<GoogleDriveTargetConfig, ConnectorError> {
        let guard = self.targets.read().unwrap_or_else(PoisonError::into_inner);
        if let Some(target) = guard.get(tenant) {
            return Ok(target.clone());
        }
        drop(guard);
        self.default_target.clone().ok_or_else(|| {
            ConnectorError::fatal(format!(
                "no Google Drive target configured for tenant `{tenant}`"
            ))
        })
    }

    async fn resolve_token(
        &self,
        tenant: &TenantKey,
        target: &GoogleDriveTargetConfig,
        secrets: &dyn SecretStore,
    ) -> Result<String, ConnectorError> {
        match secrets.get_secret(tenant, &target.token_secret_key).await {
            Ok(tok) if !tok.trim().is_empty() => Ok(tok),
            Ok(_) => Err(ConnectorError::auth_expired(format!(
                "empty Google Drive access token for `{tenant}`"
            ))),
            Err(SecretError::NotFound { key, .. }) => Err(ConnectorError::auth_expired(format!(
                "missing Google Drive secret `{key}` for `{tenant}`"
            ))),
            Err(SecretError::Backend(msg)) => Err(ConnectorError::transient(format!(
                "secret store failure reading `{}`: {msg}",
                target.token_secret_key
            ))),
        }
    }

    async fn resolve_account(
        &self,
        tenant: &TenantKey,
        target: &GoogleDriveTargetConfig,
        token: &str,
    ) -> Result<String, ConnectorError> {
        if let Some(email) = &target.account_email {
            return Ok(email.trim().to_ascii_lowercase());
        }
        if let Some(cached) = self
            .account_cache
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(tenant)
        {
            return Ok(cached.clone());
        }
        let about = self.fetch_about(token).await?;
        let email = about
            .user
            .and_then(|u| u.email_address)
            .map(|e| e.trim().to_ascii_lowercase())
            .filter(|e| !e.is_empty())
            .ok_or_else(|| {
                ConnectorError::fatal("Google Drive about.get returned no user email")
            })?;
        self.account_cache
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(tenant.clone(), email.clone());
        Ok(email)
    }

    async fn fetch_about(&self, token: &str) -> Result<AboutResponse, ConnectorError> {
        let url = self.api_url("/about", &[("fields", "user(displayName,emailAddress)")])?;
        self.send_json(Method::GET, &url, token, None, "about.get")
            .await
    }

    /// Resolves configured folder names/IDs to folder IDs (`None` = whole Drive).
    async fn resolve_scope(
        &self,
        tenant: &TenantKey,
        target: &GoogleDriveTargetConfig,
        token: &str,
    ) -> Result<Option<Vec<String>>, ConnectorError> {
        if target.folders.is_empty() {
            return Ok(None);
        }
        if let Some(cached) = self
            .scope_cache
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(tenant)
            && cached.folders == target.folders
        {
            return Ok(Some(cached.ids.clone()));
        }

        let mut ids: Vec<String> = Vec::new();
        let mut missing = Vec::new();
        for entry in &target.folders {
            let q = format!(
                "mimeType='{FOLDER_MIME_TYPE}' and trashed=false and name='{}'",
                escape_query(entry)
            );
            let url = self.api_url(
                "/files",
                &[("q", &q), ("pageSize", "100"), ("fields", "files(id)")],
            )?;
            let page: FileListResponse = self
                .send_json(Method::GET, &url, token, None, "files.list")
                .await?;
            if !page.files.is_empty() {
                for file in page.files {
                    if !ids.contains(&file.id) {
                        ids.push(file.id);
                    }
                }
                continue;
            }
            if looks_like_file_id(entry) {
                let url = self.api_url(
                    &format!("/files/{}", encode_segment(entry)),
                    &[("fields", "id,mimeType,trashed")],
                )?;
                match self
                    .send_json::<DriveFile>(Method::GET, &url, token, None, "files.get")
                    .await
                {
                    Ok(file) if file.is_folder() && file.trashed != Some(true) => {
                        if !ids.contains(&file.id) {
                            ids.push(file.id);
                        }
                        continue;
                    }
                    Ok(_) => {}
                    Err(err) if err.message.contains("HTTP 404") => {}
                    Err(err) => return Err(err),
                }
            }
            missing.push(entry.clone());
        }
        if ids.is_empty() {
            return Err(ConnectorError::fatal(format!(
                "none of the scoped Google Drive folders were found: {}",
                missing.join(", ")
            )));
        }
        self.scope_cache
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(
                tenant.clone(),
                ResolvedScope {
                    folders: target.folders.clone(),
                    ids: ids.clone(),
                },
            );
        Ok(Some(ids))
    }

    async fn pull_inner(
        &self,
        tenant: &TenantKey,
        cursor: Option<&Cursor>,
        secrets: &dyn SecretStore,
    ) -> Result<SyncBatch, ConnectorError> {
        tenant
            .validate()
            .map_err(|err| ConnectorError::fatal(err.to_string()))?;
        let target = self.resolve_target(tenant)?;
        let token = self.resolve_token(tenant, &target, secrets).await?;
        let now = Timestamp::now();
        let checkpoint = DriveCursor::decode(cursor)?;
        let account = self.resolve_account(tenant, &target, &token).await?;
        let scope = self.resolve_scope(tenant, &target, &token).await?;
        let ctx = PullContext {
            tenant,
            target: &target,
            token: &token,
            account: &account,
            scope: scope.as_deref(),
            now,
        };

        let Some(cp) = checkpoint else {
            return self.initial_pull(&ctx).await;
        };
        match self.changes_page(&ctx, &cp.page_token).await {
            Ok(batch) => Ok(batch),
            Err(ChangesOutcome::TokenExpired) => self.initial_pull(&ctx).await,
            Err(ChangesOutcome::Connector(err)) => Err(err),
        }
    }

    /// First pull (or recovery after an expired token): snapshot `startPageToken`, then
    /// emit a bounded backfill of recently modified files.
    async fn initial_pull(&self, ctx: &PullContext<'_>) -> Result<SyncBatch, ConnectorError> {
        let url = self.api_url("/changes/startPageToken", &[("fields", "startPageToken")])?;
        let start: StartPageTokenResponse = self
            .send_json(
                Method::GET,
                &url,
                ctx.token,
                None,
                "changes.getStartPageToken",
            )
            .await?;
        let start_token = start
            .start_page_token
            .filter(|t| !t.trim().is_empty())
            .ok_or_else(|| {
                ConnectorError::fatal("Google Drive returned an empty startPageToken")
            })?;

        let mut events = Vec::new();
        if ctx.target.initial_backfill > 0 {
            let mut q = format!("trashed=false and mimeType!='{FOLDER_MIME_TYPE}'");
            if let Some(ids) = ctx.scope {
                q.push_str(" and (");
                q.push_str(&parents_clause(ids));
                q.push(')');
            }
            let page_size = ctx.target.initial_backfill.to_string();
            let fields = format!("files({FILE_FIELDS})");
            let url = self.api_url(
                "/files",
                &[
                    ("q", &q),
                    ("orderBy", "modifiedTime desc"),
                    ("pageSize", &page_size),
                    ("fields", &fields),
                ],
            )?;
            let page: FileListResponse = self
                .send_json(Method::GET, &url, ctx.token, None, "files.list")
                .await?;
            events = page
                .files
                .iter()
                .rev()
                .map(|file| {
                    normalize_file(
                        ctx.tenant,
                        ctx.account,
                        file,
                        ChangeType::Backfill,
                        None,
                        ctx.now,
                    )
                })
                .collect();
        }
        Ok(SyncBatch::new(
            events,
            Some(DriveCursor::new(start_token).encode(ctx.now)?),
            false,
        ))
    }

    async fn changes_page(
        &self,
        ctx: &PullContext<'_>,
        page_token: &str,
    ) -> Result<SyncBatch, ChangesOutcome> {
        let page_size = ctx.target.page_size.to_string();
        let fields = format!(
            "nextPageToken,newStartPageToken,changes(changeType,removed,fileId,time,file({FILE_FIELDS}))"
        );
        let url = self.api_url(
            "/changes",
            &[
                ("pageToken", page_token),
                ("pageSize", &page_size),
                ("includeRemoved", "true"),
                ("spaces", "drive"),
                ("fields", &fields),
            ],
        )?;
        let resp = self
            .client
            .get(&url)
            .bearer_auth(ctx.token)
            .send()
            .await
            .map_err(|err| {
                ConnectorError::transient(format!("Google Drive changes.list failed: {err}"))
            })?;
        let status = resp.status();
        let headers = resp.headers().clone();
        let text = resp.text().await.unwrap_or_default();
        if status == StatusCode::NOT_FOUND
            || status == StatusCode::GONE
            || (status == StatusCode::BAD_REQUEST && text.contains("pageToken"))
        {
            return Err(ChangesOutcome::TokenExpired);
        }
        if !status.is_success() {
            return Err(
                classify_http_error(status, &headers, &text, ctx.now, "changes.list").into(),
            );
        }
        let page: ChangesListResponse = serde_json::from_str(&text).map_err(|err| {
            ConnectorError::fatal(format!("invalid Google Drive changes.list JSON: {err}"))
        })?;

        let mut events = Vec::new();
        for change in &page.changes {
            if change.change_type.as_deref().is_some_and(|t| t != "file") {
                continue;
            }
            if let (Some(file), false) = (&change.file, change.removed) {
                if file.is_folder() || !in_scope(file, ctx.scope) {
                    continue;
                }
                let kind = if file.trashed == Some(true) {
                    ChangeType::Trashed
                } else {
                    ChangeType::Updated
                };
                events.push(normalize_file(
                    ctx.tenant,
                    ctx.account,
                    file,
                    kind,
                    change.time.as_deref(),
                    ctx.now,
                ));
            } else {
                // Removed files carry no parents, so scoped connections cannot attribute them.
                if ctx.scope.is_some() {
                    continue;
                }
                let Some(file_id) = change
                    .file_id
                    .as_deref()
                    .or(change.file.as_ref().map(|f| f.id.as_str()))
                else {
                    continue;
                };
                events.push(normalize_removed(
                    ctx.tenant,
                    ctx.account,
                    file_id,
                    change.time.as_deref(),
                    ctx.now,
                ));
            }
        }

        let (next, has_more) = match (page.next_page_token, page.new_start_page_token) {
            (Some(next), _) if !next.trim().is_empty() => (next, true),
            (_, Some(start)) if !start.trim().is_empty() => (start, false),
            _ => (page_token.to_owned(), false),
        };
        Ok(SyncBatch::new(
            events,
            Some(DriveCursor::new(next).encode(ctx.now)?),
            has_more,
        ))
    }

    async fn execute_inner(
        &self,
        request: &ActionRequest,
        secrets: &dyn SecretStore,
    ) -> Result<ActionReceipt, ConnectorError> {
        request
            .tenant
            .validate()
            .map_err(|err| ConnectorError::fatal(err.to_string()))?;
        let Some(group) = action_group_for(&request.action) else {
            return Err(ConnectorError::fatal(format!(
                "unsupported Google Drive action `{}`",
                request.action
            )));
        };
        let target = self.resolve_target(&request.tenant)?;
        let token = self
            .resolve_token(&request.tenant, &target, secrets)
            .await?;
        let now = Timestamp::now();
        let payload = &request.payload;

        let mut receipt = match request.action.as_str() {
            "list_files" | "search_files" => {
                self.list_files(&token, payload, request.action == "search_files", now)
                    .await?
            }
            "get_file" => {
                let file = self
                    .get_file(&token, &required_str(payload, "file_id")?)
                    .await?;
                file_receipt(&file, now)
            }
            "read_file" => self.read_file(&token, &target, payload, now).await?,
            "create_doc" => self.create_doc(&token, request, now).await?,
            "update_doc" => self.update_doc(&token, payload, now).await?,
            "share_file" => self.share_file(&token, payload, now).await?,
            "trash_file" => {
                let file_id = required_str(payload, "file_id")?;
                let url = self.api_url(
                    &format!("/files/{}", encode_segment(&file_id)),
                    &[("fields", FILE_FIELDS)],
                )?;
                let file: DriveFile = self
                    .send_json(
                        Method::PATCH,
                        &url,
                        &token,
                        Some(json!({ "trashed": true })),
                        "files.update",
                    )
                    .await?;
                file_receipt(&file, now)
            }
            other => {
                return Err(ConnectorError::fatal(format!(
                    "unsupported Google Drive action `{other}`"
                )));
            }
        };
        receipt
            .metadata
            .insert("action_group".to_owned(), Value::String(group.to_owned()));
        Ok(receipt)
    }

    async fn get_file(&self, token: &str, file_id: &str) -> Result<DriveFile, ConnectorError> {
        let url = self.api_url(
            &format!("/files/{}", encode_segment(file_id)),
            &[("fields", FILE_FIELDS)],
        )?;
        self.send_json(Method::GET, &url, token, None, "files.get")
            .await
    }

    async fn list_files(
        &self,
        token: &str,
        payload: &Value,
        full_text: bool,
        now: Timestamp,
    ) -> Result<ActionReceipt, ConnectorError> {
        let mut clauses = vec!["trashed=false".to_owned()];
        if full_text {
            let text = optional_str(payload, "text")
                .or_else(|| optional_str(payload, "query"))
                .ok_or_else(|| ConnectorError::fatal("search_files requires `text`"))?;
            clauses.push(format!("fullText contains '{}'", escape_query(&text)));
        } else if let Some(name) = optional_str(payload, "query") {
            clauses.push(format!("name contains '{}'", escape_query(&name)));
        }
        if let Some(folder) = optional_str(payload, "folder_id") {
            clauses.push(format!("'{}' in parents", escape_query(&folder)));
        }
        if let Some(mime) = optional_str(payload, "mime_type") {
            clauses.push(format!("mimeType='{}'", escape_query(&mime)));
        }
        let q = clauses.join(" and ");
        let page_size = payload
            .get("page_size")
            .and_then(Value::as_u64)
            .unwrap_or(25)
            .clamp(1, 100)
            .to_string();
        let fields = format!("nextPageToken,files({FILE_FIELDS})");
        let mut params: Vec<(&str, &str)> =
            vec![("q", &q), ("pageSize", &page_size), ("fields", &fields)];
        // Drive rejects `orderBy` together with fullText search.
        if !full_text {
            params.push(("orderBy", "modifiedTime desc"));
        }
        let page_token = optional_str(payload, "page_token");
        if let Some(tok) = page_token.as_deref() {
            params.push(("pageToken", tok));
        }
        let url = self.api_url("/files", &params)?;
        let page: FileListResponse = self
            .send_json(Method::GET, &url, token, None, "files.list")
            .await?;
        let mut receipt = ActionReceipt::new(None, now);
        receipt.metadata.insert(
            "files".to_owned(),
            Value::Array(page.files.iter().map(DriveFile::to_summary_json).collect()),
        );
        receipt
            .metadata
            .insert("count".to_owned(), Value::from(page.files.len()));
        if let Some(next) = page.next_page_token {
            receipt
                .metadata
                .insert("next_page_token".to_owned(), Value::String(next));
        }
        Ok(receipt)
    }

    async fn read_file(
        &self,
        token: &str,
        target: &GoogleDriveTargetConfig,
        payload: &Value,
        now: Timestamp,
    ) -> Result<ActionReceipt, ConnectorError> {
        let file_id = required_str(payload, "file_id")?;
        let file = self.get_file(token, &file_id).await?;
        let mime = file.mime_type.clone().unwrap_or_default();
        let seg = encode_segment(&file.id);
        let (url, content_mime) = if mime.starts_with("application/vnd.google-apps.") {
            let export = optional_str(payload, "export_mime_type")
                .or_else(|| default_export_mime(&mime).map(ToOwned::to_owned))
                .ok_or_else(|| {
                    ConnectorError::fatal(format!(
                        "Google Drive file type `{mime}` cannot be exported as content"
                    ))
                })?;
            (
                self.api_url(&format!("/files/{seg}/export"), &[("mimeType", &export)])?,
                export,
            )
        } else {
            (
                self.api_url(&format!("/files/{seg}"), &[("alt", "media")])?,
                if mime.is_empty() {
                    "application/octet-stream".to_owned()
                } else {
                    mime.clone()
                },
            )
        };

        let (bytes, truncated) = self
            .download_bounded(&url, token, target.max_content_bytes, "files.export", now)
            .await?;
        let mut receipt = file_receipt(&file, now);
        receipt.metadata.insert(
            "content_mime_type".to_owned(),
            Value::String(content_mime.clone()),
        );
        receipt
            .metadata
            .insert("truncated".to_owned(), Value::Bool(truncated));
        receipt
            .metadata
            .insert("bytes_returned".to_owned(), Value::from(bytes.len()));
        if is_text_like(&content_mime) {
            receipt
                .metadata
                .insert("content".to_owned(), Value::String(utf8_prefix(&bytes)));
        } else {
            receipt.metadata.insert(
                "content_base64".to_owned(),
                Value::String(BASE64.encode(&bytes)),
            );
        }
        Ok(receipt)
    }

    async fn create_doc(
        &self,
        token: &str,
        request: &ActionRequest,
        now: Timestamp,
    ) -> Result<ActionReceipt, ConnectorError> {
        let payload = &request.payload;
        let name = required_str(payload, "name")?;
        let idem = idempotency_hash(&request.idempotency_key);

        // Idempotency: a retried request finds the document created by the first attempt.
        let q = format!(
            "trashed=false and appProperties has {{ key='{IDEMPOTENCY_APP_PROPERTY}' and value='{idem}' }}"
        );
        let fields = format!("files({FILE_FIELDS})");
        let url = self.api_url(
            "/files",
            &[("q", &q), ("pageSize", "1"), ("fields", &fields)],
        )?;
        let existing: FileListResponse = self
            .send_json(Method::GET, &url, token, None, "files.list")
            .await?;
        if let Some(file) = existing.files.first() {
            let mut receipt = file_receipt(file, now);
            receipt
                .metadata
                .insert("deduplicated".to_owned(), Value::Bool(true));
            return Ok(receipt);
        }

        let convert = payload
            .get("convert")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let mut metadata = Map::new();
        metadata.insert("name".to_owned(), Value::String(name));
        if convert {
            metadata.insert(
                "mimeType".to_owned(),
                Value::String(GOOGLE_DOC_MIME_TYPE.to_owned()),
            );
        }
        if let Some(parent) =
            optional_str(payload, "folder_id").or_else(|| optional_str(payload, "parent_id"))
        {
            metadata.insert("parents".to_owned(), json!([parent]));
        }
        if let Some(desc) = optional_str(payload, "description") {
            metadata.insert("description".to_owned(), Value::String(desc));
        }
        metadata.insert(
            "appProperties".to_owned(),
            json!({ IDEMPOTENCY_APP_PROPERTY: idem }),
        );
        let metadata = Value::Object(metadata);

        let file: DriveFile = if let Some(content) = payload.get("content").and_then(Value::as_str)
        {
            let media_type = optional_str(payload, "content_mime_type")
                .unwrap_or_else(|| "text/plain; charset=UTF-8".to_owned());
            self.upload_multipart(
                Method::POST,
                "/files",
                token,
                &metadata,
                &media_type,
                content.as_bytes(),
                "files.create",
            )
            .await?
        } else {
            let url = self.api_url("/files", &[("fields", FILE_FIELDS)])?;
            self.send_json(Method::POST, &url, token, Some(metadata), "files.create")
                .await?
        };
        Ok(file_receipt(&file, now))
    }

    async fn update_doc(
        &self,
        token: &str,
        payload: &Value,
        now: Timestamp,
    ) -> Result<ActionReceipt, ConnectorError> {
        let file_id = required_str(payload, "file_id")?;
        let mut metadata = Map::new();
        if let Some(name) = optional_str(payload, "name") {
            metadata.insert("name".to_owned(), Value::String(name));
        }
        if let Some(desc) = payload.get("description").and_then(Value::as_str) {
            metadata.insert("description".to_owned(), Value::String(desc.to_owned()));
        }
        let content = payload.get("content").and_then(Value::as_str);
        if metadata.is_empty() && content.is_none() {
            return Err(ConnectorError::fatal(
                "update_doc requires at least one of `name`, `description`, or `content`",
            ));
        }
        let path = format!("/files/{}", encode_segment(&file_id));
        let metadata = Value::Object(metadata);
        let file: DriveFile = if let Some(content) = content {
            let media_type = optional_str(payload, "content_mime_type")
                .unwrap_or_else(|| "text/plain; charset=UTF-8".to_owned());
            self.upload_multipart(
                Method::PATCH,
                &path,
                token,
                &metadata,
                &media_type,
                content.as_bytes(),
                "files.update",
            )
            .await?
        } else {
            let url = self.api_url(&path, &[("fields", FILE_FIELDS)])?;
            self.send_json(Method::PATCH, &url, token, Some(metadata), "files.update")
                .await?
        };
        Ok(file_receipt(&file, now))
    }

    async fn share_file(
        &self,
        token: &str,
        payload: &Value,
        now: Timestamp,
    ) -> Result<ActionReceipt, ConnectorError> {
        let file_id = required_str(payload, "file_id")?;
        let email = required_str(payload, "email")?;
        if !email.contains('@') || email.chars().any(char::is_whitespace) {
            return Err(ConnectorError::fatal("share_file requires a valid `email`"));
        }
        let role = optional_str(payload, "role").unwrap_or_else(|| "reader".to_owned());
        if !matches!(role.as_str(), "reader" | "commenter" | "writer") {
            return Err(ConnectorError::fatal(
                "share_file `role` must be one of reader, commenter, writer",
            ));
        }
        let notify = payload
            .get("send_notification")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let notify_str = notify.to_string();
        let mut params: Vec<(&str, &str)> = vec![
            ("sendNotificationEmail", &notify_str),
            ("fields", "id,role,emailAddress,type"),
        ];
        let message = optional_str(payload, "message");
        if notify && let Some(msg) = message.as_deref() {
            params.push(("emailMessage", msg));
        }
        let url = self.api_url(
            &format!("/files/{}/permissions", encode_segment(&file_id)),
            &params,
        )?;
        let perm: PermissionResponse = self
            .send_json(
                Method::POST,
                &url,
                token,
                Some(json!({ "type": "user", "role": role, "emailAddress": email })),
                "permissions.create",
            )
            .await?;
        let mut receipt = ActionReceipt::new(Some(perm.id), now);
        receipt
            .metadata
            .insert("file_id".to_owned(), Value::String(file_id));
        receipt
            .metadata
            .insert("role".to_owned(), Value::String(perm.role.unwrap_or(role)));
        receipt.metadata.insert(
            "email".to_owned(),
            Value::String(perm.email_address.unwrap_or(email)),
        );
        Ok(receipt)
    }

    #[expect(clippy::too_many_arguments)]
    async fn upload_multipart(
        &self,
        method: Method,
        path: &str,
        token: &str,
        metadata: &Value,
        media_type: &str,
        content: &[u8],
        op: &str,
    ) -> Result<DriveFile, ConnectorError> {
        let url = format!(
            "{}{path}?uploadType=multipart&fields={}",
            self.upload_base_url,
            encode_query_value(FILE_FIELDS)
        );
        let (boundary, body) = multipart_related(metadata, media_type, content);
        let req = self
            .client
            .request(method, &url)
            .bearer_auth(token)
            .header(
                CONTENT_TYPE,
                format!("multipart/related; boundary={boundary}"),
            )
            .body(body);
        let text = self.execute_text(req, op).await?;
        serde_json::from_str(&text)
            .map_err(|err| ConnectorError::fatal(format!("invalid Google Drive {op} JSON: {err}")))
    }

    async fn download_bounded(
        &self,
        url: &str,
        token: &str,
        cap: usize,
        op: &str,
        now: Timestamp,
    ) -> Result<(Vec<u8>, bool), ConnectorError> {
        let mut resp = self
            .client
            .get(url)
            .bearer_auth(token)
            .send()
            .await
            .map_err(|err| ConnectorError::transient(format!("Google Drive {op} failed: {err}")))?;
        let status = resp.status();
        if !status.is_success() {
            let headers = resp.headers().clone();
            let text = resp.text().await.unwrap_or_default();
            return Err(classify_http_error(status, &headers, &text, now, op));
        }
        let mut buf = Vec::new();
        let mut truncated = false;
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|err| ConnectorError::transient(format!("Google Drive {op} body: {err}")))?
        {
            let room = cap.saturating_sub(buf.len());
            if chunk.len() > room {
                buf.extend_from_slice(&chunk[..room]);
                truncated = true;
                break;
            }
            buf.extend_from_slice(&chunk);
        }
        Ok((buf, truncated))
    }

    async fn send_json<T: DeserializeOwned>(
        &self,
        method: Method,
        url: &str,
        token: &str,
        body: Option<Value>,
        op: &str,
    ) -> Result<T, ConnectorError> {
        let mut req = self.client.request(method, url).bearer_auth(token);
        if let Some(payload) = body {
            req = req.json(&payload);
        }
        let text = self.execute_text(req, op).await?;
        serde_json::from_str(&text)
            .map_err(|err| ConnectorError::fatal(format!("invalid Google Drive {op} JSON: {err}")))
    }

    async fn execute_text(&self, req: RequestBuilder, op: &str) -> Result<String, ConnectorError> {
        let resp = req
            .send()
            .await
            .map_err(|err| ConnectorError::transient(format!("Google Drive {op} failed: {err}")))?;
        let status = resp.status();
        let headers = resp.headers().clone();
        let text = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            return Err(classify_http_error(
                status,
                &headers,
                &text,
                Timestamp::now(),
                op,
            ));
        }
        Ok(text)
    }

    fn api_url(&self, path: &str, params: &[(&str, &str)]) -> Result<String, ConnectorError> {
        let mut url = url::Url::parse(&format!("{}{path}", self.api_base_url))
            .map_err(|err| ConnectorError::fatal(format!("invalid Google Drive URL: {err}")))?;
        if !params.is_empty() {
            let mut pairs = url.query_pairs_mut();
            for (key, value) in params {
                pairs.append_pair(key, value);
            }
        }
        Ok(url.into())
    }

    async fn discover_inner(
        &self,
        tenant: &TenantKey,
        secrets: &dyn SecretStore,
    ) -> Result<DiscoverySummary, ConnectorError> {
        tenant
            .validate()
            .map_err(|err| ConnectorError::fatal(err.to_string()))?;
        let target = self.resolve_target(tenant)?;
        let token = self.resolve_token(tenant, &target, secrets).await?;

        let url = self.api_url(
            "/files",
            &[
                ("q", "'root' in parents and trashed=false"),
                ("pageSize", "1000"),
                ("orderBy", "folder,name"),
                ("fields", "nextPageToken,files(id,name,mimeType)"),
            ],
        )?;
        let root: FileListResponse = self
            .send_json(Method::GET, &url, &token, None, "files.list")
            .await?;
        let root_capped = root.next_page_token.is_some();
        let (folders, files): (Vec<&DriveFile>, Vec<&DriveFile>) =
            root.files.iter().partition(|f| f.is_folder());

        let mut items = Vec::new();
        for (idx, folder) in folders.iter().enumerate() {
            let title = folder
                .name
                .clone()
                .filter(|n| !n.trim().is_empty())
                .unwrap_or_else(|| "(untitled folder)".to_owned());
            let mut item = DiscoveredResource::new("folder", &folder.id, title);
            if idx < DISCOVERY_FOLDER_SAMPLE {
                let q = format!(
                    "'{}' in parents and trashed=false",
                    escape_query(&folder.id)
                );
                let url = self.api_url(
                    "/files",
                    &[
                        ("q", &q),
                        ("pageSize", "1000"),
                        ("fields", "nextPageToken,files(id)"),
                    ],
                )?;
                let page: FileListResponse = self
                    .send_json(Method::GET, &url, &token, None, "files.list")
                    .await?;
                item = item
                    .with_metadata("item_count", Value::from(page.files.len()))
                    .with_metadata(
                        "item_count_capped",
                        Value::Bool(page.next_page_token.is_some()),
                    );
            }
            items.push(item);
        }

        let folder_count = u64::try_from(folders.len()).unwrap_or(u64::MAX);
        let file_count = u64::try_from(files.len()).unwrap_or(u64::MAX);
        let mut summary = DiscoverySummary::new(discovery_line(
            &folders,
            folder_count,
            file_count,
            root_capped,
        ))
        .with_count("folder", folder_count)
        .with_count("file", file_count);
        for item in items {
            summary = summary.with_item(item);
        }
        Ok(summary)
    }
}

struct PullContext<'a> {
    tenant: &'a TenantKey,
    target: &'a GoogleDriveTargetConfig,
    token: &'a str,
    account: &'a str,
    scope: Option<&'a [String]>,
    now: Timestamp,
}

impl IngestConnector for GoogleDriveConnector {
    fn manifest(&self) -> &ConnectorManifest {
        &self.manifest
    }

    fn pull<'a>(
        &'a self,
        tenant: &'a TenantKey,
        cursor: Option<&'a Cursor>,
        secrets: &'a dyn SecretStore,
    ) -> BoxFuture<'a, Result<SyncBatch, ConnectorError>> {
        Box::pin(async move { self.pull_inner(tenant, cursor, secrets).await })
    }

    fn health_check<'a>(
        &'a self,
        tenant: &'a TenantKey,
        secrets: &'a dyn SecretStore,
    ) -> BoxFuture<'a, Result<(), ConnectorError>> {
        Box::pin(async move {
            let target = self.resolve_target(tenant)?;
            let token = self.resolve_token(tenant, &target, secrets).await?;
            self.fetch_about(&token).await.map(|_| ())
        })
    }
}

impl ActionConnector for GoogleDriveConnector {
    fn manifest(&self) -> &ConnectorManifest {
        &self.manifest
    }

    fn execute<'a>(
        &'a self,
        request: &'a ActionRequest,
        secrets: &'a dyn SecretStore,
    ) -> BoxFuture<'a, Result<ActionReceipt, ConnectorError>> {
        Box::pin(async move { self.execute_inner(request, secrets).await })
    }
}

impl DiscoveryConnector for GoogleDriveConnector {
    fn manifest(&self) -> &ConnectorManifest {
        &self.manifest
    }

    fn discover<'a>(
        &'a self,
        tenant: &'a TenantKey,
        secrets: &'a dyn SecretStore,
    ) -> BoxFuture<'a, Result<DiscoverySummary, ConnectorError>> {
        Box::pin(async move { self.discover_inner(tenant, secrets).await })
    }
}

enum ChangesOutcome {
    TokenExpired,
    Connector(ConnectorError),
}

impl From<ConnectorError> for ChangesOutcome {
    fn from(value: ConnectorError) -> Self {
        Self::Connector(value)
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct StartPageTokenResponse {
    #[serde(default)]
    start_page_token: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ChangesListResponse {
    #[serde(default)]
    changes: Vec<DriveChange>,
    #[serde(default)]
    next_page_token: Option<String>,
    #[serde(default)]
    new_start_page_token: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct FileListResponse {
    #[serde(default)]
    files: Vec<DriveFile>,
    #[serde(default)]
    next_page_token: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AboutResponse {
    #[serde(default)]
    user: Option<AboutUser>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AboutUser {
    #[serde(default)]
    email_address: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PermissionResponse {
    id: String,
    #[serde(default)]
    role: Option<String>,
    #[serde(default)]
    email_address: Option<String>,
}

fn file_receipt(file: &DriveFile, now: Timestamp) -> ActionReceipt {
    let mut receipt = ActionReceipt::new(Some(file.id.clone()), now);
    receipt
        .metadata
        .insert("file".to_owned(), file.to_summary_json());
    if let Some(link) = &file.web_view_link {
        receipt
            .metadata
            .insert("web_view_link".to_owned(), Value::String(link.clone()));
    }
    receipt
}

fn discovery_line(
    folders: &[&DriveFile],
    folder_count: u64,
    file_count: u64,
    capped: bool,
) -> String {
    const NAMED: usize = 5;
    let plural = |n: u64, one: &str, many: &str| {
        if n == 1 {
            format!("{n} {one}")
        } else {
            format!("{n} {many}")
        }
    };
    let mut line = format!(
        "Found {}{}",
        if capped { "at least " } else { "" },
        plural(folder_count, "top-level folder", "top-level folders")
    );
    let names: Vec<&str> = folders
        .iter()
        .filter_map(|f| f.name.as_deref())
        .filter(|n| !n.trim().is_empty())
        .take(NAMED)
        .collect();
    if !names.is_empty() {
        let extra = folders.len().saturating_sub(names.len());
        line.push_str(" (");
        line.push_str(&names.join(", "));
        if extra > 0 {
            let _ = write!(line, ", and {extra} more");
        }
        line.push(')');
    }
    let _ = write!(line, " and {}", plural(file_count, "file", "files"));
    line
}

fn in_scope(file: &DriveFile, scope: Option<&[String]>) -> bool {
    scope.is_none_or(|ids| file.parents.iter().any(|p| ids.contains(p)))
}

fn parents_clause(ids: &[String]) -> String {
    ids.iter()
        .map(|id| format!("'{}' in parents", escape_query(id)))
        .collect::<Vec<_>>()
        .join(" or ")
}

/// Escapes a value embedded in a single-quoted Drive `q` string literal.
fn escape_query(raw: &str) -> String {
    raw.replace('\\', "\\\\").replace('\'', "\\'")
}

fn looks_like_file_id(raw: &str) -> bool {
    raw.len() >= 10
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn default_export_mime(google_mime: &str) -> Option<&'static str> {
    match google_mime {
        "application/vnd.google-apps.document" | "application/vnd.google-apps.presentation" => {
            Some("text/plain")
        }
        "application/vnd.google-apps.spreadsheet" => Some("text/csv"),
        "application/vnd.google-apps.drawing" => Some("image/png"),
        "application/vnd.google-apps.script" => Some("application/vnd.google-apps.script+json"),
        _ => None,
    }
}

fn is_text_like(mime: &str) -> bool {
    let base = mime
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    base.starts_with("text/")
        || base.ends_with("+json")
        || base.ends_with("+xml")
        || matches!(
            base.as_str(),
            "application/json"
                | "application/xml"
                | "application/javascript"
                | "application/x-yaml"
                | "application/yaml"
                | "application/sql"
        )
}

/// Decodes `bytes` as `UTF-8`, dropping an incomplete trailing code point left by truncation.
fn utf8_prefix(bytes: &[u8]) -> String {
    match std::str::from_utf8(bytes) {
        Ok(s) => s.to_owned(),
        Err(err) if err.error_len().is_none() => {
            String::from_utf8_lossy(&bytes[..err.valid_up_to()]).into_owned()
        }
        Err(_) => String::from_utf8_lossy(bytes).into_owned(),
    }
}

fn idempotency_hash(key: &str) -> String {
    hex_lower(&Sha256::digest(key.as_bytes()))
}

/// Builds a `multipart/related` body (`JSON` metadata part + media part).
fn multipart_related(metadata: &Value, media_type: &str, content: &[u8]) -> (String, Vec<u8>) {
    let mut hasher = Sha256::new();
    hasher.update(metadata.to_string().as_bytes());
    hasher.update(content);
    let mut boundary = format!("opensecond-{}", &hex_lower(&hasher.finalize())[..32]);
    while contains_subslice(content, boundary.as_bytes()) {
        boundary.push('x');
    }
    let mut body = Vec::with_capacity(content.len() + 512);
    let _ = write!(
        VecWriter(&mut body),
        "--{boundary}\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n{metadata}\r\n--{boundary}\r\nContent-Type: {media_type}\r\n\r\n"
    );
    body.extend_from_slice(content);
    let _ = write!(VecWriter(&mut body), "\r\n--{boundary}--\r\n");
    (boundary, body)
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

struct VecWriter<'a>(&'a mut Vec<u8>);

impl fmt::Write for VecWriter<'_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.0.extend_from_slice(s.as_bytes());
        Ok(())
    }
}

fn required_str(payload: &Value, key: &str) -> Result<String, ConnectorError> {
    optional_str(payload, key).ok_or_else(|| {
        ConnectorError::fatal(format!("Google Drive action payload requires `{key}`"))
    })
}

fn optional_str(payload: &Value, key: &str) -> Option<String> {
    payload
        .get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}

fn classify_http_error(
    status: StatusCode,
    headers: &HeaderMap,
    body: &str,
    now: Timestamp,
    op: &str,
) -> ConnectorError {
    if status == StatusCode::UNAUTHORIZED {
        return ConnectorError::auth_expired(format!("Google Drive {op} HTTP 401 unauthorized"));
    }
    if status == StatusCode::TOO_MANY_REQUESTS
        || (status == StatusCode::FORBIDDEN
            && (body.contains("rateLimitExceeded") || body.contains("userRateLimitExceeded")))
    {
        let delay = parse_retry_after_secs(headers, now).unwrap_or(60);
        return ConnectorError::rate_limited(
            delay,
            format!("Google Drive {op} rate limited ({status})"),
        );
    }
    if status == StatusCode::FORBIDDEN && body.contains("insufficient") {
        return ConnectorError::auth_expired(format!(
            "Google Drive {op} HTTP 403: insufficient OAuth scopes"
        ));
    }
    if status.is_server_error() || status == StatusCode::REQUEST_TIMEOUT {
        return ConnectorError::transient(format!("Google Drive {op} upstream {status}"));
    }
    let snippet: String = body.chars().take(MAX_ERROR_BODY_CHARS).collect();
    ConnectorError::fatal(format!(
        "Google Drive {op} HTTP {}: {snippet}",
        status.as_u16()
    ))
}

fn parse_retry_after_secs(headers: &HeaderMap, now: Timestamp) -> Option<u64> {
    let raw = headers.get(RETRY_AFTER)?.to_str().ok()?.trim();
    if let Ok(secs) = raw.parse::<u64>() {
        return Some(secs.max(1));
    }
    let date: SystemTime = httpdate::parse_http_date(raw).ok()?;
    let target = match date.duration_since(UNIX_EPOCH) {
        Ok(d) => Timestamp::from_unix_secs(i64::try_from(d.as_secs()).unwrap_or(i64::MAX)),
        Err(e) => {
            Timestamp::from_unix_secs(-i64::try_from(e.duration().as_secs()).unwrap_or(i64::MAX))
        }
    };
    u64::try_from(target.secs_since(now).max(1)).ok()
}

fn encode_segment(raw: &str) -> String {
    url::form_urlencoded::byte_serialize(raw.as_bytes()).collect()
}

fn encode_query_value(raw: &str) -> String {
    url::form_urlencoded::byte_serialize(raw.as_bytes()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_query_literals() {
        assert_eq!(escape_query("Dana's 2026 W-2"), "Dana\\'s 2026 W-2");
        assert_eq!(escape_query("a\\b"), "a\\\\b");
    }

    #[test]
    fn multipart_body_has_both_parts() {
        let (boundary, body) =
            multipart_related(&json!({"name": "Trip"}), "text/plain", b"Pack boots");
        let text = String::from_utf8(body).expect("utf8");
        assert!(text.starts_with(&format!("--{boundary}\r\n")));
        assert!(text.contains("{\"name\":\"Trip\"}"));
        assert!(text.contains("Pack boots"));
        assert!(text.ends_with(&format!("--{boundary}--\r\n")));
    }

    #[test]
    fn utf8_prefix_drops_partial_code_point() {
        let bytes = "caf\u{e9}".as_bytes();
        assert_eq!(utf8_prefix(&bytes[..4]), "caf");
        assert_eq!(utf8_prefix(bytes), "caf\u{e9}");
    }

    #[test]
    fn discovery_line_names_folders() {
        let mk = |name: &str| DriveFile {
            id: format!("id-{name}"),
            name: Some(name.to_owned()),
            mime_type: Some(FOLDER_MIME_TYPE.to_owned()),
            parents: Vec::new(),
            modified_time: None,
            version: None,
            web_view_link: None,
            trashed: None,
            size: None,
            description: None,
            last_modifying_user: None,
        };
        let a = mk("Documents");
        let b = mk("Receipts");
        let line = discovery_line(&[&a, &b], 2, 7, false);
        assert_eq!(
            line,
            "Found 2 top-level folders (Documents, Receipts) and 7 files"
        );
        assert_eq!(
            discovery_line(&[], 0, 1, true),
            "Found at least 0 top-level folders and 1 file"
        );
    }

    #[test]
    fn text_like_detection() {
        assert!(is_text_like("text/csv"));
        assert!(is_text_like("application/json; charset=utf-8"));
        assert!(!is_text_like("application/pdf"));
    }
}
