//! Inbound and outbound [`GmailConnector`] implementing [`IngestConnector`], [`WatchConnector`], and [`ActionConnector`].

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, PoisonError, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use opensecond_connector_core::{
    ActionConnector, ActionReceipt, ActionRequest, BoxFuture, ConnectorError, ConnectorManifest,
    Cursor, IngestConnector, SecretError, SecretStore, SyncBatch, TenantKey, Timestamp,
    WatchConnector, WatchState,
};
use reqwest::header::{HeaderMap, RETRY_AFTER};
use reqwest::{Client, Method, StatusCode};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use url::form_urlencoded;

use crate::config::{GmailConnectorConfig, GmailTargetConfig, gmail_manifest};
use crate::cursor::GmailCursor;
use crate::error::GmailError;
use crate::normalize::{
    GmailMessage, compose_rfc2822_base64url, decode_base64url_bytes, deterministic_message_id,
    normalize_gmail_message,
};

/// Clock port for deterministic testing in [`GmailConnector`].
pub trait GmailClock: Send + Sync + fmt::Debug {
    /// Returns the current `UTC` timestamp.
    fn now(&self) -> Timestamp;
}

/// Production wall-clock [`GmailClock`].
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemGmailClock;

impl GmailClock for SystemGmailClock {
    fn now(&self) -> Timestamp {
        Timestamp::now()
    }
}

/// Deterministic [`GmailClock`] for tests and simulations.
#[derive(Debug)]
pub struct ManualGmailClock {
    unix_secs: AtomicI64,
}

impl ManualGmailClock {
    /// Initializes the clock at `initial`.
    pub const fn new(initial: Timestamp) -> Self {
        Self {
            unix_secs: AtomicI64::new(initial.unix_secs()),
        }
    }

    /// Advances the clock forward by `secs` seconds.
    pub fn advance_secs(&self, secs: i64) -> Timestamp {
        let prev = self.unix_secs.fetch_add(secs, Ordering::SeqCst);
        Timestamp::from_unix_secs(prev.saturating_add(secs))
    }
}

impl GmailClock for ManualGmailClock {
    fn now(&self) -> Timestamp {
        Timestamp::from_unix_secs(self.unix_secs.load(Ordering::SeqCst))
    }
}

/// Gmail `REST` connector implementing incremental sync, push-watch renewal, attachment fetch,
/// and `RFC 2822` `MIME` outbound actions.
pub struct GmailConnector {
    manifest: ConnectorManifest,
    client: Client,
    api_base_url: String,
    default_target: Option<GmailTargetConfig>,
    targets: RwLock<BTreeMap<TenantKey, GmailTargetConfig>>,
    clock: Arc<dyn GmailClock>,
}

impl fmt::Debug for GmailConnector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let count = self
            .targets
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .len();
        f.debug_struct("GmailConnector")
            .field("manifest_id", &self.manifest.id)
            .field("api_base_url", &self.api_base_url)
            .field("target_count", &count)
            .finish_non_exhaustive()
    }
}

impl GmailConnector {
    /// Constructs a [`GmailConnector`] from a validated [`GmailConnectorConfig`].
    ///
    /// # Errors
    ///
    /// Returns [`GmailError`] if configuration validation or `HTTP` client setup fails.
    pub fn new(config: GmailConnectorConfig) -> Result<Self, GmailError> {
        config.validate()?;
        let client = Client::builder()
            .timeout(Duration::from_secs(config.request_timeout_secs))
            .user_agent(config.user_agent.clone())
            .build()
            .map_err(|err| GmailError::HttpClient(err.to_string()))?;

        Ok(Self {
            manifest: gmail_manifest(),
            client,
            api_base_url: config.api_base_url.trim().trim_end_matches('/').to_owned(),
            default_target: config.default_target,
            targets: RwLock::new(config.targets),
            clock: Arc::new(SystemGmailClock),
        })
    }

    /// Overrides the clock used for timestamps and retry-after computations.
    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn GmailClock>) -> Self {
        self.clock = clock;
        self
    }

    /// Binds or replaces a per-tenant [`GmailTargetConfig`].
    ///
    /// # Errors
    ///
    /// Returns [`GmailError::InvalidConfig`] if `tenant` or `target` fails validation.
    pub fn bind_tenant_target(
        &self,
        tenant: TenantKey,
        target: GmailTargetConfig,
    ) -> Result<(), GmailError> {
        tenant
            .validate()
            .map_err(|err| GmailError::InvalidConfig(err.to_string()))?;
        target.validate()?;
        let mut guard = self.targets.write().unwrap_or_else(PoisonError::into_inner);
        guard.insert(tenant, target);
        Ok(())
    }

    /// Lazily downloads raw binary attachment bytes referenced by a Gmail message attachment `ID`.
    ///
    /// # Errors
    ///
    /// Returns [`ConnectorError`] if credentials fail, Gmail rejects the request, or `Base64` decoding fails.
    pub async fn fetch_attachment(
        &self,
        tenant: &TenantKey,
        message_id: &str,
        attachment_id: &str,
        secrets: &dyn SecretStore,
    ) -> Result<Vec<u8>, ConnectorError> {
        let target = self.resolve_target(tenant)?;
        let token = self.resolve_token(tenant, &target, secrets).await?;
        let url = format!(
            "{}/users/me/messages/{}/attachments/{}",
            self.api_base_url,
            url_encode_segment(message_id),
            url_encode_segment(attachment_id),
        );
        let resp: AttachmentBodyResponse = self
            .send_json(Method::GET, &url, &token, None, "attachments.get")
            .await?;
        decode_base64url_bytes(&resp.data)
    }

    fn resolve_target(&self, tenant: &TenantKey) -> Result<GmailTargetConfig, ConnectorError> {
        let guard = self.targets.read().unwrap_or_else(PoisonError::into_inner);
        if let Some(target) = guard.get(tenant) {
            return Ok(target.clone());
        }
        drop(guard);
        self.default_target.clone().ok_or_else(|| {
            ConnectorError::fatal(format!("no Gmail target configured for tenant `{tenant}`"))
        })
    }

    async fn resolve_token(
        &self,
        tenant: &TenantKey,
        target: &GmailTargetConfig,
        secrets: &dyn SecretStore,
    ) -> Result<String, ConnectorError> {
        match secrets.get_secret(tenant, &target.token_secret_key).await {
            Ok(tok) if !tok.trim().is_empty() => Ok(tok),
            Ok(_) => Err(ConnectorError::auth_expired(format!(
                "empty Gmail access token for tenant `{tenant}`"
            ))),
            Err(SecretError::NotFound { key, .. }) => Err(ConnectorError::auth_expired(format!(
                "missing Gmail secret `{key}` for tenant `{tenant}`"
            ))),
            Err(SecretError::Backend(msg)) => Err(ConnectorError::transient(format!(
                "secret store failure reading `{}`: {msg}",
                target.token_secret_key
            ))),
        }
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
        let now = self.clock.now();

        if let Some(cp) = GmailCursor::decode(cursor)? {
            match self.pull_history(tenant, &target, &token, &cp, now).await {
                Ok(batch) => return Ok(batch),
                Err(HistoryOutcome::ExpiredHistory) => {
                    // Gmail 404 on expired historyId: re-seed cleanly from fresh profile historyId.
                    return self.pull_initial(tenant, &target, &token, now).await;
                }
                Err(HistoryOutcome::Connector(err)) => return Err(err),
            }
        }
        self.pull_initial(tenant, &target, &token, now).await
    }

    async fn fetch_profile(&self, token: &str) -> Result<ProfileResponse, ConnectorError> {
        let url = format!("{}/users/me/profile", self.api_base_url);
        self.send_json(Method::GET, &url, token, None, "profile.get")
            .await
    }

    async fn pull_initial(
        &self,
        tenant: &TenantKey,
        target: &GmailTargetConfig,
        token: &str,
        now: Timestamp,
    ) -> Result<SyncBatch, ConnectorError> {
        let profile = self.fetch_profile(token).await?;
        let account = target
            .account_email
            .as_deref()
            .unwrap_or(&profile.email_address);

        let query = build_list_messages_query(target);
        let list_url = format!("{}/users/me/messages?{query}", self.api_base_url);
        let list: MessageListResponse = self
            .send_json(Method::GET, &list_url, token, None, "messages.list")
            .await?;

        let ids: Vec<String> = list.messages.into_iter().map(|m| m.id).collect();
        let events = self
            .fetch_messages(tenant, account, token, &ids, now)
            .await?;
        let next_cursor = GmailCursor::new(profile.history_id).encode(now)?;
        Ok(SyncBatch::new(events, Some(next_cursor), false))
    }

    async fn pull_history(
        &self,
        tenant: &TenantKey,
        target: &GmailTargetConfig,
        token: &str,
        cp: &GmailCursor,
        now: Timestamp,
    ) -> Result<SyncBatch, HistoryOutcome> {
        let account = if let Some(email) = &target.account_email {
            email.clone()
        } else {
            self.fetch_profile(token).await?.email_address
        };

        let query = build_history_query(target, cp);
        let url = format!("{}/users/me/history?{query}", self.api_base_url);
        let resp = self
            .client
            .get(&url)
            .bearer_auth(token)
            .send()
            .await
            .map_err(|err| {
                HistoryOutcome::Connector(ConnectorError::transient(format!(
                    "Gmail history.list transport error: {err}"
                )))
            })?;

        let status = resp.status();
        let headers = resp.headers().clone();
        let body = resp.text().await.unwrap_or_default();
        if status == StatusCode::NOT_FOUND {
            return Err(HistoryOutcome::ExpiredHistory);
        }
        if !status.is_success() {
            return Err(HistoryOutcome::Connector(classify_http_error(
                status,
                &headers,
                &body,
                now,
                "history.list",
            )));
        }

        let page: HistoryListResponse = serde_json::from_str(&body).map_err(|err| {
            HistoryOutcome::Connector(ConnectorError::fatal(format!(
                "invalid Gmail history JSON: {err}"
            )))
        })?;

        let ids = collect_unique_added_message_ids(&page);
        let events = self
            .fetch_messages(tenant, &account, token, &ids, now)
            .await?;

        let (next_cp, has_more) = if let Some(page_tok) = page.next_page_token {
            (
                GmailCursor::new(cp.history_id.clone()).with_pending_page_token(Some(page_tok)),
                true,
            )
        } else {
            let next_hist = page
                .history_id
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| cp.history_id.clone());
            (GmailCursor::new(next_hist), false)
        };
        Ok(SyncBatch::new(events, Some(next_cp.encode(now)?), has_more))
    }

    async fn fetch_messages(
        &self,
        tenant: &TenantKey,
        account: &str,
        token: &str,
        ids: &[String],
        now: Timestamp,
    ) -> Result<Vec<opensecond_connector_core::SignalEvent>, ConnectorError> {
        let mut events = Vec::with_capacity(ids.len());
        for id in ids {
            let url = format!(
                "{}/users/me/messages/{}?format=full",
                self.api_base_url,
                url_encode_segment(id)
            );
            let resp = self
                .client
                .get(&url)
                .bearer_auth(token)
                .send()
                .await
                .map_err(|err| {
                    ConnectorError::transient(format!("Gmail messages.get failed: {err}"))
                })?;

            let status = resp.status();
            let headers = resp.headers().clone();
            let body = resp.text().await.unwrap_or_default();
            if status == StatusCode::NOT_FOUND {
                // Message was permanently deleted before fetch completed.
                continue;
            }
            if !status.is_success() {
                return Err(classify_http_error(
                    status,
                    &headers,
                    &body,
                    now,
                    "messages.get",
                ));
            }
            let msg: GmailMessage = serde_json::from_str(&body).map_err(|err| {
                ConnectorError::fatal(format!("invalid Gmail message JSON: {err}"))
            })?;
            events.push(normalize_gmail_message(tenant, account, &msg, now));
        }

        events.sort_by(|a, b| {
            a.occurred_at_utc
                .cmp(&b.occurred_at_utc)
                .then_with(|| a.external_id.cmp(&b.external_id))
        });
        Ok(events)
    }

    async fn ensure_watch_inner(
        &self,
        tenant: &TenantKey,
        secrets: &dyn SecretStore,
    ) -> Result<WatchState, ConnectorError> {
        let target = self.resolve_target(tenant)?;
        let Some(topic) = target
            .pubsub_topic
            .as_deref()
            .filter(|s| !s.trim().is_empty())
        else {
            return Err(ConnectorError::fatal(format!(
                "pubsub_topic is required to manage Gmail watch for `{tenant}`"
            )));
        };
        let token = self.resolve_token(tenant, &target, secrets).await?;
        let now = self.clock.now();
        let body = json!({
            "topicName": topic,
            "labelIds": target.label_ids,
            "labelFilterBehavior": "INCLUDE",
        });
        let url = format!("{}/users/me/watch", self.api_base_url);
        let resp: WatchResponse = self
            .send_json(Method::POST, &url, &token, Some(body), "users.watch")
            .await?;

        let expires_at =
            parse_epoch_ms(&resp.expiration).unwrap_or_else(|| now.plus_secs(7 * 86_400));
        let watch_id = format!("gmail:{topic}");
        Ok(WatchState::new(watch_id, expires_at, now)
            .with_resource_id(topic)
            .with_metadata("history_id", Value::String(resp.history_id)))
    }

    async fn stop_watch_inner(
        &self,
        tenant: &TenantKey,
        secrets: &dyn SecretStore,
    ) -> Result<(), ConnectorError> {
        let target = self.resolve_target(tenant)?;
        let token = self.resolve_token(tenant, &target, secrets).await?;
        let url = format!("{}/users/me/stop", self.api_base_url);
        let resp = self
            .client
            .post(&url)
            .bearer_auth(&token)
            .send()
            .await
            .map_err(|err| ConnectorError::transient(format!("Gmail users.stop failed: {err}")))?;

        let status = resp.status();
        if status.is_success() || status == StatusCode::NOT_FOUND {
            return Ok(());
        }
        let headers = resp.headers().clone();
        let body = resp.text().await.unwrap_or_default();
        Err(classify_http_error(
            status,
            &headers,
            &body,
            self.clock.now(),
            "users.stop",
        ))
    }

    async fn execute_inner(
        &self,
        request: &ActionRequest,
        secrets: &dyn SecretStore,
    ) -> Result<ActionReceipt, ConnectorError> {
        let target = self.resolve_target(&request.tenant)?;
        let token = self
            .resolve_token(&request.tenant, &target, secrets)
            .await?;
        let now = self.clock.now();

        let args = parse_send_args(&request.payload)?;
        let domain = target
            .account_email
            .as_deref()
            .unwrap_or("connectors.invalid");
        let rfc_msg_id = deterministic_message_id(&request.idempotency_key, domain);
        let raw_b64 = compose_rfc2822_base64url(
            &args.to,
            &args.cc,
            &args.subject,
            args.text_body.as_deref(),
            args.html_body.as_deref(),
            &rfc_msg_id,
            args.in_reply_to.as_deref(),
            &args.references,
            &request.attachments,
        )?;

        let mut msg_obj = serde_json::Map::new();
        msg_obj.insert("raw".to_owned(), Value::String(raw_b64));
        if let Some(tid) = args.thread_id {
            msg_obj.insert("threadId".to_owned(), Value::String(tid));
        }

        match request.action.as_str() {
            "send_message" | "reply_thread" => {
                let url = format!("{}/users/me/messages/send", self.api_base_url);
                let sent: SendMessageResponse = self
                    .send_json(
                        Method::POST,
                        &url,
                        &token,
                        Some(Value::Object(msg_obj)),
                        "messages.send",
                    )
                    .await?;
                let mut receipt = ActionReceipt::new(Some(sent.id), now);
                if let Some(tid) = sent.thread_id {
                    receipt
                        .metadata
                        .insert("thread_id".to_owned(), Value::String(tid));
                }
                receipt
                    .metadata
                    .insert("rfc_message_id".to_owned(), Value::String(rfc_msg_id));
                Ok(receipt)
            }
            "create_draft" => {
                let url = format!("{}/users/me/drafts", self.api_base_url);
                let draft: DraftCreateResponse = self
                    .send_json(
                        Method::POST,
                        &url,
                        &token,
                        Some(json!({ "message": Value::Object(msg_obj) })),
                        "drafts.create",
                    )
                    .await?;
                let mut receipt = ActionReceipt::new(Some(draft.id), now);
                if let Some(msg) = draft.message {
                    receipt
                        .metadata
                        .insert("message_id".to_owned(), Value::String(msg.id));
                    if let Some(tid) = msg.thread_id {
                        receipt
                            .metadata
                            .insert("thread_id".to_owned(), Value::String(tid));
                    }
                }
                receipt
                    .metadata
                    .insert("rfc_message_id".to_owned(), Value::String(rfc_msg_id));
                Ok(receipt)
            }
            other => Err(ConnectorError::fatal(format!(
                "unsupported Gmail action verb `{other}`"
            ))),
        }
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
        let resp = req
            .send()
            .await
            .map_err(|err| ConnectorError::transient(format!("Gmail {op} failed: {err}")))?;
        let status = resp.status();
        let headers = resp.headers().clone();
        let text = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            return Err(classify_http_error(
                status,
                &headers,
                &text,
                self.clock.now(),
                op,
            ));
        }
        serde_json::from_str(&text)
            .map_err(|err| ConnectorError::fatal(format!("invalid Gmail {op} JSON: {err}")))
    }
}

impl IngestConnector for GmailConnector {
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
            let _ = self.fetch_profile(&token).await?;
            Ok(())
        })
    }
}

impl WatchConnector for GmailConnector {
    fn manifest(&self) -> &ConnectorManifest {
        &self.manifest
    }

    fn ensure_watch<'a>(
        &'a self,
        tenant: &'a TenantKey,
        _existing: Option<&'a WatchState>,
        secrets: &'a dyn SecretStore,
    ) -> BoxFuture<'a, Result<WatchState, ConnectorError>> {
        Box::pin(async move { self.ensure_watch_inner(tenant, secrets).await })
    }

    fn stop_watch<'a>(
        &'a self,
        tenant: &'a TenantKey,
        _existing: &'a WatchState,
        secrets: &'a dyn SecretStore,
    ) -> BoxFuture<'a, Result<(), ConnectorError>> {
        Box::pin(async move { self.stop_watch_inner(tenant, secrets).await })
    }
}

impl ActionConnector for GmailConnector {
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

enum HistoryOutcome {
    ExpiredHistory,
    Connector(ConnectorError),
}

impl From<ConnectorError> for HistoryOutcome {
    fn from(value: ConnectorError) -> Self {
        Self::Connector(value)
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ProfileResponse {
    email_address: String,
    history_id: String,
}

#[derive(Deserialize)]
struct MessageListResponse {
    #[serde(default)]
    messages: Vec<MessageIdOnly>,
}

#[derive(Deserialize)]
struct MessageIdOnly {
    id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct HistoryListResponse {
    #[serde(default)]
    history: Vec<HistoryEntry>,
    #[serde(default)]
    next_page_token: Option<String>,
    #[serde(default)]
    history_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct HistoryEntry {
    #[serde(default)]
    messages_added: Vec<HistoryMessageAdded>,
}

#[derive(Deserialize)]
struct HistoryMessageAdded {
    message: MessageIdOnly,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WatchResponse {
    history_id: String,
    expiration: String,
}

#[derive(Deserialize)]
struct AttachmentBodyResponse {
    data: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SendMessageResponse {
    id: String,
    #[serde(default)]
    thread_id: Option<String>,
}

#[derive(Deserialize)]
struct DraftCreateResponse {
    id: String,
    #[serde(default)]
    message: Option<SendMessageResponse>,
}

struct SendActionArgs {
    to: Vec<String>,
    cc: Vec<String>,
    subject: String,
    text_body: Option<String>,
    html_body: Option<String>,
    thread_id: Option<String>,
    in_reply_to: Option<String>,
    references: Vec<String>,
}

fn parse_send_args(payload: &Value) -> Result<SendActionArgs, ConnectorError> {
    let Some(obj) = payload.as_object() else {
        return Err(ConnectorError::fatal(
            "Gmail action payload must be a JSON object",
        ));
    };
    let to = extract_string_list(obj.get("to"));
    let cc = extract_string_list(obj.get("cc"));
    let subject = obj
        .get("subject")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let text_body = obj
        .get("body_text")
        .or_else(|| obj.get("body"))
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);
    let html_body = obj
        .get("body_html")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);
    let thread_id = obj
        .get("thread_id")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(ToOwned::to_owned);
    let in_reply_to = obj
        .get("in_reply_to")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(ToOwned::to_owned);
    let references = extract_string_list(obj.get("references"));

    Ok(SendActionArgs {
        to,
        cc,
        subject,
        text_body,
        html_body,
        thread_id,
        in_reply_to,
        references,
    })
}

fn extract_string_list(val: Option<&Value>) -> Vec<String> {
    match val {
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .collect(),
        Some(Value::String(s)) => s
            .split([',', ' '])
            .map(str::trim)
            .filter(|p| !p.is_empty())
            .map(ToOwned::to_owned)
            .collect(),
        _ => Vec::new(),
    }
}

fn build_list_messages_query(target: &GmailTargetConfig) -> String {
    let mut ser = form_urlencoded::Serializer::new(String::new());
    ser.append_pair("maxResults", &target.initial_max_results.to_string());
    for label in &target.label_ids {
        ser.append_pair("labelIds", label);
    }
    ser.finish()
}

fn build_history_query(target: &GmailTargetConfig, cp: &GmailCursor) -> String {
    let mut ser = form_urlencoded::Serializer::new(String::new());
    ser.append_pair("startHistoryId", &cp.history_id);
    ser.append_pair("historyTypes", "messageAdded");
    if target.label_ids.len() == 1 {
        ser.append_pair("labelId", &target.label_ids[0]);
    }
    if let Some(page) = &cp.pending_page_token {
        ser.append_pair("pageToken", page);
    }
    ser.finish()
}

fn collect_unique_added_message_ids(page: &HistoryListResponse) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for entry in &page.history {
        for added in &entry.messages_added {
            if seen.insert(added.message.id.clone()) {
                out.push(added.message.id.clone());
            }
        }
    }
    out
}

fn classify_http_error(
    status: StatusCode,
    headers: &HeaderMap,
    body: &str,
    now: Timestamp,
    op: &str,
) -> ConnectorError {
    if status == StatusCode::UNAUTHORIZED {
        return ConnectorError::auth_expired(format!("Gmail {op} HTTP 401 unauthorized"));
    }
    if status == StatusCode::TOO_MANY_REQUESTS
        || (status == StatusCode::FORBIDDEN
            && (body.contains("rateLimitExceeded") || body.contains("userRateLimitExceeded")))
    {
        let delay = parse_retry_after_secs(headers, now).unwrap_or(60);
        return ConnectorError::rate_limited(delay, format!("Gmail {op} rate limited ({status})"));
    }
    if status == StatusCode::FORBIDDEN {
        return ConnectorError::auth_expired(format!("Gmail {op} HTTP 403 forbidden"));
    }
    if status.is_server_error() || status == StatusCode::REQUEST_TIMEOUT {
        return ConnectorError::transient(format!("Gmail {op} upstream {status}"));
    }
    ConnectorError::fatal(format!("Gmail {op} HTTP {status}: {body}"))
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
    let delta = target.secs_since(now).max(1);
    u64::try_from(delta).ok()
}

fn parse_epoch_ms(raw: &str) -> Option<Timestamp> {
    let ms = raw.trim().parse::<i64>().ok()?;
    Some(Timestamp::from_unix_secs(ms.div_euclid(1_000)))
}

fn url_encode_segment(raw: &str) -> String {
    url::form_urlencoded::byte_serialize(raw.as_bytes()).collect()
}
