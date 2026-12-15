//! Inbound and outbound [`OutlookConnector`] implementing [`IngestConnector`], [`WatchConnector`], and [`ActionConnector`].

use std::collections::BTreeMap;
use std::fmt;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, PoisonError, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use opensecond_connector_core::{
    ActionAttachment, ActionConnector, ActionReceipt, ActionRequest, BoxFuture, ConnectorError,
    ConnectorManifest, Cursor, IngestConnector, SecretError, SecretStore, SignalEvent, SyncBatch,
    TenantKey, Timestamp, WatchConnector, WatchState,
};
use reqwest::header::{CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE, HeaderMap, RETRY_AFTER};
use reqwest::{Client, Method, StatusCode};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use url::form_urlencoded;

use crate::config::{
    INLINE_ATTACHMENT_MAX_BYTES, OutlookConnectorConfig, OutlookTargetConfig, UPLOAD_CHUNK_BYTES,
    outlook_manifest,
};
use crate::cursor::OutlookCursor;
use crate::error::OutlookError;
use crate::normalize::{
    GraphCalendarEvent, GraphMessage, deterministic_send_markers, normalize_graph_event,
    normalize_graph_message,
};

const SEND_TAG_EXTENDED_PROP_ID: &str =
    "String {505b0062-0e47-4b8b-9330-391211992187} Name ConnectorSendSeed";

/// Clock port for deterministic subscription and retry testing in [`OutlookConnector`].
pub trait OutlookClock: Send + Sync + fmt::Debug {
    /// Returns the current `UTC` timestamp.
    fn now(&self) -> Timestamp;
}

/// Production wall-clock [`OutlookClock`].
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemOutlookClock;

impl OutlookClock for SystemOutlookClock {
    fn now(&self) -> Timestamp {
        Timestamp::now()
    }
}

/// Deterministic [`OutlookClock`] for tests and simulations.
#[derive(Debug)]
pub struct ManualOutlookClock {
    unix_secs: AtomicI64,
}

impl ManualOutlookClock {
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

impl OutlookClock for ManualOutlookClock {
    fn now(&self) -> Timestamp {
        Timestamp::from_unix_secs(self.unix_secs.load(Ordering::SeqCst))
    }
}

/// Microsoft Graph Outlook Mail & Calendar connector.
pub struct OutlookConnector {
    manifest: ConnectorManifest,
    client: Client,
    graph_base_url: String,
    default_target: Option<OutlookTargetConfig>,
    targets: RwLock<BTreeMap<TenantKey, OutlookTargetConfig>>,
    clock: Arc<dyn OutlookClock>,
}

impl fmt::Debug for OutlookConnector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let count = self
            .targets
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .len();
        f.debug_struct("OutlookConnector")
            .field("manifest_id", &self.manifest.id)
            .field("graph_base_url", &self.graph_base_url)
            .field("target_count", &count)
            .finish_non_exhaustive()
    }
}

impl OutlookConnector {
    /// Constructs an [`OutlookConnector`] from a validated configuration.
    ///
    /// # Errors
    ///
    /// Returns [`OutlookError`] if configuration validation or `HTTP` client setup fails.
    pub fn new(config: OutlookConnectorConfig) -> Result<Self, OutlookError> {
        config.validate()?;
        let client = Client::builder()
            .timeout(Duration::from_secs(config.request_timeout_secs))
            .user_agent(config.user_agent.clone())
            .build()
            .map_err(|err| OutlookError::HttpClient(err.to_string()))?;

        Ok(Self {
            manifest: outlook_manifest(),
            client,
            graph_base_url: config
                .graph_base_url
                .trim()
                .trim_end_matches('/')
                .to_owned(),
            default_target: config.default_target,
            targets: RwLock::new(config.targets),
            clock: Arc::new(SystemOutlookClock),
        })
    }

    /// Overrides the clock used for timestamps and subscription expirations.
    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn OutlookClock>) -> Self {
        self.clock = clock;
        self
    }

    /// Binds or replaces a per-tenant [`OutlookTargetConfig`].
    ///
    /// # Errors
    ///
    /// Returns [`OutlookError::InvalidConfig`] if validation fails.
    pub fn bind_tenant_target(
        &self,
        tenant: TenantKey,
        target: OutlookTargetConfig,
    ) -> Result<(), OutlookError> {
        tenant
            .validate()
            .map_err(|err| OutlookError::InvalidConfig(err.to_string()))?;
        target.validate()?;
        let mut guard = self.targets.write().unwrap_or_else(PoisonError::into_inner);
        guard.insert(tenant, target);
        Ok(())
    }

    /// Lazily downloads raw binary attachment bytes for an Outlook message attachment `ID`.
    ///
    /// # Errors
    ///
    /// Returns [`ConnectorError`] on credential failure, Graph error, or `Base64` decoding error.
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
            "{}/me/messages/{}/attachments/{}",
            self.graph_base_url,
            encode_segment(message_id),
            encode_segment(attachment_id)
        );
        let resp: GraphAttachmentDownload = self
            .send_json(
                Method::GET,
                &url,
                &token,
                None,
                "attachments.get",
                self.clock.now(),
            )
            .await?;
        let raw = resp.content_bytes.unwrap_or_default();
        STANDARD
            .decode(raw.trim())
            .map_err(|err| ConnectorError::fatal(format!("invalid Graph attachment base64: {err}")))
    }

    fn resolve_target(&self, tenant: &TenantKey) -> Result<OutlookTargetConfig, ConnectorError> {
        let guard = self.targets.read().unwrap_or_else(PoisonError::into_inner);
        if let Some(target) = guard.get(tenant) {
            return Ok(target.clone());
        }
        drop(guard);
        self.default_target.clone().ok_or_else(|| {
            ConnectorError::fatal(format!(
                "no Outlook target configured for tenant `{tenant}`"
            ))
        })
    }

    async fn resolve_token(
        &self,
        tenant: &TenantKey,
        target: &OutlookTargetConfig,
        secrets: &dyn SecretStore,
    ) -> Result<String, ConnectorError> {
        match secrets.get_secret(tenant, &target.token_secret_key).await {
            Ok(tok) if !tok.trim().is_empty() => Ok(tok),
            Ok(_) => Err(ConnectorError::auth_expired(format!(
                "empty Outlook access token for `{tenant}`"
            ))),
            Err(SecretError::NotFound { key, .. }) => Err(ConnectorError::auth_expired(format!(
                "missing Outlook secret `{key}` for `{tenant}`"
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
        let account = self.resolve_account_label(&target, &token, now).await?;
        let mut oc = OutlookCursor::decode(cursor)?;
        let mut events = Vec::new();

        let pull_cal_only = oc.calendar_next_link.is_some() && oc.mail_next_link.is_none();
        if !pull_cal_only {
            let page_events = self
                .pull_mail_delta(tenant, &target, &account, &token, &mut oc, now)
                .await?;
            events.extend(page_events);
        }

        if target.include_calendar && oc.mail_next_link.is_none() {
            let cal_events = self
                .pull_calendar_delta(tenant, &account, &token, &mut oc, now)
                .await?;
            events.extend(cal_events);
        }

        let has_more = oc.has_more();
        let encoded = oc.encode(now)?;
        Ok(SyncBatch::new(events, Some(encoded), has_more))
    }

    async fn resolve_account_label(
        &self,
        target: &OutlookTargetConfig,
        token: &str,
        now: Timestamp,
    ) -> Result<String, ConnectorError> {
        if let Some(email) = target.mailbox_email.as_deref().filter(|s| !s.is_empty()) {
            return Ok(email.to_owned());
        }
        let me_url = format!("{}/me?$select=mail,userPrincipalName", self.graph_base_url);
        let profile: GraphProfile = self
            .send_json(Method::GET, &me_url, token, None, "me.get", now)
            .await?;
        Ok(profile
            .mail
            .or(profile.user_principal_name)
            .unwrap_or_else(|| "me".to_owned()))
    }

    async fn pull_mail_delta(
        &self,
        tenant: &TenantKey,
        target: &OutlookTargetConfig,
        account: &str,
        token: &str,
        oc: &mut OutlookCursor,
        now: Timestamp,
    ) -> Result<Vec<SignalEvent>, ConnectorError> {
        let initial_url = format!(
            "{}/me/mailFolders/{}/messages/delta",
            self.graph_base_url,
            encode_segment(&target.mail_folder)
        );
        let url = oc
            .mail_next_link
            .clone()
            .or_else(|| oc.mail_delta_url.clone())
            .unwrap_or_else(|| initial_url.clone());

        let page: DeltaPage<GraphMessage> =
            match self.fetch_delta_page(&url, token, now, "mail.delta").await {
                Ok(p) => p,
                Err(DeltaFailure::SyncStateExpired) => {
                    oc.mail_delta_url = None;
                    oc.mail_next_link = None;
                    self.fetch_delta_page(&initial_url, token, now, "mail.delta.reset")
                        .await
                        .map_err(DeltaFailure::into_connector)?
                }
                Err(DeltaFailure::Connector(err)) => return Err(err),
            };

        oc.mail_next_link = page.odata_next_link;
        if let Some(delta) = page.odata_delta_link {
            oc.mail_delta_url = Some(delta);
        }

        let events = page
            .value
            .iter()
            .map(|msg| normalize_graph_message(tenant, account, msg, now))
            .collect();
        Ok(events)
    }

    async fn pull_calendar_delta(
        &self,
        tenant: &TenantKey,
        account: &str,
        token: &str,
        oc: &mut OutlookCursor,
        now: Timestamp,
    ) -> Result<Vec<SignalEvent>, ConnectorError> {
        let initial_url = format!("{}/me/calendarView/delta", self.graph_base_url);
        let url = oc
            .calendar_next_link
            .clone()
            .or_else(|| oc.calendar_delta_url.clone())
            .unwrap_or_else(|| initial_url.clone());

        let page: DeltaPage<GraphCalendarEvent> = match self
            .fetch_delta_page(&url, token, now, "calendar.delta")
            .await
        {
            Ok(p) => p,
            Err(DeltaFailure::SyncStateExpired) => {
                oc.calendar_delta_url = None;
                oc.calendar_next_link = None;
                self.fetch_delta_page(&initial_url, token, now, "calendar.delta.reset")
                    .await
                    .map_err(DeltaFailure::into_connector)?
            }
            Err(DeltaFailure::Connector(err)) => return Err(err),
        };

        oc.calendar_next_link = page.odata_next_link;
        if let Some(delta) = page.odata_delta_link {
            oc.calendar_delta_url = Some(delta);
        }

        Ok(page
            .value
            .iter()
            .map(|ev| normalize_graph_event(tenant, account, ev, now))
            .collect())
    }

    async fn fetch_delta_page<T: DeserializeOwned>(
        &self,
        url: &str,
        token: &str,
        now: Timestamp,
        op: &str,
    ) -> Result<DeltaPage<T>, DeltaFailure> {
        let resp = self
            .client
            .get(url)
            .bearer_auth(token)
            .send()
            .await
            .map_err(|err| {
                DeltaFailure::Connector(ConnectorError::transient(format!(
                    "Outlook {op} request failed: {err}"
                )))
            })?;

        let status = resp.status();
        let headers = resp.headers().clone();
        let text = resp.text().await.unwrap_or_default();
        if status == StatusCode::GONE || text.contains("syncStateNotFound") {
            return Err(DeltaFailure::SyncStateExpired);
        }
        if !status.is_success() {
            return Err(DeltaFailure::Connector(classify_graph_error(
                status, &headers, &text, now, op,
            )));
        }
        serde_json::from_str(&text).map_err(|err| {
            DeltaFailure::Connector(ConnectorError::fatal(format!(
                "invalid Outlook {op} JSON: {err}"
            )))
        })
    }

    async fn ensure_watch_inner(
        &self,
        tenant: &TenantKey,
        existing: Option<&WatchState>,
        secrets: &dyn SecretStore,
    ) -> Result<WatchState, ConnectorError> {
        let target = self.resolve_target(tenant)?;
        let token = self.resolve_token(tenant, &target, secrets).await?;
        let now = self.clock.now();
        let ttl = i64::try_from(target.subscription_ttl_secs).unwrap_or(i64::MAX);
        let next_exp = now.plus_secs(ttl);
        let exp_str = next_exp.to_string();

        if let Some(prev) = existing {
            let patch_url = format!(
                "{}/subscriptions/{}",
                self.graph_base_url,
                encode_segment(&prev.watch_id)
            );
            let resp = self
                .client
                .patch(&patch_url)
                .bearer_auth(&token)
                .json(&json!({ "expirationDateTime": exp_str }))
                .send()
                .await
                .map_err(|err| {
                    ConnectorError::transient(format!("Graph subscription renew failed: {err}"))
                })?;
            let status = resp.status();
            let headers = resp.headers().clone();
            let text = resp.text().await.unwrap_or_default();
            if status.is_success() {
                let mut renewed = WatchState::new(&prev.watch_id, next_exp, now);
                if let Some(res) = &prev.resource_id {
                    renewed = renewed.with_resource_id(res);
                }
                return Ok(renewed);
            }
            if status != StatusCode::NOT_FOUND {
                return Err(classify_graph_error(
                    status,
                    &headers,
                    &text,
                    now,
                    "subscriptions.patch",
                ));
            }
        }

        let Some(notification_url) = target
            .notification_url
            .as_deref()
            .filter(|s| !s.trim().is_empty())
        else {
            return Err(ConnectorError::fatal(format!(
                "notification_url is required to create Graph subscription for `{tenant}`"
            )));
        };

        let mut payload = json!({
            "changeType": "created",
            "notificationUrl": notification_url,
            "lifecycleNotificationUrl": notification_url,
            "resource": target.subscription_resource,
            "expirationDateTime": exp_str,
        });
        if let Some(cs) = &target.client_state
            && let Some(obj) = payload.as_object_mut()
        {
            obj.insert("clientState".to_owned(), Value::String(cs.clone()));
        }

        let url = format!("{}/subscriptions", self.graph_base_url);
        let created: GraphSubscription = self
            .send_json(
                Method::POST,
                &url,
                &token,
                Some(payload),
                "subscriptions.create",
                now,
            )
            .await?;

        Ok(WatchState::new(created.id, next_exp, now)
            .with_resource_id(target.subscription_resource))
    }

    async fn stop_watch_inner(
        &self,
        tenant: &TenantKey,
        existing: &WatchState,
        secrets: &dyn SecretStore,
    ) -> Result<(), ConnectorError> {
        let target = self.resolve_target(tenant)?;
        let token = self.resolve_token(tenant, &target, secrets).await?;
        let url = format!(
            "{}/subscriptions/{}",
            self.graph_base_url,
            encode_segment(&existing.watch_id)
        );
        let resp = self
            .client
            .delete(&url)
            .bearer_auth(&token)
            .send()
            .await
            .map_err(|err| {
                ConnectorError::transient(format!("Graph subscription delete failed: {err}"))
            })?;
        let status = resp.status();
        if status.is_success() || status == StatusCode::NOT_FOUND {
            return Ok(());
        }
        let headers = resp.headers().clone();
        let text = resp.text().await.unwrap_or_default();
        Err(classify_graph_error(
            status,
            &headers,
            &text,
            self.clock.now(),
            "subscriptions.delete",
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

        match request.action.as_str() {
            "send_message" | "reply_thread" | "create_draft" => {
                self.execute_mail_action(request, &target, &token, now)
                    .await
            }
            "create_event" | "update_event" | "cancel_event" => {
                self.execute_calendar_action(request, &token, now).await
            }
            other => Err(ConnectorError::fatal(format!(
                "unsupported Outlook action verb `{other}`"
            ))),
        }
    }

    async fn execute_mail_action(
        &self,
        request: &ActionRequest,
        target: &OutlookTargetConfig,
        token: &str,
        now: Timestamp,
    ) -> Result<ActionReceipt, ConnectorError> {
        let args = parse_mail_args(&request.payload)?;
        let from_domain = target
            .mailbox_email
            .as_deref()
            .unwrap_or("connectors.invalid");
        let (send_tag, rfc_message_id) =
            deterministic_send_markers(&request.idempotency_key, from_domain);

        // Resume-or-cleanup check matching Graph idempotent draft-then-send semantics.
        let earlier = self
            .find_by_internet_message_id(token, &rfc_message_id, now)
            .await?;
        if request.action != "create_draft"
            && let Some(sent) = earlier.iter().find(|m| !m.is_draft)
        {
            let mut receipt = ActionReceipt::new(Some(sent.id.clone()), now);
            if let Some(conv) = &sent.conversation_id {
                receipt
                    .metadata
                    .insert("thread_id".to_owned(), Value::String(conv.clone()));
            }
            receipt
                .metadata
                .insert("resumed".to_owned(), Value::Bool(true));
            receipt
                .metadata
                .insert("rfc_message_id".to_owned(), Value::String(rfc_message_id));
            return Ok(receipt);
        }

        for stale_draft in earlier.iter().filter(|m| m.is_draft) {
            let del_url = format!(
                "{}/me/messages/{}",
                self.graph_base_url,
                encode_segment(&stale_draft.id)
            );
            let _ = self.client.delete(&del_url).bearer_auth(token).send().await;
        }

        let draft = self
            .create_and_populate_draft(token, &args, &rfc_message_id, &send_tag, now)
            .await?;
        self.upload_attachments(token, &draft.id, &request.attachments, now)
            .await?;

        if request.action == "create_draft" {
            let mut receipt = ActionReceipt::new(Some(draft.id), now);
            if let Some(conv) = draft.conversation_id {
                receipt
                    .metadata
                    .insert("thread_id".to_owned(), Value::String(conv));
            }
            receipt
                .metadata
                .insert("rfc_message_id".to_owned(), Value::String(rfc_message_id));
            return Ok(receipt);
        }

        let send_url = format!(
            "{}/me/messages/{}/send",
            self.graph_base_url,
            encode_segment(&draft.id)
        );
        let resp = self
            .client
            .post(&send_url)
            .bearer_auth(token)
            .header(CONTENT_LENGTH, "0")
            .send()
            .await
            .map_err(|err| ConnectorError::transient(format!("Graph send failed: {err}")))?;
        let status = resp.status();
        if !status.is_success() {
            let headers = resp.headers().clone();
            let text = resp.text().await.unwrap_or_default();
            return Err(classify_graph_error(
                status,
                &headers,
                &text,
                now,
                "messages.send",
            ));
        }

        let mut receipt = ActionReceipt::new(Some(draft.id), now);
        if let Some(conv) = draft.conversation_id {
            receipt
                .metadata
                .insert("thread_id".to_owned(), Value::String(conv));
        }
        receipt
            .metadata
            .insert("rfc_message_id".to_owned(), Value::String(rfc_message_id));
        Ok(receipt)
    }

    async fn find_by_internet_message_id(
        &self,
        token: &str,
        rfc_message_id: &str,
        now: Timestamp,
    ) -> Result<Vec<GraphMessageRef>, ConnectorError> {
        let filter = format!("internetMessageId eq '{rfc_message_id}'");
        let query = {
            let mut ser = form_urlencoded::Serializer::new(String::new());
            ser.append_pair("$filter", &filter);
            ser.append_pair("$select", "id,internetMessageId,conversationId,isDraft");
            ser.append_pair("$top", "5");
            ser.finish()
        };
        let url = format!("{}/me/messages?{query}", self.graph_base_url);
        let page: GraphValueList<GraphMessageRef> = self
            .send_json(Method::GET, &url, token, None, "messages.find", now)
            .await?;
        Ok(page.value)
    }

    async fn create_and_populate_draft(
        &self,
        token: &str,
        args: &MailActionArgs,
        rfc_message_id: &str,
        send_tag: &str,
        now: Timestamp,
    ) -> Result<GraphMessageRef, ConnectorError> {
        let to_json: Vec<Value> = args
            .to
            .iter()
            .map(|addr| json!({ "emailAddress": { "address": addr } }))
            .collect();
        let cc_json: Vec<Value> = args
            .cc
            .iter()
            .map(|addr| json!({ "emailAddress": { "address": addr } }))
            .collect();
        let (content_type, content) = match (&args.html_body, &args.text_body) {
            (Some(html), _) => ("HTML", html.as_str()),
            (None, Some(txt)) => ("Text", txt.as_str()),
            (None, None) => ("Text", ""),
        };

        let draft_patch = json!({
            "subject": args.subject,
            "body": { "contentType": content_type, "content": content },
            "toRecipients": to_json,
            "ccRecipients": cc_json,
            "internetMessageId": rfc_message_id,
            "singleValueExtendedProperties": [{
                "id": SEND_TAG_EXTENDED_PROP_ID,
                "value": send_tag
            }]
        });

        if let Some(reply_to_id) = &args.reply_to_message_id {
            let reply_url = format!(
                "{}/me/messages/{}/createReply",
                self.graph_base_url,
                encode_segment(reply_to_id)
            );
            let created: GraphMessageRef = self
                .send_json(
                    Method::POST,
                    &reply_url,
                    token,
                    Some(json!({})),
                    "messages.createReply",
                    now,
                )
                .await?;
            let patch_url = format!(
                "{}/me/messages/{}",
                self.graph_base_url,
                encode_segment(&created.id)
            );
            self.send_json(
                Method::PATCH,
                &patch_url,
                token,
                Some(draft_patch),
                "messages.patchDraft",
                now,
            )
            .await
        } else {
            let url = format!("{}/me/messages", self.graph_base_url);
            self.send_json(
                Method::POST,
                &url,
                token,
                Some(draft_patch),
                "messages.createDraft",
                now,
            )
            .await
        }
    }

    async fn upload_attachments(
        &self,
        token: &str,
        message_id: &str,
        attachments: &[ActionAttachment],
        now: Timestamp,
    ) -> Result<(), ConnectorError> {
        for att in attachments {
            let ActionAttachment::Inline {
                filename,
                mime_type,
                data_base64,
            } = att
            else {
                return Err(ConnectorError::fatal(
                    "reference attachments must be resolved before Outlook send",
                ));
            };
            let compact: String = data_base64.chars().filter(|c| !c.is_whitespace()).collect();
            let raw_bytes = STANDARD.decode(&compact).map_err(|err| {
                ConnectorError::fatal(format!(
                    "invalid Outlook attachment `{filename}` base64: {err}"
                ))
            })?;

            if raw_bytes.len() <= INLINE_ATTACHMENT_MAX_BYTES {
                let url = format!(
                    "{}/me/messages/{}/attachments",
                    self.graph_base_url,
                    encode_segment(message_id)
                );
                let body = json!({
                    "@odata.type": "#microsoft.graph.fileAttachment",
                    "name": filename,
                    "contentType": mime_type,
                    "contentBytes": compact,
                });
                let _: Value = self
                    .send_json(
                        Method::POST,
                        &url,
                        token,
                        Some(body),
                        "attachments.add",
                        now,
                    )
                    .await?;
            } else {
                self.upload_large_attachment(token, message_id, filename, &raw_bytes, now)
                    .await?;
            }
        }
        Ok(())
    }

    async fn upload_large_attachment(
        &self,
        token: &str,
        message_id: &str,
        filename: &str,
        bytes: &[u8],
        now: Timestamp,
    ) -> Result<(), ConnectorError> {
        let total = bytes.len();
        let session_url = format!(
            "{}/me/messages/{}/attachments/createUploadSession",
            self.graph_base_url,
            encode_segment(message_id)
        );
        let session_req = json!({
            "AttachmentItem": {
                "attachmentType": "file",
                "name": filename,
                "size": total,
            }
        });
        let session: GraphUploadSession = self
            .send_json(
                Method::POST,
                &session_url,
                token,
                Some(session_req),
                "attachments.createUploadSession",
                now,
            )
            .await?;

        let mut offset = 0_usize;
        while offset < total {
            let end = (offset + UPLOAD_CHUNK_BYTES).min(total);
            let chunk = bytes[offset..end].to_vec();
            let range = format!("bytes {offset}-{}/{total}", end - 1);
            let resp = self
                .client
                .put(&session.upload_url)
                .header(CONTENT_TYPE, "application/octet-stream")
                .header(CONTENT_RANGE, range)
                .body(chunk)
                .send()
                .await
                .map_err(|err| {
                    ConnectorError::transient(format!("Graph upload chunk failed: {err}"))
                })?;
            if !resp.status().is_success() {
                let status = resp.status();
                let headers = resp.headers().clone();
                let text = resp.text().await.unwrap_or_default();
                return Err(classify_graph_error(
                    status,
                    &headers,
                    &text,
                    now,
                    "attachments.uploadChunk",
                ));
            }
            offset = end;
        }
        Ok(())
    }

    async fn execute_calendar_action(
        &self,
        request: &ActionRequest,
        token: &str,
        now: Timestamp,
    ) -> Result<ActionReceipt, ConnectorError> {
        match request.action.as_str() {
            "create_event" => {
                let mut body = request.payload.clone();
                if let Some(obj) = body.as_object_mut()
                    && !obj.contains_key("transactionId")
                {
                    obj.insert(
                        "transactionId".to_owned(),
                        Value::String(request.idempotency_key.clone()),
                    );
                }
                let url = format!("{}/me/events", self.graph_base_url);
                let ev: GraphIdOnly = self
                    .send_json(Method::POST, &url, token, Some(body), "events.create", now)
                    .await?;
                Ok(ActionReceipt::new(Some(ev.id), now))
            }
            "update_event" => {
                let mut body = request.payload.clone();
                let event_id = extract_event_id(&body)?;
                if let Some(obj) = body.as_object_mut() {
                    obj.remove("event_id");
                }
                let url = format!(
                    "{}/me/events/{}",
                    self.graph_base_url,
                    encode_segment(&event_id)
                );
                let ev: GraphIdOnly = self
                    .send_json(Method::PATCH, &url, token, Some(body), "events.update", now)
                    .await?;
                Ok(ActionReceipt::new(Some(ev.id), now))
            }
            "cancel_event" => {
                let event_id = extract_event_id(&request.payload)?;
                let url = format!(
                    "{}/me/events/{}",
                    self.graph_base_url,
                    encode_segment(&event_id)
                );
                let resp = self
                    .client
                    .delete(&url)
                    .bearer_auth(token)
                    .send()
                    .await
                    .map_err(|err| {
                        ConnectorError::transient(format!("Graph event delete failed: {err}"))
                    })?;
                let status = resp.status();
                if status.is_success() || status == StatusCode::NOT_FOUND {
                    return Ok(ActionReceipt::new(Some(event_id), now));
                }
                let headers = resp.headers().clone();
                let text = resp.text().await.unwrap_or_default();
                Err(classify_graph_error(
                    status,
                    &headers,
                    &text,
                    now,
                    "events.delete",
                ))
            }
            other => Err(ConnectorError::fatal(format!(
                "unsupported Outlook calendar verb `{other}`"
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
        now: Timestamp,
    ) -> Result<T, ConnectorError> {
        let mut req = self.client.request(method, url).bearer_auth(token);
        if let Some(payload) = body {
            req = req.json(&payload);
        }
        let resp = req
            .send()
            .await
            .map_err(|err| ConnectorError::transient(format!("Outlook {op} failed: {err}")))?;
        let status = resp.status();
        let headers = resp.headers().clone();
        let text = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            return Err(classify_graph_error(status, &headers, &text, now, op));
        }
        serde_json::from_str(&text)
            .map_err(|err| ConnectorError::fatal(format!("invalid Outlook {op} JSON: {err}")))
    }
}

impl IngestConnector for OutlookConnector {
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
            let url = format!("{}/me?$select=id,mail", self.graph_base_url);
            let _: Value = self
                .send_json(Method::GET, &url, &token, None, "me.get", self.clock.now())
                .await?;
            Ok(())
        })
    }
}

impl WatchConnector for OutlookConnector {
    fn manifest(&self) -> &ConnectorManifest {
        &self.manifest
    }

    fn ensure_watch<'a>(
        &'a self,
        tenant: &'a TenantKey,
        existing: Option<&'a WatchState>,
        secrets: &'a dyn SecretStore,
    ) -> BoxFuture<'a, Result<WatchState, ConnectorError>> {
        Box::pin(async move { self.ensure_watch_inner(tenant, existing, secrets).await })
    }

    fn stop_watch<'a>(
        &'a self,
        tenant: &'a TenantKey,
        existing: &'a WatchState,
        secrets: &'a dyn SecretStore,
    ) -> BoxFuture<'a, Result<(), ConnectorError>> {
        Box::pin(async move { self.stop_watch_inner(tenant, existing, secrets).await })
    }
}

impl ActionConnector for OutlookConnector {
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

enum DeltaFailure {
    SyncStateExpired,
    Connector(ConnectorError),
}

impl From<ConnectorError> for DeltaFailure {
    fn from(value: ConnectorError) -> Self {
        Self::Connector(value)
    }
}

impl DeltaFailure {
    fn into_connector(self) -> ConnectorError {
        match self {
            Self::SyncStateExpired => {
                ConnectorError::transient("Microsoft Graph delta syncState expired unexpectedly")
            }
            Self::Connector(err) => err,
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GraphProfile {
    #[serde(default)]
    mail: Option<String>,
    #[serde(default)]
    user_principal_name: Option<String>,
}

#[derive(Deserialize)]
struct DeltaPage<T> {
    #[serde(default = "Vec::new")]
    value: Vec<T>,
    #[serde(default, rename = "@odata.nextLink")]
    odata_next_link: Option<String>,
    #[serde(default, rename = "@odata.deltaLink")]
    odata_delta_link: Option<String>,
}

#[derive(Deserialize)]
struct GraphValueList<T> {
    #[serde(default = "Vec::new")]
    value: Vec<T>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GraphMessageRef {
    id: String,
    #[serde(default)]
    conversation_id: Option<String>,
    #[serde(default)]
    is_draft: bool,
}

#[derive(Deserialize)]
struct GraphIdOnly {
    id: String,
}

#[derive(Deserialize)]
struct GraphSubscription {
    id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GraphAttachmentDownload {
    #[serde(default)]
    content_bytes: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GraphUploadSession {
    upload_url: String,
}

struct MailActionArgs {
    to: Vec<String>,
    cc: Vec<String>,
    subject: String,
    text_body: Option<String>,
    html_body: Option<String>,
    reply_to_message_id: Option<String>,
}

fn parse_mail_args(payload: &Value) -> Result<MailActionArgs, ConnectorError> {
    let Some(obj) = payload.as_object() else {
        return Err(ConnectorError::fatal(
            "Outlook mail payload must be a JSON object",
        ));
    };
    Ok(MailActionArgs {
        to: extract_string_list(obj.get("to")),
        cc: extract_string_list(obj.get("cc")),
        subject: obj
            .get("subject")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned(),
        text_body: obj
            .get("body_text")
            .or_else(|| obj.get("body"))
            .and_then(Value::as_str)
            .map(ToOwned::to_owned),
        html_body: obj
            .get("body_html")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned),
        reply_to_message_id: obj
            .get("reply_to_message_id")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .map(ToOwned::to_owned),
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

fn extract_event_id(payload: &Value) -> Result<String, ConnectorError> {
    payload
        .get("event_id")
        .or_else(|| payload.get("id"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .ok_or_else(|| ConnectorError::fatal("Outlook calendar payload requires `event_id`"))
}

fn classify_graph_error(
    status: StatusCode,
    headers: &HeaderMap,
    body: &str,
    now: Timestamp,
    op: &str,
) -> ConnectorError {
    if status == StatusCode::UNAUTHORIZED {
        return ConnectorError::auth_expired(format!("Outlook {op} HTTP 401 unauthorized"));
    }
    if status == StatusCode::TOO_MANY_REQUESTS
        || body.contains("ApplicationThrottled")
        || body.contains("TooManyRequests")
        || body.contains("MailboxConcurrency")
    {
        let delay = parse_retry_after_secs(headers, now).unwrap_or(60);
        return ConnectorError::rate_limited(delay, format!("Outlook {op} throttled ({status})"));
    }
    if status == StatusCode::FORBIDDEN {
        return ConnectorError::auth_expired(format!("Outlook {op} HTTP 403 forbidden"));
    }
    if status.is_server_error() || status == StatusCode::REQUEST_TIMEOUT {
        return ConnectorError::transient(format!("Outlook {op} upstream {status}"));
    }
    ConnectorError::fatal(format!("Outlook {op} HTTP {status}: {body}"))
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
