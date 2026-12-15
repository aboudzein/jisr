//! Inbound and outbound [`SlackConnector`] implementing [`IngestConnector`] and [`ActionConnector`].

use std::collections::BTreeMap;
use std::fmt;
use std::sync::{PoisonError, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use opensecond_connector_core::{
    ActionConnector, ActionReceipt, ActionRequest, BoxFuture, ConnectorError, ConnectorManifest,
    Cursor, IngestConnector, SecretError, SecretStore, SignalEvent, SyncBatch, TenantKey,
    Timestamp,
};
use reqwest::header::{HeaderMap, RETRY_AFTER};
use reqwest::{Client, Method, StatusCode};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use url::form_urlencoded;

use crate::config::{SlackConnectorConfig, SlackTargetConfig, slack_manifest};
use crate::cursor::SlackCursor;
use crate::error::SlackError;
use crate::normalize::{SlackMessage, normalize_slack_message};

/// Inbound and outbound Slack Web `API` connector.
pub struct SlackConnector {
    manifest: ConnectorManifest,
    client: Client,
    api_base_url: String,
    default_target: Option<SlackTargetConfig>,
    targets: RwLock<BTreeMap<TenantKey, SlackTargetConfig>>,
}

impl fmt::Debug for SlackConnector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let count = self
            .targets
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .len();
        f.debug_struct("SlackConnector")
            .field("manifest_id", &self.manifest.id)
            .field("api_base_url", &self.api_base_url)
            .field("target_count", &count)
            .finish_non_exhaustive()
    }
}

impl SlackConnector {
    /// Constructs a [`SlackConnector`] from a validated [`SlackConnectorConfig`].
    ///
    /// # Errors
    ///
    /// Returns [`SlackError`] if validation or `HTTP` client setup fails.
    pub fn new(config: SlackConnectorConfig) -> Result<Self, SlackError> {
        config.validate()?;
        let client = Client::builder()
            .timeout(Duration::from_secs(config.request_timeout_secs))
            .user_agent(config.user_agent.clone())
            .build()
            .map_err(|err| SlackError::HttpClient(err.to_string()))?;

        Ok(Self {
            manifest: slack_manifest(),
            client,
            api_base_url: config.api_base_url.trim().trim_end_matches('/').to_owned(),
            default_target: config.default_target,
            targets: RwLock::new(config.targets),
        })
    }

    /// Binds or replaces a per-tenant [`SlackTargetConfig`].
    ///
    /// # Errors
    ///
    /// Returns [`SlackError::InvalidConfig`] if `tenant` or `target` fails validation.
    pub fn bind_tenant_target(
        &self,
        tenant: TenantKey,
        target: SlackTargetConfig,
    ) -> Result<(), SlackError> {
        tenant
            .validate()
            .map_err(|err| SlackError::InvalidConfig(err.to_string()))?;
        target.validate()?;
        let mut guard = self.targets.write().unwrap_or_else(PoisonError::into_inner);
        guard.insert(tenant, target);
        Ok(())
    }

    fn resolve_target(&self, tenant: &TenantKey) -> Result<SlackTargetConfig, ConnectorError> {
        let guard = self.targets.read().unwrap_or_else(PoisonError::into_inner);
        if let Some(target) = guard.get(tenant) {
            return Ok(target.clone());
        }
        drop(guard);
        self.default_target.clone().ok_or_else(|| {
            ConnectorError::fatal(format!("no Slack target configured for tenant `{tenant}`"))
        })
    }

    async fn resolve_token(
        &self,
        tenant: &TenantKey,
        target: &SlackTargetConfig,
        secrets: &dyn SecretStore,
    ) -> Result<String, ConnectorError> {
        match secrets.get_secret(tenant, &target.token_secret_key).await {
            Ok(tok) if !tok.trim().is_empty() => Ok(tok),
            Ok(_) => Err(ConnectorError::auth_expired(format!(
                "empty Slack access token for `{tenant}`"
            ))),
            Err(SecretError::NotFound { key, .. }) => Err(ConnectorError::auth_expired(format!(
                "missing Slack secret `{key}` for `{tenant}`"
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
        let now = Timestamp::now();
        let mut sc = SlackCursor::decode(cursor)?;
        let mut events = Vec::new();

        if let Some(pending_ch) = sc.pending_channel.clone() {
            self.poll_channel(
                tenant,
                &target,
                &token,
                &pending_ch,
                &mut sc,
                &mut events,
                now,
            )
            .await?;
        } else {
            for channel_id in &target.channel_ids {
                self.poll_channel(
                    tenant,
                    &target,
                    &token,
                    channel_id,
                    &mut sc,
                    &mut events,
                    now,
                )
                .await?;
                if sc.pending_channel.is_some() {
                    break;
                }
            }
        }

        events.sort_by(|a, b| {
            a.occurred_at_utc
                .cmp(&b.occurred_at_utc)
                .then_with(|| a.external_id.cmp(&b.external_id))
        });

        let has_more = sc.pending_channel.is_some();
        Ok(SyncBatch::new(events, Some(sc.encode(now)?), has_more))
    }

    #[expect(clippy::too_many_arguments)]
    async fn poll_channel(
        &self,
        tenant: &TenantKey,
        target: &SlackTargetConfig,
        token: &str,
        channel_id: &str,
        sc: &mut SlackCursor,
        out: &mut Vec<SignalEvent>,
        now: Timestamp,
    ) -> Result<(), ConnectorError> {
        let oldest = sc.channels.get(channel_id).map(String::as_str);
        let page_cursor = if sc.pending_channel.as_deref() == Some(channel_id) {
            sc.pending_next_cursor.as_deref()
        } else {
            None
        };

        let query = build_history_query(channel_id, oldest, page_cursor, target.history_limit);
        let url = format!("{}/conversations.history?{query}", self.api_base_url);
        let resp: ConversationsHistoryResponse = self
            .call_slack(Method::GET, &url, token, None, "conversations.history", now)
            .await?;

        let mut max_ts = sc
            .pending_max_ts
            .clone()
            .or_else(|| sc.channels.get(channel_id).cloned());

        for msg in &resp.messages {
            if max_ts
                .as_deref()
                .is_none_or(|prev| is_ts_newer(&msg.ts, prev))
            {
                max_ts = Some(msg.ts.clone());
            }
            out.push(normalize_slack_message(
                tenant,
                &target.workspace_id,
                channel_id,
                msg,
                now,
            ));

            if target.include_replies && msg.reply_count.unwrap_or(0) > 0 {
                let replies = self
                    .fetch_thread_replies(
                        tenant,
                        &target.workspace_id,
                        token,
                        channel_id,
                        &msg.ts,
                        now,
                    )
                    .await?;
                out.extend(replies);
            }
        }

        let next = resp
            .response_metadata
            .and_then(|m| m.next_cursor)
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());

        if let Some(next_tok) = next {
            sc.pending_channel = Some(channel_id.to_owned());
            sc.pending_next_cursor = Some(next_tok);
            sc.pending_max_ts = max_ts;
        } else {
            sc.pending_channel = None;
            sc.pending_next_cursor = None;
            sc.pending_max_ts = None;
            if let Some(ts) = max_ts {
                sc.channels.insert(channel_id.to_owned(), ts);
            }
        }
        Ok(())
    }

    async fn fetch_thread_replies(
        &self,
        tenant: &TenantKey,
        workspace_id: &str,
        token: &str,
        channel_id: &str,
        thread_ts: &str,
        now: Timestamp,
    ) -> Result<Vec<SignalEvent>, ConnectorError> {
        let query = {
            let mut ser = form_urlencoded::Serializer::new(String::new());
            ser.append_pair("channel", channel_id);
            ser.append_pair("ts", thread_ts);
            ser.finish()
        };
        let url = format!("{}/conversations.replies?{query}", self.api_base_url);
        let resp: ConversationsHistoryResponse = self
            .call_slack(Method::GET, &url, token, None, "conversations.replies", now)
            .await?;

        Ok(resp
            .messages
            .iter()
            .filter(|m| m.ts != thread_ts)
            .map(|m| normalize_slack_message(tenant, workspace_id, channel_id, m, now))
            .collect())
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
        let now = Timestamp::now();

        match request.action.as_str() {
            "post_message" | "reply_thread" => {
                let mut body = request.payload.clone();
                if request.action == "reply_thread"
                    && body.get("thread_ts").and_then(Value::as_str).is_none()
                {
                    return Err(ConnectorError::fatal(
                        "Slack `reply_thread` requires `thread_ts`",
                    ));
                }
                if let Some(obj) = body.as_object_mut()
                    && !obj.contains_key("client_msg_id")
                {
                    obj.insert(
                        "client_msg_id".to_owned(),
                        Value::String(request.idempotency_key.clone()),
                    );
                }
                let url = format!("{}/chat.postMessage", self.api_base_url);
                let resp: SlackMessageAck = self
                    .call_slack(
                        Method::POST,
                        &url,
                        &token,
                        Some(body),
                        "chat.postMessage",
                        now,
                    )
                    .await?;
                Ok(receipt_from_ack(resp, now))
            }
            "update_message" => {
                let url = format!("{}/chat.update", self.api_base_url);
                let resp: SlackMessageAck = self
                    .call_slack(
                        Method::POST,
                        &url,
                        &token,
                        Some(request.payload.clone()),
                        "chat.update",
                        now,
                    )
                    .await?;
                Ok(receipt_from_ack(resp, now))
            }
            "add_reaction" => {
                let url = format!("{}/reactions.add", self.api_base_url);
                let _: SlackOkOnly = self
                    .call_slack(
                        Method::POST,
                        &url,
                        &token,
                        Some(request.payload.clone()),
                        "reactions.add",
                        now,
                    )
                    .await?;
                Ok(ActionReceipt::new(None, now))
            }
            other => Err(ConnectorError::fatal(format!(
                "unsupported Slack action verb `{other}`"
            ))),
        }
    }

    async fn call_slack<T: DeserializeOwned>(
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
        let resp = req.send().await.map_err(|err| {
            ConnectorError::transient(format!("Slack {op} transport error: {err}"))
        })?;

        let status = resp.status();
        let headers = resp.headers().clone();
        let text = resp.text().await.unwrap_or_default();

        if status == StatusCode::TOO_MANY_REQUESTS {
            let delay = parse_retry_after_secs(&headers, now).unwrap_or(30);
            return Err(ConnectorError::rate_limited(
                delay,
                format!("Slack {op} HTTP 429 rate limited"),
            ));
        }
        if status == StatusCode::UNAUTHORIZED {
            return Err(ConnectorError::auth_expired(format!(
                "Slack {op} HTTP 401 unauthorized"
            )));
        }
        if !status.is_success() {
            if status.is_server_error() || status == StatusCode::REQUEST_TIMEOUT {
                return Err(ConnectorError::transient(format!(
                    "Slack {op} upstream {status}"
                )));
            }
            return Err(ConnectorError::fatal(format!(
                "Slack {op} HTTP {status}: {text}"
            )));
        }

        let probe: SlackOkProbe = serde_json::from_str(&text)
            .map_err(|err| ConnectorError::fatal(format!("invalid Slack {op} JSON: {err}")))?;
        if !probe.ok {
            let code = probe.error.as_deref().unwrap_or("unknown_error");
            return Err(classify_slack_api_error(code, &headers, now, op));
        }

        serde_json::from_str(&text).map_err(|err| {
            ConnectorError::fatal(format!("failed to decode Slack {op} response: {err}"))
        })
    }
}

impl IngestConnector for SlackConnector {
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
            let url = format!("{}/auth.test", self.api_base_url);
            let _: SlackOkOnly = self
                .call_slack(
                    Method::POST,
                    &url,
                    &token,
                    Some(json!({})),
                    "auth.test",
                    Timestamp::now(),
                )
                .await?;
            Ok(())
        })
    }
}

impl ActionConnector for SlackConnector {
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

#[derive(Deserialize)]
struct SlackOkProbe {
    #[serde(default = "default_true")]
    ok: bool,
    #[serde(default)]
    error: Option<String>,
}

const fn default_true() -> bool {
    true
}

#[derive(Deserialize)]
struct SlackOkOnly {}

#[derive(Deserialize)]
struct ConversationsHistoryResponse {
    #[serde(default)]
    messages: Vec<SlackMessage>,
    #[serde(default)]
    response_metadata: Option<SlackResponseMeta>,
}

#[derive(Deserialize)]
struct SlackResponseMeta {
    #[serde(default)]
    next_cursor: Option<String>,
}

#[derive(Deserialize)]
struct SlackMessageAck {
    #[serde(default)]
    channel: Option<String>,
    #[serde(default)]
    ts: Option<String>,
}

fn receipt_from_ack(ack: SlackMessageAck, now: Timestamp) -> ActionReceipt {
    let external_id = match (&ack.channel, &ack.ts) {
        (Some(ch), Some(ts)) => Some(format!("{ch}:{ts}")),
        (None, Some(ts)) => Some(ts.clone()),
        _ => None,
    };
    let mut receipt = ActionReceipt::new(external_id, now);
    if let Some(ch) = ack.channel {
        receipt
            .metadata
            .insert("channel".to_owned(), Value::String(ch));
    }
    if let Some(ts) = ack.ts {
        receipt.metadata.insert("ts".to_owned(), Value::String(ts));
    }
    receipt
}

fn build_history_query(
    channel_id: &str,
    oldest: Option<&str>,
    page_cursor: Option<&str>,
    limit: u32,
) -> String {
    let mut ser = form_urlencoded::Serializer::new(String::new());
    ser.append_pair("channel", channel_id);
    ser.append_pair("limit", &limit.to_string());
    if let Some(old) = oldest {
        ser.append_pair("oldest", old);
        ser.append_pair("inclusive", "false");
    }
    if let Some(cursor) = page_cursor {
        ser.append_pair("cursor", cursor);
    }
    ser.finish()
}

fn classify_slack_api_error(
    code: &str,
    headers: &HeaderMap,
    now: Timestamp,
    op: &str,
) -> ConnectorError {
    match code {
        "invalid_auth" | "token_revoked" | "token_expired" | "account_inactive" | "not_authed" => {
            ConnectorError::auth_expired(format!("Slack {op} auth error `{code}`"))
        }
        "ratelimited" => {
            let delay = parse_retry_after_secs(headers, now).unwrap_or(30);
            ConnectorError::rate_limited(delay, format!("Slack {op} ratelimited"))
        }
        "channel_not_found" | "not_in_channel" | "missing_scope" | "invalid_arguments" => {
            ConnectorError::fatal(format!("Slack {op} permanent error `{code}`"))
        }
        _ => ConnectorError::transient(format!("Slack {op} API error `{code}`")),
    }
}

fn is_ts_newer(candidate: &str, current: &str) -> bool {
    parse_ts_pair(candidate) > parse_ts_pair(current)
}

fn parse_ts_pair(ts: &str) -> (i64, i64) {
    let mut it = ts.trim().split('.');
    let sec = it.next().and_then(|s| s.parse::<i64>().ok()).unwrap_or(0);
    let sub = it.next().and_then(|s| s.parse::<i64>().ok()).unwrap_or(0);
    (sec, sub)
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
