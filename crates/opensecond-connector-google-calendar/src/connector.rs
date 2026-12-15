//! Inbound and outbound [`GoogleCalendarConnector`] implementing [`IngestConnector`] and [`ActionConnector`].

use std::collections::BTreeMap;
use std::fmt;
use std::sync::{PoisonError, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use opensecond_connector_core::{
    ActionConnector, ActionReceipt, ActionRequest, BoxFuture, ConnectorError, ConnectorManifest,
    Cursor, IngestConnector, SecretError, SecretStore, SyncBatch, TenantKey, Timestamp,
};
use reqwest::header::{HeaderMap, RETRY_AFTER};
use reqwest::{Client, Method, StatusCode};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use url::form_urlencoded;

use crate::config::{
    GoogleCalendarConnectorConfig, GoogleCalendarTargetConfig, google_calendar_manifest,
};
use crate::cursor::CalendarCursor;
use crate::error::GoogleCalendarError;
use crate::normalize::{GoogleCalendarEvent, normalize_calendar_event};

/// Google Calendar `REST` v3 connector supporting incremental `syncToken` pulls and event writes.
pub struct GoogleCalendarConnector {
    manifest: ConnectorManifest,
    client: Client,
    api_base_url: String,
    default_target: Option<GoogleCalendarTargetConfig>,
    targets: RwLock<BTreeMap<TenantKey, GoogleCalendarTargetConfig>>,
}

impl fmt::Debug for GoogleCalendarConnector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let count = self
            .targets
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .len();
        f.debug_struct("GoogleCalendarConnector")
            .field("manifest_id", &self.manifest.id)
            .field("api_base_url", &self.api_base_url)
            .field("target_count", &count)
            .finish_non_exhaustive()
    }
}

impl GoogleCalendarConnector {
    /// Constructs a [`GoogleCalendarConnector`] from a validated configuration.
    ///
    /// # Errors
    ///
    /// Returns [`GoogleCalendarError`] if validation or `HTTP` client construction fails.
    pub fn new(config: GoogleCalendarConnectorConfig) -> Result<Self, GoogleCalendarError> {
        config.validate()?;
        let client = Client::builder()
            .timeout(Duration::from_secs(config.request_timeout_secs))
            .user_agent(config.user_agent.clone())
            .build()
            .map_err(|err| GoogleCalendarError::HttpClient(err.to_string()))?;

        Ok(Self {
            manifest: google_calendar_manifest(),
            client,
            api_base_url: config.api_base_url.trim().trim_end_matches('/').to_owned(),
            default_target: config.default_target,
            targets: RwLock::new(config.targets),
        })
    }

    /// Binds or replaces a per-tenant [`GoogleCalendarTargetConfig`].
    ///
    /// # Errors
    ///
    /// Returns [`GoogleCalendarError::InvalidConfig`] if `tenant` or `target` fails validation.
    pub fn bind_tenant_target(
        &self,
        tenant: TenantKey,
        target: GoogleCalendarTargetConfig,
    ) -> Result<(), GoogleCalendarError> {
        tenant
            .validate()
            .map_err(|err| GoogleCalendarError::InvalidConfig(err.to_string()))?;
        target.validate()?;
        let mut guard = self.targets.write().unwrap_or_else(PoisonError::into_inner);
        guard.insert(tenant, target);
        Ok(())
    }

    fn resolve_target(
        &self,
        tenant: &TenantKey,
    ) -> Result<GoogleCalendarTargetConfig, ConnectorError> {
        let guard = self.targets.read().unwrap_or_else(PoisonError::into_inner);
        if let Some(target) = guard.get(tenant) {
            return Ok(target.clone());
        }
        drop(guard);
        self.default_target.clone().ok_or_else(|| {
            ConnectorError::fatal(format!(
                "no Google Calendar target configured for tenant `{tenant}`"
            ))
        })
    }

    async fn resolve_token(
        &self,
        tenant: &TenantKey,
        target: &GoogleCalendarTargetConfig,
        secrets: &dyn SecretStore,
    ) -> Result<String, ConnectorError> {
        match secrets.get_secret(tenant, &target.token_secret_key).await {
            Ok(tok) if !tok.trim().is_empty() => Ok(tok),
            Ok(_) => Err(ConnectorError::auth_expired(format!(
                "empty Google Calendar access token for `{tenant}`"
            ))),
            Err(SecretError::NotFound { key, .. }) => Err(ConnectorError::auth_expired(format!(
                "missing Google Calendar secret `{key}` for `{tenant}`"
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
        let cp = CalendarCursor::decode(cursor)?;

        match self
            .fetch_events_page(tenant, &target, &token, cp.as_ref(), now)
            .await
        {
            Ok(batch) => Ok(batch),
            Err(ListOutcome::SyncTokenExpired) => self
                .fetch_events_page(tenant, &target, &token, None, now)
                .await
                .map_err(ListOutcome::into_connector_error),
            Err(ListOutcome::Connector(err)) => Err(err),
        }
    }

    async fn fetch_events_page(
        &self,
        tenant: &TenantKey,
        target: &GoogleCalendarTargetConfig,
        token: &str,
        cp: Option<&CalendarCursor>,
        now: Timestamp,
    ) -> Result<SyncBatch, ListOutcome> {
        let query = build_events_query(target, cp);
        let url = format!(
            "{}/calendars/{}/events?{query}",
            self.api_base_url,
            encode_segment(&target.calendar_id)
        );
        let resp = self
            .client
            .get(&url)
            .bearer_auth(token)
            .send()
            .await
            .map_err(|err| {
                ListOutcome::Connector(ConnectorError::transient(format!(
                    "Google Calendar events.list failed: {err}"
                )))
            })?;

        let status = resp.status();
        let headers = resp.headers().clone();
        let text = resp.text().await.unwrap_or_default();
        if status == StatusCode::GONE && cp.and_then(|c| c.sync_token.as_ref()).is_some() {
            return Err(ListOutcome::SyncTokenExpired);
        }
        if !status.is_success() {
            return Err(ListOutcome::Connector(classify_http_error(
                status,
                &headers,
                &text,
                now,
                "events.list",
            )));
        }

        let page: EventsListResponse = serde_json::from_str(&text).map_err(|err| {
            ListOutcome::Connector(ConnectorError::fatal(format!(
                "invalid Google Calendar events.list JSON: {err}"
            )))
        })?;

        let events = page
            .items
            .iter()
            .map(|item| normalize_calendar_event(tenant, &target.calendar_id, item, now))
            .collect();

        let (next_cp, has_more) = if let Some(page_tok) = page.next_page_token {
            (
                CalendarCursor::new(cp.and_then(|c| c.sync_token.clone()), Some(page_tok)),
                true,
            )
        } else {
            let sync_tok = page
                .next_sync_token
                .or_else(|| cp.and_then(|c| c.sync_token.clone()));
            (CalendarCursor::new(sync_tok, None), false)
        };
        Ok(SyncBatch::new(events, Some(next_cp.encode(now)?), has_more))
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
        let cal_seg = encode_segment(&target.calendar_id);

        match request.action.as_str() {
            "create_event" => {
                let mut body = request.payload.clone();
                let include_meet = body
                    .get("include_meet")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                if let Some(obj) = body.as_object_mut() {
                    obj.remove("include_meet");
                    if include_meet && !obj.contains_key("conferenceData") {
                        obj.insert(
                            "conferenceData".to_owned(),
                            json!({
                                "createRequest": {
                                    "requestId": request.idempotency_key,
                                    "conferenceSolutionKey": { "type": "hangoutsMeet" }
                                }
                            }),
                        );
                    }
                }
                let conf_param = if include_meet {
                    "&conferenceDataVersion=1"
                } else {
                    ""
                };
                let url = format!(
                    "{}/calendars/{cal_seg}/events?sendUpdates=all{conf_param}",
                    self.api_base_url
                );
                let created: EventIdResponse = self
                    .send_json(Method::POST, &url, &token, Some(body), "events.insert", now)
                    .await?;
                Ok(event_receipt(created, now))
            }
            "update_event" => {
                let mut body = request.payload.clone();
                let event_id = extract_event_id(&body)?;
                if let Some(obj) = body.as_object_mut() {
                    obj.remove("event_id");
                }
                let url = format!(
                    "{}/calendars/{cal_seg}/events/{}?sendUpdates=all",
                    self.api_base_url,
                    encode_segment(&event_id)
                );
                let updated: EventIdResponse = self
                    .send_json(Method::PATCH, &url, &token, Some(body), "events.patch", now)
                    .await?;
                Ok(event_receipt(updated, now))
            }
            "cancel_event" => {
                let event_id = extract_event_id(&request.payload)?;
                let url = format!(
                    "{}/calendars/{cal_seg}/events/{}?sendUpdates=all",
                    self.api_base_url,
                    encode_segment(&event_id)
                );
                let resp = self
                    .client
                    .delete(&url)
                    .bearer_auth(&token)
                    .send()
                    .await
                    .map_err(|err| {
                        ConnectorError::transient(format!(
                            "Google Calendar events.delete failed: {err}"
                        ))
                    })?;
                let status = resp.status();
                if status.is_success() || status == StatusCode::GONE {
                    return Ok(ActionReceipt::new(Some(event_id), now));
                }
                let headers = resp.headers().clone();
                let text = resp.text().await.unwrap_or_default();
                Err(classify_http_error(
                    status,
                    &headers,
                    &text,
                    now,
                    "events.delete",
                ))
            }
            other => Err(ConnectorError::fatal(format!(
                "unsupported Google Calendar action `{other}`"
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
        let resp = req.send().await.map_err(|err| {
            ConnectorError::transient(format!("Google Calendar {op} failed: {err}"))
        })?;
        let status = resp.status();
        let headers = resp.headers().clone();
        let text = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            return Err(classify_http_error(status, &headers, &text, now, op));
        }
        serde_json::from_str(&text).map_err(|err| {
            ConnectorError::fatal(format!("invalid Google Calendar {op} JSON: {err}"))
        })
    }
}

impl IngestConnector for GoogleCalendarConnector {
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
            let url = format!(
                "{}/calendars/{}",
                self.api_base_url,
                encode_segment(&target.calendar_id)
            );
            let _: Value = self
                .send_json(
                    Method::GET,
                    &url,
                    &token,
                    None,
                    "calendars.get",
                    Timestamp::now(),
                )
                .await?;
            Ok(())
        })
    }
}

impl ActionConnector for GoogleCalendarConnector {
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

enum ListOutcome {
    SyncTokenExpired,
    Connector(ConnectorError),
}

impl From<ConnectorError> for ListOutcome {
    fn from(value: ConnectorError) -> Self {
        Self::Connector(value)
    }
}

impl ListOutcome {
    fn into_connector_error(self) -> ConnectorError {
        match self {
            Self::SyncTokenExpired => {
                ConnectorError::transient("Google Calendar syncToken expired unexpectedly")
            }
            Self::Connector(err) => err,
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct EventsListResponse {
    #[serde(default)]
    items: Vec<GoogleCalendarEvent>,
    #[serde(default)]
    next_page_token: Option<String>,
    #[serde(default)]
    next_sync_token: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct EventIdResponse {
    id: String,
    #[serde(default)]
    html_link: Option<String>,
    #[serde(default)]
    hangout_link: Option<String>,
}

fn event_receipt(res: EventIdResponse, now: Timestamp) -> ActionReceipt {
    let mut receipt = ActionReceipt::new(Some(res.id), now);
    if let Some(link) = res.html_link {
        receipt
            .metadata
            .insert("html_link".to_owned(), Value::String(link));
    }
    if let Some(meet) = res.hangout_link {
        receipt
            .metadata
            .insert("meeting_url".to_owned(), Value::String(meet));
    }
    receipt
}

fn extract_event_id(payload: &Value) -> Result<String, ConnectorError> {
    payload
        .get("event_id")
        .or_else(|| payload.get("id"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .ok_or_else(|| ConnectorError::fatal("Calendar mutation payload requires `event_id`"))
}

fn build_events_query(target: &GoogleCalendarTargetConfig, cp: Option<&CalendarCursor>) -> String {
    let mut ser = form_urlencoded::Serializer::new(String::new());
    ser.append_pair("maxResults", &target.max_results.to_string());
    if let Some(cursor) = cp {
        if let Some(sync) = &cursor.sync_token {
            ser.append_pair("syncToken", sync);
        }
        if let Some(page) = &cursor.pending_page_token {
            ser.append_pair("pageToken", page);
        }
    } else if let Some(time_min) = &target.initial_time_min_rfc3339 {
        ser.append_pair("timeMin", time_min);
    }
    ser.finish()
}

fn classify_http_error(
    status: StatusCode,
    headers: &HeaderMap,
    body: &str,
    now: Timestamp,
    op: &str,
) -> ConnectorError {
    if status == StatusCode::UNAUTHORIZED {
        return ConnectorError::auth_expired(format!("Google Calendar {op} HTTP 401 unauthorized"));
    }
    if status == StatusCode::TOO_MANY_REQUESTS
        || (status == StatusCode::FORBIDDEN && body.contains("rateLimitExceeded"))
    {
        let delay = parse_retry_after_secs(headers, now).unwrap_or(60);
        return ConnectorError::rate_limited(
            delay,
            format!("Google Calendar {op} rate limited ({status})"),
        );
    }
    if status == StatusCode::FORBIDDEN {
        return ConnectorError::auth_expired(format!("Google Calendar {op} HTTP 403 forbidden"));
    }
    if status.is_server_error() || status == StatusCode::REQUEST_TIMEOUT {
        return ConnectorError::transient(format!("Google Calendar {op} upstream {status}"));
    }
    ConnectorError::fatal(format!("Google Calendar {op} HTTP {status}: {body}"))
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
