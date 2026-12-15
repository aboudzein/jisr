//! Inbound [`GitHubConnector`] implementing [`IngestConnector`] with hybrid webhook + REST polling.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, PoisonError, RwLock};
use std::time::Duration;

use opensecond_connector_core::{
    BoxFuture, ConnectorError, ConnectorManifest, Cursor, EventSink, IngestConnector, SecretError,
    SecretStore, SignalEvent, StateStore, SyncBatch, TenantKey, Timestamp,
};
use reqwest::header::{ETAG, IF_MODIFIED_SINCE, IF_NONE_MATCH, LAST_MODIFIED};
use reqwest::{Client, RequestBuilder, StatusCode};

use crate::config::{
    DEFAULT_API_VERSION, DEFAULT_WEBHOOK_SECRET_KEY, GitHubConnectorConfig, GitHubTargetConfig,
    RepoRef, github_manifest,
};
use crate::cursor::{
    GitHubCursor, PendingPage, STREAM_KEY_NOTIFICATIONS, StreamCheckpoint, stream_key_comments,
    stream_key_issues, stream_key_pulls,
};
use crate::error::{GitHubError, WebhookError, WebhookIngestError};
use crate::normalize::{
    GitHubIssue, GitHubIssueComment, GitHubNotification, GitHubPullRequest, IngestChannel,
    NormalizeContext, normalize_issue, normalize_issue_comment, normalize_notification,
    normalize_pull_request, parse_issue_number_from_url,
};
use crate::rate_limit::{classify_error_response, extract_rate_limit, parse_next_page_from_link};
use crate::time::{GitHubClock, SystemGitHubClock, parse_iso8601_utc};
use crate::webhook::{WebhookHeaders, WebhookIngestResult, ingest_webhook};

/// Inbound-only GitHub connector supporting HMAC-SHA256 webhook verification and
/// cursor-checkpointed GitHub REST API v3 polling with `ETag`, `If-Modified-Since`,
/// `since`, and primary/secondary rate-limit compliance.
pub struct GitHubConnector {
    manifest: ConnectorManifest,
    client: Client,
    api_base_url: String,
    default_target: Option<GitHubTargetConfig>,
    targets: RwLock<BTreeMap<TenantKey, GitHubTargetConfig>>,
    clock: Arc<dyn GitHubClock>,
}

impl fmt::Debug for GitHubConnector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let tenant_count = self
            .targets
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .len();
        f.debug_struct("GitHubConnector")
            .field("manifest_id", &self.manifest.id)
            .field("api_base_url", &self.api_base_url)
            .field("has_default_target", &self.default_target.is_some())
            .field("tenant_target_count", &tenant_count)
            .finish_non_exhaustive()
    }
}

impl GitHubConnector {
    /// Constructs a [`GitHubConnector`] from validated [`GitHubConnectorConfig`].
    ///
    /// # Errors
    ///
    /// Returns [`GitHubError::InvalidConfig`] if configuration fails validation or
    /// [`GitHubError::HttpClient`] if building the HTTP client fails.
    pub fn new(config: GitHubConnectorConfig) -> Result<Self, GitHubError> {
        config.validate()?;
        let client = Client::builder()
            .timeout(Duration::from_secs(config.request_timeout_secs))
            .user_agent(config.user_agent.clone())
            .build()
            .map_err(|err| GitHubError::HttpClient(err.to_string()))?;

        let api_base_url = config.api_base_url.trim().trim_end_matches('/').to_owned();

        Ok(Self {
            manifest: github_manifest(),
            client,
            api_base_url,
            default_target: config.default_target,
            targets: RwLock::new(config.targets),
            clock: Arc::new(SystemGitHubClock),
        })
    }

    /// Convenience constructor targeting a single `"owner/name"` repository.
    ///
    /// # Errors
    ///
    /// Returns [`GitHubError`] if `owner`/`name` validation or HTTP client setup fails.
    pub fn for_repo(
        owner: impl Into<String>,
        name: impl Into<String>,
    ) -> Result<Self, GitHubError> {
        let repo = RepoRef::new(owner, name)?;
        Self::new(
            GitHubConnectorConfig::new().with_default_target(GitHubTargetConfig::for_repo(repo)),
        )
    }

    /// Overrides the clock used for `received_at_utc`, cursor watermarks, and rate-limit math.
    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn GitHubClock>) -> Self {
        self.clock = clock;
        self
    }

    /// Binds or replaces a [`GitHubTargetConfig`] for `tenant` dynamically.
    ///
    /// # Errors
    ///
    /// Returns [`GitHubError::InvalidConfig`] if `tenant` or `target` is invalid.
    pub fn bind_tenant_target(
        &self,
        tenant: TenantKey,
        target: GitHubTargetConfig,
    ) -> Result<(), GitHubError> {
        tenant
            .validate()
            .map_err(|err| GitHubError::InvalidConfig(err.to_string()))?;
        target.validate()?;
        let mut guard = self.targets.write().unwrap_or_else(PoisonError::into_inner);
        guard.insert(tenant, target);
        Ok(())
    }

    /// Verifies `X-Hub-Signature-256` using the tenant's configured webhook secret in `secrets`,
    /// normalizes the GitHub payload, and persists fresh events via commit-after-persist order.
    ///
    /// # Errors
    ///
    /// Returns [`WebhookIngestError`] if reading the webhook secret, verifying the signature,
    /// parsing the payload, or calling `state` / `sink` fails.
    pub async fn ingest_webhook<S, K>(
        &self,
        tenant: &TenantKey,
        headers: WebhookHeaders<'_>,
        payload: &[u8],
        secrets: &dyn SecretStore,
        state: &S,
        sink: &K,
    ) -> Result<WebhookIngestResult, WebhookIngestError>
    where
        S: StateStore + ?Sized,
        K: EventSink + ?Sized,
    {
        let secret_key = self.resolve_target(tenant).map_or_else(
            |_| DEFAULT_WEBHOOK_SECRET_KEY.to_owned(),
            |t| t.webhook_secret_key,
        );
        let secret = secrets.get_secret(tenant, &secret_key).await?;
        if secret.is_empty() {
            return Err(WebhookError::EmptySecret.into());
        }
        ingest_webhook(
            secret.as_bytes(),
            tenant,
            headers,
            payload,
            state,
            sink,
            self.clock.now(),
        )
        .await
    }

    fn resolve_target(&self, tenant: &TenantKey) -> Result<GitHubTargetConfig, ConnectorError> {
        let guard = self.targets.read().unwrap_or_else(PoisonError::into_inner);
        if let Some(target) = guard.get(tenant) {
            return Ok(target.clone());
        }
        drop(guard);

        self.default_target.clone().ok_or_else(|| {
            ConnectorError::fatal(format!("no GitHub target configured for tenant `{tenant}`"))
        })
    }

    async fn resolve_token(
        &self,
        tenant: &TenantKey,
        target: &GitHubTargetConfig,
        secrets: &dyn SecretStore,
    ) -> Result<Option<String>, ConnectorError> {
        match secrets.get_secret(tenant, &target.token_secret_key).await {
            Ok(token) => {
                if token.trim().is_empty() {
                    Err(ConnectorError::auth_expired(format!(
                        "secret `{}` for tenant `{tenant}` is empty",
                        target.token_secret_key
                    )))
                } else {
                    Ok(Some(token))
                }
            }
            Err(SecretError::NotFound { .. }) if target.allow_unauthenticated => Ok(None),
            Err(SecretError::NotFound { key, .. }) => Err(ConnectorError::auth_expired(format!(
                "missing GitHub secret `{key}` for tenant `{tenant}`"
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
        let now = self.clock.now();
        let target = self.resolve_target(tenant)?;
        let mut gh_cursor = GitHubCursor::decode(cursor)?;

        if let Some(reset_at) = gh_cursor.rate_limit_reset_utc {
            let remaining_secs = reset_at.secs_since(now);
            if remaining_secs > 0 {
                let delay = u64::try_from(remaining_secs).unwrap_or(u64::MAX);
                return Err(ConnectorError::rate_limited(
                    delay,
                    format!("GitHub rate-limit window active until {reset_at}"),
                ));
            }
            gh_cursor.rate_limit_reset_utc = None;
        }

        let token = self.resolve_token(tenant, &target, secrets).await?;
        let streams = build_enabled_streams(&target);
        let any_pending = streams.iter().any(|stream| {
            gh_cursor
                .streams
                .get(&stream.key())
                .is_some_and(|cp| cp.pending_page.is_some())
        });

        let mut events = Vec::new();
        for stream in &streams {
            let key = stream.key();
            let pending = gh_cursor
                .streams
                .get(&key)
                .and_then(|cp| cp.pending_page.as_ref())
                .is_some();
            if any_pending && !pending {
                continue;
            }

            let mut checkpoint = gh_cursor.streams.get(&key).cloned().unwrap_or_default();
            let polled = self
                .poll_stream(
                    tenant,
                    &target,
                    token.as_deref(),
                    stream,
                    &mut checkpoint,
                    now,
                )
                .await?;
            if let Some(reset_at) = polled.rate_limit_reset_utc {
                gh_cursor.rate_limit_reset_utc = Some(reset_at);
            }
            gh_cursor.streams.insert(key, checkpoint);
            events.extend(polled.events);
        }

        events.sort_by(|a, b| {
            a.occurred_at_utc
                .cmp(&b.occurred_at_utc)
                .then_with(|| a.external_id.cmp(&b.external_id))
        });

        let has_more = streams.iter().any(|stream| {
            gh_cursor
                .streams
                .get(&stream.key())
                .is_some_and(|cp| cp.pending_page.is_some())
        });
        let next_cursor = gh_cursor.encode(now)?;

        Ok(SyncBatch::new(events, Some(next_cursor), has_more))
    }

    async fn poll_stream(
        &self,
        tenant: &TenantKey,
        target: &GitHubTargetConfig,
        token: Option<&str>,
        stream: &StreamDescriptor,
        checkpoint: &mut StreamCheckpoint,
        now: Timestamp,
    ) -> Result<StreamPollResult, ConnectorError> {
        let (page, effective_since, prev_max_seen, is_page_one) = match &checkpoint.pending_page {
            Some(pending) => (
                pending.page,
                pending.query_since_utc,
                pending.max_seen_utc,
                false,
            ),
            None => (
                1,
                checkpoint.since_utc.or(target.initial_since_utc),
                checkpoint.since_utc,
                true,
            ),
        };

        let url = self.build_stream_url(stream, target, page, effective_since);
        let endpoint_label = stream.endpoint_label();
        let mut req = apply_standard_headers(self.client.get(&url), token);
        if is_page_one {
            if let Some(etag) = &checkpoint.etag {
                req = req.header(IF_NONE_MATCH, etag);
            }
            if let Some(last_modified) = &checkpoint.last_modified {
                req = req.header(IF_MODIFIED_SINCE, last_modified);
            }
        }

        let resp = req.send().await.map_err(|err| {
            ConnectorError::transient(format!(
                "GitHub HTTP request failed on {endpoint_label}: {err}"
            ))
        })?;

        let resp_headers = ResponseHeaders::from_map(resp.headers());
        let rate_limit = extract_rate_limit(resp.headers(), now);
        let proactive_reset = match (rate_limit.remaining, rate_limit.reset_at_utc) {
            (Some(rem), Some(reset)) if rem <= target.rate_limit_floor && reset > now => {
                Some(reset)
            }
            _ => None,
        };

        if resp.status() == StatusCode::NOT_MODIFIED {
            checkpoint.pending_page = None;
            return Ok(StreamPollResult {
                events: Vec::new(),
                rate_limit_reset_utc: proactive_reset,
            });
        }

        if !resp.status().is_success() {
            return Err(classify_error_response(
                resp.status(),
                resp.headers(),
                now,
                &endpoint_label,
            ));
        }

        let body = resp.bytes().await.map_err(|err| {
            ConnectorError::transient(format!(
                "failed reading GitHub response body on {endpoint_label}: {err}"
            ))
        })?;

        if is_page_one {
            if let Some(etag) = resp_headers.etag {
                checkpoint.etag = Some(etag);
            }
            if let Some(last_modified) = resp_headers.last_modified {
                checkpoint.last_modified = Some(last_modified);
            }
        }

        let decoded = decode_stream_page(
            tenant,
            target,
            stream,
            &body,
            effective_since,
            now,
            &endpoint_label,
        )?;
        let combined_max = max_timestamp(prev_max_seen, decoded.max_seen_utc);
        let next_page = resp_headers
            .link
            .as_deref()
            .and_then(parse_next_page_from_link);

        update_checkpoint_pagination(
            checkpoint,
            next_page,
            decoded.stopped_early,
            effective_since,
            combined_max,
        );

        Ok(StreamPollResult {
            events: decoded.events,
            rate_limit_reset_utc: proactive_reset,
        })
    }

    async fn health_check_inner(
        &self,
        tenant: &TenantKey,
        secrets: &dyn SecretStore,
    ) -> Result<(), ConnectorError> {
        tenant
            .validate()
            .map_err(|err| ConnectorError::fatal(err.to_string()))?;
        let now = self.clock.now();
        let target = self.resolve_target(tenant)?;
        let token = self.resolve_token(tenant, &target, secrets).await?;
        let url = format!("{}/rate_limit", self.api_base_url);
        let resp = apply_standard_headers(self.client.get(&url), token.as_deref())
            .send()
            .await
            .map_err(|err| {
                ConnectorError::transient(format!("GitHub health probe failed: {err}"))
            })?;

        if resp.status().is_success() {
            Ok(())
        } else {
            Err(classify_error_response(
                resp.status(),
                resp.headers(),
                now,
                "rate_limit",
            ))
        }
    }

    fn build_stream_url(
        &self,
        stream: &StreamDescriptor,
        target: &GitHubTargetConfig,
        page: u32,
        since: Option<Timestamp>,
    ) -> String {
        let per_page = target.per_page;
        let since_param = since.map_or_else(String::new, |ts| format!("&since={ts}"));

        match stream {
            StreamDescriptor::Issues(repo) => format!(
                "{}/repos/{}/{}/issues?state=all&sort=updated&direction=asc&per_page={per_page}&page={page}{since_param}",
                self.api_base_url, repo.owner, repo.name
            ),
            StreamDescriptor::Pulls(repo) => format!(
                "{}/repos/{}/{}/pulls?state=all&sort=updated&direction=desc&per_page={per_page}&page={page}",
                self.api_base_url, repo.owner, repo.name
            ),
            StreamDescriptor::Comments(repo) => format!(
                "{}/repos/{}/{}/issues/comments?sort=updated&direction=asc&per_page={per_page}&page={page}{since_param}",
                self.api_base_url, repo.owner, repo.name
            ),
            StreamDescriptor::Notifications => format!(
                "{}/notifications?all={}&per_page={per_page}&page={page}{since_param}",
                self.api_base_url, target.notifications_include_read
            ),
        }
    }
}

impl IngestConnector for GitHubConnector {
    fn manifest(&self) -> &ConnectorManifest {
        &self.manifest
    }

    fn pull<'a>(
        &'a self,
        tenant: &'a TenantKey,
        cursor: Option<&'a Cursor>,
        secrets: &'a dyn SecretStore,
    ) -> BoxFuture<'a, Result<SyncBatch, ConnectorError>> {
        Box::pin(self.pull_inner(tenant, cursor, secrets))
    }

    fn health_check<'a>(
        &'a self,
        tenant: &'a TenantKey,
        secrets: &'a dyn SecretStore,
    ) -> BoxFuture<'a, Result<(), ConnectorError>> {
        Box::pin(self.health_check_inner(tenant, secrets))
    }
}

#[derive(Debug, Clone)]
enum StreamDescriptor {
    Issues(RepoRef),
    Pulls(RepoRef),
    Comments(RepoRef),
    Notifications,
}

impl StreamDescriptor {
    fn key(&self) -> String {
        match self {
            Self::Issues(repo) => stream_key_issues(repo),
            Self::Pulls(repo) => stream_key_pulls(repo),
            Self::Comments(repo) => stream_key_comments(repo),
            Self::Notifications => STREAM_KEY_NOTIFICATIONS.to_owned(),
        }
    }

    fn endpoint_label(&self) -> String {
        match self {
            Self::Issues(repo) => format!("repos/{}/issues", repo.canonical_account()),
            Self::Pulls(repo) => format!("repos/{}/pulls", repo.canonical_account()),
            Self::Comments(repo) => format!("repos/{}/issues/comments", repo.canonical_account()),
            Self::Notifications => "notifications".to_owned(),
        }
    }
}

struct StreamPollResult {
    events: Vec<SignalEvent>,
    rate_limit_reset_utc: Option<Timestamp>,
}

struct DecodedPage {
    events: Vec<SignalEvent>,
    max_seen_utc: Option<Timestamp>,
    stopped_early: bool,
}

struct ResponseHeaders {
    etag: Option<String>,
    last_modified: Option<String>,
    link: Option<String>,
}

impl ResponseHeaders {
    fn from_map(headers: &reqwest::header::HeaderMap) -> Self {
        let extract = |name: &str| {
            headers
                .get(name)
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
        };
        Self {
            etag: extract(ETAG.as_str()),
            last_modified: extract(LAST_MODIFIED.as_str()),
            link: extract("link"),
        }
    }
}

fn apply_standard_headers(mut req: RequestBuilder, token: Option<&str>) -> RequestBuilder {
    req = req
        .header("Accept", "application/vnd.github+json")
        .header("X-GitHub-Api-Version", DEFAULT_API_VERSION);
    if let Some(token) = token {
        req = req.bearer_auth(token);
    }
    req
}

fn update_checkpoint_pagination(
    checkpoint: &mut StreamCheckpoint,
    next_page: Option<u32>,
    stopped_early: bool,
    effective_since: Option<Timestamp>,
    combined_max: Option<Timestamp>,
) {
    if let Some(next_page) = next_page
        && !stopped_early
    {
        checkpoint.pending_page = Some(PendingPage {
            page: next_page,
            query_since_utc: effective_since,
            max_seen_utc: combined_max,
        });
    } else {
        checkpoint.pending_page = None;
        checkpoint.since_utc = max_timestamp(checkpoint.since_utc, combined_max);
    }
}

fn build_enabled_streams(target: &GitHubTargetConfig) -> Vec<StreamDescriptor> {
    let mut streams = Vec::new();
    for repo in &target.repos {
        if target.poll_issues {
            streams.push(StreamDescriptor::Issues(repo.clone()));
        }
        if target.poll_pulls {
            streams.push(StreamDescriptor::Pulls(repo.clone()));
        }
        if target.poll_issue_comments {
            streams.push(StreamDescriptor::Comments(repo.clone()));
        }
    }
    if target.poll_notifications {
        streams.push(StreamDescriptor::Notifications);
    }
    streams
}

fn decode_stream_page(
    tenant: &TenantKey,
    target: &GitHubTargetConfig,
    stream: &StreamDescriptor,
    body: &[u8],
    effective_since: Option<Timestamp>,
    now: Timestamp,
    endpoint_label: &str,
) -> Result<DecodedPage, ConnectorError> {
    let ctx = NormalizeContext {
        tenant,
        channel: IngestChannel::Poll,
        action: None,
        delivery_id: None,
        received_at_utc: now,
    };

    match stream {
        StreamDescriptor::Issues(repo) => {
            decode_issues_page(&ctx, repo, target.poll_pulls, body, endpoint_label)
        }
        StreamDescriptor::Pulls(repo) => {
            decode_pulls_page(&ctx, repo, body, effective_since, endpoint_label)
        }
        StreamDescriptor::Comments(repo) => decode_comments_page(&ctx, repo, body, endpoint_label),
        StreamDescriptor::Notifications => decode_notifications_page(&ctx, body, endpoint_label),
    }
}

fn decode_issues_page(
    ctx: &NormalizeContext<'_>,
    repo: &RepoRef,
    skip_pull_stubs: bool,
    body: &[u8],
    endpoint_label: &str,
) -> Result<DecodedPage, ConnectorError> {
    let items: Vec<GitHubIssue> = decode_json_vec(body, endpoint_label)?;
    let full_name = repo.full_name();
    let mut events = Vec::new();
    let mut max_seen_utc = None;

    for issue in items {
        if let Some(updated) = issue
            .updated_at
            .as_deref()
            .and_then(parse_iso8601_utc)
            .or_else(|| issue.created_at.as_deref().and_then(parse_iso8601_utc))
        {
            max_seen_utc = max_timestamp(max_seen_utc, Some(updated));
        }
        if skip_pull_stubs && issue.pull_request.is_some() {
            continue;
        }
        let event = normalize_issue(ctx, &full_name, &issue, None)
            .map_err(|err| ConnectorError::fatal(err.to_string()))?;
        max_seen_utc = max_timestamp(max_seen_utc, Some(event.occurred_at_utc));
        events.push(event);
    }

    Ok(DecodedPage {
        events,
        max_seen_utc,
        stopped_early: false,
    })
}

fn decode_pulls_page(
    ctx: &NormalizeContext<'_>,
    repo: &RepoRef,
    body: &[u8],
    effective_since: Option<Timestamp>,
    endpoint_label: &str,
) -> Result<DecodedPage, ConnectorError> {
    let items: Vec<GitHubPullRequest> = decode_json_vec(body, endpoint_label)?;
    let full_name = repo.full_name();
    let mut events = Vec::new();
    let mut max_seen_utc = None;
    let mut stopped_early = false;

    for pr in items {
        let event = normalize_pull_request(ctx, &full_name, &pr, None)
            .map_err(|err| ConnectorError::fatal(err.to_string()))?;
        if let Some(since) = effective_since
            && event.occurred_at_utc < since
        {
            stopped_early = true;
            break;
        }
        max_seen_utc = max_timestamp(max_seen_utc, Some(event.occurred_at_utc));
        events.push(event);
    }

    Ok(DecodedPage {
        events,
        max_seen_utc,
        stopped_early,
    })
}

fn decode_comments_page(
    ctx: &NormalizeContext<'_>,
    repo: &RepoRef,
    body: &[u8],
    endpoint_label: &str,
) -> Result<DecodedPage, ConnectorError> {
    let items: Vec<GitHubIssueComment> = decode_json_vec(body, endpoint_label)?;
    let full_name = repo.full_name();
    let mut events = Vec::new();
    let mut max_seen_utc = None;

    for comment in items {
        let issue_number = comment
            .issue_url
            .as_deref()
            .and_then(parse_issue_number_from_url)
            .ok_or_else(|| {
                ConnectorError::fatal(format!(
                    "comment {} missing parseable issue_url",
                    comment.id
                ))
            })?;
        let event = normalize_issue_comment(ctx, &full_name, issue_number, None, &comment, None)
            .map_err(|err| ConnectorError::fatal(err.to_string()))?;
        max_seen_utc = max_timestamp(max_seen_utc, Some(event.occurred_at_utc));
        events.push(event);
    }

    Ok(DecodedPage {
        events,
        max_seen_utc,
        stopped_early: false,
    })
}

fn decode_notifications_page(
    ctx: &NormalizeContext<'_>,
    body: &[u8],
    endpoint_label: &str,
) -> Result<DecodedPage, ConnectorError> {
    let items: Vec<GitHubNotification> = decode_json_vec(body, endpoint_label)?;
    let mut events = Vec::new();
    let mut max_seen_utc = None;

    for notification in items {
        let event = normalize_notification(ctx, &notification)
            .map_err(|err| ConnectorError::fatal(err.to_string()))?;
        max_seen_utc = max_timestamp(max_seen_utc, Some(event.occurred_at_utc));
        events.push(event);
    }

    Ok(DecodedPage {
        events,
        max_seen_utc,
        stopped_early: false,
    })
}

fn decode_json_vec<T: serde::de::DeserializeOwned>(
    body: &[u8],
    endpoint_label: &str,
) -> Result<Vec<T>, ConnectorError> {
    serde_json::from_slice(body).map_err(|err| {
        ConnectorError::fatal(format!(
            "failed to decode GitHub JSON payload from {endpoint_label}: {err}"
        ))
    })
}

fn max_timestamp(a: Option<Timestamp>, b: Option<Timestamp>) -> Option<Timestamp> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.max(y)),
        (Some(x), None) | (None, Some(x)) => Some(x),
        (None, None) => None,
    }
}
