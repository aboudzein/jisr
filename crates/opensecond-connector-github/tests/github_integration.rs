//! Offline unit and `wiremock` local-HTTP integration tests for `opensecond-connector-github`.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use opensecond_connector_core::{
    ConnectorError, ExternalIdentity, HealthStatus, IngestConnector, RetryDirective, SignalKind,
    StateStore, TenantKey, Timestamp,
};
use opensecond_connector_github::{
    DEFAULT_TOKEN_SECRET_KEY, DEFAULT_WEBHOOK_SECRET_KEY, GitHubClock, GitHubConnector,
    GitHubConnectorConfig, GitHubCursor, GitHubTargetConfig, ManualGitHubClock, RepoRef,
    WebhookError, WebhookHeaders, WebhookIngestResult, WebhookOutcome, compute_signature_256,
    parse_webhook_event, stream_key_issues, verify_and_parse_webhook, verify_signature_256,
};
use opensecond_connector_runtime::{
    ConnectionBinding, ConnectorRuntime, InMemoryEventSink, InMemorySecretStore,
    InMemoryStateStore, ManualClock, RuntimeConfig, SyncOutcome,
};
use opensecond_connector_sqlite::SqliteStore;
use serde_json::{Value, json};
use tokio::sync::{mpsc, watch};
use wiremock::matchers::{header, method, path, query_param};
use wiremock::{Match, Mock, MockServer, Request, ResponseTemplate};

fn exact_raw_header(key: &'static str, expected: &'static str) -> impl Match {
    move |req: &Request| req.headers.get(key).and_then(|v| v.to_str().ok()) == Some(expected)
}

struct TempDbDir {
    path: PathBuf,
}

impl TempDbDir {
    fn new(prefix: &str) -> Self {
        static NEXT_ID: AtomicU64 = AtomicU64::new(1);
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let path = env::temp_dir().join(format!(
            "opensecond-connector-github-test-{prefix}-{}-{id}",
            std::process::id()
        ));
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn db_path(&self) -> PathBuf {
        self.path.join("state").join("connectors.db")
    }
}

impl Drop for TempDbDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn issue_json(number: u64, title: &str, updated_at: &str) -> Value {
    json!({
        "id": 10_000 + number,
        "number": number,
        "title": title,
        "body": format!("Details for issue #{number}"),
        "state": "open",
        "html_url": format!("https://github.com/acme-org/widget-api/issues/{number}"),
        "user": { "login": "alice-dev" },
        "labels": [{ "name": "bug" }],
        "created_at": "2026-12-06T08:00:00Z",
        "updated_at": updated_at
    })
}

fn pr_stub_in_issues_json(number: u64, title: &str, updated_at: &str) -> Value {
    json!({
        "id": 20_000 + number,
        "number": number,
        "title": title,
        "body": "PR stub returned on /issues",
        "state": "open",
        "html_url": format!("https://github.com/acme-org/widget-api/pull/{number}"),
        "user": { "login": "bob-reviewer" },
        "labels": [{ "name": "enhancement" }],
        "created_at": "2026-12-06T08:00:00Z",
        "updated_at": updated_at,
        "pull_request": {
            "url": format!("https://api.github.com/repos/acme-org/widget-api/pulls/{number}")
        }
    })
}

fn pr_json(number: u64, title: &str, updated_at: &str) -> Value {
    json!({
        "id": 20_000 + number,
        "number": number,
        "title": title,
        "body": format!("PR body for #{number}"),
        "state": "open",
        "draft": false,
        "merged": false,
        "merged_at": null,
        "html_url": format!("https://github.com/acme-org/widget-api/pull/{number}"),
        "user": { "login": "bob-reviewer" },
        "labels": [{ "name": "enhancement" }],
        "head": { "ref": "feat/etag-polling", "sha": "abc1234567890" },
        "base": { "ref": "main" },
        "created_at": "2026-12-06T08:00:00Z",
        "updated_at": updated_at
    })
}

fn comment_json(comment_id: u64, issue_number: u64, body: &str, updated_at: &str) -> Value {
    json!({
        "id": comment_id,
        "body": body,
        "html_url": format!("https://github.com/acme-org/widget-api/issues/{issue_number}#issuecomment-{comment_id}"),
        "issue_url": format!("https://api.github.com/repos/acme-org/widget-api/issues/{issue_number}"),
        "user": { "login": "alice-dev" },
        "created_at": updated_at,
        "updated_at": updated_at
    })
}

fn notification_json(id: &str, subject_url: &str, title: &str, updated_at: &str) -> Value {
    json!({
        "id": id,
        "unread": true,
        "reason": "mention",
        "updated_at": updated_at,
        "subject": {
            "title": title,
            "url": subject_url,
            "type": "Issue"
        },
        "repository": {
            "full_name": "acme-org/widget-api"
        }
    })
}

fn issue_webhook_bytes(number: u64, title: &str, updated_at: &str) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "action": "opened",
        "issue": issue_json(number, title, updated_at),
        "repository": { "full_name": "acme-org/widget-api" },
        "sender": { "login": "alice-dev" }
    }))
    .expect("serialize issue webhook")
}

fn comment_webhook_bytes(
    comment_id: u64,
    issue_number: u64,
    body: &str,
    updated_at: &str,
) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "action": "created",
        "issue": issue_json(issue_number, "Parent issue", updated_at),
        "comment": comment_json(comment_id, issue_number, body, updated_at),
        "repository": { "full_name": "acme-org/widget-api" },
        "sender": { "login": "alice-dev" }
    }))
    .expect("serialize comment webhook")
}

fn pr_webhook_bytes(number: u64, title: &str, updated_at: &str) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "action": "synchronize",
        "pull_request": pr_json(number, title, updated_at),
        "repository": { "full_name": "acme-org/widget-api" },
        "sender": { "login": "bob-reviewer" }
    }))
    .expect("serialize pr webhook")
}

fn build_connector(
    server: &MockServer,
    tenant: &TenantKey,
    target: GitHubTargetConfig,
    clock: Arc<ManualGitHubClock>,
) -> Arc<GitHubConnector> {
    let config = GitHubConnectorConfig::new()
        .with_api_base_url(server.uri())
        .with_user_agent("opensecond-connector-github-test/0.1.0")
        .with_tenant_target(tenant.clone(), target);
    Arc::new(
        GitHubConnector::new(config)
            .expect("build connector")
            .with_clock(clock),
    )
}

#[test]
fn hmac_verification_rejects_tampered_missing_malformed_and_verifies_before_json() {
    let secret = b"test-webhook-secret";
    let payload = br#"{"action":"opened","zen":"keep it simple"}"#;
    let valid_sig = compute_signature_256(secret, payload).expect("compute signature");

    verify_signature_256(secret, payload, Some(&valid_sig)).expect("valid signature passes");

    let mut tampered_payload = payload.to_vec();
    tampered_payload[15] = b'X';
    assert_eq!(
        verify_signature_256(secret, &tampered_payload, Some(&valid_sig)),
        Err(WebhookError::SignatureMismatch)
    );

    let mut bad_sig = valid_sig.clone();
    let replacement = if bad_sig.ends_with('0') { '1' } else { '0' };
    bad_sig.pop();
    bad_sig.push(replacement);
    assert_eq!(
        verify_signature_256(secret, payload, Some(&bad_sig)),
        Err(WebhookError::SignatureMismatch)
    );

    assert_eq!(
        verify_signature_256(b"wrong-secret", payload, Some(&valid_sig)),
        Err(WebhookError::SignatureMismatch)
    );
    assert_eq!(
        verify_signature_256(secret, payload, None),
        Err(WebhookError::MissingSignature)
    );
    assert_eq!(
        verify_signature_256(secret, payload, Some("   ")),
        Err(WebhookError::MissingSignature)
    );
    assert_eq!(
        verify_signature_256(secret, payload, Some("sha1=deadbeef")),
        Err(WebhookError::MalformedSignature)
    );
    assert_eq!(
        verify_signature_256(secret, payload, Some("sha256=short")),
        Err(WebhookError::MalformedSignature)
    );
    assert_eq!(
        verify_signature_256(secret, payload, Some(&format!("sha256={}", "z".repeat(64)))),
        Err(WebhookError::MalformedSignature)
    );
    assert_eq!(
        verify_signature_256(b"", payload, Some(&valid_sig)),
        Err(WebhookError::EmptySecret)
    );

    let tenant = TenantKey::owner("github-acme");
    let now = Timestamp::from_ymdhms(2026, 12, 6, 12, 0, 0);
    let headers = WebhookHeaders::new(Some("issues"), Some(&valid_sig), Some("d-1"));
    let err = verify_and_parse_webhook(secret, &tenant, headers, b"{not-json", now)
        .expect_err("must reject forged invalid JSON before parsing");
    assert_eq!(err, WebhookError::SignatureMismatch);
}

#[test]
fn normalizes_issue_comment_pr_and_review_webhooks() {
    let secret = b"test-webhook-secret";
    let tenant = TenantKey::owner("github-acme");
    let now = Timestamp::from_ymdhms(2026, 12, 6, 13, 0, 0);

    let issue_body = issue_webhook_bytes(42, "Fix cursor drift", "2026-12-06T12:10:00Z");
    let sig = compute_signature_256(secret, &issue_body).unwrap();
    let WebhookOutcome::Signal { event, hint } = verify_and_parse_webhook(
        secret,
        &tenant,
        WebhookHeaders::new(Some("issues"), Some(&sig), Some("deliv-issue")),
        &issue_body,
        now,
    )
    .unwrap() else {
        panic!("expected Signal");
    };
    event.validate().unwrap();
    assert_eq!(event.kind, SignalKind::Task);
    assert_eq!(
        event.external_identity(),
        ExternalIdentity::new(
            "github",
            "acme-org/widget-api",
            format!(
                "issue:42@{}",
                Timestamp::from_ymdhms(2026, 12, 6, 12, 10, 0).unix_secs()
            )
        )
    );
    assert_eq!(event.thread_key.as_deref(), Some("acme-org/widget-api#42"));
    assert_eq!(event.sender_key.as_deref(), Some("alice-dev"));
    assert_eq!(hint.hint_token.as_deref(), Some("deliv-issue"));

    let comment_body = comment_webhook_bytes(901, 42, "Looks good now", "2026-12-06T12:11:00Z");
    let sig = compute_signature_256(secret, &comment_body).unwrap();
    let WebhookOutcome::Signal { event, .. } = verify_and_parse_webhook(
        secret,
        &tenant,
        WebhookHeaders::new(Some("issue_comment"), Some(&sig), None),
        &comment_body,
        now,
    )
    .unwrap() else {
        panic!("expected comment signal");
    };
    assert_eq!(event.kind, SignalKind::Message);
    assert_eq!(event.thread_key.as_deref(), Some("acme-org/widget-api#42"));
    assert!(event.external_id.starts_with("issue_comment:901@"));

    let pr_body = pr_webhook_bytes(7, "Add hybrid connector", "2026-12-06T12:12:00Z");
    let sig = compute_signature_256(secret, &pr_body).unwrap();
    let WebhookOutcome::Signal { event, .. } = verify_and_parse_webhook(
        secret,
        &tenant,
        WebhookHeaders::new(Some("pull_request"), Some(&sig), None),
        &pr_body,
        now,
    )
    .unwrap() else {
        panic!("expected pr signal");
    };
    assert_eq!(event.kind, SignalKind::Task);
    assert_eq!(event.thread_key.as_deref(), Some("acme-org/widget-api#7"));
    assert_eq!(event.metadata.get("base_ref"), Some(&json!("main")));

    let review_payload = serde_json::to_vec(&json!({
        "action": "submitted",
        "review": {
            "id": 333,
            "body": "Ship it",
            "state": "approved",
            "html_url": "https://github.com/acme-org/widget-api/pull/7#pullrequestreview-333",
            "user": { "login": "bob-reviewer" },
            "submitted_at": "2026-12-06T12:15:00Z"
        },
        "pull_request": { "number": 7 },
        "repository": { "full_name": "acme-org/widget-api" },
        "sender": { "login": "bob-reviewer" }
    }))
    .unwrap();
    let WebhookOutcome::Signal { event, .. } =
        parse_webhook_event(&tenant, "pull_request_review", &review_payload, None, now).unwrap()
    else {
        panic!("expected review signal");
    };
    assert_eq!(event.kind, SignalKind::Message);
    assert_eq!(event.body, "[approved] Ship it");
    assert_eq!(event.thread_key.as_deref(), Some("acme-org/widget-api#7"));
}

#[test]
fn normalizes_check_run_workflow_run_and_ignores_unsupported_webhooks() {
    let tenant = TenantKey::owner("github-acme");
    let now = Timestamp::from_ymdhms(2026, 12, 6, 13, 0, 0);

    let check_payload_pr = serde_json::to_vec(&json!({
        "action": "completed",
        "check_run": {
            "id": 700,
            "name": "cargo-clippy",
            "head_sha": "deadbeef12345678",
            "status": "completed",
            "conclusion": "success",
            "html_url": "https://github.com/acme-org/widget-api/runs/700",
            "started_at": "2026-12-06T12:18:00Z",
            "completed_at": "2026-12-06T12:19:00Z",
            "output": { "title": "All lints clean", "summary": "0 warnings" },
            "app": { "slug": "ci-bot" },
            "pull_requests": [{ "number": 7 }]
        },
        "repository": { "full_name": "acme-org/widget-api" }
    }))
    .unwrap();
    let WebhookOutcome::Signal { event, .. } =
        parse_webhook_event(&tenant, "check_run", &check_payload_pr, None, now).unwrap()
    else {
        panic!("expected check_run signal");
    };
    assert_eq!(event.kind, SignalKind::Status);
    assert_eq!(event.thread_key.as_deref(), Some("acme-org/widget-api#7"));
    assert_eq!(event.sender_key.as_deref(), Some("ci-bot"));

    let check_payload_commit = serde_json::to_vec(&json!({
        "action": "completed",
        "check_run": {
            "id": 701,
            "name": "cargo-test",
            "head_sha": "cafe1234",
            "status": "completed",
            "conclusion": "failure",
            "completed_at": "2026-12-06T12:20:00Z",
            "pull_requests": []
        },
        "repository": { "full_name": "acme-org/widget-api" }
    }))
    .unwrap();
    let WebhookOutcome::Signal { event, .. } =
        parse_webhook_event(&tenant, "check_run", &check_payload_commit, None, now).unwrap()
    else {
        panic!("expected commit check_run signal");
    };
    assert_eq!(
        event.thread_key.as_deref(),
        Some("acme-org/widget-api@commit:cafe1234")
    );

    let workflow_payload = serde_json::to_vec(&json!({
        "action": "completed",
        "workflow_run": {
            "id": 888,
            "name": "CI",
            "run_number": 12,
            "run_attempt": 1,
            "head_branch": "main",
            "head_sha": "faceb00c",
            "status": "completed",
            "conclusion": "success",
            "html_url": "https://github.com/acme-org/widget-api/actions/runs/888",
            "created_at": "2026-12-06T12:20:00Z",
            "updated_at": "2026-12-06T12:22:00Z",
            "actor": { "login": "alice-dev" },
            "pull_requests": []
        },
        "repository": { "full_name": "acme-org/widget-api" }
    }))
    .unwrap();
    let WebhookOutcome::Signal { event, .. } =
        parse_webhook_event(&tenant, "workflow_run", &workflow_payload, None, now).unwrap()
    else {
        panic!("expected workflow_run signal");
    };
    assert_eq!(event.kind, SignalKind::Status);
    assert_eq!(
        event.thread_key.as_deref(),
        Some("acme-org/widget-api@workflow:888")
    );
    assert!(
        event
            .body
            .contains("Workflow `CI` #12 completed (success) on main")
    );

    let ping = parse_webhook_event(&tenant, "ping", br#"{"zen":"keep calm"}"#, None, now).unwrap();
    assert!(matches!(ping, WebhookOutcome::Ignored { ref event, .. } if event == "ping"));

    let star = parse_webhook_event(&tenant, "star", br#"{"action":"created"}"#, None, now).unwrap();
    assert!(matches!(star, WebhookOutcome::Ignored { ref event, .. } if event == "star"));
}

async fn mount_initial_repo_mocks(server: &MockServer) {
    let page2_url = format!(
        "{}/repos/acme-org/widget-api/issues?state=all&per_page=1&page=2",
        server.uri()
    );
    Mock::given(method("GET"))
        .and(path("/repos/acme-org/widget-api/issues"))
        .and(query_param("page", "1"))
        .and(header("authorization", "Bearer test-token-placeholder"))
        .and(header("accept", "application/vnd.github+json"))
        .and(header("x-github-api-version", "2022-11-28"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("ETag", "\"issues-etag-1\"")
                .insert_header("Last-Modified", "Sun, 06 Dec 2026 10:00:00 GMT")
                .insert_header("Link", format!("<{page2_url}>; rel=\"next\""))
                .set_body_json(json!([
                    issue_json(10, "First issue", "2026-12-06T09:50:00Z"),
                    pr_stub_in_issues_json(7, "PR stub should be skipped", "2026-12-06T09:55:00Z")
                ])),
        )
        .up_to_n_times(1)
        .mount(server)
        .await;

    Mock::given(method("GET"))
        .and(path("/repos/acme-org/widget-api/issues"))
        .and(query_param("page", "2"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([issue_json(
            11,
            "Second issue",
            "2026-12-06T10:00:00Z"
        )])))
        .up_to_n_times(1)
        .mount(server)
        .await;

    Mock::given(method("GET"))
        .and(path("/repos/acme-org/widget-api/pulls"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("ETag", "\"pulls-etag-1\"")
                .set_body_json(json!([pr_json(
                    7,
                    "Pull request 7",
                    "2026-12-06T09:55:00Z"
                )])),
        )
        .up_to_n_times(1)
        .mount(server)
        .await;

    Mock::given(method("GET"))
        .and(path("/repos/acme-org/widget-api/issues/comments"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("ETag", "\"comments-etag-1\"")
                .set_body_json(json!([comment_json(
                    501,
                    10,
                    "Comment on #10",
                    "2026-12-06T09:58:00Z"
                )])),
        )
        .up_to_n_times(1)
        .mount(server)
        .await;

    Mock::given(method("GET"))
        .and(path("/notifications"))
        .and(query_param("all", "false"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("ETag", "\"notif-etag-1\"")
                .set_body_json(json!([notification_json(
                    "notif-1",
                    "https://api.github.com/repos/acme-org/widget-api/issues/10",
                    "First issue",
                    "2026-12-06T09:59:00Z"
                )])),
        )
        .up_to_n_times(1)
        .mount(server)
        .await;
}

async fn mount_304_mocks(server: &MockServer) {
    Mock::given(method("GET"))
        .and(path("/repos/acme-org/widget-api/issues"))
        .and(header("if-none-match", "\"issues-etag-1\""))
        .and(exact_raw_header(
            "if-modified-since",
            "Sun, 06 Dec 2026 10:00:00 GMT",
        ))
        .and(query_param("since", "2026-12-06T10:00:00Z"))
        .respond_with(ResponseTemplate::new(304))
        .mount(server)
        .await;

    Mock::given(method("GET"))
        .and(path("/repos/acme-org/widget-api/pulls"))
        .and(header("if-none-match", "\"pulls-etag-1\""))
        .respond_with(ResponseTemplate::new(304))
        .mount(server)
        .await;

    Mock::given(method("GET"))
        .and(path("/repos/acme-org/widget-api/issues/comments"))
        .and(header("if-none-match", "\"comments-etag-1\""))
        .and(query_param("since", "2026-12-06T09:58:00Z"))
        .respond_with(ResponseTemplate::new(304))
        .mount(server)
        .await;

    Mock::given(method("GET"))
        .and(path("/notifications"))
        .and(header("if-none-match", "\"notif-etag-1\""))
        .and(query_param("since", "2026-12-06T09:59:00Z"))
        .respond_with(ResponseTemplate::new(304))
        .mount(server)
        .await;
}

#[tokio::test]
async fn rest_polling_etag_304_if_modified_since_and_pagination() {
    let server = MockServer::start().await;
    let t0 = Timestamp::from_ymdhms(2026, 12, 6, 10, 0, 0);
    let gh_clock = Arc::new(ManualGitHubClock::new(t0));
    let rt_clock = Arc::new(ManualClock::new(t0));
    let tenant = TenantKey::owner("github-acme");
    let repo = RepoRef::parse("acme-org/widget-api").unwrap();

    mount_initial_repo_mocks(&server).await;

    let target = GitHubTargetConfig::for_repo(repo.clone())
        .with_poll_notifications(true)
        .with_per_page(10);
    let connector = build_connector(&server, &tenant, target, gh_clock.clone());
    let state = Arc::new(InMemoryStateStore::new());
    let secrets = Arc::new(InMemorySecretStore::new());
    let sink = Arc::new(InMemoryEventSink::new());
    secrets.insert(&tenant, DEFAULT_TOKEN_SECRET_KEY, "test-token-placeholder");

    let mut runtime = ConnectorRuntime::new(
        RuntimeConfig::default(),
        state.clone(),
        secrets,
        sink.clone(),
    )
    .with_clock(rt_clock.clone());
    runtime.register_connector(connector).unwrap();
    runtime
        .bind_connection(ConnectionBinding::new(tenant.clone(), "github"))
        .unwrap();

    let first = runtime.sync_once(&tenant).await.expect("first pull");
    assert!(matches!(
        first,
        SyncOutcome::Synced {
            emitted: 5,
            deduped: 0,
            pages: 2,
            ..
        }
    ));
    assert_eq!(sink.len(), 5);

    let saved_cursor = state
        .get_cursor(&tenant)
        .await
        .unwrap()
        .expect("cursor saved");
    let decoded = GitHubCursor::decode(Some(&saved_cursor)).unwrap();
    let issues_cp = decoded.streams.get(&stream_key_issues(&repo)).unwrap();
    assert_eq!(issues_cp.etag.as_deref(), Some("\"issues-etag-1\""));
    assert_eq!(
        issues_cp.last_modified.as_deref(),
        Some("Sun, 06 Dec 2026 10:00:00 GMT")
    );
    assert_eq!(issues_cp.since_utc, Some(t0));
    assert!(issues_cp.pending_page.is_none());

    gh_clock.advance_secs(60);
    rt_clock.advance_secs(60);
    mount_304_mocks(&server).await;

    let second = runtime.sync_once(&tenant).await.expect("second pull 304");
    assert_eq!(
        second,
        SyncOutcome::Synced {
            emitted: 0,
            deduped: 0,
            pages: 1,
            cursor: state.get_cursor(&tenant).await.unwrap(),
        }
    );
    let after_304 =
        GitHubCursor::decode(state.get_cursor(&tenant).await.unwrap().as_ref()).unwrap();
    assert_eq!(
        after_304
            .streams
            .get(&stream_key_issues(&repo))
            .unwrap()
            .etag
            .as_deref(),
        Some("\"issues-etag-1\"")
    );
}

#[tokio::test]
async fn rate_limit_429_and_proactive_floor_defer_without_http_calls() {
    let server = MockServer::start().await;
    let t0 = Timestamp::from_ymdhms(2026, 12, 6, 11, 0, 0);
    let gh_clock = Arc::new(ManualGitHubClock::new(t0));
    let rt_clock = Arc::new(ManualClock::new(t0));
    let tenant = TenantKey::new("org_acme", "github-rl");
    let repo = RepoRef::parse("acme-org/widget-api").unwrap();

    let target = GitHubTargetConfig::for_repo(repo)
        .with_poll_pulls(false)
        .with_poll_issue_comments(false);
    let connector = build_connector(&server, &tenant, target, gh_clock.clone());
    let state = Arc::new(InMemoryStateStore::new());
    let secrets = Arc::new(InMemorySecretStore::new());
    let sink = Arc::new(InMemoryEventSink::new());
    secrets.insert(&tenant, DEFAULT_TOKEN_SECRET_KEY, "test-token-placeholder");

    let mut runtime = ConnectorRuntime::new(
        RuntimeConfig::default(),
        state.clone(),
        secrets.clone(),
        sink,
    )
    .with_clock(rt_clock.clone());
    runtime.register_connector(connector.clone()).unwrap();
    runtime
        .bind_connection(ConnectionBinding::new(tenant.clone(), "github"))
        .unwrap();

    Mock::given(method("GET"))
        .and(path("/repos/acme-org/widget-api/issues"))
        .respond_with(ResponseTemplate::new(429).insert_header("Retry-After", "45"))
        .up_to_n_times(1)
        .mount(&server)
        .await;

    let out_429 = runtime.sync_once(&tenant).await.unwrap();
    assert!(matches!(
        out_429,
        SyncOutcome::Failed {
            error: ConnectorError {
                directive: RetryDirective::RateLimited {
                    retry_after_secs: 45
                },
                ..
            },
            health,
        } if health.status == HealthStatus::Warn
    ));
    assert!(matches!(
        runtime.sync_once(&tenant).await.unwrap(),
        SyncOutcome::Deferred { .. }
    ));
    assert_eq!(server.received_requests().await.unwrap().len(), 1);

    gh_clock.advance_secs(45);
    rt_clock.advance_secs(45);

    let reset_ts = gh_clock.now().plus_secs(90);
    Mock::given(method("GET"))
        .and(path("/repos/acme-org/widget-api/issues"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("X-RateLimit-Remaining", "0")
                .insert_header("X-RateLimit-Reset", reset_ts.unix_secs().to_string())
                .set_body_json(json!([issue_json(
                    1,
                    "Recovered item",
                    "2026-12-06T11:00:45Z"
                )])),
        )
        .up_to_n_times(1)
        .mount(&server)
        .await;

    let recovered = runtime.sync_once(&tenant).await.unwrap();
    assert!(matches!(recovered, SyncOutcome::Synced { emitted: 1, .. }));
    let saved_cursor = state.get_cursor(&tenant).await.unwrap();

    let calls_before = server.received_requests().await.unwrap().len();
    let proactive = connector
        .pull(&tenant, saved_cursor.as_ref(), secrets.as_ref())
        .await
        .expect_err("must defer proactively when remaining == 0");
    assert_eq!(
        proactive.directive,
        RetryDirective::RateLimited {
            retry_after_secs: 90
        }
    );
    assert_eq!(
        server.received_requests().await.unwrap().len(),
        calls_before
    );
}

#[tokio::test]
async fn rate_limit_403_and_401_auth_quarantine_recover_via_check_now() {
    let server = MockServer::start().await;
    let t0 = Timestamp::from_ymdhms(2026, 12, 6, 11, 30, 0);
    let gh_clock = Arc::new(ManualGitHubClock::new(t0));
    let rt_clock = Arc::new(ManualClock::new(t0));
    let tenant = TenantKey::new("org_acme", "github-auth");
    let repo = RepoRef::parse("acme-org/widget-api").unwrap();

    let target = GitHubTargetConfig::for_repo(repo)
        .with_poll_pulls(false)
        .with_poll_issue_comments(false);
    let connector = build_connector(&server, &tenant, target, gh_clock.clone());
    let state = Arc::new(InMemoryStateStore::new());
    let secrets = Arc::new(InMemorySecretStore::new());
    let sink = Arc::new(InMemoryEventSink::new());
    secrets.insert(&tenant, DEFAULT_TOKEN_SECRET_KEY, "test-token-placeholder");

    let mut runtime = ConnectorRuntime::new(RuntimeConfig::default(), state, secrets.clone(), sink)
        .with_clock(rt_clock.clone());
    runtime.register_connector(connector).unwrap();
    runtime
        .bind_connection(ConnectionBinding::new(tenant.clone(), "github"))
        .unwrap();

    let reset_403 = gh_clock.now().plus_secs(120);
    Mock::given(method("GET"))
        .and(path("/repos/acme-org/widget-api/issues"))
        .respond_with(
            ResponseTemplate::new(403)
                .insert_header("X-RateLimit-Remaining", "0")
                .insert_header("X-RateLimit-Reset", reset_403.unix_secs().to_string()),
        )
        .up_to_n_times(1)
        .mount(&server)
        .await;

    let out_403 = runtime.sync_once(&tenant).await.unwrap();
    assert!(matches!(
        out_403,
        SyncOutcome::Failed {
            error: ConnectorError {
                directive: RetryDirective::RateLimited {
                    retry_after_secs: 120
                },
                ..
            },
            ..
        }
    ));

    gh_clock.advance_secs(120);
    rt_clock.advance_secs(120);

    Mock::given(method("GET"))
        .and(path("/repos/acme-org/widget-api/issues"))
        .respond_with(ResponseTemplate::new(401))
        .up_to_n_times(1)
        .mount(&server)
        .await;

    let out_401 = runtime.sync_once(&tenant).await.unwrap();
    assert!(matches!(
        out_401,
        SyncOutcome::Failed {
            error: ConnectorError {
                directive: RetryDirective::AuthExpired,
                ..
            },
            health,
        } if health.status == HealthStatus::Down
    ));
    assert!(matches!(
        runtime.sync_once(&tenant).await.unwrap(),
        SyncOutcome::Deferred { .. }
    ));

    secrets.insert(&tenant, DEFAULT_TOKEN_SECRET_KEY, "test-token-refreshed");
    Mock::given(method("GET"))
        .and(path("/rate_limit"))
        .and(header("authorization", "Bearer test-token-refreshed"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "resources": {} })))
        .up_to_n_times(1)
        .mount(&server)
        .await;

    let checked = runtime.check_now(&tenant).await.expect("check_now");
    assert_eq!(checked.status, HealthStatus::Ok);
}

async fn mount_hybrid_overlap_mocks(server: &MockServer, ts_str: &str) {
    Mock::given(method("GET"))
        .and(path("/repos/acme-org/widget-api/issues"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([
            issue_json(42, "Issue 42", ts_str),
            issue_json(43, "Issue 43 via poll", "2026-12-06T14:01:00Z")
        ])))
        .up_to_n_times(1)
        .mount(server)
        .await;

    Mock::given(method("GET"))
        .and(path("/repos/acme-org/widget-api/pulls"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([pr_json(7, "PR 7", ts_str)])))
        .up_to_n_times(1)
        .mount(server)
        .await;

    Mock::given(method("GET"))
        .and(path("/repos/acme-org/widget-api/issues/comments"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!([comment_json(
                900,
                42,
                "Comment 900",
                ts_str
            )])),
        )
        .up_to_n_times(1)
        .mount(server)
        .await;
}

#[tokio::test]
async fn deduplicates_across_webhook_push_and_rest_pull_and_tracks_revisions() {
    let server = MockServer::start().await;
    let t0 = Timestamp::from_ymdhms(2026, 12, 6, 14, 0, 0);
    let gh_clock = Arc::new(ManualGitHubClock::new(t0));
    let rt_clock = Arc::new(ManualClock::new(t0));
    let tenant = TenantKey::owner("github-hybrid");
    let repo = RepoRef::parse("acme-org/widget-api").unwrap();

    let store = Arc::new(SqliteStore::open_in_memory().unwrap());
    let secrets = Arc::new(InMemorySecretStore::new());
    secrets.insert(&tenant, DEFAULT_TOKEN_SECRET_KEY, "test-token-placeholder");
    secrets.insert(&tenant, DEFAULT_WEBHOOK_SECRET_KEY, "test-webhook-secret");

    let connector = build_connector(
        &server,
        &tenant,
        GitHubTargetConfig::for_repo(repo),
        gh_clock,
    );
    let mut runtime = ConnectorRuntime::new(
        RuntimeConfig::default(),
        store.clone(),
        secrets.clone(),
        store.clone(),
    )
    .with_clock(rt_clock);
    runtime.register_connector(connector.clone()).unwrap();
    runtime
        .bind_connection(ConnectionBinding::new(tenant.clone(), "github"))
        .unwrap();

    let ts_str = "2026-12-06T14:00:00Z";
    for (event_name, body) in [
        ("issues", issue_webhook_bytes(42, "Issue 42", ts_str)),
        (
            "issue_comment",
            comment_webhook_bytes(900, 42, "Comment 900", ts_str),
        ),
        ("pull_request", pr_webhook_bytes(7, "PR 7", ts_str)),
    ] {
        let sig = compute_signature_256(b"test-webhook-secret", &body).unwrap();
        let res = connector
            .ingest_webhook(
                &tenant,
                WebhookHeaders::new(Some(event_name), Some(&sig), Some("deliv-push")),
                &body,
                secrets.as_ref(),
                store.as_ref(),
                store.as_ref(),
            )
            .await
            .expect("webhook ingest");
        assert!(matches!(res, WebhookIngestResult::Emitted { .. }));
    }
    assert_eq!(store.count_events(&tenant).unwrap(), 3);

    mount_hybrid_overlap_mocks(&server, ts_str).await;
    let outcome = runtime
        .handle_hint(&opensecond_connector_core::PushHint::new(
            tenant.clone(),
            t0,
        ))
        .await
        .unwrap();
    assert!(matches!(
        outcome,
        SyncOutcome::Synced {
            emitted: 1,
            deduped: 3,
            ..
        }
    ));
    assert_eq!(store.count_events(&tenant).unwrap(), 4);

    let late_body = issue_webhook_bytes(43, "Issue 43 via poll", "2026-12-06T14:01:00Z");
    let late_sig = compute_signature_256(b"test-webhook-secret", &late_body).unwrap();
    let dup = connector
        .ingest_webhook(
            &tenant,
            WebhookHeaders::new(Some("issues"), Some(&late_sig), None),
            &late_body,
            secrets.as_ref(),
            store.as_ref(),
            store.as_ref(),
        )
        .await
        .unwrap();
    assert!(matches!(dup, WebhookIngestResult::Duplicate { .. }));
    assert_eq!(store.count_events(&tenant).unwrap(), 4);

    let updated_body = issue_webhook_bytes(42, "Issue 42 edited", "2026-12-06T14:05:00Z");
    let updated_sig = compute_signature_256(b"test-webhook-secret", &updated_body).unwrap();
    let rev = connector
        .ingest_webhook(
            &tenant,
            WebhookHeaders::new(Some("issues"), Some(&updated_sig), None),
            &updated_body,
            secrets.as_ref(),
            store.as_ref(),
            store.as_ref(),
        )
        .await
        .unwrap();
    assert!(matches!(rev, WebhookIngestResult::Emitted { .. }));
    assert_eq!(store.count_events(&tenant).unwrap(), 5);
}

async fn mount_phase_1_mocks(server: &MockServer) {
    Mock::given(method("GET"))
        .and(path("/repos/acme-org/widget-api/issues"))
        .and(header("if-none-match", "\"acme-etag-1\""))
        .respond_with(ResponseTemplate::new(304))
        .mount(server)
        .await;

    Mock::given(method("GET"))
        .and(path("/repos/acme-org/widget-api/issues"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("ETag", "\"acme-etag-1\"")
                .insert_header("Last-Modified", "Sun, 06 Dec 2026 16:00:00 GMT")
                .set_body_json(json!([issue_json(
                    100,
                    "Initial Acme issue",
                    "2026-12-06T16:00:00Z"
                )])),
        )
        .up_to_n_times(1)
        .mount(server)
        .await;

    Mock::given(method("GET"))
        .and(path("/repos/northwind-labs/tracker/issues"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("ETag", "\"nw-etag-1\"")
                .set_body_json(json!([{
                    "id": 30_001,
                    "number": 5,
                    "title": "Northwind issue #5",
                    "state": "open",
                    "user": { "login": "bob-reviewer" },
                    "labels": [],
                    "created_at": "2026-12-06T16:00:00Z",
                    "updated_at": "2026-12-06T16:00:00Z"
                }])),
        )
        .up_to_n_times(1)
        .mount(server)
        .await;
}

async fn phase_1_run_scheduler_on_wal_sqlite(
    db_path: &Path,
    server: &MockServer,
    t0: Timestamp,
    tenant_a: &TenantKey,
    tenant_b: &TenantKey,
    repo_a: RepoRef,
    repo_b: RepoRef,
) {
    let store = Arc::new(SqliteStore::open(db_path).expect("open WAL sqlite"));
    assert_eq!(store.journal_mode().unwrap(), "wal");
    let secrets = Arc::new(InMemorySecretStore::new());
    secrets.insert(tenant_a, DEFAULT_TOKEN_SECRET_KEY, "test-token-a");
    secrets.insert(tenant_b, DEFAULT_TOKEN_SECRET_KEY, "test-token-b");

    let gh_clock = Arc::new(ManualGitHubClock::new(t0));
    let rt_clock = Arc::new(ManualClock::new(t0));
    let config = GitHubConnectorConfig::new()
        .with_api_base_url(server.uri())
        .with_tenant_target(
            tenant_a.clone(),
            GitHubTargetConfig::for_repo(repo_a)
                .with_poll_pulls(false)
                .with_poll_issue_comments(false),
        )
        .with_tenant_target(
            tenant_b.clone(),
            GitHubTargetConfig::for_repo(repo_b)
                .with_poll_pulls(false)
                .with_poll_issue_comments(false),
        );
    let connector = Arc::new(
        GitHubConnector::new(config)
            .unwrap()
            .with_clock(gh_clock.clone()),
    );

    mount_phase_1_mocks(server).await;

    let rt_cfg = RuntimeConfig {
        worker_id: "phase-1-worker".to_owned(),
        poll_interval_secs: 10,
        idle_poll_interval_secs: 60,
        empty_polls_before_idle: 2,
        tick_interval_ms: 10,
        ..RuntimeConfig::default()
    };
    let mut runtime = ConnectorRuntime::new(rt_cfg, store.clone(), secrets, store.clone())
        .with_clock(rt_clock.clone());
    runtime.register_connector(connector).unwrap();
    runtime
        .bind_connection(ConnectionBinding::new(tenant_a.clone(), "github"))
        .unwrap();
    runtime
        .bind_connection(ConnectionBinding::new(tenant_b.clone(), "github"))
        .unwrap();

    let runtime = Arc::new(runtime);
    let (hint_tx, hint_rx) = mpsc::channel(8);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let runner = {
        let rt = runtime.clone();
        tokio::spawn(async move { rt.run(hint_rx, shutdown_rx).await })
    };

    hint_tx
        .send(opensecond_connector_core::PushHint::new(
            tenant_a.clone(),
            t0,
        ))
        .await
        .unwrap();
    wait_for_count(&store, tenant_a, 1).await;

    gh_clock.advance_secs(11);
    rt_clock.advance_secs(11);
    wait_for_count(&store, tenant_b, 1).await;

    shutdown_tx.send(true).unwrap();
    let summary = runner.await.unwrap().unwrap();
    assert_eq!(summary.hints_processed, 1);
    assert!(summary.events_emitted >= 2);
}

#[tokio::test]
async fn sqlite_wal_cursor_resumes_after_restart_with_runtime_scheduler_and_tenant_isolation() {
    let dir = TempDbDir::new("restart");
    let db_path = dir.db_path();
    let server = MockServer::start().await;

    let t0 = Timestamp::from_ymdhms(2026, 12, 6, 16, 0, 0);
    let tenant_a = TenantKey::owner("github-acme");
    let tenant_b = TenantKey::new("org_northwind", "github-tracker");
    let repo_a = RepoRef::parse("acme-org/widget-api").unwrap();
    let repo_b = RepoRef::parse("northwind-labs/tracker").unwrap();

    phase_1_run_scheduler_on_wal_sqlite(
        &db_path,
        &server,
        t0,
        &tenant_a,
        &tenant_b,
        repo_a.clone(),
        repo_b,
    )
    .await;

    let server2 = MockServer::start().await;
    let reopened = Arc::new(SqliteStore::open(&db_path).expect("reopen WAL sqlite"));
    let secrets2 = Arc::new(InMemorySecretStore::new());
    secrets2.insert(&tenant_a, DEFAULT_TOKEN_SECRET_KEY, "test-token-a");

    let t2 = t0.plus_secs(120);
    let gh_clock2 = Arc::new(ManualGitHubClock::new(t2));
    let rt_clock2 = Arc::new(ManualClock::new(t2));
    let connector2 = build_connector(
        &server2,
        &tenant_a,
        GitHubTargetConfig::for_repo(repo_a)
            .with_poll_pulls(false)
            .with_poll_issue_comments(false),
        gh_clock2,
    );

    Mock::given(method("GET"))
        .and(path("/repos/acme-org/widget-api/issues"))
        .and(header("if-none-match", "\"acme-etag-1\""))
        .and(exact_raw_header(
            "if-modified-since",
            "Sun, 06 Dec 2026 16:00:00 GMT",
        ))
        .and(query_param("since", "2026-12-06T16:00:00Z"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("ETag", "\"acme-etag-2\"")
                .set_body_json(json!([
                    issue_json(100, "Initial Acme issue", "2026-12-06T16:00:00Z"),
                    issue_json(101, "Follow-up after restart", "2026-12-06T16:02:00Z")
                ])),
        )
        .up_to_n_times(1)
        .mount(&server2)
        .await;

    let mut runtime2 = ConnectorRuntime::new(
        RuntimeConfig::with_worker_id("phase-2-worker"),
        reopened.clone(),
        secrets2,
        reopened.clone(),
    )
    .with_clock(rt_clock2);
    runtime2.register_connector(connector2).unwrap();
    runtime2
        .bind_connection(ConnectionBinding::new(tenant_a.clone(), "github"))
        .unwrap();

    let resumed = runtime2
        .sync_once(&tenant_a)
        .await
        .expect("resume after restart");
    assert_eq!(
        resumed,
        SyncOutcome::Synced {
            emitted: 1,
            deduped: 1,
            pages: 1,
            cursor: reopened.get_cursor(&tenant_a).await.unwrap(),
        }
    );

    let events_a = reopened.list_events(&tenant_a).unwrap();
    assert_eq!(events_a.len(), 2);
    assert_eq!(events_a[0].account, "acme-org/widget-api");
    assert_eq!(events_a[1].account, "acme-org/widget-api");
    assert_eq!(reopened.count_events(&tenant_b).unwrap(), 1);
}

async fn wait_for_count(store: &SqliteStore, tenant: &TenantKey, expected: usize) {
    for _ in 0..200 {
        if store.count_events(tenant).unwrap() >= expected {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!(
        "timed out waiting for tenant `{tenant}` to reach {expected} persisted events (got {})",
        store.count_events(tenant).unwrap()
    );
}

#[tokio::test]
async fn pulls_stop_early_at_since_watermark_and_issues_normalize_pr_stubs_when_pulls_disabled() {
    let server = MockServer::start().await;
    let since_ts = Timestamp::from_ymdhms(2026, 12, 6, 15, 0, 0);
    let now = Timestamp::from_ymdhms(2026, 12, 6, 15, 30, 0);
    let gh_clock = Arc::new(ManualGitHubClock::new(now));
    let rt_clock = Arc::new(ManualClock::new(now));
    let tenant = TenantKey::owner("github-pulls-cutoff");
    let repo = RepoRef::parse("acme-org/widget-api").unwrap();

    let next_page = format!("{}/repos/acme-org/widget-api/pulls?page=2", server.uri());
    Mock::given(method("GET"))
        .and(path("/repos/acme-org/widget-api/pulls"))
        .and(query_param("page", "1"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("Link", format!("<{next_page}>; rel=\"next\""))
                .set_body_json(json!([
                    pr_json(20, "Recent PR", "2026-12-06T15:10:00Z"),
                    pr_json(19, "Old PR before since", "2026-12-06T14:59:59Z")
                ])),
        )
        .up_to_n_times(1)
        .mount(&server)
        .await;

    let target = GitHubTargetConfig::for_repo(repo.clone())
        .with_poll_issues(false)
        .with_poll_pulls(true)
        .with_poll_issue_comments(false)
        .with_initial_since_utc(since_ts);
    let connector = build_connector(&server, &tenant, target, gh_clock.clone());
    let state = Arc::new(InMemoryStateStore::new());
    let secrets = Arc::new(InMemorySecretStore::new());
    let sink = Arc::new(InMemoryEventSink::new());
    secrets.insert(&tenant, DEFAULT_TOKEN_SECRET_KEY, "test-token-placeholder");

    let mut runtime = ConnectorRuntime::new(
        RuntimeConfig::default(),
        state,
        secrets.clone(),
        sink.clone(),
    )
    .with_clock(rt_clock);
    runtime.register_connector(connector).unwrap();
    runtime
        .bind_connection(ConnectionBinding::new(tenant.clone(), "github"))
        .unwrap();

    let out = runtime.sync_once(&tenant).await.unwrap();
    assert!(matches!(
        out,
        SyncOutcome::Synced {
            emitted: 1,
            deduped: 0,
            pages: 1,
            ..
        }
    ));
    assert_eq!(
        sink.events()[0].thread_key.as_deref(),
        Some("acme-org/widget-api#20")
    );

    let tenant_stub = TenantKey::owner("github-issues-pr-stubs");
    let stub_target = GitHubTargetConfig::for_repo(repo)
        .with_poll_issues(true)
        .with_poll_pulls(false)
        .with_poll_issue_comments(false);
    let stub_connector = build_connector(&server, &tenant_stub, stub_target, gh_clock);
    secrets.insert(
        &tenant_stub,
        DEFAULT_TOKEN_SECRET_KEY,
        "test-token-placeholder",
    );

    Mock::given(method("GET"))
        .and(path("/repos/acme-org/widget-api/issues"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!([pr_stub_in_issues_json(
                33,
                "PR stub on /issues",
                "2026-12-06T15:20:00Z"
            )])),
        )
        .up_to_n_times(1)
        .mount(&server)
        .await;

    let batch = stub_connector
        .pull(&tenant_stub, None, secrets.as_ref())
        .await
        .unwrap();
    assert_eq!(batch.events.len(), 1);
    assert!(batch.events[0].external_id.starts_with("pr:33@"));
}
