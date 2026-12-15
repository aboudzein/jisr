//! Comprehensive unit & contract tests for `opensecond-connector-core`.

use std::sync::Arc;

use opensecond_connector_core::{
    ActionAttachment, ActionReceipt, ActionRequest, AttachmentRef, AuthFlow, Capabilities,
    ConnectionHealth, ConnectionMeta, ConnectorError, ConnectorManifest, CoreError, Cursor,
    EventSink, ExternalIdentity, HealthStatus, Lease, PushHint, RetryDirective, ScopeId,
    SecretError, SignalEvent, SignalKind, SinkError, StoreError, SyncBatch, TenantKey, Timestamp,
    WatchState,
};
use serde_json::json;

#[test]
fn timestamp_calendar_roundtrip_and_expiry() {
    let epoch = Timestamp::from_ymd(1970, 1, 1);
    assert_eq!(epoch.unix_secs(), 0);
    assert_eq!(epoch.to_string(), "1970-01-01T00:00:00Z");

    let t = Timestamp::from_ymdhms(2026, 12, 6, 14, 30, 5);
    assert_eq!(t.to_string(), "2026-12-06T14:30:05Z");

    let later = t.plus_secs(90);
    assert_eq!(later.to_string(), "2026-12-06T14:31:35Z");
    assert_eq!(later.secs_since(t), 90);
    assert!(t.is_expired_at(t));
    assert!(t.is_expired_at(later));
    assert!(!later.is_expired_at(t));

    // Pre-epoch date check (leap year 1968-02-29)
    let pre = Timestamp::from_ymdhms(1968, 2, 29, 23, 59, 59);
    assert_eq!(pre.to_string(), "1968-02-29T23:59:59Z");
}

#[test]
fn tenant_key_validation_and_display() {
    let owner = TenantKey::owner("gmail-primary");
    assert_eq!(owner.scope, ScopeId::owner());
    assert_eq!(owner.to_string(), "owner:gmail-primary");
    assert!(owner.validate().is_ok());

    let org = TenantKey::new("org_northwind", "slack-ops");
    assert_eq!(org.to_string(), "org_northwind:slack-ops");
    assert!(org.validate().is_ok());

    assert_eq!(
        TenantKey::new("   ", "conn").validate(),
        Err(CoreError::EmptyField("tenant.scope"))
    );
    assert_eq!(
        TenantKey::new("owner", "").validate(),
        Err(CoreError::EmptyField("tenant.connection_id"))
    );
}

#[test]
fn manifest_builders_and_validation() {
    let manifest = ConnectorManifest::new(
        "whatsapp",
        "WhatsApp",
        "Personal and group messaging bridge",
        AuthFlow::QrCode,
    )
    .with_setup_steps([
        "Open Linked Devices in WhatsApp",
        "Scan the ephemeral pairing QR code",
    ])
    .with_capabilities(Capabilities::full());

    assert!(manifest.validate().is_ok());
    assert_eq!(manifest.setup_steps.len(), 2);
    assert!(manifest.capabilities.read && manifest.capabilities.watch && manifest.capabilities.act);

    let json = serde_json::to_string(&manifest).expect("serialize manifest");
    let decoded: ConnectorManifest = serde_json::from_str(&json).expect("deserialize manifest");
    assert_eq!(decoded, manifest);

    let invalid = ConnectorManifest::new("", "Name", "Desc", AuthFlow::ApiKey);
    assert_eq!(
        invalid.validate(),
        Err(CoreError::EmptyField("manifest.id"))
    );
}

#[test]
fn signal_event_and_external_identity_mapping() {
    let ts = Timestamp::from_ymdhms(2026, 12, 6, 8, 15, 0);
    let tenant = TenantKey::new("org_northwind", "gmail-support");
    let event = SignalEvent::new(
        tenant.clone(),
        "gmail",
        "ops@northwind.example",
        "msg-901",
        ts,
        ts.plus_secs(3),
        SignalKind::Message,
        "Please rotate API credentials before Friday.",
    )
    .with_thread_key("thr-42")
    .with_sender_key("alice@example.com")
    .with_header("subject", "Credential rotation")
    .with_attachment(
        AttachmentRef::new("att-1", "application/pdf")
            .with_filename("checklist.pdf")
            .with_size_bytes(42_100)
            .with_locator("gmail://msg-901/att-1"),
    )
    .with_metadata("labels", json!(["INBOX", "SECURITY"]));

    assert!(event.validate().is_ok());
    assert_eq!(
        event.external_identity(),
        ExternalIdentity::new("gmail", "ops@northwind.example", "msg-901")
    );

    let roundtrip: SignalEvent =
        serde_json::from_str(&serde_json::to_string(&event).expect("serialize"))
            .expect("deserialize");
    assert_eq!(roundtrip, event);

    let empty_id = SignalEvent::new(
        tenant,
        "gmail",
        "ops@northwind.example",
        "   ",
        ts,
        ts,
        SignalKind::Message,
        "body",
    );
    assert_eq!(
        empty_id.validate(),
        Err(CoreError::EmptyField("external_identity.external_id"))
    );
}

#[test]
fn sync_types_health_and_errors_roundtrip() {
    let now = Timestamp::from_ymdhms(2026, 12, 6, 10, 0, 0);
    let tenant = TenantKey::owner("mcp-calendar");
    let cursor = Cursor::new("hist-100", now);
    let batch = SyncBatch::empty(Some(cursor.clone()));
    assert!(!batch.has_more);
    assert_eq!(batch.next_cursor, Some(cursor));

    let hint = PushHint::new(tenant.clone(), now).with_hint_token("hist-101");
    assert_eq!(hint.hint_token.as_deref(), Some("hist-101"));

    let lease = Lease {
        tenant: tenant.clone(),
        owner_id: "worker-1".to_owned(),
        fencing_token: 4,
        expires_at_utc: now.plus_secs(30),
    };
    assert!(!lease.is_expired_at(now.plus_secs(29)));
    assert!(lease.is_expired_at(now.plus_secs(30)));

    let warn = ConnectionHealth::warn("429 rate limited", Some(now), 2, Some(now.plus_secs(60)));
    assert_eq!(warn.status, HealthStatus::Warn);
    assert_eq!(warn.consecutive_failures, 2);

    let down = ConnectionHealth::down("refresh token revoked", Some(now), 3);
    assert_eq!(down.status, HealthStatus::Down);
    assert_eq!(down.next_retry_at_utc, None);

    let off = ConnectionHealth::off(Some(now));
    assert_eq!(off.status, HealthStatus::Off);

    let err = ConnectorError::rate_limited(45, "slow down");
    assert_eq!(
        err.directive,
        RetryDirective::RateLimited {
            retry_after_secs: 45
        }
    );

    let req = ActionRequest::new(
        tenant.clone(),
        "idem-1",
        "create_draft",
        json!({"to": "bob"}),
    )
    .with_attachment(ActionAttachment::Inline {
        filename: "spec.txt".to_owned(),
        mime_type: "text/plain".to_owned(),
        data_base64: "aGVsbG8=".to_owned(),
    })
    .with_attachment(ActionAttachment::Reference(
        AttachmentRef::new("att-9", "application/pdf").with_locator("gmail://m1/att-9"),
    ));
    let receipt = ActionReceipt::new(Some("draft-77".to_owned()), now);
    assert_eq!(req.idempotency_key, "idem-1");
    assert_eq!(req.attachments.len(), 2);
    assert_eq!(receipt.external_id.as_deref(), Some("draft-77"));

    // Legacy ActionRequest JSON without `attachments` field must deserialize cleanly.
    let legacy_json = json!({
        "tenant": tenant,
        "idempotency_key": "idem-legacy",
        "action": "send_message",
        "payload": {"to": "alice@example.com"}
    });
    let legacy_req: ActionRequest =
        serde_json::from_value(legacy_json).expect("legacy action request");
    assert_eq!(legacy_req.attachments.len(), 0);

    let watch = WatchState::new("watch-1", now.plus_secs(3600), now)
        .with_resource_id("projects/demo/topics/mail")
        .with_metadata("historyId", json!("10042"));
    assert!(watch.validate().is_ok());
    assert!(!watch.is_expiring_by(now.plus_secs(3599)));
    assert!(watch.is_expiring_by(now.plus_secs(3600)));
    assert_eq!(
        WatchState::new("   ", now, now).validate(),
        Err(CoreError::EmptyField("watch.watch_id"))
    );

    let meta = ConnectionMeta::new(tenant.clone(), "gmail", now)
        .with_owner_id("user_42")
        .with_account_label("alice@example.com")
        .with_enabled(true);
    assert!(meta.validate().is_ok());
    assert_eq!(
        ConnectionMeta::new(tenant.clone(), "  ", now).validate(),
        Err(CoreError::EmptyField("connection.connector_id"))
    );

    let store_err = StoreError::LeaseLost {
        tenant: tenant.clone(),
        expected_token: 4,
    };
    assert!(store_err.to_string().contains("expected fencing token 4"));
    let sec_err = SecretError::NotFound {
        tenant,
        key: "oauth_token".to_owned(),
    };
    assert!(sec_err.to_string().contains("oauth_token"));
}

#[test]
fn arc_blanket_impl_forwards_event_sink() {
    struct NoopSink;
    impl EventSink for NoopSink {
        fn emit_batch<'a>(
            &'a self,
            events: &'a [SignalEvent],
        ) -> opensecond_connector_core::BoxFuture<'a, Result<(), SinkError>> {
            let count = events.len();
            Box::pin(async move {
                if count == 0 {
                    Err(SinkError::Rejected("empty".to_owned()))
                } else {
                    Ok(())
                }
            })
        }
    }

    let sink = Arc::new(NoopSink);
    let fut = EventSink::emit_batch(&sink, &[]);
    // Poll one-shot immediately without needing tokio by wrapping a minimal waker.
    let waker = std::task::Waker::noop();
    let mut cx = std::task::Context::from_waker(waker);
    let mut fut = fut;
    match fut.as_mut().poll(&mut cx) {
        std::task::Poll::Ready(Err(SinkError::Rejected(msg))) => assert_eq!(msg, "empty"),
        other => panic!("unexpected poll result: {other:?}"),
    }
}
