//! Connection lifecycle, catalog manifest metadata, and discovery summary contracts.

use opensecond_connector_core::{
    ActionGroupSpec, ActionPolicyDefault, AuthFlow, ConnectionMeta, ConnectorManifest, CoreError,
    DiscoveredResource, DiscoverySummary, TenantKey, Timestamp,
};
use serde_json::json;

#[test]
fn connection_meta_pause_snooze_and_scope_helpers() {
    let t0 = Timestamp::from_ymdhms(2026, 12, 6, 9, 0, 0);
    let mut meta = ConnectionMeta::new(TenantKey::owner("gmail-primary"), "gmail", t0)
        .with_label("Work inbox")
        .with_scope(json!({ "labels": ["INBOX", "Receipts"] }));
    assert!(!meta.is_paused());
    assert!(!meta.is_sync_suspended_at(t0));

    let t1 = t0.plus_secs(60);
    meta.pause(Some("user-42".to_owned()), t1);
    assert!(meta.is_paused());
    assert_eq!(meta.paused_at_utc, Some(t1));
    assert_eq!(meta.paused_by.as_deref(), Some("user-42"));

    // Re-pausing keeps the original pause instant.
    meta.pause(None, t1.plus_secs(5));
    assert_eq!(meta.paused_at_utc, Some(t1));

    meta.resume(t1.plus_secs(10));
    assert!(!meta.is_paused());
    assert_eq!(meta.paused_by, None);

    let until = t1.plus_secs(3_600);
    meta.snooze(Some(until), t1);
    assert!(meta.is_snoozed_at(t1));
    assert!(meta.is_sync_suspended_at(until.plus_secs(-1)));
    assert!(!meta.is_sync_suspended_at(until));

    meta.set_scope(None, t1);
    assert_eq!(meta.scope, None);
    assert_eq!(meta.updated_at_utc, t1);
}

#[test]
fn connection_meta_deserializes_records_without_lifecycle_fields() {
    let legacy = json!({
        "tenant": { "scope": "owner", "connection_id": "gmail-primary" },
        "connector_id": "gmail",
        "owner_id": null,
        "account_label": "alice@example.com",
        "enabled": true,
        "updated_at_utc": 1_765_000_000
    });
    let meta: ConnectionMeta = serde_json::from_value(legacy).expect("legacy record");
    assert_eq!(meta.label, None);
    assert_eq!(meta.paused_at_utc, None);
    assert_eq!(meta.snoozed_until_utc, None);
    assert_eq!(meta.scope, None);

    let full = meta
        .clone()
        .with_label("Primary")
        .with_scope(json!({ "folders": ["Inbox"] }));
    let roundtrip: ConnectionMeta =
        serde_json::from_value(serde_json::to_value(&full).expect("ser")).expect("de");
    assert_eq!(roundtrip, full);
}

fn base_manifest() -> ConnectorManifest {
    ConnectorManifest::new(
        "github",
        "GitHub",
        "Issues and pull requests",
        AuthFlow::OAuth2Pkce,
    )
}

#[test]
fn manifest_catalog_metadata_is_optional_and_validated() {
    // Old manifests without catalog fields still deserialize.
    let mut legacy = serde_json::to_value(base_manifest()).expect("ser");
    let object = legacy.as_object_mut().expect("object");
    for key in ["category", "action_groups", "starter_prompts"] {
        object.remove(key);
    }
    let manifest: ConnectorManifest = serde_json::from_value(legacy).expect("legacy manifest");
    assert_eq!(manifest.category, None);
    assert_eq!(manifest.action_groups, Vec::new());
    assert_eq!(manifest.starter_prompts, Vec::<String>::new());

    let manifest = base_manifest()
        .with_category("developer")
        .with_action_group(ActionGroupSpec::read(
            "read",
            "Read",
            "List issues and pull requests",
        ))
        .with_action_group(ActionGroupSpec::mutating(
            "comment",
            "Comment",
            "Post comments on issues",
        ))
        .with_starter_prompt("Summarize my open pull requests");
    manifest.validate().expect("valid manifest");
    assert_eq!(
        manifest.action_groups[1].default_policy,
        ActionPolicyDefault::Ask
    );
    let json = serde_json::to_value(&manifest).expect("ser");
    assert_eq!(json["action_groups"][0]["default_policy"], "allow");

    let unsafe_group = base_manifest().with_action_group(
        ActionGroupSpec::mutating("delete", "Delete", "Delete repositories")
            .with_default_policy(ActionPolicyDefault::Allow),
    );
    assert!(matches!(
        unsafe_group.validate(),
        Err(CoreError::InvalidField { .. })
    ));

    let duplicate = base_manifest()
        .with_action_group(ActionGroupSpec::read("read", "Read", ""))
        .with_action_group(ActionGroupSpec::read("read", "Read again", ""));
    assert!(matches!(
        duplicate.validate(),
        Err(CoreError::InvalidField { .. })
    ));

    let blank_prompt = base_manifest().with_starter_prompt("  ");
    assert_eq!(
        blank_prompt.validate(),
        Err(CoreError::EmptyField("manifest.starter_prompts"))
    );
}

#[test]
fn discovery_summary_counts_and_validation() {
    let summary = DiscoverySummary::new("Found 2 repositories and 7 open issues")
        .with_count("repository", 2)
        .with_count("issue", 7)
        .with_item(
            DiscoveredResource::new("repository", "repo-1", "acme/web")
                .with_description("Marketing site")
                .with_metadata("private", json!(true)),
        );
    summary.validate().expect("valid");
    assert_eq!(summary.total(), 9);
    assert_eq!(
        summary.counts.keys().collect::<Vec<_>>(),
        vec!["issue", "repository"]
    );

    let bad = DiscoverySummary::new("x").with_item(DiscoveredResource::new("repository", "", "t"));
    assert_eq!(
        bad.validate(),
        Err(CoreError::EmptyField("discovery.item.external_id"))
    );
    assert_eq!(
        DiscoverySummary::default().validate(),
        Err(CoreError::EmptyField("discovery.summary"))
    );
}
