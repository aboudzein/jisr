//! Deterministic tool-group classification and `HTTP` `serverInfo` capture.

use opensecond_connector_core::{ActionPolicyDefault, TenantKey};
use opensecond_connector_mcp::{
    McpConnector, McpConnectorConfig, McpServerConfig, McpServerInfo, McpToolAnnotations,
    McpToolDefinition, McpToolKind, classify_tool, classify_tools, compute_tool_list_version,
    mcp_manifest,
};
use opensecond_connector_runtime::InMemorySecretStore;
use serde_json::json;
use wiremock::matchers::{body_string_contains, method};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn ann(read_only: Option<bool>, destructive: Option<bool>) -> McpToolAnnotations {
    McpToolAnnotations {
        read_only_hint: read_only,
        destructive_hint: destructive,
        ..McpToolAnnotations::default()
    }
}

#[test]
fn classifies_by_annotations_then_name_keeping_the_cautious_signal() {
    let cases = [
        (McpToolDefinition::new("list_issues"), McpToolKind::Read),
        (McpToolDefinition::new("getIssue"), McpToolKind::Read),
        (McpToolDefinition::new("linear_search"), McpToolKind::Read),
        (McpToolDefinition::new("createIssue"), McpToolKind::Change),
        (McpToolDefinition::new("send-message"), McpToolKind::Change),
        (
            McpToolDefinition::new("get_or_create_label"),
            McpToolKind::Change,
        ),
        (McpToolDefinition::new("delete_repo"), McpToolKind::Delete),
        (
            McpToolDefinition::new("listAndRemoveStale"),
            McpToolKind::Delete,
        ),
        (
            McpToolDefinition::new("list_deleted_items"),
            McpToolKind::Read,
        ),
        // Unknown verbs are never auto-allowed.
        (McpToolDefinition::new("issues"), McpToolKind::Change),
        (McpToolDefinition::new("frobnicate"), McpToolKind::Change),
        // Annotations decide when the name is silent.
        (
            McpToolDefinition::new("issues").with_annotations(ann(Some(true), None)),
            McpToolKind::Read,
        ),
        (
            McpToolDefinition::new("frobnicate").with_annotations(ann(Some(false), None)),
            McpToolKind::Change,
        ),
        (
            McpToolDefinition::new("frobnicate").with_annotations(ann(None, Some(true))),
            McpToolKind::Delete,
        ),
        // Conflicts keep the more cautious signal.
        (
            McpToolDefinition::new("create_draft").with_annotations(ann(Some(true), None)),
            McpToolKind::Change,
        ),
        (
            McpToolDefinition::new("list_issues").with_annotations(ann(Some(false), Some(true))),
            McpToolKind::Delete,
        ),
        (
            McpToolDefinition::new("remove_label").with_annotations(ann(Some(false), Some(false))),
            McpToolKind::Delete,
        ),
    ];
    for (tool, expected) in cases {
        assert_eq!(classify_tool(&tool), expected, "{}", tool.name);
    }
}

#[test]
fn groups_are_ordered_sorted_and_mutating_groups_always_ask() {
    let tools = vec![
        McpToolDefinition::new("update_issue"),
        McpToolDefinition::new("list_projects"),
        McpToolDefinition::new("delete_issue"),
        McpToolDefinition::new("add_comment"),
        McpToolDefinition::new("get_issue"),
    ];
    let groups = classify_tools(&tools);
    let ids: Vec<&str> = groups.iter().map(|g| g.id.as_str()).collect();
    assert_eq!(ids, vec!["read", "change", "delete"]);
    assert_eq!(groups[0].tools, vec!["get_issue", "list_projects"]);
    assert_eq!(groups[1].tools, vec!["add_comment", "update_issue"]);
    assert_eq!(groups[2].tools, vec!["delete_issue"]);

    for group in &groups {
        if group.mutating {
            assert_eq!(
                group.default_policy,
                ActionPolicyDefault::Ask,
                "{}",
                group.id
            );
        } else {
            assert_eq!(group.default_policy, ActionPolicyDefault::Allow);
        }
    }
    assert!(groups[2].destructive);
    assert!(!groups[1].destructive);

    // Empty groups are omitted; determinism regardless of input order.
    let mut reversed = tools.clone();
    reversed.reverse();
    assert_eq!(classify_tools(&reversed), groups);
    assert_eq!(classify_tools(&[]), Vec::new());

    // The static manifest exposes the same groups and passes validation.
    let manifest = mcp_manifest();
    manifest.validate().expect("manifest");
    assert_eq!(manifest.action_groups.len(), 3);
    assert!(
        manifest
            .action_groups
            .iter()
            .all(|g| !g.mutating || g.default_policy == ActionPolicyDefault::Ask)
    );
}

#[test]
fn annotations_parse_from_tools_list_and_keep_version_hash_stable() {
    let parsed: McpToolDefinition = serde_json::from_value(json!({
        "name": "list_issues",
        "inputSchema": { "type": "object" },
        "annotations": { "readOnlyHint": true, "openWorldHint": false, "title": "List issues" }
    }))
    .expect("tool");
    let a = parsed.annotations.clone().expect("annotations");
    assert_eq!(a.read_only_hint, Some(true));
    assert_eq!(a.open_world_hint, Some(false));
    assert_eq!(a.title.as_deref(), Some("List issues"));

    // A tool without annotations serializes exactly as before (no `annotations: null`).
    let plain = McpToolDefinition::new("ping");
    let json = serde_json::to_value(&plain).expect("ser");
    assert!(json.get("annotations").is_none());
    assert_eq!(compute_tool_list_version(&[plain]).len(), 16);
}

#[test]
fn server_info_extraction_handles_missing_and_blank_fields() {
    let full = McpServerInfo::from_initialize_result(&json!({
        "serverInfo": { "name": "github", "version": "2.1.0", "title": "GitHub" },
        "instructions": "  Prefer search over list.  "
    }))
    .expect("info");
    assert_eq!(full.display_name(), "GitHub");
    assert_eq!(
        full.instructions.as_deref(),
        Some("Prefer search over list.")
    );

    let minimal =
        McpServerInfo::from_initialize_result(&json!({ "serverInfo": { "name": "notes" } }))
            .expect("info");
    assert_eq!(minimal.version, "");
    assert_eq!(minimal.title, None);
    assert_eq!(minimal.display_name(), "notes");

    let blank_title = McpServerInfo::from_initialize_result(&json!({
        "serverInfo": { "name": "notes", "version": "1", "title": "  " }
    }))
    .expect("info");
    assert_eq!(blank_title.display_name(), "notes");

    assert!(McpServerInfo::from_initialize_result(&json!({})).is_none());
    assert!(
        McpServerInfo::from_initialize_result(&json!({ "serverInfo": { "name": " " } })).is_none()
    );
}

#[tokio::test]
async fn http_initialize_captures_server_info() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(body_string_contains(r#""method":"initialize""#))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "protocolVersion": "2025-06-18",
                "serverInfo": { "name": "linear", "title": "Linear", "version": "3.0.0" },
                "instructions": "Use team keys."
            }
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(body_string_contains(
            r#""method":"notifications/initialized""#,
        ))
        .respond_with(ResponseTemplate::new(202))
        .mount(&server)
        .await;

    let tenant = TenantKey::new("org_acme", "mcp-linear");
    let connector = McpConnector::new(
        McpConnectorConfig::new()
            .with_default_server(McpServerConfig::new(server.uri()).with_require_auth(false)),
    )
    .expect("connector");
    assert_eq!(connector.server_info(&tenant), None);

    let info = connector
        .discover_server(&tenant, &InMemorySecretStore::new())
        .await
        .expect("discover");
    assert_eq!(info.display_name(), "Linear");
    assert_eq!(info.version, "3.0.0");
    assert_eq!(info.instructions.as_deref(), Some("Use team keys."));
    assert_eq!(connector.server_info(&tenant), Some(info));
}
