//! Mock-HTTP tests for RFC 9728 / RFC 8414 discovery and RFC 7591 registration.

use opensecond_connector_oauth::{
    ClientRegistrationRequest, OAuthDiscoveryClient, OAuthError, UrlPolicy,
};
use serde_json::json;
use wiremock::matchers::{body_partial_json, header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn client() -> OAuthDiscoveryClient {
    OAuthDiscoveryClient::with_policy(UrlPolicy::allow_loopback()).expect("client")
}

fn as_metadata(base: &str, issuer_path: &str) -> serde_json::Value {
    json!({
        "issuer": format!("{base}{issuer_path}"),
        "authorization_endpoint": format!("{base}/authorize"),
        "token_endpoint": format!("{base}/token"),
        "registration_endpoint": format!("{base}/register"),
        "revocation_endpoint": format!("{base}/revoke"),
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none"]
    })
}

#[tokio::test]
async fn discovers_mcp_authorization_from_www_authenticate_hint() {
    let server = MockServer::start().await;
    let base = server.uri();
    Mock::given(method("GET"))
        .and(path("/meta/mcp-resource"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "resource": format!("{base}/mcp"),
            "authorization_servers": [format!("{base}/tenant-a")],
            "scopes_supported": ["issues.read", "issues.write"],
            "bearer_methods_supported": ["header"],
            "resource_name": "Example Issues"
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/.well-known/oauth-authorization-server/tenant-a"))
        .respond_with(ResponseTemplate::new(200).set_body_json(as_metadata(&base, "/tenant-a")))
        .expect(1)
        .mount(&server)
        .await;

    let challenge =
        format!(r#"Bearer error="invalid_token", resource_metadata="{base}/meta/mcp-resource""#);
    let found = client()
        .discover_mcp_authorization(&format!("{base}/mcp"), Some(&challenge))
        .await
        .expect("discovery");
    assert_eq!(
        found.resource.resource_name.as_deref(),
        Some("Example Issues")
    );
    assert_eq!(found.resource.scopes_supported.len(), 2);
    let asm = &found.authorization_server;
    assert!(asm.supports_pkce_s256());
    assert!(asm.supports_dynamic_registration());

    let provider = asm
        .to_provider_config(
            "example-issues",
            "client-123",
            "http://127.0.0.1:7777/callback",
            Some(&found.resource.resource),
        )
        .expect("provider");
    assert_eq!(provider.authorize_url, format!("{base}/authorize"));
    assert_eq!(provider.token_url, format!("{base}/token"));
    assert_eq!(provider.revoke_url, Some(format!("{base}/revoke")));
    assert_eq!(
        provider.extra_auth_params.get("resource"),
        Some(&format!("{base}/mcp"))
    );
}

#[tokio::test]
async fn falls_back_to_root_resource_metadata_and_openid_configuration() {
    let server = MockServer::start().await;
    let base = server.uri();
    // Path-aware PRM location is missing; the root one answers.
    Mock::given(method("GET"))
        .and(path("/.well-known/oauth-protected-resource"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "resource": format!("{base}/v1/mcp/"),
            "authorization_servers": [base.clone()]
        })))
        .mount(&server)
        .await;
    // RFC 8414 location is missing; OpenID configuration answers.
    Mock::given(method("GET"))
        .and(path("/.well-known/openid-configuration"))
        .respond_with(ResponseTemplate::new(200).set_body_json(as_metadata(&base, "/")))
        .mount(&server)
        .await;

    let found = client()
        .discover_mcp_authorization(&format!("{base}/v1/mcp"), None)
        .await
        .expect("discovery");
    assert_eq!(found.authorization_server.issuer, format!("{base}/"));
}

#[tokio::test]
async fn rejects_mismatched_identifiers_missing_pkce_and_insecure_endpoints() {
    let server = MockServer::start().await;
    let base = server.uri();
    Mock::given(method("GET"))
        .and(path("/.well-known/oauth-protected-resource/spoofed"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "resource": "https://other.example.com/mcp",
            "authorization_servers": [base.clone()]
        })))
        .mount(&server)
        .await;
    let err = client()
        .fetch_protected_resource_metadata(&format!("{base}/spoofed"), None)
        .await
        .expect_err("resource mismatch");
    assert!(
        matches!(err, OAuthError::Discovery(ref m) if m.contains("expected")),
        "{err}"
    );

    Mock::given(method("GET"))
        .and(path("/.well-known/oauth-authorization-server/wrong-issuer"))
        .respond_with(ResponseTemplate::new(200).set_body_json(as_metadata(&base, "/someone-else")))
        .mount(&server)
        .await;
    let err = client()
        .fetch_authorization_server_metadata(&format!("{base}/wrong-issuer"))
        .await
        .expect_err("issuer mismatch");
    assert!(matches!(err, OAuthError::Discovery(_)), "{err}");

    let mut internal = as_metadata(&base, "/internal");
    internal["token_endpoint"] = json!("https://169.254.169.254/token");
    Mock::given(method("GET"))
        .and(path("/.well-known/oauth-authorization-server/internal"))
        .respond_with(ResponseTemplate::new(200).set_body_json(internal))
        .mount(&server)
        .await;
    let err = client()
        .fetch_authorization_server_metadata(&format!("{base}/internal"))
        .await
        .expect_err("metadata endpoint ssrf");
    assert!(matches!(err, OAuthError::InsecureUrl(_)), "{err}");

    // Resource whose authorization server lacks PKCE S256.
    Mock::given(method("GET"))
        .and(path("/.well-known/oauth-protected-resource/nopkce"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "resource": format!("{base}/nopkce"),
            "authorization_servers": [format!("{base}/nopkce-as")]
        })))
        .mount(&server)
        .await;
    let mut no_pkce = as_metadata(&base, "/nopkce-as");
    no_pkce["code_challenge_methods_supported"] = json!(["plain"]);
    Mock::given(method("GET"))
        .and(path("/.well-known/oauth-authorization-server/nopkce-as"))
        .respond_with(ResponseTemplate::new(200).set_body_json(no_pkce))
        .mount(&server)
        .await;
    let err = client()
        .discover_mcp_authorization(&format!("{base}/nopkce"), None)
        .await
        .expect_err("pkce required");
    assert!(
        matches!(err, OAuthError::Discovery(ref m) if m.contains("S256")),
        "{err}"
    );
}

#[tokio::test]
async fn enforces_size_cap_no_redirects_and_strict_policy() {
    let server = MockServer::start().await;
    let base = server.uri();
    let huge = json!({ "resource": format!("{base}/big"), "pad": "x".repeat(4096) });
    Mock::given(method("GET"))
        .and(path("/.well-known/oauth-protected-resource/big"))
        .respond_with(ResponseTemplate::new(200).set_body_json(huge))
        .mount(&server)
        .await;
    let err = client()
        .with_max_response_bytes(1024)
        .fetch_protected_resource_metadata(&format!("{base}/big"), None)
        .await
        .expect_err("too big");
    assert!(
        matches!(err, OAuthError::Discovery(ref m) if m.contains("byte limit")),
        "{err}"
    );

    Mock::given(method("GET"))
        .and(path("/.well-known/oauth-authorization-server/moved"))
        .respond_with(
            ResponseTemplate::new(302).insert_header("location", "http://10.0.0.5/metadata"),
        )
        .mount(&server)
        .await;
    let err = client()
        .fetch_authorization_server_metadata(&format!("{base}/moved"))
        .await
        .expect_err("redirect");
    assert!(
        matches!(err, OAuthError::Discovery(ref m) if m.contains("redirect")),
        "{err}"
    );

    // The production policy refuses loopback targets before sending anything.
    let strict = OAuthDiscoveryClient::new().expect("strict client");
    let err = strict
        .fetch_protected_resource_metadata(&format!("{base}/mcp"), None)
        .await
        .expect_err("loopback refused");
    assert!(matches!(err, OAuthError::InsecureUrl(_)), "{err}");
    let err = strict
        .fetch_authorization_server_metadata("http://auth.example.com")
        .await
        .expect_err("plain http refused");
    assert!(matches!(err, OAuthError::InsecureUrl(_)), "{err}");
}

#[tokio::test]
async fn registers_public_pkce_client_and_redacts_secrets() {
    let server = MockServer::start().await;
    let base = server.uri();
    Mock::given(method("POST"))
        .and(path("/register"))
        .and(header("authorization", "Bearer initial-token"))
        .and(body_partial_json(json!({
            "client_name": "Example Desktop",
            "redirect_uris": ["http://127.0.0.1:7777/callback"],
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "token_endpoint_auth_method": "none",
            "software_id": "example-desktop"
        })))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "client_id": "dyn-client-42",
            "client_secret": "super-secret-value",
            "client_id_issued_at": 1_765_000_000,
            "client_secret_expires_at": 0,
            "registration_access_token": "reg-token-value",
            "registration_client_uri": format!("{base}/register/dyn-client-42"),
            "redirect_uris": ["http://127.0.0.1:7777/callback"],
            "token_endpoint_auth_method": "none"
        })))
        .expect(1)
        .mount(&server)
        .await;

    let request = ClientRegistrationRequest::public_pkce_client(
        "Example Desktop",
        ["http://127.0.0.1:7777/callback"],
    )
    .with_scope("issues.read")
    .with_software("example-desktop", "1.0.0");
    let registered = client()
        .register_client(&format!("{base}/register"), &request, Some("initial-token"))
        .await
        .expect("registered");
    assert_eq!(registered.client_id, "dyn-client-42");
    assert_eq!(registered.client_secret_expires_at, Some(0));
    let debug = format!("{registered:?}");
    assert!(!debug.contains("super-secret-value"), "{debug}");
    assert!(!debug.contains("reg-token-value"), "{debug}");
    assert!(debug.contains("dyn-client-42"));
}

#[tokio::test]
async fn registration_errors_are_typed() {
    let server = MockServer::start().await;
    let base = server.uri();
    Mock::given(method("POST"))
        .and(path("/register-reject"))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({
            "error": "invalid_redirect_uri",
            "error_description": "redirect must be registered"
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/register-empty"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({ "client_id": " " })))
        .mount(&server)
        .await;

    let request = ClientRegistrationRequest::public_pkce_client(
        "Example Desktop",
        ["https://app.example.com/oauth/callback"],
    );
    let err = client()
        .register_client(&format!("{base}/register-reject"), &request, None)
        .await
        .expect_err("rejected");
    assert_eq!(
        err,
        OAuthError::Registration("invalid_redirect_uri (redirect must be registered)".into())
    );

    let err = client()
        .register_client(&format!("{base}/register-empty"), &request, None)
        .await
        .expect_err("empty client id");
    assert!(matches!(err, OAuthError::Registration(_)), "{err}");

    for bad in [
        Vec::<&str>::new(),
        vec!["http://app.example.com/callback"],
        vec!["https://app.example.com/callback#frag"],
        vec!["myapp:/callback"],
    ] {
        let req = ClientRegistrationRequest::public_pkce_client("Example", bad.clone());
        assert!(
            matches!(req.validate(), Err(OAuthError::InvalidConfig(_))),
            "{bad:?}"
        );
    }
    ClientRegistrationRequest::public_pkce_client("Example", ["com.example.app:/oauth"])
        .validate()
        .expect("reverse-domain scheme is allowed");

    let strict = OAuthDiscoveryClient::new().expect("strict");
    let err = strict
        .register_client("https://10.0.0.5/register", &request, None)
        .await
        .expect_err("private ip");
    assert!(matches!(err, OAuthError::InsecureUrl(_)), "{err}");
}
