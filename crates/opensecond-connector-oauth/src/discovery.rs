//! `MCP` authorization discovery: RFC 9728 Protected Resource Metadata and RFC 8414
//! Authorization Server Metadata (with `OpenID Connect` discovery fallback).
//!
//! Typical flow for a remote `MCP` server that answered `401 Unauthorized`:
//!
//! 1. [`parse_bearer_challenge`] reads `resource_metadata` from `WWW-Authenticate`.
//! 2. [`OAuthDiscoveryClient::fetch_protected_resource_metadata`] loads the resource's
//!    metadata (header `URL` first, then `/.well-known/oauth-protected-resource`).
//! 3. [`OAuthDiscoveryClient::fetch_authorization_server_metadata`] loads the first
//!    listed authorization server's metadata and checks its `issuer`.
//! 4. [`OAuthDiscoveryClient::register_client`](crate::OAuthDiscoveryClient::register_client)
//!    performs RFC 7591 Dynamic Client Registration when no client id is preconfigured.
//!
//! [`OAuthDiscoveryClient::discover_mcp_authorization`] runs steps 2-3 and requires
//! `PKCE` `S256` support. Every request goes through [`UrlPolicy`], never follows
//! redirects, and reads at most `max_response_bytes`.

use std::collections::BTreeMap;
use std::time::Duration;

use reqwest::header::ACCEPT;
use reqwest::{Client, StatusCode, redirect};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use url::Url;

use crate::error::OAuthError;
use crate::provider::OAuthProviderConfig;
use crate::url_guard::{PublicOnlyResolver, UrlPolicy};

/// Default cap on metadata and registration response bodies (`64 KiB`).
pub const DEFAULT_METADATA_MAX_BYTES: usize = 65_536;

/// Default per-request timeout for discovery and registration (`10 s`).
pub const DEFAULT_METADATA_TIMEOUT_SECS: u64 = 10;

const PROTECTED_RESOURCE_SUFFIX: &str = "oauth-protected-resource";
const AUTHORIZATION_SERVER_SUFFIX: &str = "oauth-authorization-server";
const OPENID_CONFIGURATION_SUFFIX: &str = "openid-configuration";

/// RFC 9728 OAuth 2.0 Protected Resource Metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtectedResourceMetadata {
    /// Resource identifier; must match the `URL` the metadata was discovered for.
    pub resource: String,
    /// Issuer identifiers of authorization servers that protect this resource.
    #[serde(default)]
    pub authorization_servers: Vec<String>,
    /// Scopes the resource understands.
    #[serde(default)]
    pub scopes_supported: Vec<String>,
    /// Supported bearer token presentation methods (`header`, `body`, `query`).
    #[serde(default)]
    pub bearer_methods_supported: Vec<String>,
    /// Optional human-readable resource name.
    #[serde(default)]
    pub resource_name: Option<String>,
    /// Optional documentation `URL`.
    #[serde(default)]
    pub resource_documentation: Option<String>,
    /// Any additional metadata members.
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// RFC 8414 OAuth 2.0 Authorization Server Metadata (also accepts `OpenID` configuration).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorizationServerMetadata {
    /// Issuer identifier; must match the issuer the metadata was requested for.
    pub issuer: String,
    /// Authorization endpoint `URL`.
    #[serde(default)]
    pub authorization_endpoint: Option<String>,
    /// Token endpoint `URL`.
    #[serde(default)]
    pub token_endpoint: Option<String>,
    /// RFC 7591 Dynamic Client Registration endpoint `URL`.
    #[serde(default)]
    pub registration_endpoint: Option<String>,
    /// RFC 7009 token revocation endpoint `URL`.
    #[serde(default)]
    pub revocation_endpoint: Option<String>,
    /// Supported scopes.
    #[serde(default)]
    pub scopes_supported: Vec<String>,
    /// Supported `response_type` values.
    #[serde(default)]
    pub response_types_supported: Vec<String>,
    /// Supported grant types.
    #[serde(default)]
    pub grant_types_supported: Vec<String>,
    /// Supported `PKCE` code challenge methods.
    #[serde(default)]
    pub code_challenge_methods_supported: Vec<String>,
    /// Supported token endpoint client authentication methods.
    #[serde(default)]
    pub token_endpoint_auth_methods_supported: Vec<String>,
    /// Any additional metadata members.
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

impl AuthorizationServerMetadata {
    /// Returns `true` if the server advertises `PKCE` `S256`.
    pub fn supports_pkce_s256(&self) -> bool {
        self.code_challenge_methods_supported
            .iter()
            .any(|m| m == "S256")
    }

    /// Returns `true` if the server exposes a Dynamic Client Registration endpoint.
    pub const fn supports_dynamic_registration(&self) -> bool {
        self.registration_endpoint.is_some()
    }

    /// Builds an [`OAuthProviderConfig`] for the authorization code + `PKCE` flow.
    ///
    /// When `resource` is given it is sent as the RFC 8707 `resource` authorization
    /// parameter so issued tokens are bound to that `MCP` server.
    ///
    /// # Errors
    ///
    /// Returns [`OAuthError::Discovery`] if the authorization or token endpoint is missing.
    pub fn to_provider_config(
        &self,
        provider_id: impl Into<String>,
        client_id: impl Into<String>,
        redirect_uri: impl Into<String>,
        resource: Option<&str>,
    ) -> Result<OAuthProviderConfig, OAuthError> {
        let authorize = self.authorization_endpoint.clone().ok_or_else(|| {
            OAuthError::Discovery("authorization server has no authorization_endpoint".into())
        })?;
        let token = self.token_endpoint.clone().ok_or_else(|| {
            OAuthError::Discovery("authorization server has no token_endpoint".into())
        })?;
        let mut config =
            OAuthProviderConfig::new(provider_id, authorize, token, client_id, redirect_uri);
        config.revoke_url.clone_from(&self.revocation_endpoint);
        if let Some(res) = resource {
            config
                .extra_auth_params
                .insert("resource".to_owned(), res.to_owned());
        }
        Ok(config)
    }
}

/// Result of a full `MCP` authorization discovery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpAuthorizationDiscovery {
    /// Protected resource metadata of the `MCP` server.
    pub resource: ProtectedResourceMetadata,
    /// Metadata of the selected authorization server.
    pub authorization_server: AuthorizationServerMetadata,
}

/// Parameters of a `Bearer` challenge in a `WWW-Authenticate` response header.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BearerChallenge {
    /// RFC 9728 `resource_metadata` `URL`.
    pub resource_metadata: Option<String>,
    /// Space-separated scopes the resource requires.
    pub scope: Option<String>,
    /// `error` code (for example `"invalid_token"` or `"insufficient_scope"`).
    pub error: Option<String>,
}

/// Parses the `Bearer` challenge parameters from a `WWW-Authenticate` header value.
///
/// Returns `None` if the header has no `Bearer` challenge.
pub fn parse_bearer_challenge(header: &str) -> Option<BearerChallenge> {
    let lower = header.to_ascii_lowercase();
    let start = lower.find("bearer")?;
    let rest = &header[start + "bearer".len()..];
    let mut challenge = BearerChallenge::default();
    for (key, value) in auth_params(rest) {
        match key.to_ascii_lowercase().as_str() {
            "resource_metadata" => challenge.resource_metadata = Some(value),
            "scope" => challenge.scope = Some(value),
            "error" => challenge.error = Some(value),
            _ => {}
        }
    }
    Some(challenge)
}

/// Splits `key=value` / `key="quoted, value"` auth-params separated by commas.
fn auth_params(input: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut chars = input.chars().peekable();
    loop {
        while chars.peek().is_some_and(|c| c.is_whitespace() || *c == ',') {
            chars.next();
        }
        let mut key = String::new();
        while let Some(&c) = chars.peek() {
            if c == '=' || c == ',' || c.is_whitespace() {
                break;
            }
            key.push(c);
            chars.next();
        }
        if key.is_empty() {
            break;
        }
        while chars.peek().is_some_and(|c| c.is_whitespace()) {
            chars.next();
        }
        if chars.peek() != Some(&'=') {
            // A new auth-scheme token: stop at the next challenge.
            break;
        }
        chars.next();
        while chars.peek().is_some_and(|c| c.is_whitespace()) {
            chars.next();
        }
        let mut value = String::new();
        if chars.peek() == Some(&'"') {
            chars.next();
            while let Some(c) = chars.next() {
                match c {
                    '\\' => {
                        if let Some(escaped) = chars.next() {
                            value.push(escaped);
                        }
                    }
                    '"' => break,
                    other => value.push(other),
                }
            }
        } else {
            while let Some(&c) = chars.peek() {
                if c == ',' || c.is_whitespace() {
                    break;
                }
                value.push(c);
                chars.next();
            }
        }
        out.push((key, value));
    }
    out
}

/// Builds an RFC 8615 well-known `URL` by inserting `/.well-known/{suffix}` before the path.
pub fn well_known_url(base: &Url, suffix: &str) -> Url {
    let mut url = base.clone();
    url.set_query(None);
    url.set_fragment(None);
    let path = base.path().trim_end_matches('/');
    if path.is_empty() {
        url.set_path(&format!("/.well-known/{suffix}"));
    } else {
        url.set_path(&format!("/.well-known/{suffix}{path}"));
    }
    url
}

fn same_identifier(a: &str, b: &str) -> bool {
    a.trim_end_matches('/') == b.trim_end_matches('/')
}

/// `HTTP` client for authorization metadata discovery and Dynamic Client Registration.
#[derive(Debug, Clone)]
pub struct OAuthDiscoveryClient {
    pub(crate) http: Client,
    pub(crate) policy: UrlPolicy,
    pub(crate) max_response_bytes: usize,
}

impl OAuthDiscoveryClient {
    /// Creates a client with [`UrlPolicy::strict`] and default limits.
    ///
    /// # Errors
    ///
    /// Returns [`OAuthError::Http`] if the `HTTP` client cannot be built.
    pub fn new() -> Result<Self, OAuthError> {
        Self::with_policy(UrlPolicy::strict())
    }

    /// Creates a client enforcing `policy` (use [`UrlPolicy::allow_loopback`] only in tests).
    ///
    /// # Errors
    ///
    /// Returns [`OAuthError::Http`] if the `HTTP` client cannot be built.
    pub fn with_policy(policy: UrlPolicy) -> Result<Self, OAuthError> {
        let http = Client::builder()
            .timeout(Duration::from_secs(DEFAULT_METADATA_TIMEOUT_SECS))
            .redirect(redirect::Policy::none())
            .no_proxy()
            .dns_resolver(PublicOnlyResolver::new(policy))
            .build()
            .map_err(|err| OAuthError::Http(err.to_string()))?;
        Ok(Self {
            http,
            policy,
            max_response_bytes: DEFAULT_METADATA_MAX_BYTES,
        })
    }

    /// Caps response bodies at `max_bytes`.
    #[must_use]
    pub const fn with_max_response_bytes(mut self, max_bytes: usize) -> Self {
        self.max_response_bytes = max_bytes;
        self
    }

    /// Returns the active [`UrlPolicy`].
    pub const fn policy(&self) -> UrlPolicy {
        self.policy
    }

    /// Fetches RFC 9728 metadata for the protected resource at `resource_url`.
    ///
    /// `resource_metadata_url` (from a `WWW-Authenticate` challenge) is tried first;
    /// then the path-aware and root `/.well-known/oauth-protected-resource` locations.
    /// The returned `resource` must equal `resource_url`.
    ///
    /// # Errors
    ///
    /// Returns [`OAuthError::InsecureUrl`] for unsafe `URL`s and [`OAuthError::Discovery`]
    /// if no candidate yields valid, matching metadata.
    pub async fn fetch_protected_resource_metadata(
        &self,
        resource_url: &str,
        resource_metadata_url: Option<&str>,
    ) -> Result<ProtectedResourceMetadata, OAuthError> {
        let resource = self.policy.check(resource_url)?;
        let mut candidates = Vec::new();
        if let Some(hint) = resource_metadata_url {
            candidates.push(self.policy.check(hint)?);
        }
        candidates.push(well_known_url(&resource, PROTECTED_RESOURCE_SUFFIX));
        let mut root = resource.clone();
        root.set_path("/");
        candidates.push(well_known_url(&root, PROTECTED_RESOURCE_SUFFIX));
        candidates.dedup();

        let mut last_err = None;
        for candidate in candidates {
            match self.get_json::<ProtectedResourceMetadata>(&candidate).await {
                Ok(Some(meta)) => {
                    if !same_identifier(&meta.resource, resource.as_str()) {
                        return Err(OAuthError::Discovery(format!(
                            "protected resource metadata names `{}`, expected `{resource}`",
                            meta.resource
                        )));
                    }
                    for server in &meta.authorization_servers {
                        self.policy.check(server)?;
                    }
                    return Ok(meta);
                }
                Ok(None) => {}
                Err(err) => last_err = Some(err),
            }
        }
        Err(last_err.unwrap_or_else(|| {
            OAuthError::Discovery(format!(
                "no protected resource metadata found for `{resource}`"
            ))
        }))
    }

    /// Fetches RFC 8414 metadata for `issuer`, falling back to `OpenID Connect` discovery.
    ///
    /// The returned `issuer` must equal the requested one, and every advertised endpoint
    /// must satisfy the [`UrlPolicy`].
    ///
    /// # Errors
    ///
    /// Returns [`OAuthError::InsecureUrl`] for unsafe `URL`s and [`OAuthError::Discovery`]
    /// if no candidate yields valid, matching metadata.
    pub async fn fetch_authorization_server_metadata(
        &self,
        issuer: &str,
    ) -> Result<AuthorizationServerMetadata, OAuthError> {
        let issuer_url = self.policy.check(issuer)?;
        if issuer_url.query().is_some() {
            return Err(OAuthError::InsecureUrl(format!(
                "issuer `{issuer}` must not contain a query"
            )));
        }
        let mut candidates = vec![
            well_known_url(&issuer_url, AUTHORIZATION_SERVER_SUFFIX),
            well_known_url(&issuer_url, OPENID_CONFIGURATION_SUFFIX),
        ];
        let path = issuer_url.path().trim_end_matches('/');
        if !path.is_empty() {
            let mut appended = issuer_url.clone();
            appended.set_path(&format!("{path}/.well-known/{OPENID_CONFIGURATION_SUFFIX}"));
            candidates.push(appended);
        }

        let mut last_err = None;
        for candidate in candidates {
            match self
                .get_json::<AuthorizationServerMetadata>(&candidate)
                .await
            {
                Ok(Some(meta)) => {
                    if !same_identifier(&meta.issuer, issuer_url.as_str()) {
                        return Err(OAuthError::Discovery(format!(
                            "authorization server metadata names issuer `{}`, expected `{issuer_url}`",
                            meta.issuer
                        )));
                    }
                    for endpoint in [
                        &meta.authorization_endpoint,
                        &meta.token_endpoint,
                        &meta.registration_endpoint,
                        &meta.revocation_endpoint,
                    ]
                    .into_iter()
                    .flatten()
                    {
                        self.policy.check(endpoint)?;
                    }
                    return Ok(meta);
                }
                Ok(None) => {}
                Err(err) => last_err = Some(err),
            }
        }
        Err(last_err.unwrap_or_else(|| {
            OAuthError::Discovery(format!(
                "no authorization server metadata found for `{issuer_url}`"
            ))
        }))
    }

    /// Runs protected-resource and authorization-server discovery for an `MCP` server.
    ///
    /// Uses the first listed authorization server and requires `authorization_endpoint`,
    /// `token_endpoint`, and `PKCE` `S256` support.
    ///
    /// # Errors
    ///
    /// Returns [`OAuthError`] if any discovery step fails or requirements are unmet.
    pub async fn discover_mcp_authorization(
        &self,
        resource_url: &str,
        www_authenticate: Option<&str>,
    ) -> Result<McpAuthorizationDiscovery, OAuthError> {
        let hint = www_authenticate
            .and_then(parse_bearer_challenge)
            .and_then(|c| c.resource_metadata);
        let resource = self
            .fetch_protected_resource_metadata(resource_url, hint.as_deref())
            .await?;
        let issuer = resource.authorization_servers.first().ok_or_else(|| {
            OAuthError::Discovery("protected resource lists no authorization_servers".into())
        })?;
        let authorization_server = self.fetch_authorization_server_metadata(issuer).await?;
        if authorization_server.authorization_endpoint.is_none()
            || authorization_server.token_endpoint.is_none()
        {
            return Err(OAuthError::Discovery(
                "authorization server lacks authorization_endpoint or token_endpoint".into(),
            ));
        }
        if !authorization_server.supports_pkce_s256() {
            return Err(OAuthError::Discovery(
                "authorization server does not advertise PKCE S256 support".into(),
            ));
        }
        Ok(McpAuthorizationDiscovery {
            resource,
            authorization_server,
        })
    }

    /// `GET`s `url` as `JSON`; `Ok(None)` for `404`/`405`/`410` so callers try the next candidate.
    async fn get_json<T: DeserializeOwned>(&self, url: &Url) -> Result<Option<T>, OAuthError> {
        self.policy.check_url(url)?;
        let resp = self
            .http
            .get(url.clone())
            .header(ACCEPT, "application/json")
            .send()
            .await
            .map_err(|err| OAuthError::Http(format!("GET {url}: {err}")))?;
        let status = resp.status();
        if matches!(
            status,
            StatusCode::NOT_FOUND | StatusCode::METHOD_NOT_ALLOWED | StatusCode::GONE
        ) {
            return Ok(None);
        }
        if status.is_redirection() {
            return Err(OAuthError::Discovery(format!(
                "GET {url} returned redirect {status}; redirects are not followed"
            )));
        }
        let body = read_capped(resp, self.max_response_bytes).await?;
        if !status.is_success() {
            return Err(OAuthError::Discovery(format!(
                "GET {url} returned {status}"
            )));
        }
        serde_json::from_slice(&body)
            .map(Some)
            .map_err(|err| OAuthError::Discovery(format!("invalid metadata at {url}: {err}")))
    }
}

/// Reads a response body, failing once it exceeds `max_bytes`.
pub(crate) async fn read_capped(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, OAuthError> {
    if resp
        .content_length()
        .is_some_and(|len| len > max_bytes as u64)
    {
        return Err(OAuthError::Discovery(format!(
            "response exceeds {max_bytes} byte limit"
        )));
    }
    let mut buf = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|err| OAuthError::Http(err.to_string()))?
    {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(OAuthError::Discovery(format!(
                "response exceeds {max_bytes} byte limit"
            )));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_path_aware_well_known_urls() {
        let root = Url::parse("https://mcp.example.com").expect("url");
        assert_eq!(
            well_known_url(&root, PROTECTED_RESOURCE_SUFFIX).as_str(),
            "https://mcp.example.com/.well-known/oauth-protected-resource"
        );
        let nested = Url::parse("https://mcp.example.com/v1/mcp/?x=1").expect("url");
        assert_eq!(
            well_known_url(&nested, AUTHORIZATION_SERVER_SUFFIX).as_str(),
            "https://mcp.example.com/.well-known/oauth-authorization-server/v1/mcp"
        );
    }

    #[test]
    fn parses_bearer_challenges() {
        let c = parse_bearer_challenge(
            r#"Bearer error="invalid_token", resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource", scope="read write""#,
        )
        .expect("challenge");
        assert_eq!(c.error.as_deref(), Some("invalid_token"));
        assert_eq!(
            c.resource_metadata.as_deref(),
            Some("https://mcp.example.com/.well-known/oauth-protected-resource")
        );
        assert_eq!(c.scope.as_deref(), Some("read write"));

        let unquoted = parse_bearer_challenge("Basic realm=\"x\", Bearer scope=files.read")
            .expect("challenge");
        assert_eq!(unquoted.scope.as_deref(), Some("files.read"));
        assert!(parse_bearer_challenge("Basic realm=\"x\"").is_none());
    }
}
