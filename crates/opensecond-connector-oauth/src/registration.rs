//! RFC 7591 OAuth 2.0 Dynamic Client Registration (`DCR`) client.
//!
//! `MCP` clients usually cannot be pre-registered with every authorization server,
//! so they register themselves as public (`token_endpoint_auth_method = "none"`)
//! `PKCE` clients at the server's `registration_endpoint`.

use std::collections::BTreeMap;
use std::fmt;

use reqwest::header::{ACCEPT, CONTENT_TYPE};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use url::{Host, Url};

use crate::discovery::{OAuthDiscoveryClient, read_capped};
use crate::error::OAuthError;

/// RFC 7591 client metadata sent to a registration endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientRegistrationRequest {
    /// Redirect `URI`s (`https`, loopback `http`, or reverse-domain private-use schemes).
    pub redirect_uris: Vec<String>,
    /// Human-readable client name shown on consent screens.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_name: Option<String>,
    /// Client home page `URL`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_uri: Option<String>,
    /// Client logo `URL`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logo_uri: Option<String>,
    /// Space-separated scopes the client may request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    /// Grant types the client will use.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub grant_types: Vec<String>,
    /// Response types the client will use.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub response_types: Vec<String>,
    /// Token endpoint authentication method (`"none"` for public clients).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_endpoint_auth_method: Option<String>,
    /// Stable identifier of the client software.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub software_id: Option<String>,
    /// Version of the client software.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub software_version: Option<String>,
    /// Additional metadata members.
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

impl ClientRegistrationRequest {
    /// Creates a public `PKCE` client request (`authorization_code` + `refresh_token`,
    /// `response_types = ["code"]`, `token_endpoint_auth_method = "none"`).
    pub fn public_pkce_client<I, S>(client_name: impl Into<String>, redirect_uris: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            redirect_uris: redirect_uris.into_iter().map(Into::into).collect(),
            client_name: Some(client_name.into()),
            client_uri: None,
            logo_uri: None,
            scope: None,
            grant_types: vec!["authorization_code".to_owned(), "refresh_token".to_owned()],
            response_types: vec!["code".to_owned()],
            token_endpoint_auth_method: Some("none".to_owned()),
            software_id: None,
            software_version: None,
            extra: BTreeMap::new(),
        }
    }

    /// Sets the requested scope string.
    #[must_use]
    pub fn with_scope(mut self, scope: impl Into<String>) -> Self {
        self.scope = Some(scope.into());
        self
    }

    /// Sets the software identifier and version.
    #[must_use]
    pub fn with_software(mut self, id: impl Into<String>, version: impl Into<String>) -> Self {
        self.software_id = Some(id.into());
        self.software_version = Some(version.into());
        self
    }

    /// Validates redirect `URI`s per RFC 8252 / OAuth 2.1 rules.
    ///
    /// # Errors
    ///
    /// Returns [`OAuthError::InvalidConfig`] if there are no redirect `URI`s or any is
    /// not `https`, loopback `http`, or a reverse-domain private-use scheme, or has a fragment.
    pub fn validate(&self) -> Result<(), OAuthError> {
        if self.redirect_uris.is_empty() {
            return Err(OAuthError::InvalidConfig(
                "client registration requires at least one redirect_uri".into(),
            ));
        }
        for raw in &self.redirect_uris {
            let url = Url::parse(raw).map_err(|err| {
                OAuthError::InvalidConfig(format!("invalid redirect_uri `{raw}`: {err}"))
            })?;
            if url.fragment().is_some() {
                return Err(OAuthError::InvalidConfig(format!(
                    "redirect_uri `{raw}` must not contain a fragment"
                )));
            }
            let loopback = match url.host() {
                Some(Host::Ipv4(ip)) => ip.is_loopback(),
                Some(Host::Ipv6(ip)) => ip.is_loopback(),
                Some(Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
                None => false,
            };
            let ok = match url.scheme() {
                "https" => url.host().is_some(),
                "http" => loopback,
                scheme => scheme.contains('.'),
            };
            if !ok {
                return Err(OAuthError::InvalidConfig(format!(
                    "redirect_uri `{raw}` must be https, loopback http, or a reverse-domain scheme"
                )));
            }
        }
        Ok(())
    }
}

/// RFC 7591 registration response. Secrets are redacted in `Debug`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientRegistrationResponse {
    /// Issued client identifier.
    pub client_id: String,
    /// Issued client secret (confidential clients only).
    #[serde(default)]
    pub client_secret: Option<String>,
    /// Unix seconds when `client_id` was issued.
    #[serde(default)]
    pub client_id_issued_at: Option<i64>,
    /// Unix seconds when `client_secret` expires (`0` = never).
    #[serde(default)]
    pub client_secret_expires_at: Option<i64>,
    /// RFC 7592 registration access token for managing the registration.
    #[serde(default)]
    pub registration_access_token: Option<String>,
    /// RFC 7592 client configuration endpoint.
    #[serde(default)]
    pub registration_client_uri: Option<String>,
    /// Registered redirect `URI`s as echoed by the server.
    #[serde(default)]
    pub redirect_uris: Vec<String>,
    /// Registered grant types.
    #[serde(default)]
    pub grant_types: Vec<String>,
    /// Registered token endpoint auth method.
    #[serde(default)]
    pub token_endpoint_auth_method: Option<String>,
    /// Any additional metadata members.
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

impl fmt::Debug for ClientRegistrationResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redact = |v: &Option<String>| v.as_ref().map(|_| "[REDACTED]");
        f.debug_struct("ClientRegistrationResponse")
            .field("client_id", &self.client_id)
            .field("client_secret", &redact(&self.client_secret))
            .field("client_id_issued_at", &self.client_id_issued_at)
            .field("client_secret_expires_at", &self.client_secret_expires_at)
            .field(
                "registration_access_token",
                &redact(&self.registration_access_token),
            )
            .field("registration_client_uri", &self.registration_client_uri)
            .field("redirect_uris", &self.redirect_uris)
            .field("grant_types", &self.grant_types)
            .field(
                "token_endpoint_auth_method",
                &self.token_endpoint_auth_method,
            )
            .finish_non_exhaustive()
    }
}

#[derive(Deserialize)]
struct RegistrationErrorBody {
    error: String,
    #[serde(default)]
    error_description: Option<String>,
}

impl OAuthDiscoveryClient {
    /// Registers a client at `registration_endpoint` (RFC 7591 §3).
    ///
    /// `initial_access_token` is sent as a bearer token when the server requires one.
    ///
    /// # Errors
    ///
    /// Returns [`OAuthError::InvalidConfig`] for an invalid request,
    /// [`OAuthError::InsecureUrl`] for an unsafe endpoint, [`OAuthError::Http`] on
    /// transport failure, and [`OAuthError::Registration`] when the server rejects the
    /// request or returns an invalid / oversized response.
    pub async fn register_client(
        &self,
        registration_endpoint: &str,
        request: &ClientRegistrationRequest,
        initial_access_token: Option<&str>,
    ) -> Result<ClientRegistrationResponse, OAuthError> {
        request.validate()?;
        let endpoint = self.policy.check(registration_endpoint)?;
        let mut req = self
            .http
            .post(endpoint.clone())
            .header(ACCEPT, "application/json")
            .header(CONTENT_TYPE, "application/json")
            .json(request);
        if let Some(token) = initial_access_token {
            req = req.bearer_auth(token);
        }
        let resp = req
            .send()
            .await
            .map_err(|err| OAuthError::Http(format!("POST {endpoint}: {err}")))?;
        let status = resp.status();
        if status.is_redirection() {
            return Err(OAuthError::Registration(format!(
                "registration endpoint returned redirect {status}; redirects are not followed"
            )));
        }
        let body = read_capped(resp, self.max_response_bytes)
            .await
            .map_err(|err| match err {
                OAuthError::Discovery(msg) => OAuthError::Registration(msg),
                other => other,
            })?;
        if !status.is_success() {
            let detail = serde_json::from_slice::<RegistrationErrorBody>(&body).map_or_else(
                |_| format!("HTTP {status}"),
                |e| match e.error_description {
                    Some(desc) => format!("{} ({desc})", e.error),
                    None => e.error,
                },
            );
            return Err(OAuthError::Registration(detail));
        }
        let parsed: ClientRegistrationResponse = serde_json::from_slice(&body).map_err(|err| {
            OAuthError::Registration(format!("invalid registration response: {err}"))
        })?;
        if parsed.client_id.trim().is_empty() {
            return Err(OAuthError::Registration(
                "registration response has an empty client_id".into(),
            ));
        }
        Ok(parsed)
    }
}
