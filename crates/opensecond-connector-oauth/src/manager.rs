//! Lock-fenced `OAuth2` lifecycle manager and [`opensecond_connector_core::SecretStore`] bridge.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use opensecond_connector_core::{BoxFuture, SecretError, SecretStore, TenantKey, Timestamp};
use reqwest::header::CONTENT_TYPE;
use serde::Deserialize;
use url::{Url, form_urlencoded};
use zeroize::Zeroize;

use crate::cipher::{OAuthClock, SecretCipher, SystemOAuthClock};
use crate::error::OAuthError;
use crate::pkce::PkceChallenge;
use crate::provider::OAuthProviderConfig;
use crate::store::{OAuthTokenStore, RefreshLock, StoredOAuthRecord};

/// Default [`opensecond_connector_core::SecretStore`] key name served by [`OAuthSecretStore`].
pub const DEFAULT_OAUTH_ACCESS_TOKEN_KEY: &str = "oauth_access_token";

/// Usable bearer token returned by [`OAuthManager`].
#[derive(Clone, PartialEq, Eq)]
pub struct FreshAccessToken {
    /// Raw `OAuth2` bearer token (redacted in `Debug`, zeroized when dropped).
    pub access_token: String,
    /// `UTC` timestamp when this access token expires.
    pub expires_at_utc: Timestamp,
    /// Effective scopes granted to the token.
    pub scopes: Vec<String>,
    /// `true` when an upstream token refresh HTTP request occurred during this call.
    pub refreshed: bool,
}

impl fmt::Debug for FreshAccessToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FreshAccessToken")
            .field("access_token", &"[REDACTED]")
            .field("expires_at_utc", &self.expires_at_utc)
            .field("scopes", &self.scopes)
            .field("refreshed", &self.refreshed)
            .finish()
    }
}

impl Drop for FreshAccessToken {
    fn drop(&mut self) {
        self.access_token.zeroize();
    }
}

/// Multi-tenant `OAuth2` manager orchestrating authorization `URL`s, code exchange,
/// lock-fenced refresh, narrowed picker grants, and revocation.
pub struct OAuthManager<S, C> {
    store: Arc<S>,
    cipher: Arc<C>,
    http: reqwest::Client,
    clock: Arc<dyn OAuthClock>,
    providers: BTreeMap<String, OAuthProviderConfig>,
    worker_id: String,
    lock_wait_attempts: usize,
    lock_wait_backoff_ms: u64,
}

impl<S, C> fmt::Debug for OAuthManager<S, C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuthManager")
            .field("worker_id", &self.worker_id)
            .field("providers", &self.providers.keys().collect::<Vec<_>>())
            .finish_non_exhaustive()
    }
}

impl<S, C> OAuthManager<S, C>
where
    S: OAuthTokenStore,
    C: SecretCipher,
{
    /// Creates an [`OAuthManager`] backed by durable `store` and `cipher`.
    ///
    /// # Errors
    ///
    /// Returns [`OAuthError::Http`] if initializing the shared `HTTP` client fails.
    pub fn new(
        store: Arc<S>,
        cipher: Arc<C>,
        worker_id: impl Into<String>,
    ) -> Result<Self, OAuthError> {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .build()
            .map_err(|err| OAuthError::Http(err.to_string()))?;
        Ok(Self {
            store,
            cipher,
            http,
            clock: Arc::new(SystemOAuthClock),
            providers: BTreeMap::new(),
            worker_id: worker_id.into(),
            lock_wait_attempts: 25,
            lock_wait_backoff_ms: 20,
        })
    }

    /// Overrides the clock used for expiry checks and refresh lock `TTL`s.
    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn OAuthClock>) -> Self {
        self.clock = clock;
        self
    }

    /// Overrides retry attempts and pause duration while waiting for a sibling pod's refresh lock.
    #[must_use]
    pub const fn with_lock_wait(mut self, attempts: usize, backoff_ms: u64) -> Self {
        self.lock_wait_attempts = if attempts == 0 { 1 } else { attempts };
        self.lock_wait_backoff_ms = backoff_ms;
        self
    }

    /// Registers a validated [`OAuthProviderConfig`].
    ///
    /// # Errors
    ///
    /// Returns [`OAuthError::InvalidConfig`] if `config` has blank or invalid fields.
    pub fn register_provider(&mut self, config: OAuthProviderConfig) -> Result<(), OAuthError> {
        config.validate()?;
        self.providers.insert(config.provider_id.clone(), config);
        Ok(())
    }

    /// Builds an interactive authorization `URL` for `provider_id`, optionally with `PKCE`.
    ///
    /// # Errors
    ///
    /// Returns [`OAuthError::InvalidState`] if `provider_id` is unknown or `state` is blank.
    pub fn authorization_url(
        &self,
        provider_id: &str,
        state: &str,
        pkce: Option<&PkceChallenge>,
        scopes: Option<&[String]>,
    ) -> Result<String, OAuthError> {
        if state.trim().is_empty() {
            return Err(OAuthError::InvalidState(
                "state must not be empty".to_owned(),
            ));
        }
        let cfg = self.provider(provider_id)?;
        let mut url = Url::parse(&cfg.authorize_url)
            .map_err(|err| OAuthError::InvalidConfig(err.to_string()))?;

        let scope_slice = scopes.unwrap_or(&cfg.default_scopes);
        {
            let mut query = url.query_pairs_mut();
            query.append_pair("response_type", "code");
            query.append_pair("client_id", &cfg.client_id);
            query.append_pair("redirect_uri", &cfg.redirect_uri);
            query.append_pair("state", state);
            if !scope_slice.is_empty() {
                query.append_pair("scope", &scope_slice.join(" "));
            }
            if let Some(challenge) = pkce {
                query.append_pair("code_challenge", &challenge.code_challenge);
                query.append_pair("code_challenge_method", challenge.method);
            }
            for (k, v) in &cfg.extra_auth_params {
                query.append_pair(k, v);
            }
        }
        Ok(url.into())
    }

    /// Exchanges an authorization `code` for tokens, seals them with `tenant` `AAD`, and persists them.
    ///
    /// # Errors
    ///
    /// Returns [`OAuthError`] if `tenant` is invalid, `provider_id` is unknown, the provider
    /// rejects the code, or sealing/persistence fails.
    pub async fn exchange_code(
        &self,
        tenant: &TenantKey,
        provider_id: &str,
        code: &str,
        code_verifier: Option<&str>,
    ) -> Result<StoredOAuthRecord, OAuthError> {
        tenant
            .validate()
            .map_err(|err| OAuthError::InvalidState(err.to_string()))?;
        let cfg = self.provider(provider_id)?;
        let mut params = vec![
            ("grant_type", "authorization_code".to_owned()),
            ("code", code.to_owned()),
            ("redirect_uri", cfg.redirect_uri.clone()),
            ("client_id", cfg.client_id.clone()),
        ];
        if let Some(secret) = &cfg.client_secret {
            params.push(("client_secret", secret.clone()));
        }
        if let Some(verifier) = code_verifier {
            params.push(("code_verifier", verifier.to_owned()));
        }

        let token_res = self
            .post_token_form(&cfg.token_url, &params, false)
            .await
            .map_err(|err| match err {
                OAuthError::RefreshFailed(msg) | OAuthError::ReauthRequired(msg) => {
                    OAuthError::TokenExchange(msg)
                }
                other => other,
            })?;

        let now = self.clock.now();
        let aad = tenant.to_string();
        let sealed_access = self
            .cipher
            .seal(&aad, token_res.access_token.as_bytes())
            .await?;
        let sealed_refresh = match token_res.refresh_token.as_deref() {
            Some(rt) => Some(self.cipher.seal(&aad, rt.as_bytes()).await?),
            None => None,
        };
        let scopes = parse_scopes(token_res.scope.as_deref(), &cfg.default_scopes);
        let expires_at_utc = compute_expiry(now, token_res.expires_in);

        let record = StoredOAuthRecord {
            tenant: tenant.clone(),
            provider_id: cfg.provider_id.clone(),
            access_token: sealed_access,
            refresh_token: sealed_refresh,
            scopes,
            expires_at_utc,
            reauth_required: false,
            updated_at_utc: now,
        };
        self.store.put_record(&record).await?;
        Ok(record)
    }

    /// Returns a fresh bearer access token for `tenant`, refreshing under a distributed lock
    /// if expired or within the provider's `refresh_skew_secs` window.
    ///
    /// Concurrent callers serialize behind [`OAuthTokenStore::acquire_refresh_lock`]; once
    /// the winner refreshes and persists the rotated tokens, waiting callers re-read the
    /// fresh record inside the lock without firing a second `HTTP` refresh request.
    ///
    /// # Errors
    ///
    /// Returns [`OAuthError::NotFound`] if no credentials exist, [`OAuthError::ReauthRequired`]
    /// if user re-consent is required, or [`OAuthError::RefreshFailed`] / [`OAuthError::LockBusy`]
    /// on transient failures.
    pub async fn get_fresh_token(
        &self,
        tenant: &TenantKey,
    ) -> Result<FreshAccessToken, OAuthError> {
        let initial = self.load_usable_record(tenant).await?;
        let cfg = self.provider(&initial.provider_id)?;
        let now = self.clock.now();
        if is_record_fresh(&initial, cfg.refresh_skew_secs, now) {
            return self.open_access_token(&initial, false).await;
        }

        let lock = self
            .acquire_lock_with_wait(tenant, cfg.refresh_lock_ttl_secs)
            .await?;
        let result = self.refresh_under_lock(tenant, cfg).await;
        let _ = self.store.release_refresh_lock(&lock).await;

        match result {
            Ok(fresh) => Ok(fresh),
            Err(OAuthError::ReauthRequired(reason)) => {
                let _ = self
                    .store
                    .mark_reauth_required(tenant, true, self.clock.now())
                    .await;
                Err(OAuthError::ReauthRequired(reason))
            }
            Err(err) => Err(err),
        }
    }

    /// Mints a short-lived narrowed-scope token (for example read-only file picker scopes)
    /// without overwriting the stored full-scope access token, while still persisting any
    /// rotated refresh token returned by the provider.
    ///
    /// # Errors
    ///
    /// Returns [`OAuthError`] if `narrowed_scopes` is empty, credentials are missing or require
    /// re-auth, locking fails, or the provider denies the narrowed grant.
    pub async fn mint_narrowed_token(
        &self,
        tenant: &TenantKey,
        narrowed_scopes: &[&str],
    ) -> Result<FreshAccessToken, OAuthError> {
        if narrowed_scopes.is_empty() {
            return Err(OAuthError::InvalidConfig(
                "narrowed_scopes must not be empty".to_owned(),
            ));
        }
        let initial = self.load_usable_record(tenant).await?;
        let cfg = self.provider(&initial.provider_id)?;
        let lock = self
            .acquire_lock_with_wait(tenant, cfg.refresh_lock_ttl_secs)
            .await?;

        let scope_str = narrowed_scopes.join(" ");
        let result = async {
            let current = self.load_usable_record(tenant).await?;
            let refresh_env = current.refresh_token.as_ref().ok_or_else(|| {
                OAuthError::ReauthRequired("no refresh_token stored for narrowed grant".to_owned())
            })?;
            let aad = current.tenant.to_string();
            let plain_rt = self.cipher.open(&aad, refresh_env).await?;
            let rt_str = String::from_utf8(plain_rt.to_vec())
                .map_err(|err| OAuthError::Cipher(format!("invalid UTF-8 refresh token: {err}")))?;

            let mut params = vec![
                ("grant_type", "refresh_token".to_owned()),
                ("refresh_token", rt_str),
                ("client_id", cfg.client_id.clone()),
                ("scope", scope_str.clone()),
            ];
            if let Some(secret) = &cfg.client_secret {
                params.push(("client_secret", secret.clone()));
            }
            let token_res = self.post_token_form(&cfg.token_url, &params, true).await?;
            let now = self.clock.now();

            // Persist rotated refresh token if provider rotated it, leaving full-scope access token intact.
            if let Some(new_rt) = token_res.refresh_token.as_deref() {
                let mut updated = current;
                updated.refresh_token = Some(self.cipher.seal(&aad, new_rt.as_bytes()).await?);
                updated.updated_at_utc = now;
                self.store.put_record(&updated).await?;
            }

            let scopes = parse_scopes(
                token_res.scope.as_deref(),
                &narrowed_scopes
                    .iter()
                    .map(|s| (*s).to_owned())
                    .collect::<Vec<_>>(),
            );
            Ok(FreshAccessToken {
                access_token: token_res.access_token,
                expires_at_utc: compute_expiry(now, token_res.expires_in),
                scopes,
                refreshed: true,
            })
        }
        .await;

        let _ = self.store.release_refresh_lock(&lock).await;

        match result {
            Ok(tok) => Ok(tok),
            Err(OAuthError::ReauthRequired(reason)) => {
                let _ = self
                    .store
                    .mark_reauth_required(tenant, true, self.clock.now())
                    .await;
                Err(OAuthError::ReauthRequired(reason))
            }
            Err(err) => Err(err),
        }
    }

    /// Best-effort revokes upstream tokens and deletes stored credentials for `tenant`.
    ///
    /// # Errors
    ///
    /// Returns [`OAuthError::Store`] if deleting the stored record fails.
    pub async fn revoke(&self, tenant: &TenantKey) -> Result<(), OAuthError> {
        if let Some(record) = self.store.get_record(tenant).await?
            && let Some(cfg) = self.providers.get(&record.provider_id)
            && let Some(revoke_url) = &cfg.revoke_url
        {
            let aad = tenant.to_string();
            let token_bytes = if let Some(rt) = &record.refresh_token {
                self.cipher.open(&aad, rt).await.ok()
            } else {
                self.cipher.open(&aad, &record.access_token).await.ok()
            };
            if let Some(raw) = token_bytes
                && let Ok(token_str) = String::from_utf8(raw.to_vec())
            {
                let body = encode_form(&[("token", token_str)]);
                let _ = self
                    .http
                    .post(revoke_url)
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(body)
                    .send()
                    .await;
            }
        }
        self.store.delete_record(tenant).await
    }

    async fn load_usable_record(
        &self,
        tenant: &TenantKey,
    ) -> Result<StoredOAuthRecord, OAuthError> {
        let Some(record) = self.store.get_record(tenant).await? else {
            return Err(OAuthError::NotFound(tenant.clone()));
        };
        if record.reauth_required {
            return Err(OAuthError::ReauthRequired(format!(
                "connection `{tenant}` is flagged for interactive re-authentication"
            )));
        }
        Ok(record)
    }

    async fn acquire_lock_with_wait(
        &self,
        tenant: &TenantKey,
        ttl_secs: u64,
    ) -> Result<RefreshLock, OAuthError> {
        for attempt in 0..self.lock_wait_attempts {
            if let Some(lock) = self
                .store
                .acquire_refresh_lock(tenant, &self.worker_id, self.clock.now(), ttl_secs)
                .await?
            {
                return Ok(lock);
            }
            if attempt + 1 < self.lock_wait_attempts && self.lock_wait_backoff_ms > 0 {
                tokio::time::sleep(Duration::from_millis(self.lock_wait_backoff_ms)).await;
            }
        }
        Err(OAuthError::LockBusy(tenant.clone()))
    }

    async fn refresh_under_lock(
        &self,
        tenant: &TenantKey,
        cfg: &OAuthProviderConfig,
    ) -> Result<FreshAccessToken, OAuthError> {
        // Double-checked read inside the lock: a peer pod may have just completed the refresh.
        let current = self.load_usable_record(tenant).await?;
        let now = self.clock.now();
        if is_record_fresh(&current, cfg.refresh_skew_secs, now) {
            return self.open_access_token(&current, false).await;
        }

        let Some(refresh_env) = current.refresh_token.as_ref() else {
            return Err(OAuthError::ReauthRequired(format!(
                "missing refresh token for `{tenant}`"
            )));
        };

        let aad = current.tenant.to_string();
        let plain_rt = self.cipher.open(&aad, refresh_env).await?;
        let rt_str = String::from_utf8(plain_rt.to_vec())
            .map_err(|err| OAuthError::Cipher(format!("invalid UTF-8 refresh token: {err}")))?;

        let mut params = vec![
            ("grant_type", "refresh_token".to_owned()),
            ("refresh_token", rt_str),
            ("client_id", cfg.client_id.clone()),
        ];
        if let Some(secret) = &cfg.client_secret {
            params.push(("client_secret", secret.clone()));
        }

        let token_res = self.post_token_form(&cfg.token_url, &params, true).await?;
        let now_after = self.clock.now();
        let sealed_access = self
            .cipher
            .seal(&aad, token_res.access_token.as_bytes())
            .await?;
        let sealed_refresh = match token_res.refresh_token.as_deref() {
            Some(new_rt) => Some(self.cipher.seal(&aad, new_rt.as_bytes()).await?),
            None => current.refresh_token.clone(),
        };
        let scopes = parse_scopes(token_res.scope.as_deref(), &current.scopes);
        let expires_at_utc = compute_expiry(now_after, token_res.expires_in);

        let updated = StoredOAuthRecord {
            tenant: current.tenant,
            provider_id: current.provider_id,
            access_token: sealed_access,
            refresh_token: sealed_refresh,
            scopes: scopes.clone(),
            expires_at_utc,
            reauth_required: false,
            updated_at_utc: now_after,
        };
        self.store.put_record(&updated).await?;

        Ok(FreshAccessToken {
            access_token: token_res.access_token,
            expires_at_utc,
            scopes,
            refreshed: true,
        })
    }

    async fn open_access_token(
        &self,
        record: &StoredOAuthRecord,
        refreshed: bool,
    ) -> Result<FreshAccessToken, OAuthError> {
        let aad = record.tenant.to_string();
        let plain = self.cipher.open(&aad, &record.access_token).await?;
        let access_token = String::from_utf8(plain.to_vec())
            .map_err(|err| OAuthError::Cipher(format!("invalid UTF-8 access token: {err}")))?;
        Ok(FreshAccessToken {
            access_token,
            expires_at_utc: record.expires_at_utc,
            scopes: record.scopes.clone(),
            refreshed,
        })
    }

    fn provider(&self, provider_id: &str) -> Result<&OAuthProviderConfig, OAuthError> {
        self.providers.get(provider_id).ok_or_else(|| {
            OAuthError::InvalidState(format!("OAuth provider `{provider_id}` is not registered"))
        })
    }

    async fn post_token_form(
        &self,
        url: &str,
        params: &[(&str, String)],
        is_refresh: bool,
    ) -> Result<TokenEndpointResponse, OAuthError> {
        let body = encode_form(params);

        let resp = self
            .http
            .post(url)
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(body)
            .send()
            .await
            .map_err(|err| OAuthError::Http(err.to_string()))?;

        let status = resp.status();
        let text = resp
            .text()
            .await
            .map_err(|err| OAuthError::Http(err.to_string()))?;

        if !status.is_success() {
            let parsed_err = serde_json::from_str::<OAuthErrorPayload>(&text).ok();
            let err_code = parsed_err
                .as_ref()
                .and_then(|p| p.error.as_deref())
                .unwrap_or("");
            let desc = parsed_err
                .as_ref()
                .and_then(|p| p.error_description.as_deref())
                .unwrap_or(&text);

            if is_refresh
                && matches!(
                    err_code,
                    "invalid_grant" | "invalid_token" | "unauthorized_client"
                )
            {
                return Err(OAuthError::ReauthRequired(format!(
                    "HTTP {status} ({err_code}): {desc}"
                )));
            }
            return Err(OAuthError::RefreshFailed(format!(
                "HTTP {status} from token endpoint: {desc}"
            )));
        }

        let token_payload: TokenEndpointResponse = serde_json::from_str(&text)
            .map_err(|err| OAuthError::RefreshFailed(format!("invalid token JSON: {err}")))?;
        if token_payload.access_token.trim().is_empty() {
            return Err(OAuthError::RefreshFailed(
                "provider returned empty access_token".to_owned(),
            ));
        }
        Ok(token_payload)
    }
}

/// [`opensecond_connector_core::SecretStore`] adapter serving freshly refreshed `OAuth` bearer tokens on
/// `oauth_access_token` while delegating other secret keys to a fallback store.
pub struct OAuthSecretStore<S, C, F> {
    manager: Arc<OAuthManager<S, C>>,
    fallback: F,
    access_token_key: String,
}

impl<S, C, F> fmt::Debug for OAuthSecretStore<S, C, F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuthSecretStore")
            .field("access_token_key", &self.access_token_key)
            .finish_non_exhaustive()
    }
}

impl<S, C, F> OAuthSecretStore<S, C, F> {
    /// Wraps `manager` and a `fallback` [`SecretStore`], serving fresh `OAuth` tokens on
    /// [`DEFAULT_OAUTH_ACCESS_TOKEN_KEY`].
    pub fn new(manager: Arc<OAuthManager<S, C>>, fallback: F) -> Self {
        Self {
            manager,
            fallback,
            access_token_key: DEFAULT_OAUTH_ACCESS_TOKEN_KEY.to_owned(),
        }
    }

    /// Overrides the logical secret key name intercepted for `OAuth` bearer tokens.
    #[must_use]
    pub fn with_access_token_key(mut self, key: impl Into<String>) -> Self {
        self.access_token_key = key.into();
        self
    }
}

impl<S, C, F> SecretStore for OAuthSecretStore<S, C, F>
where
    S: OAuthTokenStore + 'static,
    C: SecretCipher + 'static,
    F: SecretStore,
{
    fn get_secret<'a>(
        &'a self,
        tenant: &'a TenantKey,
        key: &'a str,
    ) -> BoxFuture<'a, Result<String, SecretError>> {
        if key == self.access_token_key {
            Box::pin(async move {
                self.manager
                    .get_fresh_token(tenant)
                    .await
                    .map(|fresh| fresh.access_token.clone())
                    .map_err(|err| err.into_secret_error(tenant, key))
            })
        } else {
            self.fallback.get_secret(tenant, key)
        }
    }

    fn put_secret<'a>(
        &'a self,
        tenant: &'a TenantKey,
        key: &'a str,
        value: &'a str,
    ) -> BoxFuture<'a, Result<(), SecretError>> {
        self.fallback.put_secret(tenant, key, value)
    }

    fn delete_secret<'a>(
        &'a self,
        tenant: &'a TenantKey,
        key: &'a str,
    ) -> BoxFuture<'a, Result<(), SecretError>> {
        self.fallback.delete_secret(tenant, key)
    }
}

#[derive(Deserialize)]
struct TokenEndpointResponse {
    access_token: String,
    #[serde(default)]
    refresh_token: Option<String>,
    #[serde(default)]
    expires_in: Option<i64>,
    #[serde(default)]
    scope: Option<String>,
}

#[derive(Deserialize)]
struct OAuthErrorPayload {
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    error_description: Option<String>,
}

fn encode_form(params: &[(&str, String)]) -> String {
    let mut form = form_urlencoded::Serializer::new(String::new());
    for (k, v) in params {
        form.append_pair(k, v);
    }
    form.finish()
}

fn is_record_fresh(record: &StoredOAuthRecord, skew_secs: u64, now: Timestamp) -> bool {
    let skew = i64::try_from(skew_secs).unwrap_or(i64::MAX);
    !record.expires_at_utc.is_expired_at(now.plus_secs(skew))
}

fn compute_expiry(now: Timestamp, expires_in: Option<i64>) -> Timestamp {
    now.plus_secs(expires_in.unwrap_or(3_600).max(0))
}

fn parse_scopes(raw: Option<&str>, fallback: &[String]) -> Vec<String> {
    match raw {
        Some(text) if !text.trim().is_empty() => text
            .split([' ', ','])
            .filter(|part| !part.is_empty())
            .map(ToOwned::to_owned)
            .collect(),
        _ => fallback.to_vec(),
    }
}
