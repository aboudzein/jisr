//! # `opensecond-connector-oauth`
//!
//! Multi-tenant `OAuth2` (`PKCE`), envelope encryption, and lock-fenced token refresh
//! primitives for the OpenSecond Connectors ecosystem, plus `MCP` authorization
//! discovery (RFC 9728 / RFC 8414) and Dynamic Client Registration (RFC 7591) behind
//! `HTTPS`-only, `SSRF`-guarded, size-capped requests.

pub mod cipher;
pub mod discovery;
pub mod error;
pub mod manager;
pub mod pkce;
pub mod provider;
pub mod registration;
pub mod store;
pub mod url_guard;

pub use cipher::{
    DataKeyCacheStats, EnvelopeCipher, GeneratedDataKey, KeyWrappingProvider, LocalAesGcmCipher,
    ManualOAuthClock, OAuthClock, SealedEnvelope, SecretCipher, SystemOAuthClock,
};
pub use discovery::{
    AuthorizationServerMetadata, BearerChallenge, DEFAULT_METADATA_MAX_BYTES,
    DEFAULT_METADATA_TIMEOUT_SECS, McpAuthorizationDiscovery, OAuthDiscoveryClient,
    ProtectedResourceMetadata, parse_bearer_challenge, well_known_url,
};
pub use error::OAuthError;
pub use manager::{
    DEFAULT_OAUTH_ACCESS_TOKEN_KEY, FreshAccessToken, OAuthManager, OAuthSecretStore,
};
pub use pkce::{PkceChallenge, generate_state_token};
pub use provider::OAuthProviderConfig;
pub use registration::{ClientRegistrationRequest, ClientRegistrationResponse};
pub use store::{InMemoryOAuthStore, OAuthTokenStore, RefreshLock, StoredOAuthRecord};
pub use url_guard::{PublicOnlyResolver, UrlPolicy, is_public_ip};
