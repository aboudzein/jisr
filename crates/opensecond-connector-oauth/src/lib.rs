//! # `opensecond-connector-oauth`
//!
//! Multi-tenant `OAuth2` (`PKCE`), envelope encryption, and lock-fenced token refresh
//! primitives for the OpenSecond Connectors ecosystem.

pub mod cipher;
pub mod error;
pub mod manager;
pub mod pkce;
pub mod provider;
pub mod store;

pub use cipher::{
    DataKeyCacheStats, EnvelopeCipher, GeneratedDataKey, KeyWrappingProvider, LocalAesGcmCipher,
    ManualOAuthClock, OAuthClock, SealedEnvelope, SecretCipher, SystemOAuthClock,
};
pub use error::OAuthError;
pub use manager::{
    DEFAULT_OAUTH_ACCESS_TOKEN_KEY, FreshAccessToken, OAuthManager, OAuthSecretStore,
};
pub use pkce::{PkceChallenge, generate_state_token};
pub use provider::OAuthProviderConfig;
pub use store::{InMemoryOAuthStore, OAuthTokenStore, RefreshLock, StoredOAuthRecord};
