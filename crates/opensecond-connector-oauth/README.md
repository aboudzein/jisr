# `opensecond-connector-oauth`

Multi-tenant `OAuth2` (`PKCE`), envelope encryption, and lock-fenced token refresh for `connectors`.

## Highlights

- **PKCE + Authorization URL Builder:** `OAuth2` authorization code flow with `S256` `PKCE` (`PkceChallenge`).
- **Envelope Encryption + Bounded LRU Data-Key Cache:** `SecretCipher` (`LocalAesGcmCipher` for local encryption, `EnvelopeCipher<K>` with `KeyWrappingProvider` for external KMS/HSM wrapping and `Zeroizing<[u8; 32]>` cached entries).
- **Atomic Lock-Fenced Refresh:** `OAuthManager::get_fresh_token` acquires a per-tenant `RefreshLock` via `OAuthTokenStore`, performs a double-checked re-read inside the lock, preserves rotating refresh tokens, and marks sticky `reauth_required` only after releasing the lock on `invalid_grant`.
- **Narrowed Picker Tokens:** `OAuthManager::mint_narrowed_token` mints reduced-scope tokens without overwriting stored full-scope access tokens.
- **`opensecond_connector_core::SecretStore` Bridge:** `OAuthSecretStore` serves fresh access tokens seamlessly to any `IngestConnector`, `WatchConnector`, or `ActionConnector`.
