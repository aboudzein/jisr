# `opensecond-connector-oauth`

Multi-tenant `OAuth2` (`PKCE`), envelope encryption, and lock-fenced token refresh for `connectors`.

## Highlights

- **PKCE + Authorization URL Builder:** `OAuth2` authorization code flow with `S256` `PKCE` (`PkceChallenge`).
- **Envelope Encryption + Bounded LRU Data-Key Cache:** `SecretCipher` (`LocalAesGcmCipher` for local encryption, `EnvelopeCipher<K>` with `KeyWrappingProvider` for external KMS/HSM wrapping and `Zeroizing<[u8; 32]>` cached entries).
- **Atomic Lock-Fenced Refresh:** `OAuthManager::get_fresh_token` acquires a per-tenant `RefreshLock` via `OAuthTokenStore`, performs a double-checked re-read inside the lock, preserves rotating refresh tokens, and marks sticky `reauth_required` only after releasing the lock on `invalid_grant`.
- **Narrowed Picker Tokens:** `OAuthManager::mint_narrowed_token` mints reduced-scope tokens without overwriting stored full-scope access tokens.
- **`opensecond_connector_core::SecretStore` Bridge:** `OAuthSecretStore` serves fresh access tokens seamlessly to any `IngestConnector`, `WatchConnector`, or `ActionConnector`.
- **`MCP` Authorization Discovery:** `OAuthDiscoveryClient` reads the `resource_metadata` hint from `WWW-Authenticate` (`parse_bearer_challenge`), fetches RFC 9728 Protected Resource Metadata (`/.well-known/oauth-protected-resource`, path-aware then root), then RFC 8414 Authorization Server Metadata (`/.well-known/oauth-authorization-server`, with `OpenID Connect` fallbacks). The `resource` and `issuer` must match what was requested, and `discover_mcp_authorization` requires `PKCE` `S256`. `AuthorizationServerMetadata::to_provider_config` turns the result into an `OAuthProviderConfig` carrying the RFC 8707 `resource` parameter.
- **Dynamic Client Registration (RFC 7591):** `register_client` registers public `PKCE` clients (`ClientRegistrationRequest::public_pkce_client`) with redirect-`URI` validation (`https`, loopback `http`, reverse-domain schemes), typed `invalid_*` errors, and secrets redacted in `Debug`.
- **`SSRF` Guard:** every discovery/registration request is `HTTPS`-only (`UrlPolicy`), rejects embedded credentials and private, loopback, link-local (cloud metadata), CGNAT, and unique-local targets, resolves hostnames through `PublicOnlyResolver` (DNS-rebinding defense), never follows redirects, ignores proxy settings, and caps bodies at `64 KiB` with a `10 s` timeout.
