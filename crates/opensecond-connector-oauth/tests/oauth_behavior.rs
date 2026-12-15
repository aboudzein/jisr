//! Behavioral tests for `opensecond-connector-oauth` covering PKCE, envelope cache, locked refresh, and revocation.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use opensecond_connector_core::{BoxFuture, SecretStore, TenantKey, Timestamp};
use opensecond_connector_oauth::{
    EnvelopeCipher, GeneratedDataKey, InMemoryOAuthStore, KeyWrappingProvider, LocalAesGcmCipher,
    ManualOAuthClock, OAuthError, OAuthManager, OAuthProviderConfig, OAuthSecretStore,
    OAuthTokenStore, PkceChallenge, SecretCipher, generate_state_token,
};
use opensecond_connector_runtime::InMemorySecretStore;
use serde_json::json;
use wiremock::matchers::{body_string_contains, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};
use zeroize::Zeroizing;

fn test_cipher() -> Arc<LocalAesGcmCipher> {
    Arc::new(LocalAesGcmCipher::from_key([0x42_u8; 32]).with_key_id("local-test-key"))
}

fn mock_provider(server: &MockServer) -> OAuthProviderConfig {
    OAuthProviderConfig::new(
        "google",
        format!("{}/auth", server.uri()),
        format!("{}/token", server.uri()),
        "client-123",
        "https://app.example.com/oauth/callback",
    )
    .with_client_secret("super-secret-value")
    .with_revoke_url(format!("{}/revoke", server.uri()))
    .with_default_scopes(["https://www.googleapis.com/auth/gmail.readonly"])
    .with_extra_auth_param("access_type", "offline")
}

#[test]
fn pkce_generation_state_and_redacted_debug() {
    let pkce = PkceChallenge::generate();
    assert_eq!(pkce.method, "S256");
    assert!((43..=128).contains(&pkce.code_verifier.len()));
    assert_ne!(pkce.code_challenge, "");
    assert!(format!("{pkce:?}").contains("[REDACTED]"));
    assert!(!format!("{pkce:?}").contains(&pkce.code_verifier));

    let state = generate_state_token();
    assert!(state.len() >= 32);

    assert!(PkceChallenge::from_verifier("too-short").is_err());
}

#[tokio::test]
async fn envelope_cipher_caches_deks_respects_ttl_and_evicts_lru() {
    struct CountingKms {
        gen_calls: AtomicUsize,
        decrypt_calls: AtomicUsize,
    }

    impl KeyWrappingProvider for CountingKms {
        fn generate_data_key<'a>(
            &'a self,
            _aad: &'a str,
        ) -> BoxFuture<'a, Result<GeneratedDataKey, OAuthError>> {
            let n = self.gen_calls.fetch_add(1, Ordering::SeqCst) + 1;
            let mut key = [0_u8; 32];
            key[0] = u8::try_from(n).unwrap_or(255);
            Box::pin(std::future::ready(Ok(GeneratedDataKey {
                key_id: Some("kms-test-key".to_owned()),
                plaintext_key: Zeroizing::new(key),
                encrypted_key: key.to_vec(),
            })))
        }

        fn decrypt_data_key<'a>(
            &'a self,
            _aad: &'a str,
            encrypted_key: &'a [u8],
        ) -> BoxFuture<'a, Result<Zeroizing<[u8; 32]>, OAuthError>> {
            self.decrypt_calls.fetch_add(1, Ordering::SeqCst);
            let arr: [u8; 32] = encrypted_key.try_into().expect("32 bytes");
            Box::pin(std::future::ready(Ok(Zeroizing::new(arr))))
        }
    }

    let t0 = Timestamp::from_ymdhms(2026, 12, 10, 9, 0, 0);
    let clock = Arc::new(ManualOAuthClock::new(t0));
    let kms = Arc::new(CountingKms {
        gen_calls: AtomicUsize::new(0),
        decrypt_calls: AtomicUsize::new(0),
    });
    let cipher = EnvelopeCipher::with_cache_limits(kms.clone(), 2, 60).with_clock(clock.clone());

    let e1 = cipher
        .seal("org_a:conn-1", b"secret-1")
        .await
        .expect("seal 1");
    assert_eq!(kms.gen_calls.load(Ordering::SeqCst), 1);

    // Hit in cache after seal
    let opened = cipher.open("org_a:conn-1", &e1).await.expect("open cached");
    assert_eq!(opened.as_slice(), b"secret-1");
    assert_eq!(kms.decrypt_calls.load(Ordering::SeqCst), 0);
    assert_eq!(cipher.cache_stats().hits, 1);

    // AAD mismatch misses cache once and fails AES-GCM authentication without caching
    assert!(cipher.open("org_b:conn-1", &e1).await.is_err());
    assert_eq!(kms.decrypt_calls.load(Ordering::SeqCst), 1);

    // Seal two more keys -> capacity 2 evicts e1
    let _e2 = cipher
        .seal("org_a:conn-2", b"secret-2")
        .await
        .expect("seal 2");
    let _e3 = cipher
        .seal("org_a:conn-3", b"secret-3")
        .await
        .expect("seal 3");
    assert_eq!(cipher.cache_stats().entries, 2);

    // Opening e1 now triggers a KMS decrypt miss
    let opened_after_evict = cipher.open("org_a:conn-1", &e1).await.expect("open e1");
    assert_eq!(opened_after_evict.as_slice(), b"secret-1");
    assert_eq!(kms.decrypt_calls.load(Ordering::SeqCst), 2);

    // Advancing past 60s TTL expires cached DEK
    clock.advance_secs(61);
    let opened_after_ttl = cipher.open("org_a:conn-1", &e1).await.expect("open ttl");
    assert_eq!(opened_after_ttl.as_slice(), b"secret-1");
    assert_eq!(kms.decrypt_calls.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn concurrent_get_fresh_token_triggers_single_refresh_and_rotates_refresh_token() {
    let server = MockServer::start().await;
    let refresh_hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = refresh_hits.clone();

    Mock::given(method("POST"))
        .and(path("/token"))
        .and(body_string_contains("grant_type=authorization_code"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "acc-initial",
            "refresh_token": "rt-1",
            "expires_in": 100,
            "scope": "mail.read"
        })))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/token"))
        .and(body_string_contains("grant_type=refresh_token"))
        .and(body_string_contains("refresh_token=rt-1"))
        .respond_with(move |_req: &wiremock::Request| {
            hits_clone.fetch_add(1, Ordering::SeqCst);
            ResponseTemplate::new(200)
                .set_delay(std::time::Duration::from_millis(40))
                .set_body_json(json!({
                    "access_token": "acc-rotated-2",
                    "refresh_token": "rt-2",
                    "expires_in": 3600,
                    "scope": "mail.read"
                }))
        })
        .mount(&server)
        .await;

    let t0 = Timestamp::from_ymdhms(2026, 12, 10, 10, 0, 0);
    let clock = Arc::new(ManualOAuthClock::new(t0));
    let store = Arc::new(InMemoryOAuthStore::new());
    let cipher = test_cipher();

    let mut manager = OAuthManager::new(store.clone(), cipher.clone(), "pod-1")
        .expect("manager")
        .with_clock(clock.clone())
        .with_lock_wait(40, 15);
    manager
        .register_provider(mock_provider(&server))
        .expect("register");

    let pkce = PkceChallenge::generate();
    let auth_url = manager
        .authorization_url("google", "state-1", Some(&pkce), None)
        .expect("auth url");
    assert!(auth_url.contains("code_challenge="));
    assert!(auth_url.contains("access_type=offline"));

    let tenant = TenantKey::new("org_northwind", "gmail-1");
    manager
        .exchange_code(&tenant, "google", "auth-code-1", Some(&pkce.code_verifier))
        .await
        .expect("exchange");

    // Fast path at t0: still fresh? No, expires_in=100 < skew=120 -> check with explicit longer TTL first:
    // Actually skew=120 >= 100, so advancing -50s or testing right away would refresh. Let's verify fast path first
    // by testing an explicit 10-second skew check after advancing? Wait: default skew is 120s.
    // Let's fire 10 concurrent callers now while access token needs refresh!
    let mgr = Arc::new(manager);
    let mut handles = Vec::new();
    for _ in 0..10 {
        let m = mgr.clone();
        let t = tenant.clone();
        handles.push(tokio::spawn(async move { m.get_fresh_token(&t).await }));
    }

    let mut results = Vec::new();
    for h in handles {
        results.push(h.await.expect("join").expect("fresh ok"));
    }

    assert_eq!(refresh_hits.load(Ordering::SeqCst), 1);
    assert!(results.iter().all(|r| r.access_token == "acc-rotated-2"));
    assert_eq!(results.iter().filter(|r| r.refreshed).count(), 1);
    assert_eq!(results.iter().filter(|r| !r.refreshed).count(), 9);

    // Subsequent call within validity uses fast path (no extra HTTP refresh)
    let fast = mgr.get_fresh_token(&tenant).await.expect("fast path");
    assert_eq!(fast.access_token, "acc-rotated-2");
    assert!(!fast.refreshed);
    assert_eq!(refresh_hits.load(Ordering::SeqCst), 1);

    // Verify rotated refresh token rt-2 was stored!
    let rec = store.get_record(&tenant).await.expect("get").expect("some");
    let plain_rt = cipher
        .open(&tenant.to_string(), rec.refresh_token.as_ref().expect("rt"))
        .await
        .expect("open rt");
    assert_eq!(plain_rt.as_slice(), b"rt-2");
}

#[tokio::test]
async fn narrowed_token_and_invalid_grant_sticky_reauth_and_secret_store_bridge() {
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/token"))
        .and(body_string_contains("grant_type=authorization_code"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "acc-full-scope",
            "refresh_token": "rt-full-1",
            "expires_in": 3600,
            "scope": "drive.file gmail.modify"
        })))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/token"))
        .and(body_string_contains("grant_type=refresh_token"))
        .and(body_string_contains("scope=drive.readonly"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "acc-picker-ro",
            "refresh_token": "rt-full-2",
            "expires_in": 900,
            "scope": "drive.readonly"
        })))
        .mount(&server)
        .await;

    let t0 = Timestamp::from_ymdhms(2026, 12, 10, 12, 0, 0);
    let clock = Arc::new(ManualOAuthClock::new(t0));
    let store = Arc::new(InMemoryOAuthStore::new());
    let cipher = test_cipher();
    let mut manager = OAuthManager::new(store.clone(), cipher, "pod-2")
        .expect("manager")
        .with_clock(clock.clone());
    manager
        .register_provider(mock_provider(&server))
        .expect("register");
    let mgr = Arc::new(manager);

    let tenant = TenantKey::new("org_northwind", "drive-1");
    mgr.exchange_code(&tenant, "google", "code-1", None)
        .await
        .expect("exchange");

    // Mint narrowed read-only picker token -> main full-scope access token stays intact!
    let narrowed = mgr
        .mint_narrowed_token(&tenant, &["drive.readonly"])
        .await
        .expect("narrowed");
    assert_eq!(narrowed.access_token, "acc-picker-ro");
    assert_eq!(narrowed.scopes, vec!["drive.readonly".to_owned()]);

    let fallback = InMemorySecretStore::new();
    fallback.insert(&tenant, "webhook_secret", "whsec-123");
    let bridge = OAuthSecretStore::new(mgr.clone(), fallback);
    assert_eq!(
        bridge
            .get_secret(&tenant, "oauth_access_token")
            .await
            .expect("bridge oauth"),
        "acc-full-scope"
    );
    assert_eq!(
        bridge
            .get_secret(&tenant, "webhook_secret")
            .await
            .expect("bridge fallback"),
        "whsec-123"
    );

    // Advance past expiry -> mock invalid_grant on rt-full-2 -> marks sticky reauth_required
    server.reset().await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({
            "error": "invalid_grant",
            "error_description": "Token has been expired or revoked."
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/revoke"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;

    clock.advance_secs(3600);
    let err = mgr
        .get_fresh_token(&tenant)
        .await
        .expect_err("must require reauth");
    assert!(matches!(err, OAuthError::ReauthRequired(_)));

    let rec = store.get_record(&tenant).await.expect("get").expect("some");
    assert!(rec.reauth_required);

    // Subsequent calls fail immediately without hitting provider again
    let second = mgr
        .get_fresh_token(&tenant)
        .await
        .expect_err("sticky reauth");
    assert!(matches!(second, OAuthError::ReauthRequired(_)));

    mgr.revoke(&tenant).await.expect("revoke");
    assert!(store.get_record(&tenant).await.expect("get").is_none());
}
