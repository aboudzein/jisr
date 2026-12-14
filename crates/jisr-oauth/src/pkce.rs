//! `RFC 7636` `PKCE` (`S256`) and random `OAuth2` state token generators.

use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rand::RngCore;
use sha2::{Digest, Sha256};

use crate::error::OAuthError;

/// `OAuth2` `PKCE` (`Proof Key for Code Exchange`) challenge pair using `SHA-256`.
#[derive(Clone, PartialEq, Eq)]
pub struct PkceChallenge {
    /// High-entropy secret verifier sent during code exchange (redacted in `Debug`).
    pub code_verifier: String,
    /// `Base64url`-encoded `SHA-256` digest sent on the authorization request.
    pub code_challenge: String,
    /// Challenge transform method (always `"S256"`).
    pub method: &'static str,
}

impl fmt::Debug for PkceChallenge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PkceChallenge")
            .field("code_verifier", &"[REDACTED]")
            .field("code_challenge", &self.code_challenge)
            .field("method", &self.method)
            .finish()
    }
}

impl PkceChallenge {
    /// Generates a cryptographically random 32-byte `S256` `PKCE` pair.
    pub fn generate() -> Self {
        let mut entropy = [0_u8; 32];
        rand::rng().fill_bytes(&mut entropy);
        let code_verifier = URL_SAFE_NO_PAD.encode(entropy);
        let digest = Sha256::digest(code_verifier.as_bytes());
        let code_challenge = URL_SAFE_NO_PAD.encode(digest);
        Self {
            code_verifier,
            code_challenge,
            method: "S256",
        }
    }

    /// Derives an `S256` challenge from an explicit `code_verifier`.
    ///
    /// # Errors
    ///
    /// Returns [`OAuthError::InvalidConfig`] if `verifier` violates `RFC 7636` length (`43..=128`)
    /// or allowed unreserved character rules.
    pub fn from_verifier(verifier: impl Into<String>) -> Result<Self, OAuthError> {
        let code_verifier = verifier.into();
        if !(43..=128).contains(&code_verifier.len()) {
            return Err(OAuthError::InvalidConfig(
                "PKCE code_verifier must be between 43 and 128 characters".to_owned(),
            ));
        }
        if !code_verifier
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
        {
            return Err(OAuthError::InvalidConfig(
                "PKCE code_verifier contains characters outside RFC 7636 unreserved set".to_owned(),
            ));
        }

        let digest = Sha256::digest(code_verifier.as_bytes());
        let code_challenge = URL_SAFE_NO_PAD.encode(digest);
        Ok(Self {
            code_verifier,
            code_challenge,
            method: "S256",
        })
    }
}

/// Generates a random 192-bit URL-safe `CSRF` state parameter.
pub fn generate_state_token() -> String {
    let mut bytes = [0_u8; 24];
    rand::rng().fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}
