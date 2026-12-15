//! Constant-time GitHub webhook `X-Hub-Signature-256` verification and ingestion.

use hmac::{Hmac, Mac};
use opensecond_connector_core::{
    EventSink, ExternalIdentity, PushHint, SignalEvent, StateStore, TenantKey, Timestamp,
};
use sha2::Sha256;
use subtle::ConstantTimeEq;

use crate::error::{WebhookError, WebhookIngestError};
use crate::normalize::normalize_webhook_json;

type HmacSha256 = Hmac<Sha256>;

/// Inbound GitHub webhook headers extracted from an HTTP request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct WebhookHeaders<'a> {
    /// Value of `X-GitHub-Event` (for example `"issues"` or `"pull_request"`).
    pub event: Option<&'a str>,
    /// Value of `X-Hub-Signature-256` (`"sha256=<64-hex-chars>"`).
    pub signature_256: Option<&'a str>,
    /// Optional value of `X-GitHub-Delivery` attached as a diagnostic header/hint token.
    pub delivery_id: Option<&'a str>,
}

impl<'a> WebhookHeaders<'a> {
    /// Constructs [`WebhookHeaders`] explicitly.
    pub const fn new(
        event: Option<&'a str>,
        signature_256: Option<&'a str>,
        delivery_id: Option<&'a str>,
    ) -> Self {
        Self {
            event,
            signature_256,
            delivery_id,
        }
    }

    /// Extracts GitHub webhook headers from an iterator of `(name, value)` pairs
    /// using ASCII case-insensitive header name matching.
    pub fn from_pairs<I>(headers: I) -> Self
    where
        I: IntoIterator<Item = (&'a str, &'a str)>,
    {
        let mut extracted = Self::default();
        for (name, value) in headers {
            if name.eq_ignore_ascii_case("x-github-event") {
                extracted.event = Some(value);
            } else if name.eq_ignore_ascii_case("x-hub-signature-256") {
                extracted.signature_256 = Some(value);
            } else if name.eq_ignore_ascii_case("x-github-delivery") {
                extracted.delivery_id = Some(value);
            }
        }
        extracted
    }
}

/// Outcome of verifying and parsing a single inbound GitHub webhook payload.
#[derive(Debug, Clone, PartialEq)]
pub enum WebhookOutcome {
    /// Supported webhook payload verified and normalized into a canonical [`SignalEvent`] + [`PushHint`].
    Signal {
        /// Canonical normalized event ready for commit-after-persist sink emission.
        event: Box<SignalEvent>,
        /// Untrusted doorbell hint suitable for waking `ConnectorRuntime::handle_hint`.
        hint: PushHint,
    },
    /// Verified delivery for an intentionally ignored or unsupported event type (for example `"ping"`).
    Ignored {
        /// GitHub event header value.
        event: String,
        /// Human-readable reason why the delivery produced no signal.
        reason: String,
    },
}

/// Outcome of [`ingest_webhook`] after deduplication and commit-after-persist delivery.
#[derive(Debug, Clone, PartialEq)]
pub enum WebhookIngestResult {
    /// Fresh signal persisted to [`EventSink`] and marked seen in [`StateStore`].
    Emitted {
        /// Persisted canonical event.
        event: Box<SignalEvent>,
        /// Accompanying [`PushHint`] for optional immediate follow-up pull.
        hint: PushHint,
    },
    /// Signal's [`ExternalIdentity`] was already recorded in [`StateStore`]; sink skipped.
    Duplicate {
        /// Deduplicated canonical identity.
        identity: ExternalIdentity,
        /// Accompanying [`PushHint`].
        hint: PushHint,
    },
    /// Verified delivery for `"ping"` or an unsupported event type.
    Ignored {
        /// GitHub event header value.
        event: String,
        /// Reason why the delivery was ignored.
        reason: String,
    },
}

/// Computes GitHub's `X-Hub-Signature-256` header value (`"sha256=<hex>"`) for `payload`.
///
/// # Errors
///
/// Returns [`WebhookError::EmptySecret`] if `secret` is empty.
pub fn compute_signature_256(secret: &[u8], payload: &[u8]) -> Result<String, WebhookError> {
    if secret.is_empty() {
        return Err(WebhookError::EmptySecret);
    }
    let digest = compute_hmac_bytes(secret, payload)?;
    Ok(format!("sha256={}", hex::encode(digest)))
}

/// Verifies `X-Hub-Signature-256` over raw webhook bytes using constant-time equality.
///
/// # Errors
///
/// - [`WebhookError::EmptySecret`] if `secret` is empty.
/// - [`WebhookError::MissingSignature`] if `signature_header` is missing or blank.
/// - [`WebhookError::MalformedSignature`] if the header is not `sha256=<64-hex-chars>`.
/// - [`WebhookError::SignatureMismatch`] if the constant-time digest comparison fails.
pub fn verify_signature_256(
    secret: &[u8],
    payload: &[u8],
    signature_header: Option<&str>,
) -> Result<(), WebhookError> {
    if secret.is_empty() {
        return Err(WebhookError::EmptySecret);
    }
    let header = signature_header
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or(WebhookError::MissingSignature)?;

    let hex_part = header
        .strip_prefix("sha256=")
        .ok_or(WebhookError::MalformedSignature)?;
    if hex_part.len() != 64 {
        return Err(WebhookError::MalformedSignature);
    }

    let mut provided = [0_u8; 32];
    hex::decode_to_slice(hex_part, &mut provided).map_err(|_| WebhookError::MalformedSignature)?;

    let expected = compute_hmac_bytes(secret, payload)?;
    if bool::from(provided.ct_eq(&expected)) {
        Ok(())
    } else {
        Err(WebhookError::SignatureMismatch)
    }
}

/// Parses an already-authenticated GitHub webhook event into a [`WebhookOutcome`].
///
/// Call [`verify_and_parse_webhook`] instead whenever handling untrusted HTTP input so
/// `X-Hub-Signature-256` is always checked prior to JSON deserialization.
///
/// # Errors
///
/// Returns [`WebhookError`] if `tenant` fails validation, `event_name` is blank, or the
/// JSON body cannot be parsed for a supported event family.
pub fn parse_webhook_event(
    tenant: &TenantKey,
    event_name: &str,
    payload: &[u8],
    delivery_id: Option<&str>,
    received_at_utc: Timestamp,
) -> Result<WebhookOutcome, WebhookError> {
    tenant.validate()?;
    let trimmed_event = event_name.trim();
    if trimmed_event.is_empty() {
        return Err(WebhookError::MissingEventHeader);
    }

    if trimmed_event == "ping" {
        return Ok(WebhookOutcome::Ignored {
            event: trimmed_event.to_owned(),
            reason: "GitHub ping event acknowledged".to_owned(),
        });
    }

    let normalized = normalize_webhook_json(
        tenant,
        trimmed_event,
        payload,
        delivery_id.filter(|d| !d.trim().is_empty()),
        received_at_utc,
    )?;

    let Some(event) = normalized else {
        return Ok(WebhookOutcome::Ignored {
            event: trimmed_event.to_owned(),
            reason: format!("unsupported GitHub webhook event `{trimmed_event}`"),
        });
    };

    let hint_token = delivery_id
        .map(str::trim)
        .filter(|d| !d.is_empty())
        .unwrap_or(&event.external_id);
    let hint = PushHint::new(tenant.clone(), received_at_utc).with_hint_token(hint_token);

    Ok(WebhookOutcome::Signal {
        event: Box::new(event),
        hint,
    })
}

/// Verifies `X-Hub-Signature-256` in constant time **before** parsing JSON, then
/// normalizes supported GitHub events into a canonical [`SignalEvent`] and [`PushHint`].
///
/// # Errors
///
/// Returns [`WebhookError`] if signature verification fails, required headers are missing,
/// or payload parsing/validation fails.
pub fn verify_and_parse_webhook(
    secret: &[u8],
    tenant: &TenantKey,
    headers: WebhookHeaders<'_>,
    payload: &[u8],
    received_at_utc: Timestamp,
) -> Result<WebhookOutcome, WebhookError> {
    verify_signature_256(secret, payload, headers.signature_256)?;
    let event_name = headers
        .event
        .map(str::trim)
        .filter(|e| !e.is_empty())
        .ok_or(WebhookError::MissingEventHeader)?;
    parse_webhook_event(
        tenant,
        event_name,
        payload,
        headers.delivery_id,
        received_at_utc,
    )
}

/// Verifies, normalizes, deduplicates against `state`, and persists a GitHub webhook
/// delivery following OpenSecond Connectors's commit-after-persist order (`emit_batch` before `mark_seen`).
///
/// # Errors
///
/// Returns [`WebhookIngestError`] if signature verification fails, payload parsing fails,
/// or `state` / `sink` operations return an error.
pub async fn ingest_webhook<S, K>(
    secret: &[u8],
    tenant: &TenantKey,
    headers: WebhookHeaders<'_>,
    payload: &[u8],
    state: &S,
    sink: &K,
    received_at_utc: Timestamp,
) -> Result<WebhookIngestResult, WebhookIngestError>
where
    S: StateStore + ?Sized,
    K: EventSink + ?Sized,
{
    let outcome = verify_and_parse_webhook(secret, tenant, headers, payload, received_at_utc)?;
    match outcome {
        WebhookOutcome::Ignored { event, reason } => {
            Ok(WebhookIngestResult::Ignored { event, reason })
        }
        WebhookOutcome::Signal { event, hint } => {
            let identity = event.external_identity();
            if state.is_duplicate(tenant, &identity).await? {
                return Ok(WebhookIngestResult::Duplicate { identity, hint });
            }
            let single = [(*event).clone()];
            sink.emit_batch(&single).await?;
            state
                .mark_seen(tenant, &[identity], received_at_utc)
                .await?;
            Ok(WebhookIngestResult::Emitted { event, hint })
        }
    }
}

fn compute_hmac_bytes(secret: &[u8], payload: &[u8]) -> Result<[u8; 32], WebhookError> {
    let mut mac = HmacSha256::new_from_slice(secret).map_err(|_| WebhookError::EmptySecret)?;
    mac.update(payload);
    Ok(mac.finalize().into_bytes().into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verifies_known_hmac_sha256_vector() {
        // Known GitHub webhook docs vector:
        // secret = "It's a Secret to Everybody", payload = "Hello, World!"
        let sig = "sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17";
        verify_signature_256(b"It's a Secret to Everybody", b"Hello, World!", Some(sig))
            .expect("known HMAC vector must verify");

        let computed = compute_signature_256(b"It's a Secret to Everybody", b"Hello, World!")
            .expect("compute");
        assert_eq!(computed, sig);
    }

    #[test]
    fn headers_from_pairs_is_case_insensitive() {
        let headers = WebhookHeaders::from_pairs([
            ("x-github-event", "issues"),
            ("X-Hub-Signature-256", "sha256=abc"),
            ("X-GitHub-Delivery", "deliv-1"),
        ]);
        assert_eq!(headers.event, Some("issues"));
        assert_eq!(headers.signature_256, Some("sha256=abc"));
        assert_eq!(headers.delivery_id, Some("deliv-1"));
    }
}
