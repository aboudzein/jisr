//! Slack Events `API` constant-time `HMAC-SHA256` (`v0`) webhook verification and parsing.

use hmac::{Hmac, Mac};
use opensecond_connector_core::{PushHint, SignalEvent, TenantKey, Timestamp};
use serde::Deserialize;
use sha2::Sha256;
use subtle::ConstantTimeEq;

use crate::error::SlackError;
use crate::normalize::{SlackMessage, normalize_slack_message};

type HmacSha256 = Hmac<Sha256>;

/// `HTTP` headers supplied on an incoming Slack Events `API` request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlackWebhookHeaders<'a> {
    /// `X-Slack-Signature` header (formatted `"v0=<64-hex>"`).
    pub signature: Option<&'a str>,
    /// `X-Slack-Request-Timestamp` header (Unix epoch seconds).
    pub timestamp: Option<&'a str>,
}

impl<'a> SlackWebhookHeaders<'a> {
    /// Constructs [`SlackWebhookHeaders`].
    pub const fn new(signature: Option<&'a str>, timestamp: Option<&'a str>) -> Self {
        Self {
            signature,
            timestamp,
        }
    }
}

/// Verified outcome of handling a Slack Events `API` webhook request.
#[derive(Debug, Clone, PartialEq)]
pub enum SlackWebhookOutcome {
    /// `url_verification` handshake challenge string that the endpoint must echo back.
    Challenge(String),
    /// Verified message or workspace event producing a [`PushHint`] and optional [`SignalEvent`].
    Event {
        /// Canonical normalized event when payload carries a message event.
        event: Option<Box<SignalEvent>>,
        /// Untrusted push doorbell targeting the bound tenant.
        hint: PushHint,
    },
    /// Validly signed envelope ignored because the event type is outside ingestion scope.
    Ignored {
        /// Event or payload type string reported by Slack.
        event_type: String,
    },
}

/// Computes Slack's `v0=<hex>` signature for testing or webhook verification.
///
/// # Errors
///
/// Returns [`SlackError::InvalidWebhook`] if `signing_secret` is empty.
pub fn compute_slack_signature(
    signing_secret: &[u8],
    timestamp: &str,
    body: &[u8],
) -> Result<String, SlackError> {
    if signing_secret.is_empty() {
        return Err(SlackError::InvalidWebhook(
            "signing_secret must not be empty".to_owned(),
        ));
    }
    let mut mac = HmacSha256::new_from_slice(signing_secret)
        .map_err(|err| SlackError::InvalidWebhook(err.to_string()))?;
    mac.update(b"v0:");
    mac.update(timestamp.trim().as_bytes());
    mac.update(b":");
    mac.update(body);
    let sig_hex = hex::encode(mac.finalize().into_bytes());
    Ok(format!("v0={sig_hex}"))
}

/// Verifies `X-Slack-Signature` in constant time and enforces `replay_window_secs` bounds.
///
/// # Errors
///
/// Returns [`SlackError::InvalidWebhook`] if headers are missing, the timestamp is stale/future
/// beyond `replay_window_secs`, or the signature digest fails constant-time comparison.
pub fn verify_slack_signature(
    signing_secret: &[u8],
    headers: SlackWebhookHeaders<'_>,
    body: &[u8],
    now: Timestamp,
    replay_window_secs: u64,
) -> Result<(), SlackError> {
    let ts_raw = headers
        .timestamp
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            SlackError::InvalidWebhook("missing X-Slack-Request-Timestamp header".to_owned())
        })?;
    let sig_raw = headers
        .signature
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| SlackError::InvalidWebhook("missing X-Slack-Signature header".to_owned()))?;

    let req_secs: i64 = ts_raw.parse().map_err(|_| {
        SlackError::InvalidWebhook(
            "X-Slack-Request-Timestamp must be integer epoch seconds".to_owned(),
        )
    })?;
    let age = now.unix_secs().saturating_sub(req_secs).abs();
    let max_age = i64::try_from(replay_window_secs).unwrap_or(i64::MAX);
    if age > max_age {
        return Err(SlackError::InvalidWebhook(format!(
            "Slack webhook timestamp drift ({age}s) exceeded replay window ({max_age}s)"
        )));
    }

    let provided_hex = sig_raw.strip_prefix("v0=").ok_or_else(|| {
        SlackError::InvalidWebhook("X-Slack-Signature must start with `v0=`".to_owned())
    })?;
    let provided_bytes = hex::decode(provided_hex).map_err(|_| {
        SlackError::InvalidWebhook("X-Slack-Signature does not contain valid hex".to_owned())
    })?;

    let expected_full = compute_slack_signature(signing_secret, ts_raw, body)?;
    let expected_hex = expected_full.strip_prefix("v0=").unwrap_or("");
    let expected_bytes =
        hex::decode(expected_hex).map_err(|err| SlackError::InvalidWebhook(err.to_string()))?;

    if provided_bytes.len() != expected_bytes.len()
        || !bool::from(provided_bytes.ct_eq(&expected_bytes))
    {
        return Err(SlackError::InvalidWebhook(
            "Slack webhook HMAC signature mismatch".to_owned(),
        ));
    }

    Ok(())
}

#[derive(Deserialize)]
struct SlackEnvelope {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    challenge: Option<String>,
    #[serde(default)]
    team_id: Option<String>,
    #[serde(default)]
    event_id: Option<String>,
    #[serde(default)]
    event: Option<SlackInnerEvent>,
}

#[derive(Deserialize)]
struct SlackInnerEvent {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    channel: Option<String>,
    #[serde(default)]
    ts: Option<String>,
    #[serde(default)]
    thread_ts: Option<String>,
    #[serde(default)]
    user: Option<String>,
    #[serde(default)]
    bot_id: Option<String>,
    #[serde(default)]
    subtype: Option<String>,
    #[serde(default)]
    text: Option<String>,
}

/// Verifies `X-Slack-Signature` first, then parses `url_verification` or `event_callback` payloads.
///
/// # Errors
///
/// Returns [`SlackError::InvalidWebhook`] on invalid `tenant`, signature mismatch, timestamp replay
/// violation, or malformed `JSON`.
pub fn verify_and_parse_webhook(
    signing_secret: &[u8],
    tenant: &TenantKey,
    headers: SlackWebhookHeaders<'_>,
    body: &[u8],
    now: Timestamp,
    replay_window_secs: u64,
) -> Result<SlackWebhookOutcome, SlackError> {
    tenant
        .validate()
        .map_err(|err| SlackError::InvalidWebhook(err.to_string()))?;
    verify_slack_signature(signing_secret, headers, body, now, replay_window_secs)?;

    let env: SlackEnvelope = serde_json::from_slice(body)
        .map_err(|err| SlackError::InvalidWebhook(format!("invalid Slack webhook JSON: {err}")))?;

    if env.kind == "url_verification" {
        let challenge = env.challenge.filter(|c| !c.is_empty()).ok_or_else(|| {
            SlackError::InvalidWebhook("url_verification payload missing challenge".to_owned())
        })?;
        return Ok(SlackWebhookOutcome::Challenge(challenge));
    }

    if env.kind != "event_callback" {
        return Ok(SlackWebhookOutcome::Ignored {
            event_type: env.kind,
        });
    }

    let Some(ev) = env.event else {
        return Ok(SlackWebhookOutcome::Ignored {
            event_type: "event_callback:empty".to_owned(),
        });
    };

    let mut hint = PushHint::new(tenant.clone(), now);
    if let Some(hint_tok) = env.event_id.clone().or_else(|| ev.ts.clone()) {
        hint = hint.with_hint_token(hint_tok);
    }

    if ev.kind == "message"
        && let (Some(channel), Some(ts)) = (ev.channel, ev.ts)
    {
        let workspace = env.team_id.as_deref().unwrap_or("slack");
        let msg = SlackMessage {
            ts,
            thread_ts: ev.thread_ts,
            user: ev.user,
            bot_id: ev.bot_id,
            subtype: ev.subtype,
            text: ev.text,
            reply_count: None,
            files: Vec::new(),
        };
        let normalized = normalize_slack_message(tenant, workspace, &channel, &msg, now);
        return Ok(SlackWebhookOutcome::Event {
            event: Some(Box::new(normalized)),
            hint,
        });
    }

    Ok(SlackWebhookOutcome::Event { event: None, hint })
}
