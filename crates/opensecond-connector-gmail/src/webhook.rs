//! Google Cloud `Pub/Sub` push notification parsing for Gmail inbox watches.

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE, URL_SAFE_NO_PAD};
use opensecond_connector_core::{PushHint, TenantKey, Timestamp};
use serde::Deserialize;
use serde_json::Value;

use crate::error::GmailError;

/// Decoded Gmail `Pub/Sub` notification paired with a [`opensecond_connector_core::PushHint`] doorbell.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GmailPubSubPush {
    /// Mailbox email address reported by Gmail in the notification data.
    pub email_address: String,
    /// Upstream `historyId` advertised by Gmail.
    pub history_id: String,
    /// Cloud `Pub/Sub` `messageId`, if present.
    pub message_id: Option<String>,
    /// Untrusted push doorbell ready for `ConnectorRuntime::handle_hint`.
    pub hint: PushHint,
}

#[derive(Deserialize)]
struct PubSubEnvelope {
    message: PubSubMessage,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PubSubMessage {
    data: String,
    #[serde(default)]
    message_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GmailPushData {
    email_address: String,
    history_id: Value,
}

/// Parses a Google Cloud `Pub/Sub` `HTTP` push body for `tenant` into a [`GmailPubSubPush`].
///
/// # Errors
///
/// Returns [`GmailError::InvalidWebhookPayload`] if `tenant` is invalid or required fields
/// (`message.data`, `emailAddress`, `historyId`) are missing or malformed.
pub fn parse_pubsub_push(
    body: &[u8],
    tenant: &TenantKey,
    now: Timestamp,
) -> Result<GmailPubSubPush, GmailError> {
    tenant
        .validate()
        .map_err(|err| GmailError::InvalidWebhookPayload(err.to_string()))?;

    let envelope: PubSubEnvelope = serde_json::from_slice(body).map_err(|err| {
        GmailError::InvalidWebhookPayload(format!("invalid envelope JSON: {err}"))
    })?;

    let decoded = decode_base64_flexible(&envelope.message.data).map_err(|err| {
        GmailError::InvalidWebhookPayload(format!("invalid base64 message.data: {err}"))
    })?;

    let data: GmailPushData = serde_json::from_slice(&decoded).map_err(|err| {
        GmailError::InvalidWebhookPayload(format!("invalid decoded Pub/Sub data JSON: {err}"))
    })?;

    if data.email_address.trim().is_empty() {
        return Err(GmailError::InvalidWebhookPayload(
            "emailAddress must not be empty".to_owned(),
        ));
    }

    let history_id = match data.history_id {
        Value::String(s) if !s.trim().is_empty() => s,
        Value::Number(n) => n.to_string(),
        _ => {
            return Err(GmailError::InvalidWebhookPayload(
                "historyId must be a non-empty string or integer".to_owned(),
            ));
        }
    };

    let hint = PushHint::new(tenant.clone(), now).with_hint_token(history_id.clone());
    Ok(GmailPubSubPush {
        email_address: data.email_address,
        history_id,
        message_id: envelope.message.message_id,
        hint,
    })
}

fn decode_base64_flexible(raw: &str) -> Result<Vec<u8>, base64::DecodeError> {
    let trimmed = raw.trim();
    STANDARD
        .decode(trimmed)
        .or_else(|_| URL_SAFE_NO_PAD.decode(trimmed))
        .or_else(|_| URL_SAFE.decode(trimmed))
}
