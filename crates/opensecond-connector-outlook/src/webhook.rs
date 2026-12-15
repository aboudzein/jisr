//! Microsoft Graph change/lifecycle webhook validation and constant-time `clientState` check.

use opensecond_connector_core::{PushHint, TenantKey, Timestamp};
use serde::Deserialize;
use subtle::ConstantTimeEq;

use crate::error::OutlookError;

/// Classification of a verified Microsoft Graph webhook notification entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OutlookNotificationKind {
    /// Mailbox resource changed; carries optional changed `resourceData.id`.
    Change {
        /// Identifier of the changed resource if included by Graph.
        resource_id: Option<String>,
    },
    /// Graph subscription lifecycle signal (`reauthorizationRequired`, `subscriptionRemoved`, `missed`).
    Lifecycle(String),
}

/// Verified notification item extracted from a Microsoft Graph webhook payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutlookWebhookEvent {
    /// Subscription `ID` reported by Graph.
    pub subscription_id: String,
    /// Notification classification.
    pub kind: OutlookNotificationKind,
    /// Push doorbell ready for `ConnectorRuntime::handle_hint` when notification represents data change.
    pub hint: Option<PushHint>,
}

#[derive(Deserialize)]
struct WebhookPayload {
    value: Vec<WebhookEntry>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WebhookEntry {
    subscription_id: String,
    #[serde(default)]
    client_state: Option<String>,
    #[serde(default)]
    lifecycle_event: Option<String>,
    #[serde(default)]
    resource_data: Option<ResourceData>,
}

#[derive(Deserialize)]
struct ResourceData {
    #[serde(default)]
    id: Option<String>,
}

/// Validates Microsoft Graph's `validationToken` query parameter handshake and returns the
/// plain-text token response body required by Graph.
///
/// # Errors
///
/// Returns [`OutlookError::InvalidWebhook`] if `validation_token` is blank.
pub fn validate_handshake(validation_token: &str) -> Result<String, OutlookError> {
    let trimmed = validation_token.trim();
    if trimmed.is_empty() {
        return Err(OutlookError::InvalidWebhook(
            "validationToken must not be empty".to_owned(),
        ));
    }
    Ok(trimmed.to_owned())
}

/// Verifies `clientState` in constant time and parses Microsoft Graph webhook entries into
/// [`OutlookWebhookEvent`]s with untrusted [`opensecond_connector_core::PushHint`] doorbells.
///
/// # Errors
///
/// Returns [`OutlookError::InvalidWebhook`] if `tenant` is invalid, `JSON` is malformed,
/// `subscriptionId` is empty, or any entry fails constant-time `clientState` verification.
pub fn parse_notifications(
    body: &[u8],
    expected_client_state: Option<&str>,
    tenant: &TenantKey,
    now: Timestamp,
) -> Result<Vec<OutlookWebhookEvent>, OutlookError> {
    tenant
        .validate()
        .map_err(|err| OutlookError::InvalidWebhook(err.to_string()))?;

    let payload: WebhookPayload = serde_json::from_slice(body)
        .map_err(|err| OutlookError::InvalidWebhook(format!("invalid Graph JSON: {err}")))?;

    let mut out = Vec::with_capacity(payload.value.len());
    for entry in payload.value {
        if entry.subscription_id.trim().is_empty() {
            return Err(OutlookError::InvalidWebhook(
                "notification subscriptionId must not be empty".to_owned(),
            ));
        }

        if let Some(expected) = expected_client_state {
            let actual = entry.client_state.as_deref().unwrap_or("");
            if !constant_time_eq_str(expected, actual) {
                return Err(OutlookError::InvalidWebhook(
                    "clientState mismatch on Graph webhook notification".to_owned(),
                ));
            }
        }

        if let Some(lifecycle) = entry.lifecycle_event {
            let hint = (lifecycle == "missed").then(|| {
                PushHint::new(tenant.clone(), now).with_hint_token(entry.subscription_id.clone())
            });
            out.push(OutlookWebhookEvent {
                subscription_id: entry.subscription_id,
                kind: OutlookNotificationKind::Lifecycle(lifecycle),
                hint,
            });
        } else {
            let resource_id = entry.resource_data.and_then(|rd| rd.id);
            let mut hint = PushHint::new(tenant.clone(), now);
            if let Some(ref rid) = resource_id {
                hint = hint.with_hint_token(rid.clone());
            } else {
                hint = hint.with_hint_token(entry.subscription_id.clone());
            }
            out.push(OutlookWebhookEvent {
                subscription_id: entry.subscription_id,
                kind: OutlookNotificationKind::Change { resource_id },
                hint: Some(hint),
            });
        }
    }

    Ok(out)
}

fn constant_time_eq_str(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    ab.len() == bb.len() && bool::from(ab.ct_eq(bb))
}
