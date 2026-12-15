//! Canonical Slack message normalization into [`opensecond_connector_core::SignalEvent`].

use opensecond_connector_core::{AttachmentRef, SignalEvent, SignalKind, TenantKey, Timestamp};
use serde::Deserialize;
use serde_json::json;

use crate::config::SLACK_SOURCE;

#[derive(Debug, Clone, Deserialize)]
pub(crate) struct SlackFile {
    pub id: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub mimetype: Option<String>,
    #[serde(default)]
    pub size: Option<u64>,
    #[serde(default)]
    pub url_private_download: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub(crate) struct SlackMessage {
    pub ts: String,
    #[serde(default)]
    pub thread_ts: Option<String>,
    #[serde(default)]
    pub user: Option<String>,
    #[serde(default)]
    pub bot_id: Option<String>,
    #[serde(default)]
    pub subtype: Option<String>,
    #[serde(default)]
    pub text: Option<String>,
    #[serde(default)]
    pub reply_count: Option<u64>,
    #[serde(default)]
    pub files: Vec<SlackFile>,
}

pub(crate) fn normalize_slack_message(
    tenant: &TenantKey,
    workspace_id: &str,
    channel_id: &str,
    msg: &SlackMessage,
    now: Timestamp,
) -> SignalEvent {
    let occurred_at = parse_slack_ts(&msg.ts).unwrap_or(now);
    let external_id = format!("{channel_id}:{}", msg.ts);
    let thread_root = msg.thread_ts.as_deref().unwrap_or(&msg.ts);
    let mut ev = SignalEvent::new(
        tenant.clone(),
        SLACK_SOURCE,
        workspace_id,
        external_id,
        occurred_at,
        now,
        SignalKind::Message,
        msg.text.clone().unwrap_or_default(),
    )
    .with_thread_key(format!("{channel_id}:{thread_root}"))
    .with_header("channel", channel_id)
    .with_header("ts", &msg.ts);

    if let Some(sender) = msg
        .user
        .as_deref()
        .or(msg.bot_id.as_deref())
        .filter(|s| !s.is_empty())
    {
        ev = ev.with_sender_key(sender);
    }
    if let Some(sub) = &msg.subtype {
        ev = ev.with_metadata("subtype", json!(sub));
    }
    if let Some(rc) = msg.reply_count {
        ev = ev.with_metadata("reply_count", json!(rc));
    }
    for file in &msg.files {
        let mut att = AttachmentRef::new(
            &file.id,
            file.mimetype
                .as_deref()
                .unwrap_or("application/octet-stream"),
        );
        if let Some(name) = &file.name {
            att = att.with_filename(name);
        }
        if let Some(size) = file.size {
            att = att.with_size_bytes(size);
        }
        if let Some(url) = &file.url_private_download {
            att = att.with_locator(url);
        }
        ev = ev.with_attachment(att);
    }
    ev
}

pub(crate) fn parse_slack_ts(ts: &str) -> Option<Timestamp> {
    let secs_part = ts.trim().split('.').next()?;
    let secs: i64 = secs_part.parse().ok()?;
    Some(Timestamp::from_unix_secs(secs))
}
