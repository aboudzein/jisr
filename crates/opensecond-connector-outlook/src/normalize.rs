//! Normalization from Microsoft Graph mail/calendar delta objects into canonical [`SignalEvent`].

use opensecond_connector_core::{AttachmentRef, SignalEvent, SignalKind, TenantKey, Timestamp};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::config::OUTLOOK_SOURCE;

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct GraphEmailAddress {
    #[serde(default)]
    pub address: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct GraphRecipient {
    #[serde(default)]
    pub email_address: Option<GraphEmailAddress>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct GraphItemBody {
    #[serde(default)]
    pub content_type: Option<String>,
    #[serde(default)]
    pub content: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct GraphAttachmentMeta {
    pub id: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub content_type: Option<String>,
    #[serde(default)]
    pub size: Option<u64>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct GraphMessage {
    pub id: String,
    #[serde(default)]
    pub conversation_id: Option<String>,
    #[serde(default)]
    pub subject: Option<String>,
    #[serde(default)]
    pub body_preview: Option<String>,
    #[serde(default)]
    pub body: Option<GraphItemBody>,
    #[serde(default)]
    pub from: Option<GraphRecipient>,
    #[serde(default)]
    pub to_recipients: Vec<GraphRecipient>,
    #[serde(default)]
    pub cc_recipients: Vec<GraphRecipient>,
    #[serde(default)]
    pub internet_message_id: Option<String>,
    #[serde(default)]
    pub received_date_time: Option<String>,
    #[serde(default)]
    pub is_read: Option<bool>,
    #[serde(default)]
    pub attachments: Vec<GraphAttachmentMeta>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct GraphDateTimeZone {
    #[serde(default)]
    pub date_time: Option<String>,
    #[serde(default)]
    pub time_zone: Option<String>,
}

#[derive(Debug, Clone, Deserialize, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct GraphAttendee {
    #[serde(default)]
    pub email_address: Option<GraphAttendeeEmail>,
    #[serde(default, rename = "type")]
    pub attendee_type: Option<String>,
}

#[derive(Debug, Clone, Deserialize, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct GraphAttendeeEmail {
    #[serde(default)]
    pub address: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct GraphOnlineMeeting {
    #[serde(default)]
    pub join_url: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct GraphCalendarEvent {
    pub id: String,
    #[serde(default)]
    pub subject: Option<String>,
    #[serde(default)]
    pub body_preview: Option<String>,
    #[serde(default)]
    pub start: Option<GraphDateTimeZone>,
    #[serde(default)]
    pub end: Option<GraphDateTimeZone>,
    #[serde(default)]
    pub location: Option<GraphLocation>,
    #[serde(default)]
    pub organizer: Option<GraphRecipient>,
    #[serde(default)]
    pub attendees: Vec<GraphAttendee>,
    #[serde(default)]
    pub online_meeting_url: Option<String>,
    #[serde(default)]
    pub online_meeting: Option<GraphOnlineMeeting>,
    #[serde(default)]
    pub web_link: Option<String>,
    #[serde(default)]
    pub is_cancelled: Option<bool>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct GraphLocation {
    #[serde(default)]
    pub display_name: Option<String>,
}

pub(crate) fn normalize_graph_message(
    tenant: &TenantKey,
    account: &str,
    msg: &GraphMessage,
    now: Timestamp,
) -> SignalEvent {
    let body = extract_body_text(msg.body.as_ref(), msg.body_preview.as_deref());
    let occurred_at = msg
        .received_date_time
        .as_deref()
        .and_then(parse_iso_timestamp)
        .unwrap_or(now);

    let mut ev = SignalEvent::new(
        tenant.clone(),
        OUTLOOK_SOURCE,
        account,
        msg.id.clone(),
        occurred_at,
        now,
        SignalKind::Message,
        body,
    );

    if let Some(conv) = msg.conversation_id.as_deref().filter(|s| !s.is_empty()) {
        ev = ev.with_thread_key(conv);
    }
    if let Some(from) = msg
        .from
        .as_ref()
        .and_then(|r| r.email_address.as_ref())
        .and_then(|e| e.address.as_deref())
        .filter(|s| !s.is_empty())
    {
        ev = ev
            .with_sender_key(from.to_ascii_lowercase())
            .with_header("from", from);
    }
    if let Some(subject) = &msg.subject {
        ev = ev.with_header("subject", subject);
    }
    if let Some(msgid) = &msg.internet_message_id {
        ev = ev.with_header("internet_message_id", msgid);
    }
    if !msg.to_recipients.is_empty() {
        ev = ev.with_header("to", join_recipients(&msg.to_recipients));
    }
    if !msg.cc_recipients.is_empty() {
        ev = ev.with_header("cc", join_recipients(&msg.cc_recipients));
    }
    if let Some(read) = msg.is_read {
        ev = ev.with_metadata("is_read", Value::Bool(read));
    }
    for att in &msg.attachments {
        let mut item = AttachmentRef::new(
            &att.id,
            att.content_type
                .as_deref()
                .unwrap_or("application/octet-stream"),
        )
        .with_locator(format!("outlook://{}/{}", msg.id, att.id));
        if let Some(name) = &att.name {
            item = item.with_filename(name);
        }
        if let Some(size) = att.size {
            item = item.with_size_bytes(size);
        }
        ev = ev.with_attachment(item);
    }

    ev
}

pub(crate) fn normalize_graph_event(
    tenant: &TenantKey,
    account: &str,
    ev_item: &GraphCalendarEvent,
    now: Timestamp,
) -> SignalEvent {
    let summary = ev_item.subject.as_deref().unwrap_or("(untitled event)");
    let body = match ev_item.body_preview.as_deref().map(str::trim) {
        Some(preview) if !preview.is_empty() => format!("{summary}\n\n{preview}"),
        _ => summary.to_owned(),
    };
    let occurred_at = ev_item
        .start
        .as_ref()
        .and_then(|s| s.date_time.as_deref())
        .and_then(parse_iso_timestamp)
        .unwrap_or(now);

    let mut ev = SignalEvent::new(
        tenant.clone(),
        OUTLOOK_SOURCE,
        account,
        ev_item.id.clone(),
        occurred_at,
        now,
        SignalKind::CalendarEvent,
        body,
    )
    .with_thread_key(format!("calendar:{}", ev_item.id))
    .with_header("summary", summary);

    if let Some(org) = ev_item
        .organizer
        .as_ref()
        .and_then(|r| r.email_address.as_ref())
        .and_then(|e| e.address.as_deref())
        .filter(|s| !s.is_empty())
    {
        ev = ev
            .with_sender_key(org.to_ascii_lowercase())
            .with_header("organizer", org);
    }
    if let Some(start) = &ev_item.start {
        if let Some(dt) = &start.date_time {
            ev = ev.with_header("start", dt);
        }
        if let Some(tz) = &start.time_zone {
            ev = ev.with_header("timezone", tz);
        }
    }
    if let Some(end) = &ev_item.end
        && let Some(dt) = &end.date_time
    {
        ev = ev.with_header("end", dt);
    }
    if let Some(loc) = ev_item
        .location
        .as_ref()
        .and_then(|l| l.display_name.as_deref())
        .filter(|s| !s.is_empty())
    {
        ev = ev.with_header("location", loc);
    }
    if let Some(meet) = ev_item
        .online_meeting
        .as_ref()
        .and_then(|m| m.join_url.as_deref())
        .or(ev_item.online_meeting_url.as_deref())
        .filter(|s| !s.is_empty())
    {
        ev = ev.with_header("meeting_url", meet);
    }
    if let Some(link) = ev_item.web_link.as_deref().filter(|s| !s.is_empty()) {
        ev = ev.with_header("html_link", link);
    }
    if let Some(cancelled) = ev_item.is_cancelled {
        ev = ev.with_metadata("is_cancelled", Value::Bool(cancelled));
    }
    if !ev_item.attendees.is_empty() {
        ev = ev.with_metadata("attendees", json!(ev_item.attendees));
    }
    ev
}

/// Computes the deterministic 40-char hex send-tag and `<tag@domain>` `internetMessageId`
/// from an idempotency key so retries can detect already-sent or stale-draft messages.
pub(crate) fn deterministic_send_markers(
    idempotency_key: &str,
    domain_or_email: &str,
) -> (String, String) {
    let digest = Sha256::digest(idempotency_key.as_bytes());
    let send_tag = hex::encode(digest)[..40].to_owned();
    let domain = domain_or_email
        .trim()
        .trim_matches(['<', '>'])
        .rsplit('@')
        .next()
        .filter(|d| !d.is_empty())
        .unwrap_or("connectors.invalid");
    let rfc_id = format!("<connectors-{send_tag}@{domain}>");
    (send_tag, rfc_id)
}

fn extract_body_text(body: Option<&GraphItemBody>, preview: Option<&str>) -> String {
    let Some(b) = body else {
        return preview.unwrap_or_default().to_owned();
    };
    let Some(content) = b.content.as_deref() else {
        return preview.unwrap_or_default().to_owned();
    };
    if b.content_type
        .as_deref()
        .is_some_and(|t| t.eq_ignore_ascii_case("html"))
    {
        strip_html_tags(content)
    } else {
        content.to_owned()
    }
}

fn join_recipients(list: &[GraphRecipient]) -> String {
    list.iter()
        .filter_map(|r| r.email_address.as_ref().and_then(|e| e.address.as_deref()))
        .collect::<Vec<_>>()
        .join(", ")
}

fn strip_html_tags(html: &str) -> String {
    let mut out = String::with_capacity(html.len());
    let mut in_tag = false;
    for ch in html.chars() {
        match ch {
            '<' => in_tag = true,
            '>' => {
                in_tag = false;
                out.push(' ');
            }
            _ if !in_tag => out.push(ch),
            _ => {}
        }
    }
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn parse_iso_timestamp(raw: &str) -> Option<Timestamp> {
    let trimmed = raw.trim();
    let t_idx = trimmed.find(['T', 't'])?;
    let date_part = &trimmed[..t_idx];
    let rest = &trimmed[t_idx + 1..];
    let mut d_it = date_part.split('-');
    let y: i32 = d_it.next()?.parse().ok()?;
    let m: u8 = d_it.next()?.parse().ok()?;
    let d: u8 = d_it.next()?.parse().ok()?;
    let hms = rest
        .trim_end_matches('Z')
        .split(['+', '-'])
        .next()?
        .split('.')
        .next()?;
    let mut t_it = hms.split(':');
    let hh: u8 = t_it.next()?.parse().ok()?;
    let mm: u8 = t_it.next()?.parse().ok()?;
    let ss: u8 = t_it.next()?.parse().ok()?;
    Some(Timestamp::from_ymdhms(y, m, d, hh, mm, ss))
}
