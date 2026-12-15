//! Normalization from Google Calendar v3 Event `JSON` into canonical [`opensecond_connector_core::SignalEvent`].

use opensecond_connector_core::{SignalEvent, SignalKind, TenantKey, Timestamp};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::config::GOOGLE_CALENDAR_SOURCE;

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct GoogleCalendarEvent {
    pub id: String,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub summary: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub location: Option<String>,
    #[serde(default)]
    pub html_link: Option<String>,
    #[serde(default)]
    pub hangout_link: Option<String>,
    #[serde(default)]
    pub updated: Option<String>,
    #[serde(default)]
    pub start: Option<EventTime>,
    #[serde(default)]
    pub end: Option<EventTime>,
    #[serde(default)]
    pub organizer: Option<EventPerson>,
    #[serde(default)]
    pub attendees: Vec<EventAttendee>,
    #[serde(default)]
    pub recurrence: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct EventTime {
    #[serde(default)]
    pub date_time: Option<String>,
    #[serde(default)]
    pub date: Option<String>,
    #[serde(default)]
    pub time_zone: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct EventPerson {
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub display_name: Option<String>,
}

#[derive(Debug, Clone, Deserialize, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct EventAttendee {
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub response_status: Option<String>,
    #[serde(default)]
    pub optional: Option<bool>,
}

pub(crate) fn normalize_calendar_event(
    tenant: &TenantKey,
    calendar_id: &str,
    ev: &GoogleCalendarEvent,
    now: Timestamp,
) -> SignalEvent {
    let summary = ev.summary.as_deref().unwrap_or("(untitled event)");
    let body = match ev.description.as_deref().map(str::trim) {
        Some(desc) if !desc.is_empty() => format!("{summary}\n\n{desc}"),
        _ => summary.to_owned(),
    };

    let occurred_at = ev
        .updated
        .as_deref()
        .and_then(parse_iso_timestamp)
        .or_else(|| {
            ev.start
                .as_ref()
                .and_then(|s| s.date_time.as_deref().or(s.date.as_deref()))
                .and_then(parse_iso_timestamp)
        })
        .unwrap_or(now);

    let mut signal = SignalEvent::new(
        tenant.clone(),
        GOOGLE_CALENDAR_SOURCE,
        calendar_id,
        ev.id.clone(),
        occurred_at,
        now,
        SignalKind::CalendarEvent,
        body,
    )
    .with_thread_key(format!("{calendar_id}:{}", ev.id));

    if let Some(org) = &ev.organizer {
        if let Some(email) = org.email.as_deref().filter(|s| !s.is_empty()) {
            signal = signal
                .with_sender_key(email.to_ascii_lowercase())
                .with_header("organizer", email);
        }
        if let Some(name) = org.display_name.as_deref().filter(|s| !s.is_empty()) {
            signal = signal.with_header("organizer_name", name);
        }
    }

    signal = signal.with_header("summary", summary);
    if let Some(status) = &ev.status {
        signal = signal.with_header("status", status);
    }
    if let Some(start) = &ev.start {
        if let Some(dt) = start.date_time.as_deref().or(start.date.as_deref()) {
            signal = signal.with_header("start", dt);
        }
        if let Some(tz) = &start.time_zone {
            signal = signal.with_header("timezone", tz);
        }
    }
    if let Some(end) = &ev.end
        && let Some(dt) = end.date_time.as_deref().or(end.date.as_deref())
    {
        signal = signal.with_header("end", dt);
    }
    if let Some(loc) = ev.location.as_deref().filter(|s| !s.is_empty()) {
        signal = signal.with_header("location", loc);
    }
    if let Some(meet) = ev.hangout_link.as_deref().filter(|s| !s.is_empty()) {
        signal = signal.with_header("meeting_url", meet);
    }
    if let Some(link) = ev.html_link.as_deref().filter(|s| !s.is_empty()) {
        signal = signal.with_header("html_link", link);
    }
    if !ev.attendees.is_empty() {
        signal = signal.with_metadata("attendees", json!(ev.attendees));
    }
    if !ev.recurrence.is_empty() {
        signal = signal.with_metadata("recurrence", Value::from(ev.recurrence.clone()));
    }

    signal
}

pub(crate) fn parse_iso_timestamp(raw: &str) -> Option<Timestamp> {
    let trimmed = raw.trim();
    if trimmed.len() == 10 && trimmed.as_bytes()[4] == b'-' && trimmed.as_bytes()[7] == b'-' {
        let y: i32 = trimmed[0..4].parse().ok()?;
        let m: u8 = trimmed[5..7].parse().ok()?;
        let d: u8 = trimmed[8..10].parse().ok()?;
        return Some(Timestamp::from_ymd(y, m, d));
    }
    let t_idx = trimmed.find(['T', 't'])?;
    let date_part = &trimmed[..t_idx];
    let rest = &trimmed[t_idx + 1..];
    let mut date_iter = date_part.split('-');
    let y: i32 = date_iter.next()?.parse().ok()?;
    let m: u8 = date_iter.next()?.parse().ok()?;
    let d: u8 = date_iter.next()?.parse().ok()?;

    let (time_and_frac, offset_secs) = if let Some(stripped) = rest.strip_suffix('Z') {
        (stripped, 0_i64)
    } else if let Some(pos) = rest.rfind(['+', '-']) {
        let off = parse_offset_secs(&rest[pos..])?;
        (&rest[..pos], off)
    } else {
        (rest, 0_i64)
    };
    let hms = time_and_frac.split('.').next()?;
    let mut parts = hms.split(':');
    let hh: u8 = parts.next()?.parse().ok()?;
    let mm: u8 = parts.next()?.parse().ok()?;
    let ss: u8 = parts.next()?.parse().ok()?;
    let base = Timestamp::from_ymdhms(y, m, d, hh, mm, ss);
    Some(base.plus_secs(-offset_secs))
}

fn parse_offset_secs(raw: &str) -> Option<i64> {
    let sign = match raw.as_bytes().first()? {
        b'+' => 1_i64,
        b'-' => -1_i64,
        _ => return None,
    };
    let rest = &raw[1..];
    let mut it = rest.split(':');
    let hh: i64 = it.next()?.parse().ok()?;
    let mm: i64 = it.next().unwrap_or("0").parse().ok()?;
    Some(sign * (hh * 3600 + mm * 60))
}
