//! Normalization of fetched `RFC 5322` messages into canonical [`SignalEvent`]s.
//!
//! Identity: the `Message-ID` header (without brackets) is the event `external_id`, so the
//! same message seen in two folders, or replayed after a `UIDVALIDITY` reset, deduplicates.
//! Messages without a `Message-ID` fall back to `folder:uidvalidity:uid`.

use mail_parser::{Address, HeaderValue, MessageParser, MimeHeaders};
use opensecond_connector_core::{AttachmentRef, SignalEvent, SignalKind, TenantKey, Timestamp};
use serde_json::{Value, json};

use crate::config::IMAP_SOURCE;
use crate::transport::FetchedMessage;

/// Where a message came from and how much of it to keep.
#[derive(Debug, Clone, Copy)]
pub struct MessageContext<'a> {
    /// Tenant that owns the mailbox.
    pub tenant: &'a TenantKey,
    /// Mailbox account (login name).
    pub account: &'a str,
    /// Folder the message was fetched from.
    pub folder: &'a str,
    /// Folder `UIDVALIDITY` epoch.
    pub uidvalidity: u32,
    /// Provider preset name (for metadata).
    pub provider: &'a str,
    /// Maximum body characters kept.
    pub max_body_chars: usize,
    /// Ingestion time.
    pub now: Timestamp,
}

/// Converts one fetched message into a [`SignalKind::Message`] event.
pub fn normalize_message(ctx: &MessageContext<'_>, fetched: &FetchedMessage) -> SignalEvent {
    let fallback_id = format!("{}:{}:{}", ctx.folder, ctx.uidvalidity, fetched.uid);
    let internal = fetched
        .internal_date
        .as_deref()
        .and_then(parse_internal_date);
    let account = ctx.account.trim().to_ascii_lowercase();

    let Some(parsed) = MessageParser::default().parse(&fetched.raw) else {
        let body = truncate_chars(&String::from_utf8_lossy(&fetched.raw), ctx.max_body_chars).0;
        return SignalEvent::new(
            ctx.tenant.clone(),
            IMAP_SOURCE,
            account,
            fallback_id.clone(),
            internal.unwrap_or(ctx.now),
            ctx.now,
            SignalKind::Message,
            body,
        )
        .with_thread_key(fallback_id)
        .with_header("folder", ctx.folder)
        .with_metadata("uid", json!(fetched.uid))
        .with_metadata("unparsed", Value::Bool(true));
    };

    let message_id = parsed
        .message_id()
        .map(clean_id)
        .filter(|id| !id.is_empty());
    let external_id = message_id.clone().unwrap_or_else(|| fallback_id.clone());
    let thread_key = first_id(parsed.references())
        .or_else(|| first_id(parsed.in_reply_to()))
        .or_else(|| message_id.clone())
        .unwrap_or_else(|| fallback_id.clone());
    let occurred = parsed
        .date()
        .filter(|d| d.is_valid())
        .map(|d| Timestamp::from_unix_secs(d.to_timestamp()))
        .or(internal)
        .unwrap_or(ctx.now);
    let raw_body = parsed
        .body_text(0)
        .map(std::borrow::Cow::into_owned)
        .unwrap_or_default();
    let (body, body_truncated) = truncate_chars(raw_body.trim(), ctx.max_body_chars);

    let mut event = SignalEvent::new(
        ctx.tenant.clone(),
        IMAP_SOURCE,
        account,
        external_id,
        occurred,
        ctx.now,
        SignalKind::Message,
        body,
    )
    .with_thread_key(thread_key)
    .with_header("folder", ctx.folder)
    .with_metadata("folder", json!(ctx.folder))
    .with_metadata("uid", json!(fetched.uid))
    .with_metadata("uidvalidity", json!(ctx.uidvalidity))
    .with_metadata("provider", json!(ctx.provider));

    if let Some(from) = parsed.from().and_then(Address::first) {
        if let Some(addr) = from.address() {
            event = event.with_sender_key(addr.trim().to_ascii_lowercase());
        }
        event = event.with_header("from", format_addr(from.name(), from.address()));
    }
    if let Some(subject) = parsed.subject() {
        event = event.with_header("subject", subject);
    }
    if let Some(to) = parsed.to() {
        event = event.with_header("to", format_list(to));
    }
    if let Some(cc) = parsed.cc() {
        event = event.with_header("cc", format_list(cc));
    }
    if let Some(id) = &message_id {
        event = event.with_header("message_id", id.clone());
    }
    if let Some(parent) = first_id(parsed.in_reply_to()) {
        event = event.with_header("in_reply_to", parent);
    }
    if let Some(size) = fetched.size {
        event = event.with_metadata("size_bytes", json!(size));
    }
    if fetched.is_truncated() {
        event = event.with_metadata("message_truncated", Value::Bool(true));
    }
    if body_truncated {
        event = event.with_metadata("body_truncated", Value::Bool(true));
    }
    for (index, part) in parsed.attachments().enumerate() {
        event = event.with_attachment(attachment_ref(ctx, fetched.uid, index, part));
    }
    event
}

/// A compact search-result summary (`uid`, `message_id`, `subject`, `from`, `date`, `snippet`).
pub fn summarize_message(fetched: &FetchedMessage, snippet_chars: usize) -> Value {
    let Some(parsed) = MessageParser::default().parse(&fetched.raw) else {
        return json!({ "uid": fetched.uid });
    };
    let snippet = parsed
        .body_text(0)
        .map(|b| {
            truncate_chars(
                &b.split_whitespace().collect::<Vec<_>>().join(" "),
                snippet_chars,
            )
            .0
        })
        .unwrap_or_default();
    json!({
        "uid": fetched.uid,
        "message_id": parsed.message_id().map(clean_id),
        "subject": parsed.subject(),
        "from": parsed.from().and_then(Address::first).map(|a| format_addr(a.name(), a.address())),
        "date": parsed.date().filter(|d| d.is_valid()).map(|d| Timestamp::from_unix_secs(d.to_timestamp()).to_string()),
        "snippet": snippet,
    })
}

fn attachment_ref(
    ctx: &MessageContext<'_>,
    uid: u32,
    index: usize,
    part: &mail_parser::MessagePart<'_>,
) -> AttachmentRef {
    let mime = part.content_type().map_or_else(
        || "application/octet-stream".to_owned(),
        |ct| match ct.subtype() {
            Some(sub) => format!("{}/{}", ct.ctype(), sub).to_ascii_lowercase(),
            None => ct.ctype().to_ascii_lowercase(),
        },
    );
    let id = format!("{}:{}:{uid}:{index}", ctx.folder, ctx.uidvalidity);
    let mut attachment = AttachmentRef::new(id, mime)
        .with_size_bytes(u64::try_from(part.len()).unwrap_or(u64::MAX))
        .with_locator(format!(
            "imap:{}/{};uid={uid};part={index}",
            ctx.folder, ctx.uidvalidity
        ));
    if let Some(name) = part.attachment_name() {
        attachment = attachment.with_filename(name);
    }
    attachment
}

fn format_addr(name: Option<&str>, address: Option<&str>) -> String {
    match (name.map(str::trim).filter(|n| !n.is_empty()), address) {
        (Some(name), Some(addr)) => format!("{name} <{addr}>"),
        (None, Some(addr)) => addr.to_owned(),
        (Some(name), None) => name.to_owned(),
        (None, None) => String::new(),
    }
}

fn format_list(list: &Address<'_>) -> String {
    match list {
        Address::List(addrs) => addrs
            .iter()
            .map(|a| format_addr(a.name(), a.address()))
            .collect::<Vec<_>>()
            .join(", "),
        Address::Group(groups) => groups
            .iter()
            .flat_map(|g| g.addresses.iter())
            .map(|a| format_addr(a.name(), a.address()))
            .collect::<Vec<_>>()
            .join(", "),
    }
}

fn clean_id(raw: &str) -> String {
    raw.trim()
        .trim_start_matches('<')
        .trim_end_matches('>')
        .trim()
        .to_owned()
}

fn first_id(value: &HeaderValue<'_>) -> Option<String> {
    let first = match value {
        HeaderValue::Text(text) => text.split_ascii_whitespace().next().map(str::to_owned),
        HeaderValue::TextList(list) => list.first().map(ToString::to_string),
        _ => None,
    }?;
    let id = clean_id(&first);
    (!id.is_empty()).then_some(id)
}

/// Truncates to `max` characters, returning whether anything was cut.
fn truncate_chars(text: &str, max: usize) -> (String, bool) {
    match text.char_indices().nth(max) {
        Some((cut, _)) => (text[..cut].to_owned(), true),
        None => (text.to_owned(), false),
    }
}

/// Parses an `IMAP` `INTERNALDATE` (`"14-Dec-2026 09:30:00 -0500"`) into `UTC`.
pub(crate) fn parse_internal_date(raw: &str) -> Option<Timestamp> {
    let mut parts = raw.split_ascii_whitespace();
    let date = parts.next()?;
    let time = parts.next()?;
    let zone = parts.next().unwrap_or("+0000");
    let mut dmy = date.split('-');
    let day: u8 = dmy.next()?.parse().ok()?;
    let month = month_number(dmy.next()?)?;
    let year: i32 = dmy.next()?.parse().ok()?;
    let mut hms = time.split(':');
    let hour: u8 = hms.next()?.parse().ok()?;
    let minute: u8 = hms.next()?.parse().ok()?;
    let second: u8 = hms.next()?.parse().ok()?;
    if !(1..=31).contains(&day) || hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    let (sign, digits) = match zone.as_bytes().first()? {
        b'+' => (1_i64, &zone[1..]),
        b'-' => (-1_i64, &zone[1..]),
        _ => return None,
    };
    if digits.len() != 4 {
        return None;
    }
    let zh: i64 = digits[..2].parse().ok()?;
    let zm: i64 = digits[2..].parse().ok()?;
    let local = Timestamp::from_ymdhms(year, month, day, hour, minute, second);
    Some(local.plus_secs(-sign * (zh * 3600 + zm * 60)))
}

fn month_number(name: &str) -> Option<u8> {
    const MONTHS: [&str; 12] = [
        "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
    ];
    let lower = name.to_ascii_lowercase();
    MONTHS
        .iter()
        .position(|m| *m == lower)
        .and_then(|i| u8::try_from(i + 1).ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    const RAW: &str = "Message-ID: <m1@example.com>\r\n\
From: \"Bob Smith\" <BOB@example.com>\r\n\
To: alice@example.com\r\n\
Subject: =?UTF-8?B?Q2Fmw6k=?= receipts\r\n\
Date: Mon, 14 Dec 2026 09:30:00 -0500\r\n\
References: <root@example.com> <mid@example.com>\r\n\
In-Reply-To: <mid@example.com>\r\n\
MIME-Version: 1.0\r\n\
Content-Type: multipart/mixed; boundary=\"b1\"\r\n\
\r\n\
--b1\r\n\
Content-Type: text/plain; charset=utf-8\r\n\
\r\n\
Receipt attached for the Denver trip.\r\n\
--b1\r\n\
Content-Type: application/pdf; name=\"receipt.pdf\"\r\n\
Content-Disposition: attachment; filename=\"receipt.pdf\"\r\n\
Content-Transfer-Encoding: base64\r\n\
\r\n\
JVBERi0xLjQK\r\n\
--b1--\r\n";

    fn ctx(tenant: &TenantKey) -> MessageContext<'_> {
        MessageContext {
            tenant,
            account: "ALICE@example.com",
            folder: "INBOX",
            uidvalidity: 9,
            provider: "fastmail",
            max_body_chars: 1000,
            now: Timestamp::from_unix_secs(2_000_000_000),
        }
    }

    #[test]
    fn normalizes_headers_thread_and_attachments() {
        let tenant = TenantKey::owner("mail");
        let fetched = FetchedMessage {
            uid: 42,
            internal_date: None,
            size: Some(u32::try_from(RAW.len()).expect("len")),
            raw: RAW.as_bytes().to_vec(),
        };
        let event = normalize_message(&ctx(&tenant), &fetched);
        assert_eq!(event.external_id, "m1@example.com");
        assert_eq!(event.account, "alice@example.com");
        assert_eq!(event.thread_key.as_deref(), Some("root@example.com"));
        assert_eq!(event.sender_key.as_deref(), Some("bob@example.com"));
        assert_eq!(event.headers["subject"], "Café receipts");
        assert_eq!(event.headers["from"], "Bob Smith <BOB@example.com>");
        assert_eq!(event.headers["in_reply_to"], "mid@example.com");
        assert_eq!(event.body, "Receipt attached for the Denver trip.");
        assert_eq!(
            event.occurred_at_utc,
            Timestamp::from_ymdhms(2026, 12, 14, 14, 30, 0)
        );
        assert_eq!(event.attachments.len(), 1);
        assert_eq!(event.attachments[0].mime_type, "application/pdf");
        assert_eq!(
            event.attachments[0].filename.as_deref(),
            Some("receipt.pdf")
        );
        event.validate().expect("valid");

        let summary = summarize_message(&fetched, 10);
        assert_eq!(summary["subject"], "Café receipts");
        assert_eq!(summary["snippet"], "Receipt at");
    }

    #[test]
    fn falls_back_without_message_id_and_truncates() {
        let tenant = TenantKey::owner("mail");
        let raw = "From: bob@example.com\r\nSubject: hi\r\n\r\nabcdefghij\r\n";
        let fetched = FetchedMessage {
            uid: 7,
            internal_date: Some("14-Dec-2026 09:30:00 -0500".to_owned()),
            size: Some(10_000),
            raw: raw.as_bytes().to_vec(),
        };
        let mut c = ctx(&tenant);
        c.max_body_chars = 4;
        let event = normalize_message(&c, &fetched);
        assert_eq!(event.external_id, "INBOX:9:7");
        assert_eq!(event.body, "abcd");
        assert_eq!(event.metadata["body_truncated"], Value::Bool(true));
        assert_eq!(event.metadata["message_truncated"], Value::Bool(true));
        assert_eq!(
            event.occurred_at_utc,
            Timestamp::from_ymdhms(2026, 12, 14, 14, 30, 0)
        );
        assert_eq!(parse_internal_date("garbage"), None);
    }
}
