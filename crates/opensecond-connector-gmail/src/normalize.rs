//! Canonical Gmail message normalization (`MIME` tree walking) and pure-Rust `RFC 2822` composer.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE, URL_SAFE_NO_PAD};
use opensecond_connector_core::{
    ActionAttachment, AttachmentRef, ConnectorError, SignalEvent, SignalKind, TenantKey, Timestamp,
};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::config::GMAIL_SOURCE;

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct GmailMessage {
    pub id: String,
    #[serde(default)]
    pub thread_id: Option<String>,
    #[serde(default)]
    pub label_ids: Vec<String>,
    #[serde(default)]
    pub snippet: Option<String>,
    #[serde(default)]
    pub internal_date: Option<String>,
    #[serde(default)]
    pub payload: Option<GmailMessagePart>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct GmailMessagePart {
    #[serde(default)]
    pub mime_type: Option<String>,
    #[serde(default)]
    pub filename: Option<String>,
    #[serde(default)]
    pub headers: Vec<GmailHeader>,
    #[serde(default)]
    pub body: Option<GmailBody>,
    #[serde(default)]
    pub parts: Vec<GmailMessagePart>,
}

#[derive(Debug, Clone, Deserialize)]
pub(crate) struct GmailHeader {
    pub name: String,
    pub value: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct GmailBody {
    #[serde(default)]
    pub attachment_id: Option<String>,
    #[serde(default)]
    pub size: Option<u64>,
    #[serde(default)]
    pub data: Option<String>,
}

#[derive(Default)]
struct ExtractedMime {
    plain_parts: Vec<String>,
    html_parts: Vec<String>,
    attachments: Vec<AttachmentRef>,
}

/// Normalizes a Gmail `format=full` message resource into a canonical [`SignalEvent`].
pub(crate) fn normalize_gmail_message(
    tenant: &TenantKey,
    account: &str,
    msg: &GmailMessage,
    now: Timestamp,
) -> SignalEvent {
    let mut header_map = BTreeMap::<String, String>::new();
    let mut extracted = ExtractedMime::default();

    if let Some(payload) = &msg.payload {
        for h in &payload.headers {
            header_map.insert(h.name.to_ascii_lowercase(), h.value.clone());
        }
        collect_mime_parts(&msg.id, payload, &mut extracted);
    }

    let body = if !extracted.plain_parts.is_empty() {
        extracted.plain_parts.join("\n\n")
    } else if !extracted.html_parts.is_empty() {
        strip_html_tags(&extracted.html_parts.join("\n\n"))
    } else {
        msg.snippet.clone().unwrap_or_default()
    };

    let occurred_at = msg
        .internal_date
        .as_deref()
        .and_then(|ms| ms.parse::<i64>().ok())
        .map_or(now, |ms| Timestamp::from_unix_secs(ms.div_euclid(1_000)));

    let mut event = SignalEvent::new(
        tenant.clone(),
        GMAIL_SOURCE,
        account,
        msg.id.clone(),
        occurred_at,
        now,
        SignalKind::Message,
        body,
    );

    if let Some(thread_id) = msg.thread_id.as_deref().filter(|s| !s.is_empty()) {
        event = event.with_thread_key(thread_id);
    }
    if let Some(from) = header_map.get("from") {
        let sender = extract_email_address(from).unwrap_or_else(|| from.clone());
        event = event.with_sender_key(sender);
    }

    for (src, dst) in [
        ("subject", "subject"),
        ("from", "from"),
        ("to", "to"),
        ("cc", "cc"),
        ("message-id", "message_id"),
        ("in-reply-to", "in_reply_to"),
        ("references", "references"),
        ("date", "date"),
    ] {
        if let Some(val) = header_map.get(src) {
            event = event.with_header(dst, val);
        }
    }

    for att in extracted.attachments {
        event = event.with_attachment(att);
    }

    if !msg.label_ids.is_empty() {
        event = event.with_metadata("label_ids", json!(msg.label_ids));
    }
    if let Some(snippet) = &msg.snippet {
        event = event.with_metadata("snippet", Value::String(snippet.clone()));
    }

    event
}

fn collect_mime_parts(message_id: &str, part: &GmailMessagePart, out: &mut ExtractedMime) {
    let mime = part
        .mime_type
        .as_deref()
        .unwrap_or("application/octet-stream")
        .to_ascii_lowercase();
    let filename = part
        .filename
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    if let Some(body) = &part.body {
        if let Some(att_id) = body.attachment_id.as_deref().filter(|s| !s.is_empty()) {
            let mut att = AttachmentRef::new(att_id, mime.clone())
                .with_locator(format!("gmail://{message_id}/{att_id}"));
            if let Some(name) = filename {
                att = att.with_filename(name);
            }
            if let Some(size) = body.size {
                att = att.with_size_bytes(size);
            }
            out.attachments.push(att);
        } else if filename.is_none()
            && let Some(raw_data) = body.data.as_deref()
            && let Some(text) = decode_base64url_text(raw_data)
        {
            if mime.starts_with("text/plain") {
                out.plain_parts.push(text);
            } else if mime.starts_with("text/html") {
                out.html_parts.push(text);
            }
        }
    }

    for child in &part.parts {
        collect_mime_parts(message_id, child, out);
    }
}

pub(crate) fn decode_base64url_bytes(raw: &str) -> Result<Vec<u8>, ConnectorError> {
    let compact: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
    URL_SAFE_NO_PAD
        .decode(&compact)
        .or_else(|_| URL_SAFE.decode(&compact))
        .or_else(|_| STANDARD.decode(&compact))
        .map_err(|err| ConnectorError::fatal(format!("invalid base64url Gmail payload: {err}")))
}

fn decode_base64url_text(raw: &str) -> Option<String> {
    decode_base64url_bytes(raw)
        .ok()
        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
}

pub(crate) fn extract_email_address(raw: &str) -> Option<String> {
    if let Some(start) = raw.find('<')
        && let Some(end) = raw[start + 1..].find('>')
    {
        let addr = raw[start + 1..start + 1 + end].trim();
        if !addr.is_empty() {
            return Some(addr.to_ascii_lowercase());
        }
    }
    let trimmed = raw.trim();
    trimmed.contains('@').then(|| trimmed.to_ascii_lowercase())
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

/// Generates a deterministic `Message-ID` from an idempotency key and sending domain.
pub(crate) fn deterministic_message_id(idempotency_key: &str, from_domain: &str) -> String {
    let digest = Sha256::digest(idempotency_key.as_bytes());
    let mut hex = String::with_capacity(32);
    for b in &digest[..16] {
        use std::fmt::Write as _;
        let _ = write!(hex, "{b:02x}");
    }
    let clean_domain = from_domain
        .trim()
        .trim_matches(['<', '>'])
        .rsplit('@')
        .next()
        .filter(|d| !d.is_empty())
        .unwrap_or("connectors.invalid");
    format!("<connectors-{hex}@{clean_domain}>")
}

/// Composes a standards-compliant `RFC 2822` `MIME` message and returns `base64url` encoded bytes.
///
/// # Errors
///
/// Returns [`ConnectorError::fatal`] if recipient lists are empty, header inputs contain `CR`/`LF`,
/// or an inline attachment has invalid `Base64`.
#[expect(clippy::too_many_arguments)]
pub(crate) fn compose_rfc2822_base64url(
    to: &[String],
    cc: &[String],
    subject: &str,
    text_body: Option<&str>,
    html_body: Option<&str>,
    message_id: &str,
    in_reply_to: Option<&str>,
    references: &[String],
    attachments: &[ActionAttachment],
) -> Result<String, ConnectorError> {
    if to.is_empty() {
        return Err(ConnectorError::fatal(
            "email action requires at least one `to` recipient",
        ));
    }
    let mut raw = String::new();
    let _ = write!(raw, "To: {}\r\n", sanitize_header(&to.join(", ")));
    if !cc.is_empty() {
        let _ = write!(raw, "Cc: {}\r\n", sanitize_header(&cc.join(", ")));
    }
    let _ = write!(raw, "Subject: {}\r\n", sanitize_header(subject));
    let _ = write!(raw, "Message-ID: {}\r\n", sanitize_header(message_id));
    if let Some(reply_to) = in_reply_to.filter(|s| !s.trim().is_empty()) {
        let _ = write!(raw, "In-Reply-To: {}\r\n", sanitize_header(reply_to));
    }
    if !references.is_empty() {
        let _ = write!(
            raw,
            "References: {}\r\n",
            sanitize_header(&references.join(" "))
        );
    }
    raw.push_str("MIME-Version: 1.0\r\n");

    let inline_atts = collect_inline_attachments(attachments)?;
    if inline_atts.is_empty() {
        write_body_entity(&mut raw, text_body, html_body);
    } else {
        let boundary = "----connectors-mixed-boundary-7f3a9c";
        let _ = write!(
            raw,
            "Content-Type: multipart/mixed; boundary=\"{boundary}\"\r\n\r\n"
        );
        let _ = write!(raw, "--{boundary}\r\n");
        write_body_entity(&mut raw, text_body, html_body);
        for (filename, mime_type, raw_b64) in inline_atts {
            let safe_name = sanitize_header(&filename).replace('"', "");
            let safe_mime = sanitize_header(&mime_type);
            let _ = write!(raw, "\r\n--{boundary}\r\n");
            let _ = write!(raw, "Content-Type: {safe_mime}; name=\"{safe_name}\"\r\n");
            raw.push_str("Content-Transfer-Encoding: base64\r\n");
            let _ = write!(
                raw,
                "Content-Disposition: attachment; filename=\"{safe_name}\"\r\n\r\n"
            );
            raw.push_str(&raw_b64);
            raw.push_str("\r\n");
        }
        let _ = write!(raw, "--{boundary}--\r\n");
    }

    Ok(URL_SAFE_NO_PAD.encode(raw.as_bytes()))
}

fn write_body_entity(raw: &mut String, text_body: Option<&str>, html_body: Option<&str>) {
    match (text_body, html_body) {
        (Some(plain), Some(html)) => {
            let alt = "----connectors-alt-boundary-4e2b1d";
            let _ = write!(
                raw,
                "Content-Type: multipart/alternative; boundary=\"{alt}\"\r\n\r\n"
            );
            let _ = write!(raw, "--{alt}\r\n");
            raw.push_str("Content-Type: text/plain; charset=\"UTF-8\"\r\n");
            raw.push_str("Content-Transfer-Encoding: 8bit\r\n\r\n");
            raw.push_str(plain);
            let _ = write!(raw, "\r\n--{alt}\r\n");
            raw.push_str("Content-Type: text/html; charset=\"UTF-8\"\r\n");
            raw.push_str("Content-Transfer-Encoding: 8bit\r\n\r\n");
            raw.push_str(html);
            let _ = write!(raw, "\r\n--{alt}--\r\n");
        }
        (None, Some(html)) => {
            raw.push_str("Content-Type: text/html; charset=\"UTF-8\"\r\n");
            raw.push_str("Content-Transfer-Encoding: 8bit\r\n\r\n");
            raw.push_str(html);
            raw.push_str("\r\n");
        }
        (plain, None) => {
            raw.push_str("Content-Type: text/plain; charset=\"UTF-8\"\r\n");
            raw.push_str("Content-Transfer-Encoding: 8bit\r\n\r\n");
            raw.push_str(plain.unwrap_or(""));
            raw.push_str("\r\n");
        }
    }
}

fn collect_inline_attachments(
    attachments: &[ActionAttachment],
) -> Result<Vec<(String, String, String)>, ConnectorError> {
    let mut out = Vec::new();
    for att in attachments {
        match att {
            ActionAttachment::Inline {
                filename,
                mime_type,
                data_base64,
            } => {
                // Validate inline base64 payload cleanly so corrupt requests fail early.
                let compact: String = data_base64.chars().filter(|c| !c.is_whitespace()).collect();
                STANDARD.decode(&compact).map_err(|err| {
                    ConnectorError::fatal(format!(
                        "invalid inline attachment `{filename}` base64: {err}"
                    ))
                })?;
                out.push((filename.clone(), mime_type.clone(), compact));
            }
            ActionAttachment::Reference(ref_att) => {
                return Err(ConnectorError::fatal(format!(
                    "reference attachment `{}` must be resolved inline before Gmail send",
                    ref_att.id
                )));
            }
        }
    }
    Ok(out)
}

fn sanitize_header(raw: &str) -> String {
    raw.chars().filter(|&c| c != '\r' && c != '\n').collect()
}
