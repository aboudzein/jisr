//! Pure `RFC 5322` / `MIME` composition for `send_email` and `create_draft`.
//!
//! Every header value is validated against line breaks before rendering (no header
//! injection), non-`ASCII` text uses `RFC 2047` encoded words, bodies are `UTF-8` in
//! base64, and the `Message-ID` is derived from the action's idempotency key so a
//! retried action renders a byte-identical message.

use std::fmt::Write as _;
use std::time::{Duration, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use opensecond_connector_core::{ConnectorError, TenantKey, Timestamp};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::config::{has_line_break, is_plausible_address};

/// Maximum recipients (`to` + `cc` + `bcc`) per message.
pub const MAX_RECIPIENTS: usize = 100;

/// Maximum body size accepted from an action payload, in bytes.
pub const MAX_BODY_BYTES: usize = 5 * 1024 * 1024;

/// An outgoing message ready to render.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutgoingMessage {
    /// Sender address.
    pub from: String,
    /// Optional sender display name.
    pub display_name: Option<String>,
    /// `To` recipients.
    pub to: Vec<String>,
    /// `Cc` recipients.
    pub cc: Vec<String>,
    /// `Bcc` recipients (envelope only, never rendered).
    pub bcc: Vec<String>,
    /// Subject line.
    pub subject: String,
    /// Plain-text body.
    pub text_body: String,
    /// Optional `HTML` alternative.
    pub html_body: Option<String>,
    /// `In-Reply-To` message id (without angle brackets).
    pub in_reply_to: Option<String>,
    /// `References` message ids (without angle brackets).
    pub references: Vec<String>,
    /// `Message-ID` (without angle brackets).
    pub message_id: String,
    /// `Date` header value.
    pub date: Timestamp,
}

impl OutgoingMessage {
    /// Parses an action payload.
    ///
    /// Recognized keys: `to`, `cc`, `bcc` (string or array), `subject`, `body` (or `text`),
    /// `html`, `in_reply_to`, `references` (string or array). `require_recipient` makes an
    /// empty recipient list an error (sending); drafts may have none.
    ///
    /// # Errors
    ///
    /// Returns [`ConnectorError::fatal`] for malformed addresses, line breaks in header
    /// text, too many recipients, or an oversized body.
    pub fn from_payload(
        payload: &Value,
        from: &str,
        display_name: Option<&str>,
        message_id: String,
        date: Timestamp,
        require_recipient: bool,
    ) -> Result<Self, ConnectorError> {
        if !payload.is_object() {
            return Err(ConnectorError::fatal(
                "mail action payload must be a JSON object",
            ));
        }
        let to = address_list(payload.get("to"), "to")?;
        let cc = address_list(payload.get("cc"), "cc")?;
        let bcc = address_list(payload.get("bcc"), "bcc")?;
        let total = to.len() + cc.len() + bcc.len();
        if require_recipient && total == 0 {
            return Err(ConnectorError::fatal(
                "send_email requires at least one recipient",
            ));
        }
        if total > MAX_RECIPIENTS {
            return Err(ConnectorError::fatal(format!(
                "too many recipients ({total} > {MAX_RECIPIENTS})"
            )));
        }
        let subject = optional_str(payload, "subject")?.unwrap_or_default();
        if has_line_break(&subject) {
            return Err(ConnectorError::fatal(
                "subject must not contain line breaks",
            ));
        }
        let text_body = optional_str(payload, "body")?
            .or(optional_str(payload, "text")?)
            .unwrap_or_default();
        let html_body = optional_str(payload, "html")?;
        if text_body.len() + html_body.as_ref().map_or(0, String::len) > MAX_BODY_BYTES {
            return Err(ConnectorError::fatal(format!(
                "message body exceeds {MAX_BODY_BYTES} bytes"
            )));
        }
        let in_reply_to = optional_str(payload, "in_reply_to")?
            .map(|id| clean_message_id(&id))
            .transpose()?
            .filter(|id| !id.is_empty());
        let references = string_list(payload.get("references"), "references")?
            .iter()
            .flat_map(|item| {
                item.split_ascii_whitespace()
                    .map(str::to_owned)
                    .collect::<Vec<_>>()
            })
            .map(|id| clean_message_id(&id))
            .collect::<Result<Vec<_>, _>>()?;
        if let Some(name) = display_name {
            if has_line_break(name) {
                return Err(ConnectorError::fatal(
                    "display name must not contain line breaks",
                ));
            }
        }
        Ok(Self {
            from: from.to_owned(),
            display_name: display_name
                .map(str::to_owned)
                .filter(|n| !n.trim().is_empty()),
            to,
            cc,
            bcc,
            subject,
            text_body,
            html_body,
            in_reply_to,
            references,
            message_id,
            date,
        })
    }

    /// Every envelope recipient (`to`, `cc`, `bcc`), de-duplicated case-insensitively.
    pub fn envelope_recipients(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for addr in self.to.iter().chain(&self.cc).chain(&self.bcc) {
            if !out.iter().any(|a| a.eq_ignore_ascii_case(addr)) {
                out.push(addr.clone());
            }
        }
        out
    }

    /// Renders the message as `CRLF`-terminated `RFC 5322` bytes.
    pub fn render(&self) -> Vec<u8> {
        let mut out = String::new();
        push_header(&mut out, "Date", &rfc5322_date(self.date));
        let from = match &self.display_name {
            Some(name) => format!("{} <{}>", encode_phrase(name), self.from),
            None => self.from.clone(),
        };
        push_header(&mut out, "From", &from);
        if !self.to.is_empty() {
            push_header(&mut out, "To", &self.to.join(", "));
        }
        if !self.cc.is_empty() {
            push_header(&mut out, "Cc", &self.cc.join(", "));
        }
        push_header(&mut out, "Subject", &encode_text(&self.subject));
        push_header(&mut out, "Message-ID", &format!("<{}>", self.message_id));
        if let Some(parent) = &self.in_reply_to {
            push_header(&mut out, "In-Reply-To", &format!("<{parent}>"));
        }
        let mut refs = self.references.clone();
        if let Some(parent) = &self.in_reply_to {
            if !refs.contains(parent) {
                refs.push(parent.clone());
            }
        }
        if !refs.is_empty() {
            let joined = refs
                .iter()
                .map(|r| format!("<{r}>"))
                .collect::<Vec<_>>()
                .join("\r\n ");
            push_header(&mut out, "References", &joined);
        }
        push_header(&mut out, "MIME-Version", "1.0");
        match &self.html_body {
            None => {
                push_header(&mut out, "Content-Type", "text/plain; charset=\"utf-8\"");
                push_header(&mut out, "Content-Transfer-Encoding", "base64");
                out.push_str("\r\n");
                out.push_str(&base64_lines(self.text_body.as_bytes()));
            }
            Some(html) => {
                let boundary = format!("=_os_{}", &short_hash(&self.message_id)[..16]);
                push_header(
                    &mut out,
                    "Content-Type",
                    &format!("multipart/alternative; boundary=\"{boundary}\""),
                );
                out.push_str("\r\n");
                for (ctype, body) in [("text/plain", &self.text_body), ("text/html", html)] {
                    let _ = write!(out, "--{boundary}\r\n");
                    let _ = write!(
                        out,
                        "Content-Type: {ctype}; charset=\"utf-8\"\r\nContent-Transfer-Encoding: base64\r\n\r\n"
                    );
                    out.push_str(&base64_lines(body.as_bytes()));
                }
                let _ = write!(out, "--{boundary}--\r\n");
            }
        }
        out.into_bytes()
    }
}

/// Deterministic `Message-ID` (without brackets) for `(tenant, idempotency_key)` at `from`'s domain.
pub fn deterministic_message_id(tenant: &TenantKey, idempotency_key: &str, from: &str) -> String {
    let domain = from
        .rsplit_once('@')
        .map(|(_, d)| d.trim())
        .filter(|d| !d.is_empty())
        .unwrap_or("localhost");
    let digest = short_hash(&format!("{tenant}\n{idempotency_key}"));
    format!("{}@{domain}", &digest[..32])
}

fn short_hash(input: &str) -> String {
    Sha256::digest(input.as_bytes())
        .iter()
        .fold(String::with_capacity(64), |mut acc, b| {
            let _ = write!(acc, "{b:02x}");
            acc
        })
}

fn push_header(out: &mut String, name: &str, value: &str) {
    out.push_str(name);
    out.push_str(": ");
    out.push_str(value);
    out.push_str("\r\n");
}

fn base64_lines(bytes: &[u8]) -> String {
    let encoded = STANDARD.encode(bytes);
    let mut out = String::with_capacity(encoded.len() + encoded.len() / 76 * 2 + 2);
    for chunk in encoded.as_bytes().chunks(76) {
        out.push_str(std::str::from_utf8(chunk).unwrap_or_default());
        out.push_str("\r\n");
    }
    out
}

/// `RFC 5322` date in `UTC` (`Mon, 14 Dec 2026 14:30:00 +0000`).
pub fn rfc5322_date(ts: Timestamp) -> String {
    let secs = u64::try_from(ts.unix_secs()).unwrap_or(0);
    let http = httpdate::fmt_http_date(UNIX_EPOCH + Duration::from_secs(secs));
    http.strip_suffix("GMT")
        .map_or(http.clone(), |head| format!("{head}+0000"))
}

/// Encodes unstructured header text, using `RFC 2047` `B` encoded words for non-`ASCII`.
fn encode_text(text: &str) -> String {
    if text.is_ascii() {
        return text.to_owned();
    }
    encoded_words(text)
}

/// Encodes a display-name phrase: atoms as-is, specials quoted, non-`ASCII` as encoded words.
fn encode_phrase(name: &str) -> String {
    if !name.is_ascii() {
        return encoded_words(name);
    }
    if name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == ' ' || "!#$%&'*+-/=?^_`{|}~".contains(c))
    {
        return name.to_owned();
    }
    format!("\"{}\"", name.replace('\\', "\\\\").replace('"', "\\\""))
}

fn encoded_words(text: &str) -> String {
    let mut words = Vec::new();
    let mut chunk = String::new();
    for ch in text.chars() {
        if chunk.len() + ch.len_utf8() > 45 {
            words.push(format!("=?UTF-8?B?{}?=", STANDARD.encode(chunk.as_bytes())));
            chunk.clear();
        }
        chunk.push(ch);
    }
    if !chunk.is_empty() {
        words.push(format!("=?UTF-8?B?{}?=", STANDARD.encode(chunk.as_bytes())));
    }
    words.join("\r\n ")
}

fn optional_str(payload: &Value, key: &str) -> Result<Option<String>, ConnectorError> {
    match payload.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(ConnectorError::fatal(format!("`{key}` must be a string"))),
    }
}

fn string_list(value: Option<&Value>, key: &str) -> Result<Vec<String>, ConnectorError> {
    match value {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::String(s)) => Ok(s
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect()),
        Some(Value::Array(items)) => items
            .iter()
            .map(|item| {
                item.as_str().map(|s| s.trim().to_owned()).ok_or_else(|| {
                    ConnectorError::fatal(format!("`{key}` entries must be strings"))
                })
            })
            .filter(|r| r.as_ref().map_or(true, |s| !s.is_empty()))
            .collect(),
        Some(_) => Err(ConnectorError::fatal(format!(
            "`{key}` must be a string or an array of strings"
        ))),
    }
}

fn address_list(value: Option<&Value>, key: &str) -> Result<Vec<String>, ConnectorError> {
    let list = string_list(value, key)?;
    for addr in &list {
        if !is_plausible_address(addr) {
            return Err(ConnectorError::fatal(format!(
                "`{key}` contains an invalid address `{addr}` (use bare name@domain addresses)"
            )));
        }
    }
    Ok(list)
}

fn clean_message_id(raw: &str) -> Result<String, ConnectorError> {
    let id = raw
        .trim()
        .trim_start_matches('<')
        .trim_end_matches('>')
        .trim();
    if id
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || c == '<' || c == '>')
    {
        return Err(ConnectorError::fatal(format!("invalid message id `{raw}`")));
    }
    Ok(id.to_owned())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn base(payload: &Value) -> Result<OutgoingMessage, ConnectorError> {
        OutgoingMessage::from_payload(
            payload,
            "alice@example.com",
            Some("Alice Martin"),
            "abc@example.com".to_owned(),
            Timestamp::from_ymdhms(2026, 12, 14, 14, 30, 0),
            true,
        )
    }

    #[test]
    fn renders_plain_message_round_trip() {
        let msg = base(&json!({
            "to": ["bob@example.com"],
            "cc": "carol@example.com, dave@example.com",
            "bcc": ["erin@example.com", "BOB@example.com"],
            "subject": "Café plans for Saturday",
            "body": "See you at 10.\nBring the snow shovel.",
            "in_reply_to": "<parent@example.com>"
        }))
        .expect("payload");
        assert_eq!(msg.envelope_recipients().len(), 4);
        let raw = msg.render();
        let text = String::from_utf8(raw.clone()).expect("ascii");
        assert!(text.starts_with("Date: Mon, 14 Dec 2026 14:30:00 +0000\r\n"));
        assert!(text.contains("From: Alice Martin <alice@example.com>\r\n"));
        assert!(
            !text.contains("erin@example.com"),
            "bcc must not be rendered"
        );
        assert!(text.contains("Message-ID: <abc@example.com>\r\n"));
        assert!(text.contains("References: <parent@example.com>\r\n"));

        let parsed = mail_parser::MessageParser::default()
            .parse(&raw)
            .expect("parse");
        assert_eq!(parsed.subject(), Some("Café plans for Saturday"));
        assert_eq!(
            parsed.body_text(0).as_deref(),
            Some("See you at 10.\nBring the snow shovel.")
        );
        assert_eq!(parsed.message_id(), Some("abc@example.com"));
    }

    #[test]
    fn renders_alternative_and_rejects_injection() {
        let msg = base(&json!({
            "to": "bob@example.com",
            "subject": "Hi",
            "body": "plain",
            "html": "<p>rich</p>"
        }))
        .expect("payload");
        let raw = msg.render();
        let parsed = mail_parser::MessageParser::default()
            .parse(&raw)
            .expect("parse");
        assert_eq!(parsed.body_html(0).as_deref(), Some("<p>rich</p>"));

        assert!(
            base(&json!({"to": "bob@example.com", "subject": "x\r\nBcc: eve@example.com"}))
                .is_err()
        );
        assert!(base(&json!({"to": "Bob <bob@example.com>"})).is_err());
        assert!(base(&json!({"subject": "nobody"})).is_err());
        assert!(base(&json!({"to": "bob@example.com", "in_reply_to": "a b"})).is_err());
    }

    #[test]
    fn message_id_is_deterministic() {
        let tenant = TenantKey::owner("mail");
        let a = deterministic_message_id(&tenant, "key-1", "alice@example.com");
        let b = deterministic_message_id(&tenant, "key-1", "alice@example.com");
        let c = deterministic_message_id(&tenant, "key-2", "alice@example.com");
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert!(a.ends_with("@example.com"));
        assert_eq!(encode_phrase("O'Brien, Pat"), "\"O'Brien, Pat\"");
        assert!(encoded_words(&"é".repeat(40)).contains("\r\n "));
    }
}
