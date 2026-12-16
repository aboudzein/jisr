//! Minimal, bounded `IMAP4rev1` client (RFC 3501) generic over any async byte stream.
//!
//! Only the commands the connector needs are implemented: `LOGIN`, `STARTTLS` (driven by
//! [`crate::NetworkMailTransport`]), `LIST`, `STATUS`, `EXAMINE`, `FETCH`, `UID FETCH`,
//! `UID SEARCH`, `APPEND`, and `LOGOUT`. Every line and literal is size-capped and every
//! read or write runs under a deadline. Because the client is generic over the stream,
//! its tests drive it over an in-memory duplex pipe with a scripted server.

use std::collections::BTreeMap;

use base64::Engine as _;
use base64::alphabet::IMAP_MUTF7;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use opensecond_connector_core::{BoxFuture, ConnectorError};
use tokio::io::{AsyncRead, AsyncWrite, BufReader};

use crate::transport::{
    FetchedMessage, ImapSession, MailCredentials, MailboxInfo, MailboxStatus, SearchQuery,
    SessionLimits,
};
use crate::wire::{read_exact, read_line, trim_crlf, write_all};

const PROTO: &str = "IMAP";
const FETCH_CHUNK: usize = 50;

/// A command argument: inline text or a synchronizing literal.
#[derive(Debug, Clone)]
pub(crate) enum Arg {
    Text(String),
    Literal(Vec<u8>),
}

/// Completed command: untagged responses plus the tagged status text.
#[derive(Debug, Default)]
pub(crate) struct Completion {
    pub untagged: Vec<Vec<u8>>,
    pub text: String,
}

/// `IMAP` client over a buffered stream.
pub(crate) struct ImapClient<S> {
    stream: BufReader<S>,
    next_tag: u32,
    limits: SessionLimits,
}

impl<S> std::fmt::Debug for ImapClient<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ImapClient")
            .field("next_tag", &self.next_tag)
            .finish_non_exhaustive()
    }
}

/// Server greeting kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Greeting {
    Ok,
    PreAuth,
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send> ImapClient<S> {
    /// Wraps `stream` without reading anything.
    pub(crate) fn new(stream: S, limits: SessionLimits) -> Self {
        Self {
            stream: BufReader::new(stream),
            next_tag: 1,
            limits,
        }
    }

    /// Reads the server greeting.
    pub(crate) async fn read_greeting(&mut self) -> Result<Greeting, ConnectorError> {
        let line = self.read_response().await?;
        let text = String::from_utf8_lossy(trim_crlf(&line)).into_owned();
        let upper = text.to_ascii_uppercase();
        if upper.starts_with("* OK") {
            Ok(Greeting::Ok)
        } else if upper.starts_with("* PREAUTH") {
            Ok(Greeting::PreAuth)
        } else if upper.starts_with("* BYE") {
            Err(ConnectorError::transient(format!(
                "IMAP server refused the connection: {text}"
            )))
        } else {
            Err(ConnectorError::transient(format!(
                "unexpected IMAP greeting: {text}"
            )))
        }
    }

    /// Issues `STARTTLS` and returns the raw stream for the `TLS` upgrade.
    ///
    /// Fails if the server pipelined any bytes after its `OK` (a command-injection defense).
    pub(crate) async fn starttls(mut self) -> Result<S, ConnectorError> {
        self.command(&[Arg::Text("STARTTLS".to_owned())]).await?;
        if !self.stream.buffer().is_empty() {
            return Err(ConnectorError::fatal(
                "IMAP server sent data after STARTTLS; refusing to continue",
            ));
        }
        Ok(self.stream.into_inner())
    }

    /// Authenticates with `LOGIN`.
    pub(crate) async fn login(
        &mut self,
        credentials: &MailCredentials,
    ) -> Result<(), ConnectorError> {
        let args = [
            Arg::Text("LOGIN ".to_owned()),
            astring(&credentials.username),
            Arg::Text(" ".to_owned()),
            astring(&credentials.password),
        ];
        match self.command(&args).await {
            Ok(_) => Ok(()),
            Err(err) if err.directive == opensecond_connector_core::RetryDirective::Fatal => {
                Err(ConnectorError::auth_expired(format!(
                    "IMAP login rejected for `{}`: check the app password",
                    credentials.username
                )))
            }
            Err(err) => Err(err),
        }
    }

    /// Runs one tagged command and collects its untagged responses.
    pub(crate) async fn command(&mut self, args: &[Arg]) -> Result<Completion, ConnectorError> {
        let tag = format!("A{:04}", self.next_tag);
        self.next_tag = self.next_tag.wrapping_add(1);
        let io = self.limits.io_timeout;
        let mut completion = Completion::default();

        let mut pending = format!("{tag} ").into_bytes();
        for arg in args {
            match arg {
                Arg::Text(text) => pending.extend_from_slice(text.as_bytes()),
                Arg::Literal(bytes) => {
                    pending.extend_from_slice(format!("{{{}}}\r\n", bytes.len()).as_bytes());
                    write_all(&mut self.stream, &pending, io, PROTO).await?;
                    pending.clear();
                    self.await_continuation(&tag, &mut completion).await?;
                    pending.extend_from_slice(bytes);
                }
            }
        }
        pending.extend_from_slice(b"\r\n");
        write_all(&mut self.stream, &pending, io, PROTO).await?;

        loop {
            let line = self.read_response().await?;
            if line.starts_with(b"* ") {
                check_bye(&line)?;
                completion.untagged.push(line);
            } else if line.starts_with(b"+") {
                // Unexpected continuation: ignore (servers may send idle prompts).
            } else if let Some(rest) = line.strip_prefix(tag.as_bytes()) {
                String::from_utf8_lossy(trim_crlf(rest))
                    .trim()
                    .clone_into(&mut completion.text);
                return finish(completion);
            }
        }
    }

    async fn await_continuation(
        &mut self,
        tag: &str,
        completion: &mut Completion,
    ) -> Result<(), ConnectorError> {
        loop {
            let line = self.read_response().await?;
            if line.starts_with(b"+") {
                return Ok(());
            }
            if line.starts_with(b"* ") {
                check_bye(&line)?;
                completion.untagged.push(line);
                continue;
            }
            if let Some(rest) = line.strip_prefix(tag.as_bytes()) {
                String::from_utf8_lossy(trim_crlf(rest))
                    .trim()
                    .clone_into(&mut completion.text);
                finish(std::mem::take(completion))?;
                return Err(ConnectorError::fatal(
                    "IMAP server completed a command before its literal",
                ));
            }
        }
    }

    /// Reads one logical response line, inlining any `{n}` literals it announces.
    async fn read_response(&mut self) -> Result<Vec<u8>, ConnectorError> {
        let io = self.limits.io_timeout;
        let mut out = read_line(&mut self.stream, SessionLimits::MAX_LINE_BYTES, io, PROTO).await?;
        while let Some(len) = literal_len(&out) {
            if len > self.limits.max_literal_bytes {
                return Err(ConnectorError::transient(format!(
                    "IMAP server literal of {len} bytes exceeds the {} byte cap",
                    self.limits.max_literal_bytes
                )));
            }
            let literal = read_exact(&mut self.stream, len, io, PROTO).await?;
            out.extend_from_slice(&literal);
            let rest =
                read_line(&mut self.stream, SessionLimits::MAX_LINE_BYTES, io, PROTO).await?;
            out.extend_from_slice(&rest);
            if out.len() > self.limits.max_literal_bytes + 4 * SessionLimits::MAX_LINE_BYTES {
                return Err(ConnectorError::transient(
                    "IMAP response exceeded the size cap",
                ));
            }
        }
        Ok(out)
    }

    async fn list_inner(&mut self) -> Result<Vec<MailboxInfo>, ConnectorError> {
        let done = self
            .command(&[Arg::Text("LIST \"\" \"*\"".to_owned())])
            .await?;
        let mut out = Vec::new();
        for line in &done.untagged {
            let Ok(tokens) = tokenize(&line[2..]) else {
                continue;
            };
            if let [Token::Atom(kw), Token::List(attrs), delim, name, ..] = tokens.as_slice() {
                if !kw.eq_ignore_ascii_case("LIST") {
                    continue;
                }
                let Some(raw_name) = name.as_text() else {
                    continue;
                };
                out.push(MailboxInfo {
                    name: decode_mailbox(&raw_name),
                    delimiter: delim.as_text(),
                    attributes: attrs.iter().filter_map(Token::as_text).collect(),
                });
            }
        }
        Ok(out)
    }

    async fn status_inner(&mut self, mailbox: &str) -> Result<MailboxStatus, ConnectorError> {
        let done = self
            .command(&[
                Arg::Text("STATUS ".to_owned()),
                mailbox_arg(mailbox),
                Arg::Text(" (MESSAGES UIDNEXT UIDVALIDITY UNSEEN)".to_owned()),
            ])
            .await?;
        let mut status = MailboxStatus::default();
        for line in &done.untagged {
            let Ok(tokens) = tokenize(&line[2..]) else {
                continue;
            };
            if let [Token::Atom(kw), _, Token::List(items)] = tokens.as_slice() {
                if !kw.eq_ignore_ascii_case("STATUS") {
                    continue;
                }
                for pair in items.chunks(2) {
                    let [Token::Atom(key), value] = pair else {
                        continue;
                    };
                    let value = value.as_u32();
                    match key.to_ascii_uppercase().as_str() {
                        "MESSAGES" => status.messages = value.unwrap_or(0),
                        "UIDVALIDITY" => status.uidvalidity = value.unwrap_or(0),
                        "UIDNEXT" => status.uidnext = value,
                        "UNSEEN" => status.unseen = value,
                        _ => {}
                    }
                }
            }
        }
        Ok(status)
    }

    async fn examine_inner(&mut self, mailbox: &str) -> Result<MailboxStatus, ConnectorError> {
        let done = self
            .command(&[Arg::Text("EXAMINE ".to_owned()), mailbox_arg(mailbox)])
            .await?;
        let mut status = MailboxStatus::default();
        for line in &done.untagged {
            let text = String::from_utf8_lossy(trim_crlf(&line[2..])).into_owned();
            let mut words = text.split_ascii_whitespace();
            let first = words.next().unwrap_or_default();
            let second = words.next().unwrap_or_default();
            if second.eq_ignore_ascii_case("EXISTS") {
                status.messages = first.parse().unwrap_or(0);
            } else if first.eq_ignore_ascii_case("OK") {
                if let Some(code) = response_code(&text) {
                    let mut parts = code.split_ascii_whitespace();
                    let key = parts.next().unwrap_or_default().to_ascii_uppercase();
                    let value = parts.next().and_then(|v| v.parse().ok());
                    match key.as_str() {
                        "UIDVALIDITY" => status.uidvalidity = value.unwrap_or(0),
                        "UIDNEXT" => status.uidnext = value,
                        _ => {}
                    }
                }
            }
        }
        Ok(status)
    }

    async fn uids_in_range_inner(
        &mut self,
        start: u32,
        end: u32,
    ) -> Result<Vec<u32>, ConnectorError> {
        if start == 0 || end < start {
            return Ok(Vec::new());
        }
        let done = self
            .command(&[Arg::Text(format!("FETCH {start}:{end} (UID)"))])
            .await?;
        let mut uids: Vec<u32> = parse_fetches(&done.untagged)
            .into_iter()
            .map(|f| f.uid)
            .collect();
        uids.sort_unstable();
        uids.dedup();
        Ok(uids)
    }

    async fn uids_after_inner(&mut self, last_uid: u32) -> Result<Vec<u32>, ConnectorError> {
        let from = last_uid.saturating_add(1);
        let done = self
            .command(&[Arg::Text(format!("UID SEARCH UID {from}:*"))])
            .await?;
        let mut uids: Vec<u32> = parse_search(&done.untagged)
            .into_iter()
            .filter(|uid| *uid > last_uid)
            .collect();
        uids.sort_unstable();
        uids.dedup();
        Ok(uids)
    }

    async fn search_inner(&mut self, query: &SearchQuery) -> Result<Vec<u32>, ConnectorError> {
        let mut args = vec![Arg::Text("UID SEARCH".to_owned())];
        let values = [
            query.text.as_deref(),
            query.from.as_deref(),
            query.subject.as_deref(),
            query.message_id.as_deref(),
        ];
        if values.iter().flatten().any(|v| !v.is_ascii()) {
            args.push(Arg::Text(" CHARSET UTF-8".to_owned()));
        }
        let mut any = false;
        for (key, value) in [
            ("TEXT", query.text.as_deref()),
            ("FROM", query.from.as_deref()),
            ("SUBJECT", query.subject.as_deref()),
            ("HEADER Message-ID", query.message_id.as_deref()),
        ] {
            if let Some(value) = value.filter(|v| !v.trim().is_empty()) {
                args.push(Arg::Text(format!(" {key} ")));
                args.push(astring(value));
                any = true;
            }
        }
        if let Some(since) = query.since.as_deref() {
            if !is_imap_date(since) {
                return Err(ConnectorError::fatal(format!(
                    "IMAP search `since` must look like 1-Dec-2026, got `{since}`"
                )));
            }
            args.push(Arg::Text(format!(" SINCE {since}")));
            any = true;
        }
        if !any {
            args.push(Arg::Text(" ALL".to_owned()));
        }
        let done = self.command(&args).await?;
        let mut uids = parse_search(&done.untagged);
        uids.sort_unstable();
        uids.dedup();
        Ok(uids)
    }

    async fn fetch_inner(
        &mut self,
        uids: &[u32],
        max_bytes: u32,
    ) -> Result<Vec<FetchedMessage>, ConnectorError> {
        let mut by_uid = BTreeMap::new();
        for chunk in uids.chunks(FETCH_CHUNK) {
            let set = chunk
                .iter()
                .map(u32::to_string)
                .collect::<Vec<_>>()
                .join(",");
            let done = self
                .command(&[Arg::Text(format!(
                    "UID FETCH {set} (UID INTERNALDATE RFC822.SIZE BODY.PEEK[]<0.{max_bytes}>)"
                ))])
                .await?;
            for fetched in parse_fetches(&done.untagged) {
                if let Some(raw) = fetched.body {
                    by_uid.insert(
                        fetched.uid,
                        FetchedMessage {
                            uid: fetched.uid,
                            internal_date: fetched.internal_date,
                            size: fetched.size,
                            raw,
                        },
                    );
                }
            }
        }
        Ok(uids.iter().filter_map(|uid| by_uid.remove(uid)).collect())
    }

    async fn append_inner(
        &mut self,
        mailbox: &str,
        flags: &[&str],
        raw: &[u8],
    ) -> Result<Option<u32>, ConnectorError> {
        for flag in flags {
            if !flag.starts_with('\\')
                || flag.len() < 2
                || !flag[1..].chars().all(|c| c.is_ascii_alphanumeric())
            {
                return Err(ConnectorError::fatal(format!("invalid IMAP flag `{flag}`")));
            }
        }
        let done = self
            .command(&[
                Arg::Text("APPEND ".to_owned()),
                mailbox_arg(mailbox),
                Arg::Text(format!(" ({}) ", flags.join(" "))),
                Arg::Literal(raw.to_vec()),
            ])
            .await?;
        Ok(response_code(&done.text).and_then(|code| {
            let mut parts = code.split_ascii_whitespace();
            if parts.next()?.eq_ignore_ascii_case("APPENDUID") {
                parts.nth(1)?.parse().ok()
            } else {
                None
            }
        }))
    }

    async fn logout_inner(&mut self) -> Result<(), ConnectorError> {
        match self.command(&[Arg::Text("LOGOUT".to_owned())]).await {
            Ok(_) => Ok(()),
            // Servers often close right after `* BYE`; that is a clean logout.
            Err(err) if err.message.contains("BYE") || err.message.contains("closed") => Ok(()),
            Err(err) => Err(err),
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send> ImapSession for ImapClient<S> {
    fn list_mailboxes(&mut self) -> BoxFuture<'_, Result<Vec<MailboxInfo>, ConnectorError>> {
        Box::pin(self.list_inner())
    }

    fn status<'a>(
        &'a mut self,
        mailbox: &'a str,
    ) -> BoxFuture<'a, Result<MailboxStatus, ConnectorError>> {
        Box::pin(self.status_inner(mailbox))
    }

    fn examine<'a>(
        &'a mut self,
        mailbox: &'a str,
    ) -> BoxFuture<'a, Result<MailboxStatus, ConnectorError>> {
        Box::pin(self.examine_inner(mailbox))
    }

    fn uids_in_range(
        &mut self,
        start: u32,
        end: u32,
    ) -> BoxFuture<'_, Result<Vec<u32>, ConnectorError>> {
        Box::pin(self.uids_in_range_inner(start, end))
    }

    fn uids_after(&mut self, last_uid: u32) -> BoxFuture<'_, Result<Vec<u32>, ConnectorError>> {
        Box::pin(self.uids_after_inner(last_uid))
    }

    fn search<'a>(
        &'a mut self,
        query: &'a SearchQuery,
    ) -> BoxFuture<'a, Result<Vec<u32>, ConnectorError>> {
        Box::pin(self.search_inner(query))
    }

    fn fetch<'a>(
        &'a mut self,
        uids: &'a [u32],
        max_bytes: u32,
    ) -> BoxFuture<'a, Result<Vec<FetchedMessage>, ConnectorError>> {
        Box::pin(self.fetch_inner(uids, max_bytes))
    }

    fn append<'a>(
        &'a mut self,
        mailbox: &'a str,
        flags: &'a [&'a str],
        raw: &'a [u8],
    ) -> BoxFuture<'a, Result<Option<u32>, ConnectorError>> {
        Box::pin(self.append_inner(mailbox, flags, raw))
    }

    fn logout(&mut self) -> BoxFuture<'_, Result<(), ConnectorError>> {
        Box::pin(self.logout_inner())
    }
}

fn finish(completion: Completion) -> Result<Completion, ConnectorError> {
    let upper = completion.text.to_ascii_uppercase();
    if upper.starts_with("OK") {
        return Ok(completion);
    }
    let code = response_code(&completion.text)
        .unwrap_or_default()
        .to_ascii_uppercase();
    let text = completion.text.clone();
    if upper.starts_with("NO") {
        if code.starts_with("AUTHENTICATIONFAILED")
            || code.starts_with("AUTHORIZATIONFAILED")
            || code.starts_with("EXPIRED")
        {
            return Err(ConnectorError::auth_expired(format!("IMAP {text}")));
        }
        if code.starts_with("UNAVAILABLE")
            || code.starts_with("INUSE")
            || code.starts_with("LIMIT")
            || code.starts_with("SERVERBUG")
        {
            return Err(ConnectorError::transient(format!("IMAP {text}")));
        }
        return Err(ConnectorError::fatal(format!("IMAP {text}")));
    }
    Err(ConnectorError::fatal(format!(
        "IMAP protocol error: {text}"
    )))
}

fn check_bye(line: &[u8]) -> Result<(), ConnectorError> {
    if line.len() >= 5 && line[2..5].eq_ignore_ascii_case(b"BYE") {
        return Err(ConnectorError::transient(format!(
            "IMAP server said BYE: {}",
            String::from_utf8_lossy(trim_crlf(line))
        )));
    }
    Ok(())
}

/// Returns the literal length announced at the end of `line` (`{12}\r\n` or `{12+}\r\n`).
fn literal_len(line: &[u8]) -> Option<usize> {
    let body = trim_crlf(line);
    let body = body.strip_suffix(b"}")?;
    let open = body.iter().rposition(|&b| b == b'{')?;
    let digits = &body[open + 1..];
    let digits = digits.strip_suffix(b"+").unwrap_or(digits);
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(digits).ok()?.parse().ok()
}

/// Extracts the text inside the first `[...]` response code.
fn response_code(text: &str) -> Option<&str> {
    let start = text.find('[')?;
    let end = text[start..].find(']')? + start;
    Some(&text[start + 1..end])
}

fn is_imap_date(value: &str) -> bool {
    let parts: Vec<&str> = value.split('-').collect();
    matches!(parts.as_slice(), [d, m, y]
        if (1..=2).contains(&d.len()) && d.chars().all(|c| c.is_ascii_digit())
            && m.len() == 3 && m.chars().all(|c| c.is_ascii_alphabetic())
            && y.len() == 4 && y.chars().all(|c| c.is_ascii_digit()))
}

/// Quotes `value` as an `IMAP` string, falling back to a literal for non-`ASCII` or line breaks.
pub(crate) fn astring(value: &str) -> Arg {
    if value.is_ascii() && !value.contains(['\r', '\n', '\0']) {
        let escaped = value.replace('\\', "\\\\").replace('"', "\\\"");
        Arg::Text(format!("\"{escaped}\""))
    } else {
        Arg::Literal(value.as_bytes().to_vec())
    }
}

fn mailbox_arg(name: &str) -> Arg {
    astring(&encode_mailbox(name))
}

fn mutf7_engine() -> GeneralPurpose {
    GeneralPurpose::new(
        &IMAP_MUTF7,
        GeneralPurposeConfig::new()
            .with_encode_padding(false)
            .with_decode_padding_mode(DecodePaddingMode::RequireNone)
            .with_decode_allow_trailing_bits(true),
    )
}

/// Encodes a `UTF-8` folder name as modified `UTF-7` (RFC 3501 §5.1.3).
pub(crate) fn encode_mailbox(name: &str) -> String {
    let engine = mutf7_engine();
    let mut out = String::with_capacity(name.len());
    let mut pending: Vec<u16> = Vec::new();
    let flush = |pending: &mut Vec<u16>, out: &mut String| {
        if pending.is_empty() {
            return;
        }
        let bytes: Vec<u8> = pending.iter().flat_map(|u| u.to_be_bytes()).collect();
        out.push('&');
        out.push_str(&engine.encode(bytes));
        out.push('-');
        pending.clear();
    };
    for ch in name.chars() {
        if (' '..='~').contains(&ch) {
            flush(&mut pending, &mut out);
            if ch == '&' {
                out.push_str("&-");
            } else {
                out.push(ch);
            }
        } else {
            let mut buf = [0_u16; 2];
            pending.extend_from_slice(ch.encode_utf16(&mut buf));
        }
    }
    flush(&mut pending, &mut out);
    out
}

/// Decodes a modified `UTF-7` folder name, returning the input unchanged if it is malformed.
pub(crate) fn decode_mailbox(raw: &str) -> String {
    let engine = mutf7_engine();
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(start) = rest.find('&') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        let Some(end) = after.find('-') else {
            return raw.to_owned();
        };
        let encoded = &after[..end];
        if encoded.is_empty() {
            out.push('&');
        } else {
            let Ok(bytes) = engine.decode(encoded) else {
                return raw.to_owned();
            };
            if bytes.len() % 2 != 0 {
                return raw.to_owned();
            }
            let units: Vec<u16> = bytes
                .chunks_exact(2)
                .map(|pair| u16::from_be_bytes([pair[0], pair[1]]))
                .collect();
            let Ok(decoded) = String::from_utf16(&units) else {
                return raw.to_owned();
            };
            out.push_str(&decoded);
        }
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    out
}

/// A parsed `IMAP` data item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Token {
    Atom(String),
    Str(Vec<u8>),
    List(Vec<Token>),
    Nil,
}

impl Token {
    fn as_text(&self) -> Option<String> {
        match self {
            Self::Atom(a) => Some(a.clone()),
            Self::Str(bytes) => Some(String::from_utf8_lossy(bytes).into_owned()),
            Self::List(_) | Self::Nil => None,
        }
    }

    fn as_u32(&self) -> Option<u32> {
        match self {
            Self::Atom(a) => a.parse().ok(),
            _ => None,
        }
    }
}

/// Tokenizes one response (without the leading `* `), with literals inline.
pub(crate) fn tokenize(input: &[u8]) -> Result<Vec<Token>, ConnectorError> {
    let mut pos = 0;
    let tokens = parse_seq(input, &mut pos, false)?;
    Ok(tokens)
}

fn parse_err(what: &str) -> ConnectorError {
    ConnectorError::transient(format!("malformed IMAP response: {what}"))
}

fn parse_seq(input: &[u8], pos: &mut usize, in_list: bool) -> Result<Vec<Token>, ConnectorError> {
    let mut out = Vec::new();
    loop {
        while *pos < input.len() && input[*pos] == b' ' {
            *pos += 1;
        }
        let Some(&byte) = input.get(*pos) else {
            if in_list {
                return Err(parse_err("unterminated list"));
            }
            return Ok(out);
        };
        match byte {
            b'\r' | b'\n' => {
                if in_list {
                    return Err(parse_err("unterminated list"));
                }
                return Ok(out);
            }
            b'(' => {
                *pos += 1;
                out.push(Token::List(parse_seq(input, pos, true)?));
            }
            b')' => {
                if !in_list {
                    return Err(parse_err("unbalanced `)`"));
                }
                *pos += 1;
                return Ok(out);
            }
            b'"' => out.push(Token::Str(parse_quoted(input, pos)?)),
            b'{' => out.push(Token::Str(parse_literal(input, pos)?)),
            _ => {
                let atom = parse_atom(input, pos)?;
                if atom.eq_ignore_ascii_case("NIL") {
                    out.push(Token::Nil);
                } else {
                    out.push(Token::Atom(atom));
                }
            }
        }
    }
}

fn parse_quoted(input: &[u8], pos: &mut usize) -> Result<Vec<u8>, ConnectorError> {
    *pos += 1;
    let mut out = Vec::new();
    while let Some(&byte) = input.get(*pos) {
        *pos += 1;
        match byte {
            b'\\' => {
                let escaped = *input
                    .get(*pos)
                    .ok_or_else(|| parse_err("dangling escape"))?;
                out.push(escaped);
                *pos += 1;
            }
            b'"' => return Ok(out),
            b'\r' | b'\n' => return Err(parse_err("line break in quoted string")),
            _ => out.push(byte),
        }
    }
    Err(parse_err("unterminated quoted string"))
}

fn parse_literal(input: &[u8], pos: &mut usize) -> Result<Vec<u8>, ConnectorError> {
    let close = input[*pos..]
        .iter()
        .position(|&b| b == b'}')
        .ok_or_else(|| parse_err("unterminated literal length"))?
        + *pos;
    let digits = &input[*pos + 1..close];
    let digits = digits.strip_suffix(b"+").unwrap_or(digits);
    let len: usize = std::str::from_utf8(digits)
        .ok()
        .and_then(|d| d.parse().ok())
        .ok_or_else(|| parse_err("bad literal length"))?;
    let mut start = close + 1;
    if input.get(start) == Some(&b'\r') {
        start += 1;
    }
    if input.get(start) != Some(&b'\n') {
        return Err(parse_err("literal length not followed by CRLF"));
    }
    start += 1;
    let end = start
        .checked_add(len)
        .filter(|end| *end <= input.len())
        .ok_or_else(|| parse_err("short literal"))?;
    *pos = end;
    Ok(input[start..end].to_vec())
}

fn parse_atom(input: &[u8], pos: &mut usize) -> Result<String, ConnectorError> {
    let start = *pos;
    let mut depth = 0_u32;
    while let Some(&byte) = input.get(*pos) {
        match byte {
            b'[' => depth += 1,
            b']' => depth = depth.saturating_sub(1),
            b' ' | b'(' | b')' if depth == 0 => break,
            b'\r' | b'\n' => break,
            _ => {}
        }
        *pos += 1;
    }
    if *pos == start {
        return Err(parse_err("empty atom"));
    }
    Ok(String::from_utf8_lossy(&input[start..*pos]).into_owned())
}

struct ParsedFetch {
    uid: u32,
    internal_date: Option<String>,
    size: Option<u32>,
    body: Option<Vec<u8>>,
}

fn parse_fetches(untagged: &[Vec<u8>]) -> Vec<ParsedFetch> {
    let mut out = Vec::new();
    for line in untagged {
        let Ok(tokens) = tokenize(&line[2..]) else {
            continue;
        };
        let [Token::Atom(_seq), Token::Atom(kw), Token::List(items), ..] = tokens.as_slice() else {
            continue;
        };
        if !kw.eq_ignore_ascii_case("FETCH") {
            continue;
        }
        let mut parsed = ParsedFetch {
            uid: 0,
            internal_date: None,
            size: None,
            body: None,
        };
        for pair in items.chunks(2) {
            let [Token::Atom(key), value] = pair else {
                continue;
            };
            let key = key.to_ascii_uppercase();
            if key == "UID" {
                parsed.uid = value.as_u32().unwrap_or(0);
            } else if key == "INTERNALDATE" {
                parsed.internal_date = value.as_text();
            } else if key == "RFC822.SIZE" {
                parsed.size = value.as_u32();
            } else if key.starts_with("BODY[]") {
                parsed.body = match value {
                    Token::Str(bytes) => Some(bytes.clone()),
                    _ => Some(Vec::new()),
                };
            }
        }
        if parsed.uid > 0 {
            out.push(parsed);
        }
    }
    out
}

fn parse_search(untagged: &[Vec<u8>]) -> Vec<u32> {
    let mut out = Vec::new();
    for line in untagged {
        let text = String::from_utf8_lossy(trim_crlf(&line[2..])).into_owned();
        let mut words = text.split_ascii_whitespace();
        if words
            .next()
            .is_some_and(|w| w.eq_ignore_ascii_case("SEARCH"))
        {
            out.extend(words.filter_map(|w| w.parse::<u32>().ok()));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader as TokioBufReader};

    use super::*;

    fn limits() -> SessionLimits {
        SessionLimits {
            connect_timeout: Duration::from_secs(5),
            io_timeout: Duration::from_secs(5),
            max_literal_bytes: 1024 * 1024,
        }
    }

    #[test]
    fn mutf7_round_trip() {
        for name in [
            "INBOX",
            "[Gmail]/Drafts",
            "Reçus",
            "R&D",
            "日本語/Inbox",
            "Café & Co",
        ] {
            let encoded = encode_mailbox(name);
            assert!(encoded.is_ascii(), "{encoded}");
            assert_eq!(decode_mailbox(&encoded), name);
        }
        assert_eq!(encode_mailbox("R&D"), "R&-D");
        assert_eq!(decode_mailbox("Re&AOc-us"), "Reçus");
        assert_eq!(decode_mailbox("broken&AOc"), "broken&AOc");
    }

    #[test]
    fn tokenizer_handles_lists_literals_and_brackets() {
        let raw = b"12 FETCH (UID 34 RFC822.SIZE 5 INTERNALDATE \"14-Dec-2026 09:30:00 -0500\" BODY[]<0> {5}\r\nhello FLAGS (\\Seen))\r\n";
        let tokens = tokenize(raw).expect("tokens");
        let Token::List(items) = &tokens[2] else {
            panic!("expected list");
        };
        assert_eq!(items[0], Token::Atom("UID".to_owned()));
        assert_eq!(items[6], Token::Atom("BODY[]<0>".to_owned()));
        assert_eq!(items[7], Token::Str(b"hello".to_vec()));
        let fetched = parse_fetches(&[[b"* ".as_slice(), raw].concat()]);
        assert_eq!(fetched.len(), 1);
        assert_eq!(fetched[0].uid, 34);
        assert_eq!(fetched[0].body.as_deref(), Some(b"hello".as_slice()));

        let list = tokenize(b"LIST (\\HasNoChildren \\Drafts) \"/\" \"[Gmail]/Drafts\"\r\n")
            .expect("list");
        assert_eq!(list[3], Token::Str(b"[Gmail]/Drafts".to_vec()));
        assert!(tokenize(b"LIST (unterminated\r\n").is_err());
        assert_eq!(literal_len(b"* 1 FETCH (BODY[] {42}\r\n"), Some(42));
        assert_eq!(literal_len(b"* OK done\r\n"), None);
        assert_eq!(
            response_code("OK [APPENDUID 9 77] done"),
            Some("APPENDUID 9 77")
        );
        assert!(is_imap_date("1-Dec-2026"));
        assert!(!is_imap_date("2026-12-01"));
    }

    /// Scripted server: for each expected client line prefix, reply with canned lines.
    async fn run_script(
        server: tokio::io::DuplexStream,
        greeting: &'static str,
        script: Vec<(&'static str, Vec<u8>)>,
    ) -> Vec<String> {
        let mut reader = TokioBufReader::new(server);
        reader
            .get_mut()
            .write_all(greeting.as_bytes())
            .await
            .expect("greet");
        let mut seen = Vec::new();
        for (expect, reply) in script {
            let mut line = String::new();
            reader.read_line(&mut line).await.expect("read");
            assert!(
                line.contains(expect),
                "client sent `{line}`, expected `{expect}`"
            );
            if expect == "APPEND" {
                reader
                    .get_mut()
                    .write_all(b"+ go ahead\r\n")
                    .await
                    .expect("cont");
                let len = literal_len(line.as_bytes()).expect("literal");
                let mut body = vec![0_u8; len + 2];
                tokio::io::AsyncReadExt::read_exact(&mut reader, &mut body)
                    .await
                    .expect("literal body");
                seen.push(String::from_utf8_lossy(&body).into_owned());
            }
            seen.push(line);
            reader.get_mut().write_all(&reply).await.expect("reply");
        }
        seen
    }

    #[tokio::test]
    async fn scripted_session_login_examine_fetch_append() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let body = "Subject: Hi\r\n\r\nHello Alice\r\n";
        let fetch_reply = format!(
            "* 3 FETCH (UID 103 RFC822.SIZE {len} INTERNALDATE \"14-Dec-2026 09:30:00 -0500\" BODY[]<0> {{{len}}}\r\n{body})\r\nA0006 OK done\r\n",
            len = body.len()
        );
        let script = vec![
            ("LOGIN \"alice@example.com\" \"app pass\\\"x\"", b"A0001 OK logged in\r\n".to_vec()),
            ("EXAMINE \"INBOX\"", b"* 3 EXISTS\r\n* OK [UIDVALIDITY 9] ok\r\n* OK [UIDNEXT 104] next\r\nA0002 OK [READ-ONLY] done\r\n".to_vec()),
            ("FETCH 2:3 (UID)", b"* 2 FETCH (UID 102)\r\n* 3 FETCH (UID 103)\r\nA0003 OK done\r\n".to_vec()),
            ("UID SEARCH UID 103:*", b"* SEARCH 103\r\nA0004 OK done\r\n".to_vec()),
            ("STATUS \"Re&AOc-us\"", b"* STATUS \"Re&AOc-us\" (MESSAGES 4 UIDNEXT 9 UIDVALIDITY 2 UNSEEN 1)\r\nA0005 OK done\r\n".to_vec()),
            ("UID FETCH 103", fetch_reply.into_bytes()),
            ("APPEND", b"A0007 OK [APPENDUID 9 104] appended\r\n".to_vec()),
            ("LOGOUT", b"* BYE bye\r\nA0008 OK done\r\n".to_vec()),
        ];
        let server = tokio::spawn(run_script(server_io, "* OK IMAP ready\r\n", script));

        let mut client = ImapClient::new(client_io, limits());
        assert_eq!(
            client.read_greeting().await.expect("greeting"),
            Greeting::Ok
        );
        client
            .login(&MailCredentials {
                username: "alice@example.com".to_owned(),
                password: "app pass\"x".to_owned(),
            })
            .await
            .expect("login");
        let status = client.examine("INBOX").await.expect("examine");
        assert_eq!(status.messages, 3);
        assert_eq!(status.uidvalidity, 9);
        assert_eq!(status.uidnext, Some(104));
        assert_eq!(
            client.uids_in_range(2, 3).await.expect("range"),
            vec![102, 103]
        );
        assert_eq!(client.uids_after(102).await.expect("after"), vec![103]);
        let st = client.status("Reçus").await.expect("status");
        assert_eq!((st.messages, st.unseen), (4, Some(1)));
        let fetched = client.fetch(&[103], 4096).await.expect("fetch");
        assert_eq!(fetched.len(), 1);
        assert_eq!(fetched[0].raw, body.as_bytes());
        assert!(!fetched[0].is_truncated());
        let uid = client
            .append(
                "Drafts",
                &["\\Draft", "\\Seen"],
                b"Subject: Draft\r\n\r\nBody\r\n",
            )
            .await
            .expect("append");
        assert_eq!(uid, Some(104));
        client.logout().await.expect("logout");
        let seen = server.await.expect("server");
        assert!(seen.iter().any(|l| l.contains("Subject: Draft")));
    }

    #[tokio::test]
    async fn login_failure_is_auth_expired_and_bye_is_transient() {
        let (client_io, server_io) = tokio::io::duplex(4096);
        let server = tokio::spawn(run_script(
            server_io,
            "* OK ready\r\n",
            vec![(
                "LOGIN",
                b"A0001 NO [AUTHENTICATIONFAILED] Invalid credentials\r\n".to_vec(),
            )],
        ));
        let mut client = ImapClient::new(client_io, limits());
        client.read_greeting().await.expect("greeting");
        let err = client
            .login(&MailCredentials {
                username: "alice@example.com".to_owned(),
                password: "wrong".to_owned(),
            })
            .await
            .expect_err("rejected");
        assert_eq!(
            err.directive,
            opensecond_connector_core::RetryDirective::AuthExpired
        );
        server.await.expect("server");

        let (client_io, mut server_io) = tokio::io::duplex(4096);
        server_io
            .write_all(b"* BYE too many connections\r\n")
            .await
            .expect("bye");
        let mut client = ImapClient::new(client_io, limits());
        let err = client.read_greeting().await.expect_err("bye");
        assert_eq!(
            err.directive,
            opensecond_connector_core::RetryDirective::Transient
        );
    }

    #[tokio::test]
    async fn oversize_literal_is_rejected() {
        let (client_io, mut server_io) = tokio::io::duplex(4096);
        server_io
            .write_all(b"* OK ready\r\n")
            .await
            .expect("greeting");
        let mut client = ImapClient::new(
            client_io,
            SessionLimits {
                max_literal_bytes: 10,
                ..limits()
            },
        );
        client.read_greeting().await.expect("greeting");
        let task = tokio::spawn(async move {
            let mut reader = TokioBufReader::new(server_io);
            let mut line = String::new();
            reader.read_line(&mut line).await.expect("cmd");
            reader
                .get_mut()
                .write_all(b"* 1 FETCH (UID 1 BODY[] {999999}\r\n")
                .await
                .expect("reply");
        });
        let err = client.fetch(&[1], 10).await.expect_err("too big");
        assert!(err.message.contains("cap"), "{}", err.message);
        task.await.expect("server");
    }
}
