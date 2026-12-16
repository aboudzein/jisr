//! Minimal, bounded `SMTP` submission client (RFC 5321, RFC 4954 `AUTH`, RFC 3207 `STARTTLS`)
//! generic over any async byte stream.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use opensecond_connector_core::{BoxFuture, ConnectorError};
use tokio::io::{AsyncRead, AsyncWrite, BufReader};

use crate::transport::{MailCredentials, SessionLimits, SmtpSession};
use crate::wire::{read_line, trim_crlf, write_all};

const PROTO: &str = "SMTP";
const MAX_REPLY_LINES: usize = 256;

/// One `SMTP` reply: code plus text lines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Reply {
    pub code: u16,
    pub lines: Vec<String>,
}

impl Reply {
    fn text(&self) -> String {
        self.lines.join(" ")
    }
}

/// `SMTP` client over a buffered stream.
pub(crate) struct SmtpClient<S> {
    stream: BufReader<S>,
    limits: SessionLimits,
    capabilities: Vec<String>,
    ehlo_name: String,
}

impl<S> std::fmt::Debug for SmtpClient<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SmtpClient")
            .field("capabilities", &self.capabilities)
            .finish_non_exhaustive()
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send> SmtpClient<S> {
    /// Wraps `stream` without reading anything.
    pub(crate) fn new(stream: S, limits: SessionLimits, ehlo_name: impl Into<String>) -> Self {
        Self {
            stream: BufReader::new(stream),
            limits,
            capabilities: Vec::new(),
            ehlo_name: ehlo_name.into(),
        }
    }

    /// Reads the `220` greeting.
    pub(crate) async fn read_greeting(&mut self) -> Result<(), ConnectorError> {
        let reply = self.read_reply().await?;
        expect(&reply, &[220], "greeting")
    }

    /// Sends `EHLO` and records the advertised extensions.
    pub(crate) async fn ehlo(&mut self) -> Result<(), ConnectorError> {
        let reply = self.command(&format!("EHLO {}", self.ehlo_name)).await?;
        expect(&reply, &[250], "EHLO")?;
        self.capabilities = reply
            .lines
            .iter()
            .skip(1)
            .map(|l| l.to_ascii_uppercase())
            .collect();
        Ok(())
    }

    /// Whether `EHLO` advertised `extension` (for example `"STARTTLS"`).
    pub(crate) fn supports(&self, extension: &str) -> bool {
        self.capabilities
            .iter()
            .any(|c| c.split_ascii_whitespace().next() == Some(extension))
    }

    /// Issues `STARTTLS` and returns the raw stream for the `TLS` upgrade.
    pub(crate) async fn starttls(mut self) -> Result<S, ConnectorError> {
        if !self.supports("STARTTLS") {
            return Err(ConnectorError::fatal(
                "SMTP server does not offer STARTTLS; refusing to send credentials in plaintext",
            ));
        }
        let reply = self.command("STARTTLS").await?;
        expect(&reply, &[220], "STARTTLS")?;
        if !self.stream.buffer().is_empty() {
            return Err(ConnectorError::fatal(
                "SMTP server sent data after STARTTLS; refusing to continue",
            ));
        }
        Ok(self.stream.into_inner())
    }

    /// Authenticates with `AUTH PLAIN` (preferred) or `AUTH LOGIN`.
    pub(crate) async fn authenticate(
        &mut self,
        credentials: &MailCredentials,
    ) -> Result<(), ConnectorError> {
        let mechanisms: Vec<String> = self
            .capabilities
            .iter()
            .filter_map(|c| c.strip_prefix("AUTH").map(str::to_owned))
            .flat_map(|rest| {
                rest.trim_start_matches(['=', ' '])
                    .split_ascii_whitespace()
                    .map(str::to_owned)
                    .collect::<Vec<_>>()
            })
            .collect();
        let reply = if mechanisms.iter().any(|m| m == "PLAIN") || mechanisms.is_empty() {
            let token = STANDARD.encode(format!(
                "\0{}\0{}",
                credentials.username, credentials.password
            ));
            self.command(&format!("AUTH PLAIN {token}")).await?
        } else if mechanisms.iter().any(|m| m == "LOGIN") {
            let first = self.command("AUTH LOGIN").await?;
            expect(&first, &[334], "AUTH LOGIN")?;
            let second = self
                .command(&STANDARD.encode(&credentials.username))
                .await?;
            expect(&second, &[334], "AUTH LOGIN")?;
            self.command(&STANDARD.encode(&credentials.password))
                .await?
        } else {
            return Err(ConnectorError::fatal(format!(
                "SMTP server offers no supported AUTH mechanism ({})",
                mechanisms.join(" ")
            )));
        };
        if matches!(reply.code, 535 | 534 | 530) {
            return Err(ConnectorError::auth_expired(format!(
                "SMTP login rejected for `{}`: check the app password",
                credentials.username
            )));
        }
        expect(&reply, &[235], "AUTH")
    }

    async fn send_inner(
        &mut self,
        envelope_from: &str,
        recipients: &[String],
        raw: &[u8],
    ) -> Result<(), ConnectorError> {
        if recipients.is_empty() {
            return Err(ConnectorError::fatal(
                "SMTP send requires at least one recipient",
            ));
        }
        for addr in std::iter::once(envelope_from).chain(recipients.iter().map(String::as_str)) {
            if addr.contains(['\r', '\n', '<', '>']) {
                return Err(ConnectorError::fatal(format!(
                    "invalid SMTP envelope address `{addr}`"
                )));
            }
        }
        let reply = self
            .command(&format!("MAIL FROM:<{envelope_from}>"))
            .await?;
        expect(&reply, &[250], "MAIL FROM")?;
        for rcpt in recipients {
            let reply = self.command(&format!("RCPT TO:<{rcpt}>")).await?;
            expect(&reply, &[250, 251], &format!("RCPT TO <{rcpt}>"))?;
        }
        let reply = self.command("DATA").await?;
        expect(&reply, &[354], "DATA")?;
        let data = dot_stuff(raw);
        write_all(&mut self.stream, &data, self.limits.io_timeout, PROTO).await?;
        let reply = self.read_reply().await?;
        expect(&reply, &[250], "end of DATA")
    }

    async fn quit_inner(&mut self) -> Result<(), ConnectorError> {
        match self.command("QUIT").await {
            Ok(_) => Ok(()),
            Err(err) if err.message.contains("closed") => Ok(()),
            Err(err) => Err(err),
        }
    }

    async fn command(&mut self, line: &str) -> Result<Reply, ConnectorError> {
        let mut bytes = line.as_bytes().to_vec();
        bytes.extend_from_slice(b"\r\n");
        write_all(&mut self.stream, &bytes, self.limits.io_timeout, PROTO).await?;
        self.read_reply().await
    }

    async fn read_reply(&mut self) -> Result<Reply, ConnectorError> {
        let mut lines = Vec::new();
        loop {
            let raw = read_line(
                &mut self.stream,
                SessionLimits::MAX_LINE_BYTES,
                self.limits.io_timeout,
                PROTO,
            )
            .await?;
            let text = String::from_utf8_lossy(trim_crlf(&raw)).into_owned();
            if text.len() < 3 || !text.as_bytes()[..3].iter().all(u8::is_ascii_digit) {
                return Err(ConnectorError::transient(format!(
                    "malformed SMTP reply: {text}"
                )));
            }
            let code: u16 = text[..3].parse().unwrap_or(0);
            let more = text.as_bytes().get(3) == Some(&b'-');
            lines.push(text.get(4..).unwrap_or_default().to_owned());
            if !more {
                return Ok(Reply { code, lines });
            }
            if lines.len() > MAX_REPLY_LINES {
                return Err(ConnectorError::transient("SMTP reply had too many lines"));
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send> SmtpSession for SmtpClient<S> {
    fn send<'a>(
        &'a mut self,
        envelope_from: &'a str,
        recipients: &'a [String],
        raw: &'a [u8],
    ) -> BoxFuture<'a, Result<(), ConnectorError>> {
        Box::pin(self.send_inner(envelope_from, recipients, raw))
    }

    fn quit(&mut self) -> BoxFuture<'_, Result<(), ConnectorError>> {
        Box::pin(self.quit_inner())
    }
}

fn expect(reply: &Reply, codes: &[u16], what: &str) -> Result<(), ConnectorError> {
    if codes.contains(&reply.code) {
        return Ok(());
    }
    let message = format!("SMTP {what} failed: {} {}", reply.code, reply.text());
    Err(match reply.code {
        530 | 534 | 535 => ConnectorError::auth_expired(message),
        400..=499 => ConnectorError::transient(message),
        _ => ConnectorError::fatal(message),
    })
}

/// Normalizes line endings to `CRLF`, dot-stuffs, and appends the `.` terminator.
pub(crate) fn dot_stuff(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len() + 64);
    let body = raw.strip_suffix(b"\n").unwrap_or(raw);
    for line in body.split(|&b| b == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.first() == Some(&b'.') {
            out.push(b'.');
        }
        out.extend_from_slice(line);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b".\r\n");
    out
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader as TokioBufReader};

    use super::*;

    fn limits() -> SessionLimits {
        SessionLimits {
            connect_timeout: Duration::from_secs(5),
            io_timeout: Duration::from_secs(5),
            max_literal_bytes: 1024,
        }
    }

    #[test]
    fn dot_stuffing_and_crlf() {
        assert_eq!(dot_stuff(b"a\n.b\r\nc"), b"a\r\n..b\r\nc\r\n.\r\n");
        assert_eq!(dot_stuff(b"x\r\n"), b"x\r\n.\r\n");
    }

    async fn w(reader: &mut TokioBufReader<tokio::io::DuplexStream>, s: &str) {
        reader
            .get_mut()
            .write_all(s.as_bytes())
            .await
            .expect("write");
    }

    #[tokio::test]
    async fn scripted_submission() {
        let (client_io, server_io) = tokio::io::duplex(16 * 1024);
        let server = tokio::spawn(async move {
            let mut reader = TokioBufReader::new(server_io);
            let mut log = Vec::new();
            w(&mut reader, "220 smtp.example.com ready\r\n").await;
            for reply in [
                "250-smtp.example.com\r\n250-AUTH LOGIN PLAIN\r\n250 8BITMIME\r\n",
                "235 2.7.0 accepted\r\n",
                "250 ok\r\n",
                "250 ok\r\n",
                "251 forwarded\r\n",
                "354 go\r\n",
            ] {
                let mut line = String::new();
                reader.read_line(&mut line).await.expect("line");
                log.push(line);
                w(&mut reader, reply).await;
            }
            let mut data = Vec::new();
            loop {
                let mut chunk = Vec::new();
                reader.read_until(b'\n', &mut chunk).await.expect("data");
                let end = chunk == b".\r\n";
                data.extend_from_slice(&chunk);
                if end {
                    break;
                }
            }
            w(&mut reader, "250 queued\r\n").await;
            let mut quit = String::new();
            reader.read_line(&mut quit).await.expect("quit");
            w(&mut reader, "221 bye\r\n").await;
            let mut rest = Vec::new();
            let _ = reader.read_to_end(&mut rest).await;
            (log, String::from_utf8(data).expect("utf8"))
        });

        let mut client = SmtpClient::new(client_io, limits(), "localhost");
        client.read_greeting().await.expect("greeting");
        client.ehlo().await.expect("ehlo");
        assert!(client.supports("8BITMIME"));
        client
            .authenticate(&MailCredentials {
                username: "alice@example.com".to_owned(),
                password: "app-pass".to_owned(),
            })
            .await
            .expect("auth");
        client
            .send(
                "alice@example.com",
                &["bob@example.com".to_owned(), "carol@example.com".to_owned()],
                b"Subject: Hi\r\n\r\n.leading dot\r\n",
            )
            .await
            .expect("send");
        client.quit().await.expect("quit");
        drop(client);
        let (log, data) = server.await.expect("server");
        assert!(log[1].starts_with("AUTH PLAIN "));
        assert_eq!(log[2], "MAIL FROM:<alice@example.com>\r\n");
        assert!(data.contains("\r\n..leading dot\r\n"));
        assert!(data.ends_with("\r\n.\r\n"));
    }

    #[tokio::test]
    async fn rejected_auth_is_auth_expired() {
        let (client_io, server_io) = tokio::io::duplex(4096);
        tokio::spawn(async move {
            let mut reader = TokioBufReader::new(server_io);
            reader
                .get_mut()
                .write_all(b"220 hi\r\n")
                .await
                .expect("greet");
            for reply in [
                "250-hi\r\n250 AUTH PLAIN\r\n",
                "535 5.7.8 bad credentials\r\n",
            ] {
                let mut line = String::new();
                reader.read_line(&mut line).await.expect("line");
                reader
                    .get_mut()
                    .write_all(reply.as_bytes())
                    .await
                    .expect("reply");
            }
        });
        let mut client = SmtpClient::new(client_io, limits(), "localhost");
        client.read_greeting().await.expect("greeting");
        client.ehlo().await.expect("ehlo");
        let err = client
            .authenticate(&MailCredentials {
                username: "alice@example.com".to_owned(),
                password: "nope".to_owned(),
            })
            .await
            .expect_err("rejected");
        assert_eq!(
            err.directive,
            opensecond_connector_core::RetryDirective::AuthExpired
        );
    }
}
