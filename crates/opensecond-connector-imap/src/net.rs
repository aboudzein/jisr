//! Production [`MailTransport`]: `TCP` + `rustls` with the operating system's certificate verifier.

use std::fmt;
use std::sync::Arc;

use opensecond_connector_core::{BoxFuture, ConnectorError};
use rustls_platform_verifier::BuilderVerifierExt as _;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use tokio_rustls::rustls::ClientConfig;
use tokio_rustls::rustls::pki_types::ServerName;

use crate::config::{ServerEndpoint, TlsMode};
use crate::error::ImapError;
use crate::imap_proto::{Greeting, ImapClient};
use crate::smtp_proto::SmtpClient;
use crate::transport::{ImapSession, MailCredentials, MailTransport, SessionLimits, SmtpSession};
use crate::wire::timed;

/// Default `EHLO` client name.
pub const DEFAULT_EHLO_NAME: &str = "localhost";

/// Network transport speaking `IMAP` and `SMTP` over `TLS` (implicit or `STARTTLS`).
///
/// Certificates are verified with the platform verifier (system trust store). There is no
/// plaintext mode: credentials only ever travel inside an established `TLS` session.
#[derive(Clone)]
pub struct NetworkMailTransport {
    tls: TlsConnector,
    ehlo_name: String,
}

impl fmt::Debug for NetworkMailTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NetworkMailTransport")
            .field("ehlo_name", &self.ehlo_name)
            .finish_non_exhaustive()
    }
}

impl NetworkMailTransport {
    /// Builds a transport using the platform certificate verifier.
    ///
    /// # Errors
    ///
    /// Returns [`ImapError::Tls`] if the platform verifier or protocol versions cannot be set up.
    pub fn new() -> Result<Self, ImapError> {
        let provider = Arc::new(tokio_rustls::rustls::crypto::aws_lc_rs::default_provider());
        let config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|err| ImapError::Tls(err.to_string()))?
            .with_platform_verifier()
            .map_err(|err| ImapError::Tls(err.to_string()))?
            .with_no_client_auth();
        Ok(Self::with_tls_config(Arc::new(config)))
    }

    /// Builds a transport from a caller-supplied `rustls` client configuration
    /// (for example one trusting a private certificate authority).
    pub fn with_tls_config(config: Arc<ClientConfig>) -> Self {
        Self {
            tls: TlsConnector::from(config),
            ehlo_name: DEFAULT_EHLO_NAME.to_owned(),
        }
    }

    /// Overrides the `EHLO` client name.
    #[must_use]
    pub fn with_ehlo_name(mut self, name: impl Into<String>) -> Self {
        self.ehlo_name = name.into();
        self
    }

    async fn tcp(
        endpoint: &ServerEndpoint,
        limits: SessionLimits,
        proto: &str,
    ) -> Result<TcpStream, ConnectorError> {
        let host = endpoint.host.trim();
        timed(
            limits.connect_timeout,
            proto,
            "connect",
            TcpStream::connect((host, endpoint.port)),
        )
        .await
    }

    async fn wrap(
        &self,
        tcp: TcpStream,
        endpoint: &ServerEndpoint,
        limits: SessionLimits,
        proto: &str,
    ) -> Result<TlsStream<TcpStream>, ConnectorError> {
        let name = ServerName::try_from(endpoint.host.trim().to_owned()).map_err(|err| {
            ConnectorError::fatal(format!(
                "invalid {proto} server name `{}`: {err}",
                endpoint.host
            ))
        })?;
        timed(
            limits.connect_timeout,
            proto,
            "TLS handshake",
            self.tls.connect(name, tcp),
        )
        .await
    }

    async fn open_imap(
        &self,
        endpoint: &ServerEndpoint,
        credentials: &MailCredentials,
        limits: SessionLimits,
    ) -> Result<Box<dyn ImapSession>, ConnectorError> {
        let tcp = Self::tcp(endpoint, limits, "IMAP").await?;
        let (mut client, greeting) = match endpoint.tls {
            TlsMode::Implicit => {
                let tls = self.wrap(tcp, endpoint, limits, "IMAP").await?;
                let mut client = ImapClient::new(tls, limits);
                let greeting = client.read_greeting().await?;
                (client, greeting)
            }
            TlsMode::StartTls => {
                let mut plain = ImapClient::new(tcp, limits);
                plain.read_greeting().await?;
                let tcp = plain.starttls().await?;
                let tls = self.wrap(tcp, endpoint, limits, "IMAP").await?;
                (ImapClient::new(tls, limits), Greeting::Ok)
            }
        };
        if greeting != Greeting::PreAuth {
            client.login(credentials).await?;
        }
        Ok(Box::new(client))
    }

    async fn open_smtp(
        &self,
        endpoint: &ServerEndpoint,
        credentials: &MailCredentials,
        limits: SessionLimits,
    ) -> Result<Box<dyn SmtpSession>, ConnectorError> {
        let tcp = Self::tcp(endpoint, limits, "SMTP").await?;
        let tls = match endpoint.tls {
            TlsMode::Implicit => {
                let tls = self.wrap(tcp, endpoint, limits, "SMTP").await?;
                let mut client = SmtpClient::new(tls, limits, self.ehlo_name.clone());
                client.read_greeting().await?;
                client
            }
            TlsMode::StartTls => {
                let mut plain = SmtpClient::new(tcp, limits, self.ehlo_name.clone());
                plain.read_greeting().await?;
                plain.ehlo().await?;
                let tcp = plain.starttls().await?;
                let tls = self.wrap(tcp, endpoint, limits, "SMTP").await?;
                SmtpClient::new(tls, limits, self.ehlo_name.clone())
            }
        };
        let mut client = tls;
        client.ehlo().await?;
        client.authenticate(credentials).await?;
        Ok(Box::new(client))
    }
}

impl MailTransport for NetworkMailTransport {
    fn connect_imap<'a>(
        &'a self,
        endpoint: &'a ServerEndpoint,
        credentials: &'a MailCredentials,
        limits: SessionLimits,
    ) -> BoxFuture<'a, Result<Box<dyn ImapSession>, ConnectorError>> {
        Box::pin(self.open_imap(endpoint, credentials, limits))
    }

    fn connect_smtp<'a>(
        &'a self,
        endpoint: &'a ServerEndpoint,
        credentials: &'a MailCredentials,
        limits: SessionLimits,
    ) -> BoxFuture<'a, Result<Box<dyn SmtpSession>, ConnectorError>> {
        Box::pin(self.open_smtp(endpoint, credentials, limits))
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use opensecond_connector_core::RetryDirective;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;
    use tokio_rustls::rustls::RootCertStore;

    use super::*;

    fn transport() -> NetworkMailTransport {
        let provider = Arc::new(tokio_rustls::rustls::crypto::aws_lc_rs::default_provider());
        let config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("versions")
            .with_root_certificates(RootCertStore::empty())
            .with_no_client_auth();
        NetworkMailTransport::with_tls_config(Arc::new(config))
    }

    fn limits() -> SessionLimits {
        SessionLimits {
            connect_timeout: Duration::from_secs(5),
            io_timeout: Duration::from_secs(5),
            max_literal_bytes: 1024,
        }
    }

    fn creds() -> MailCredentials {
        MailCredentials {
            username: "alice@example.com".to_owned(),
            password: "app-password".to_owned(),
        }
    }

    #[tokio::test]
    async fn smtp_without_starttls_never_sends_credentials() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let server = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.expect("accept");
            let mut reader = BufReader::new(socket);
            reader
                .get_mut()
                .write_all(b"220 plain.example.com ready\r\n")
                .await
                .expect("greet");
            let mut lines = Vec::new();
            let mut line = String::new();
            reader.read_line(&mut line).await.expect("ehlo");
            lines.push(line.clone());
            reader
                .get_mut()
                .write_all(b"250-plain.example.com\r\n250 AUTH PLAIN LOGIN\r\n")
                .await
                .expect("caps");
            loop {
                line.clear();
                match reader.read_line(&mut line).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => lines.push(line.clone()),
                }
            }
            lines
        });
        let endpoint = ServerEndpoint::new("127.0.0.1", port, TlsMode::StartTls);
        let Err(err) = transport()
            .connect_smtp(&endpoint, &creds(), limits())
            .await
        else {
            panic!("plaintext server must be refused");
        };
        assert_eq!(err.directive, RetryDirective::Fatal);
        assert!(err.message.contains("STARTTLS"), "{}", err.message);
        let lines = server.await.expect("server");
        assert!(lines.iter().all(|l| !l.starts_with("AUTH")), "{lines:?}");
    }

    #[tokio::test]
    async fn implicit_tls_against_plaintext_server_fails_without_login() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept");
            let _ = socket.write_all(b"* OK plaintext IMAP\r\n").await;
        });
        let endpoint = ServerEndpoint::new("127.0.0.1", port, TlsMode::Implicit);
        let Err(err) = transport()
            .connect_imap(&endpoint, &creds(), limits())
            .await
        else {
            panic!("TLS handshake must fail");
        };
        assert_eq!(err.directive, RetryDirective::Transient);
        assert!(err.message.contains("TLS"), "{}", err.message);
    }
}
