//! Bounded, timed line and byte I/O shared by the `IMAP` and `SMTP` protocol clients.

use std::future::Future;
use std::time::Duration;

use opensecond_connector_core::ConnectorError;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};

/// Runs `fut` under `limit`, mapping I/O failures and timeouts to transient errors.
pub(crate) async fn timed<T>(
    limit: Duration,
    proto: &str,
    what: &str,
    fut: impl Future<Output = std::io::Result<T>>,
) -> Result<T, ConnectorError> {
    match tokio::time::timeout(limit, fut).await {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(err)) => Err(ConnectorError::transient(format!(
            "{proto} {what} failed: {err}"
        ))),
        Err(_) => Err(ConnectorError::transient(format!(
            "{proto} {what} timed out after {}s",
            limit.as_secs()
        ))),
    }
}

/// Reads one line (including its trailing `\n`) of at most `max` bytes.
pub(crate) async fn read_line<S: AsyncRead + Unpin>(
    reader: &mut BufReader<S>,
    max: usize,
    limit: Duration,
    proto: &str,
) -> Result<Vec<u8>, ConnectorError> {
    let mut line = Vec::new();
    loop {
        let (consumed, done) = {
            let buf = timed(limit, proto, "read", reader.fill_buf()).await?;
            if buf.is_empty() {
                return Err(ConnectorError::transient(format!(
                    "{proto} server closed the connection"
                )));
            }
            if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
                line.extend_from_slice(&buf[..=pos]);
                (pos + 1, true)
            } else {
                line.extend_from_slice(buf);
                (buf.len(), false)
            }
        };
        reader.consume(consumed);
        if line.len() > max {
            return Err(ConnectorError::transient(format!(
                "{proto} server line exceeded {max} bytes"
            )));
        }
        if done {
            return Ok(line);
        }
    }
}

/// Reads exactly `len` bytes.
pub(crate) async fn read_exact<S: AsyncRead + Unpin>(
    reader: &mut BufReader<S>,
    len: usize,
    limit: Duration,
    proto: &str,
) -> Result<Vec<u8>, ConnectorError> {
    let mut out = vec![0_u8; len];
    timed(limit, proto, "read", reader.read_exact(&mut out)).await?;
    Ok(out)
}

/// Writes `bytes` and flushes.
pub(crate) async fn write_all<S: AsyncWrite + Unpin>(
    writer: &mut S,
    bytes: &[u8],
    limit: Duration,
    proto: &str,
) -> Result<(), ConnectorError> {
    timed(limit, proto, "write", async {
        writer.write_all(bytes).await?;
        writer.flush().await
    })
    .await
}

/// Strips a trailing `\r\n` or `\n`.
pub(crate) fn trim_crlf(line: &[u8]) -> &[u8] {
    let line = line.strip_suffix(b"\n").unwrap_or(line);
    line.strip_suffix(b"\r").unwrap_or(line)
}
