# `opensecond-connector-imap`

App-password email over IMAP and SMTP for `connectors`. It works with Gmail ("Gmail Quick", no Google Cloud project needed), iCloud Mail, Fastmail, or any IMAP/SMTP host:

- [`opensecond_connector_core::IngestConnector`] — incremental sync per folder with a `(UIDVALIDITY, last UID)` cursor, a bounded first-sync backfill, folder scopes, and RFC 5322 normalization into [`opensecond_connector_core::SignalKind::Message`].
- [`opensecond_connector_core::ActionConnector`] — `send_email` over SMTP, `create_draft` (IMAP `APPEND`, idempotent), and read-only `search_mail`.
- [`opensecond_connector_core::DiscoveryConnector`] — folders with message and unread counts (for example `"Found 6 folders with 1240 messages (12 unread in INBOX)"`).

The connector never opens sockets itself. It talks to a `MailTransport` port: `NetworkMailTransport` speaks the protocols over TLS, and `MockMailTransport` is an in-memory mail server, so every test runs offline.

## Module Map

| Order | File | What it holds |
| --- | --- | --- |
| 1 | [`src/error.rs`](src/error.rs) | `ImapError` for construction and configuration failures |
| 2 | [`src/config.rs`](src/config.rs) | `ImapConfig`, `ImapPreset`, `ServerEndpoint`, `TlsMode`, limits, `apply_scope`, manifest, action groups, `action_group_for` |
| 3 | [`src/cursor.rs`](src/cursor.rs) | Versioned `ImapCursor` with one `FolderCursor { uidvalidity, last_uid }` per folder |
| 4 | [`src/transport.rs`](src/transport.rs) | The `MailTransport`, `ImapSession`, and `SmtpSession` ports, plus `SessionLimits` |
| 5 | [`src/normalize.rs`](src/normalize.rs) | Fetched message to `SignalEvent`, and search-result summaries |
| 6 | [`src/compose.rs`](src/compose.rs) | `OutgoingMessage`: payload parsing, header-injection checks, RFC 2047 / MIME rendering, deterministic `Message-ID` |
| 7 | [`src/connector.rs`](src/connector.rs) | `ImapConnector`: ingest, actions, discovery |
| 8 | [`src/mock.rs`](src/mock.rs) | `MockMailTransport`, the offline mail server for tests |
| 9 | [`src/net.rs`](src/net.rs) | `NetworkMailTransport`: TCP + `rustls` with the platform certificate verifier |
| — | `src/imap_proto.rs`, `src/smtp_proto.rs`, `src/wire.rs` | Private, bounded IMAP4rev1 and SMTP clients generic over any async stream |

## Presets

| Preset | IMAP | SMTP | Drafts folder |
| --- | --- | --- | --- |
| `ImapPreset::Gmail` | `imap.gmail.com:993` (TLS) | `smtp.gmail.com:465` (TLS) | `[Gmail]/Drafts` |
| `ImapPreset::ICloud` | `imap.mail.me.com:993` (TLS) | `smtp.mail.me.com:587` (`STARTTLS`) | `Drafts` |
| `ImapPreset::Fastmail` | `imap.fastmail.com:993` (TLS) | `smtp.fastmail.com:465` (TLS) | `Drafts` |
| `ImapPreset::Custom` | any host and port | any host and port, or none | `Drafts` |

All three providers need two-step verification and an app-specific password. The password is read from the tenant's `SecretStore` under `imap_app_password` (configurable) and never appears in `Debug` output.

## Manifest

| Field | Value |
| --- | --- |
| `id` | `imap` |
| `category` | `mail_chat` |
| `auth_flow` | `ApiKey` (app password) |
| Capabilities | read + act |

| Action group | Default policy | Mutating | Actions |
| --- | --- | --- | --- |
| `read_mail` | `Allow` | no | `search_mail` (plus ingest and discovery) |
| `draft_mail` | `Ask` | yes | `create_draft` |
| `send_mail` | `Ask` | yes | `send_email` |

`action_group_for(action)` returns the group for an action so hosts can apply the policy before calling `execute`.

## Actions

| Action | Payload | Receipt |
| --- | --- | --- |
| `send_email` | `to`, `cc?`, `bcc?` (string, comma list, or array), `subject?`, `body`, `html?`, `in_reply_to?`, `references?` | `external_id` = `Message-ID`, `recipient_count` |
| `create_draft` | same as `send_email`; recipients optional | `external_id` = `Message-ID`, `folder`, `uid?`, `already_existed` |
| `search_mail` | `query?` (full text), `from?`, `subject?`, `since?` (`2026-12-01`), `folder?`, `limit?` (1..=50, default 10) | `total_matches`, `messages` (newest first: `uid`, `message_id`, `subject`, `from`, `date`, `snippet`) |

- The `Message-ID` is derived from the tenant and the request's `idempotency_key`, so a retried request renders the same message. `create_draft` searches the drafts folder for that `Message-ID` first and returns the earlier draft instead of saving a second one.
- Header values with line breaks, display-name addresses (`Bob <bob@example.com>`), more than 100 recipients, or bodies over 5 MiB are rejected before anything is sent. `bcc` addresses go in the SMTP envelope only.
- Non-ASCII subjects and display names use RFC 2047 encoded words; bodies are UTF-8 in base64, with an optional `multipart/alternative` HTML part.

## Sync

Each pull opens one IMAP session and walks the configured folders in order, read-only (`EXAMINE`, `BODY.PEEK`, so nothing is marked as read):

1. **First sync of a folder** (or a new `UIDVALIDITY`): fetch the newest `initial_backfill` messages (default 25; `0` starts from now).
2. **Later syncs**: `UID SEARCH UID {last_uid + 1}:*` returns only new messages.
3. At most `max_messages_per_pull` messages (default 50) are fetched per pull across all folders; the rest set `has_more` so the runtime pulls again.
4. Each message is fetched up to `max_message_bytes` (1 MiB default, 25 MiB max) and its body is kept up to `max_body_chars`.

Events use the `Message-ID` header as `external_id`, so a message filed in two folders, or replayed after a `UIDVALIDITY` reset, deduplicates in the runtime. Messages without one fall back to `folder:uidvalidity:uid`. `thread_key` is the first `References` id (else `In-Reply-To`, else the message's own id); `sender_key` is the lowercased `From` address; headers include `subject`, `from`, `to`, `cc`, `message_id`, `in_reply_to`, and `folder`. Attachments become lazy `AttachmentRef`s.

## Folder Scope

`ImapConfig::folders` defaults to `["INBOX"]`. A connection's stored scope (`{"folders": ["INBOX", "Receipts"]}` or `["INBOX", "Receipts"]`) can be applied with `ImapConnector::bind_tenant_scope`; `null` resets to `INBOX`. Folder names are UTF-8 and are encoded to IMAP modified UTF-7 on the wire.

## Usage

```rust
use std::sync::Arc;

use opensecond_connector_core::{ActionConnector, TenantKey};
use opensecond_connector_imap::{ImapConfig, ImapConnector, ImapConnectorConfig, ImapPreset};
use opensecond_connector_runtime::{
    ConnectionBinding, ConnectorRuntime, InMemoryEventSink, InMemorySecretStore,
    InMemoryStateStore, RuntimeConfig,
};

let mailbox = ImapConfig::preset(ImapPreset::ICloud, "alice@example.com")
    .with_display_name("Alice Martin")
    .with_folders(["INBOX", "Receipts"]);
let imap = Arc::new(ImapConnector::new(
    ImapConnectorConfig::new().with_default_target(mailbox),
)?);

let mut runtime = ConnectorRuntime::new(
    RuntimeConfig::default(),
    Arc::new(InMemoryStateStore::new()),
    Arc::new(InMemorySecretStore::new()), // holds `imap_app_password`
    Arc::new(InMemoryEventSink::new()),
);
runtime.register_connector(imap.clone())?;
runtime.register_action_connector(imap as Arc<dyn ActionConnector>)?;
runtime.bind_connection(ConnectionBinding::new(TenantKey::owner("mail-alice"), "imap"))?;
```

For a custom host, use `ImapConfig::custom(username, ServerEndpoint::new("mail.example.com", 993, TlsMode::Implicit), Some(ServerEndpoint::new("mail.example.com", 587, TlsMode::StartTls)))`.

## Security and Limits

- **TLS only.** `TlsMode::Implicit` (993/465) or `TlsMode::StartTls` (143/587). There is no plaintext mode. A `STARTTLS` server that does not advertise the extension, or that sends bytes after its go-ahead, is refused before credentials are sent.
- **Certificates** are checked with the operating system's verifier (`rustls-platform-verifier`). `NetworkMailTransport::with_tls_config` accepts a custom `rustls` configuration, for example for a private certificate authority.
- **Bounded I/O.** Every connect, TLS handshake, read, and write has a deadline (15 s connect, 30 s per operation by default, 300 s max). Protocol lines are capped at 64 KiB and literals at `max_message_bytes`.
- **Errors map to retry directives:** rejected logins are `AuthExpired`; timeouts, dropped connections, `BYE`, and SMTP `4xx` are `Transient`; missing folders and SMTP `5xx` are `Fatal`.

## Testing

All tests run offline:

- `MockMailTransport` drives the connector end to end (backfill, budgets, `UIDVALIDITY` resets, scopes, runtime dedupe, send, idempotent drafts, search, discovery, credential failures).
- The IMAP and SMTP protocol clients are tested against scripted servers over in-memory duplex pipes (literals, `APPENDUID`, modified UTF-7, `AUTH PLAIN`, dot-stuffing, size caps).
- `NetworkMailTransport` is tested against local plaintext listeners to show it refuses to log in without TLS.

```bash
cargo test -p opensecond-connector-imap
```

## Limitations

- Polling only: no `IDLE` push yet.
- `send_email` does not copy the message to a Sent folder. Gmail files mail sent over SMTP in Sent on its own; other hosts may not.
- Login uses `LOGIN` (IMAP) and `AUTH PLAIN` / `AUTH LOGIN` (SMTP) with app passwords; OAuth `XOAUTH2` is not supported (use the Gmail or Outlook connectors for OAuth).
- Attachments are referenced, not downloaded, and `send_email` / `create_draft` do not attach files yet.
