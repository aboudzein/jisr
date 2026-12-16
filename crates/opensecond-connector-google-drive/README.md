# `opensecond-connector-google-drive`

Multi-tenant Google Drive v3 connector for `connectors`:

- [`opensecond_connector_core::IngestConnector`] — incremental Changes API sync (`changes.getStartPageToken` + `changes.list` `pageToken` cursors), a bounded first-pull backfill of recently modified files, folder scopes, automatic reset when a page token expires, and canonical [`opensecond_connector_core::SignalKind::Document`] normalization.
- [`opensecond_connector_core::ActionConnector`] — list, search, read/export, create, update, share, and trash actions, each mapped to a manifest action group.
- [`opensecond_connector_core::DiscoveryConnector`] — post-connect summary of top-level folders and their item counts (for example `"Found 2 top-level folders (Documents, Receipts) and 1 file"`).

Tokens come from the `oauth_access_token` secret, the key served by `opensecond_connector_oauth::OAuthSecretStore`. Registering `google_drive_oauth_provider(...)` on the same `OAuthManager` used for Gmail and Google Calendar gives Drive the same lock-fenced, single-flight token refresh.

## Module Map

| Order | File | What it holds |
| --- | --- | --- |
| 1 | [`src/error.rs`](src/error.rs) | `GoogleDriveError` for construction and configuration failures |
| 2 | [`src/config.rs`](src/config.rs) | `GoogleDriveConnectorConfig`, `GoogleDriveTargetConfig` (folders, page size, backfill, byte caps), `apply_scope`, manifest, action groups, `action_group_for`, `GOOGLE_DRIVE_SCOPES`, `google_drive_oauth_provider` |
| 3 | [`src/cursor.rs`](src/cursor.rs) | Versioned `DriveCursor` wrapping the Drive page token |
| 4 | [`src/normalize.rs`](src/normalize.rs) | Drive `File` / `Change` to `SignalEvent`, plus `parse_rfc3339` |
| 5 | [`src/connector.rs`](src/connector.rs) | `GoogleDriveConnector`: ingest, actions, discovery, error classification |

## Manifest

| Field | Value |
| --- | --- |
| `id` | `google-drive` |
| `category` | `files_docs` |
| `auth_flow` | `OAuth2Pkce` |
| Capabilities | read + act |

| Action group | Default policy | Mutating | Actions |
| --- | --- | --- | --- |
| `read_files` | `Allow` | no | `list_files`, `search_files`, `get_file`, `read_file` |
| `write_files` | `Ask` | yes | `create_doc`, `update_doc` |
| `share_files` | `Ask` | yes | `share_file` |
| `delete_files` | `Never` | yes | `trash_file` |

Every receipt carries `metadata.action_group`, and `action_group_for(action)` returns the same mapping so hosts can enforce policies before execution.

## Actions

| Action | Payload | Receipt |
| --- | --- | --- |
| `list_files` | `query?` (name contains), `folder_id?`, `mime_type?`, `page_size?` (1..=100), `page_token?` | `files`, `count`, `next_page_token?` |
| `search_files` | `text` (full-text search), `folder_id?`, `mime_type?`, `page_size?`, `page_token?` | same as `list_files` |
| `get_file` | `file_id` | `external_id` = file id, `file` |
| `read_file` | `file_id`, `export_mime_type?` | `content` (text) or `content_base64`, `content_mime_type`, `truncated`, `bytes_returned` |
| `create_doc` | `name`, `content?`, `folder_id?`, `description?`, `convert?` (default `true`: Google Doc), `content_mime_type?` | `external_id` = new file id, `file`, `deduplicated?` |
| `update_doc` | `file_id`, and at least one of `name`, `description`, `content` | `file` |
| `share_file` | `file_id`, `email`, `role?` (`reader` default, `commenter`, `writer`), `send_notification?`, `message?` | `external_id` = permission id |
| `trash_file` | `file_id` | `file` with `trashed: true` |

- Google Docs and Slides export as `text/plain`, Sheets as `text/csv`, Drawings as `image/png`; other files download with `alt=media`. Reads stop at `max_content_bytes` (1 MiB default, 10 MiB max) and never split a UTF-8 character.
- `create_doc` stores a SHA-256 of the request's `idempotency_key` in the file's `appProperties` and looks it up before uploading, so a retried request returns the first document instead of creating a second one.
- Query values are escaped before they are embedded in Drive `q` expressions.

## Folder Scope

`GoogleDriveTargetConfig::folders` takes folder IDs or exact folder names (for example `"Documents"`, `"Receipts"`). An empty list follows the whole Drive. A connection's stored scope can be applied directly:

```rust
use opensecond_connector_core::TenantKey;
use opensecond_connector_google_drive::{GoogleDriveConnector, GoogleDriveConnectorConfig};
use serde_json::json;

let drive = GoogleDriveConnector::new(GoogleDriveConnectorConfig::new())?;
drive.bind_tenant_scope(
    TenantKey::new("org_maplewood", "drive-dana"),
    &json!({ "folders": ["Documents", "Receipts"] }),
)?;
```

Names resolve to IDs once per tenant (cached until the scope changes); an entry that matches no folder name and looks like a Drive ID is looked up by ID.

## Usage

```rust
use std::sync::Arc;

use opensecond_connector_core::{ActionConnector, TenantKey};
use opensecond_connector_google_drive::{
    DRIVE_FULL_SCOPE, GoogleDriveConnector, GoogleDriveConnectorConfig, GoogleDriveTargetConfig,
    google_drive_oauth_provider,
};
use opensecond_connector_oauth::{InMemoryOAuthStore, LocalAesGcmCipher, OAuthManager, OAuthSecretStore};
use opensecond_connector_runtime::{ConnectionBinding, ConnectorRuntime, InMemoryEventSink, InMemorySecretStore, InMemoryStateStore, RuntimeConfig};

let mut oauth = OAuthManager::new(
    Arc::new(InMemoryOAuthStore::new()),
    Arc::new(LocalAesGcmCipher::from_key([7_u8; 32])),
    "worker-1",
)?;
oauth.register_provider(google_drive_oauth_provider(
    "client-id",
    "client-secret",
    "https://app.example.com/oauth/callback",
    [DRIVE_FULL_SCOPE],
))?;
let secrets = Arc::new(OAuthSecretStore::new(Arc::new(oauth), InMemorySecretStore::new()));

let drive = Arc::new(GoogleDriveConnector::new(
    GoogleDriveConnectorConfig::new()
        .with_default_target(GoogleDriveTargetConfig::new().with_folders(["Documents"])),
)?);
let mut runtime = ConnectorRuntime::new(
    RuntimeConfig::default(),
    Arc::new(InMemoryStateStore::new()),
    secrets,
    Arc::new(InMemoryEventSink::new()),
);
runtime.register_connector(drive.clone())?;
runtime.register_action_connector(drive as Arc<dyn ActionConnector>)?;
runtime.bind_connection(ConnectionBinding::new(TenantKey::new("org_maplewood", "drive-dana"), "google-drive"))?;
```

## Events

Each file change becomes one `SignalKind::Document` event:

- `external_id`: `{fileId}:v{version}` (falls back to `modifiedTime`), with `:trashed` appended when the file moved to the trash, so each revision is a distinct, deduplicated event.
- `thread_key`: the file id; `sender_key`: the last editor's email, lowercased.
- Headers: `title`, `mime_type`, `web_view_link`, `modified_time`, `change_type` (`backfill`, `updated`, `trashed`, `removed`).
- `account`: `GoogleDriveTargetConfig::account_email`, or the signed-in user's email from `about.get` (cached per tenant).

## Testing

All tests run offline: `GoogleDriveConnectorConfig::with_base_url` points both the metadata and upload endpoints at a `wiremock` server, and one test drives an `OAuthManager` refresh against a mock token endpoint.

```bash
cargo test -p opensecond-connector-google-drive
```

## Limitations

- Scopes cover direct children of each folder; files in nested subfolders are not followed, and folders themselves are not emitted.
- Permanently removed files carry no parent information, so their tombstone events are only emitted for unscoped connections.
- Only the user's own Drive (`spaces=drive`) is synced; shared drives are not included.
- No push watch (`changes.watch`) yet: the runtime polls.
- `trash_file` only moves files to the trash; there is no permanent delete action.
