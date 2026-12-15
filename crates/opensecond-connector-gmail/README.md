# `opensecond-connector-gmail`

Multi-tenant Gmail connector for `connectors`:

- [`opensecond_connector_core::IngestConnector`] — initial inbox backfill + `historyId` incremental pulls (`users.history.list`) with `pageToken` continuation, expired-history `404` recovery, `429 Retry-After` handling, recursive `MIME` parsing, and lazy [`opensecond_connector_core::AttachmentRef`] descriptors.
- [`opensecond_connector_core::WatchConnector`] — managed `Pub/Sub` inbox watch creation/renewal (`users.watch`) and cancellation (`users.stop`).
- `webhook::parse_pubsub_push` — Cloud `Pub/Sub` push payload parser producing untrusted [`opensecond_connector_core::PushHint`] doorbells.
- [`opensecond_connector_core::ActionConnector`] — pure-Rust `RFC 2822` `MIME` composition with deterministic `Message-ID`s for `send_message`, `reply_thread`, and `create_draft`.
