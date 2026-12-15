# `opensecond-connector-google-calendar`

Google Calendar v3 connector for `connectors`:

- [`opensecond_connector_core::IngestConnector`] — incremental `events.list` sync via `syncToken` and `pageToken` cursors, automatic `410 Gone` full-resync recovery, and canonical [`opensecond_connector_core::SignalKind::CalendarEvent`] normalization.
- [`opensecond_connector_core::ActionConnector`] — idempotent `create_event`, `update_event`, and `cancel_event` operations supporting optional Google Meet `conferenceData` creation keyed by `idempotency_key`.
