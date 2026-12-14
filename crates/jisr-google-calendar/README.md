# `jisr-google-calendar`

Google Calendar v3 connector for `jisr`:

- [`jisr_core::IngestConnector`] — incremental `events.list` sync via `syncToken` and `pageToken` cursors, automatic `410 Gone` full-resync recovery, and canonical [`jisr_core::SignalKind::CalendarEvent`] normalization.
- [`jisr_core::ActionConnector`] — idempotent `create_event`, `update_event`, and `cancel_event` operations supporting optional Google Meet `conferenceData` creation keyed by `idempotency_key`.
