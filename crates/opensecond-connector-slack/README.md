# `opensecond-connector-slack`

Slack Web `API` and Events `API` connector for `connectors`:

- [`opensecond_connector_core::IngestConnector`] — per-channel `oldest` (`ts`) incremental `conversations.history` pulls with optional `conversations.replies` thread hydration, `auth.test` health probes, and Slack `ok: false` / `429 Retry-After` error classification.
- `webhook` — constant-time Slack `v0` `HMAC-SHA256` signature verification (`X-Slack-Signature` + replay window on `X-Slack-Request-Timestamp`), `url_verification` challenges, and `event_callback` [`opensecond_connector_core::PushHint`] + [`opensecond_connector_core::SignalEvent`] parsing.
- [`opensecond_connector_core::ActionConnector`] — `post_message`, `reply_thread`, `update_message`, and `add_reaction` actions.
