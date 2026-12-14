# `jisr-slack`

Slack Web `API` and Events `API` connector for `jisr`:

- [`jisr_core::IngestConnector`] — per-channel `oldest` (`ts`) incremental `conversations.history` pulls with optional `conversations.replies` thread hydration, `auth.test` health probes, and Slack `ok: false` / `429 Retry-After` error classification.
- `webhook` — constant-time Slack `v0` `HMAC-SHA256` signature verification (`X-Slack-Signature` + replay window on `X-Slack-Request-Timestamp`), `url_verification` challenges, and `event_callback` [`jisr_core::PushHint`] + [`jisr_core::SignalEvent`] parsing.
- [`jisr_core::ActionConnector`] — `post_message`, `reply_thread`, `update_message`, and `add_reaction` actions.
