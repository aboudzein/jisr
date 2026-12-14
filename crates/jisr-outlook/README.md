# `jisr-outlook`

Microsoft Graph Outlook Mail & Calendar connector for `jisr`:

- [`jisr_core::IngestConnector`] — incremental delta synchronization (`/me/mailFolders/{folder}/messages/delta` and optional `/me/calendarView/delta`), automatic `410` `syncStateNotFound` reset, `429` / `ApplicationThrottled` / `MailboxConcurrency` classification, and lazy [`jisr_core::AttachmentRef`] downloads.
- [`jisr_core::WatchConnector`] — Microsoft Graph webhook subscription create/renew/delete (`/subscriptions`).
- `webhook` — `validationToken` handshake helper and constant-time `clientState` verification separating change hints from lifecycle alerts (`reauthorizationRequired`, `subscriptionRemoved`).
- [`jisr_core::ActionConnector`] — idempotent draft-then-send mail delivery (checking Sent Items for earlier attempts by deterministic `internetMessageId` before creating/sending drafts, plus chunked `createUploadSession` for attachments > 3 MB) and idempotent Calendar event mutations (`transactionId`).
