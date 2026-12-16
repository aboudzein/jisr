//! [`ImapConnector`]: [`IngestConnector`], [`ActionConnector`], and [`DiscoveryConnector`] over a [`MailTransport`].

use std::collections::BTreeMap;
use std::fmt;
use std::fmt::Write as _;
use std::sync::{Arc, PoisonError, RwLock};
use std::time::Duration;

use opensecond_connector_core::{
    ActionConnector, ActionReceipt, ActionRequest, BoxFuture, ConnectorError, ConnectorManifest,
    Cursor, DiscoveredResource, DiscoveryConnector, DiscoverySummary, IngestConnector, SecretError,
    SecretStore, SyncBatch, TenantKey, Timestamp,
};
use serde_json::{Value, json};

use crate::compose::{OutgoingMessage, deterministic_message_id};
use crate::config::{
    ACTION_CREATE_DRAFT, ACTION_SEARCH_MAIL, ACTION_SEND_EMAIL, ImapConfig, ImapConnectorConfig,
    imap_manifest,
};
use crate::cursor::{FolderCursor, ImapCursor};
use crate::error::ImapError;
use crate::net::NetworkMailTransport;
use crate::normalize::{MessageContext, normalize_message, summarize_message};
use crate::transport::{ImapSession, MailCredentials, MailTransport, SearchQuery, SessionLimits};

/// Maximum folders inspected with `STATUS` during discovery.
pub const DISCOVERY_FOLDER_CAP: usize = 50;

/// Maximum results returned by `search_mail`.
pub const SEARCH_RESULT_CAP: usize = 50;

const SEARCH_FETCH_BYTES: u32 = 64 * 1024;
const SEARCH_SNIPPET_CHARS: usize = 280;
const DRAFT_FLAGS: [&str; 2] = ["\\Draft", "\\Seen"];

/// App-password `IMAP`/`SMTP` email connector.
pub struct ImapConnector {
    manifest: ConnectorManifest,
    transport: Arc<dyn MailTransport>,
    default_target: Option<ImapConfig>,
    targets: RwLock<BTreeMap<TenantKey, ImapConfig>>,
}

impl fmt::Debug for ImapConnector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let count = self
            .targets
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .len();
        f.debug_struct("ImapConnector")
            .field("manifest_id", &self.manifest.id)
            .field("transport", &self.transport)
            .field("target_count", &count)
            .finish_non_exhaustive()
    }
}

impl ImapConnector {
    /// Builds a connector using [`NetworkMailTransport`] (`TLS` over `TCP`).
    ///
    /// # Errors
    ///
    /// Returns [`ImapError`] if the configuration is invalid or `TLS` setup fails.
    pub fn new(config: ImapConnectorConfig) -> Result<Self, ImapError> {
        let transport = NetworkMailTransport::new()?;
        Self::with_transport(config, Arc::new(transport))
    }

    /// Builds a connector over any [`MailTransport`] (for example [`crate::MockMailTransport`]).
    ///
    /// # Errors
    ///
    /// Returns [`ImapError::InvalidConfig`] if the configuration is invalid.
    pub fn with_transport(
        config: ImapConnectorConfig,
        transport: Arc<dyn MailTransport>,
    ) -> Result<Self, ImapError> {
        config.validate()?;
        Ok(Self {
            manifest: imap_manifest(),
            transport,
            default_target: config.default_target,
            targets: RwLock::new(config.targets),
        })
    }

    /// Binds or replaces the mailbox for `tenant`.
    ///
    /// # Errors
    ///
    /// Returns [`ImapError::InvalidConfig`] if `tenant` or `target` is invalid.
    pub fn bind_tenant_target(
        &self,
        tenant: TenantKey,
        target: ImapConfig,
    ) -> Result<(), ImapError> {
        tenant
            .validate()
            .map_err(|err| ImapError::InvalidConfig(err.to_string()))?;
        target.validate()?;
        self.targets
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(tenant, target);
        Ok(())
    }

    /// Applies a connection `scope` (`{"folders": [...]}` or `[...]`) to `tenant`'s mailbox.
    ///
    /// Call this after [`opensecond_connector_core::StateStore::set_connection_scope`] so the
    /// next pull syncs the chosen folders. Folders dropped from the scope lose their checkpoint;
    /// newly added folders start with the initial backfill window.
    ///
    /// # Errors
    ///
    /// Returns [`ImapError::InvalidConfig`] if no mailbox is configured for `tenant` or the
    /// scope has an unsupported shape.
    pub fn bind_tenant_scope(&self, tenant: TenantKey, scope: &Value) -> Result<(), ImapError> {
        let mut target = self
            .resolve_target(&tenant)
            .map_err(|err| ImapError::InvalidConfig(err.message))?;
        target.apply_scope(scope)?;
        self.bind_tenant_target(tenant, target)
    }

    fn resolve_target(&self, tenant: &TenantKey) -> Result<ImapConfig, ConnectorError> {
        let guard = self.targets.read().unwrap_or_else(PoisonError::into_inner);
        if let Some(target) = guard.get(tenant) {
            return Ok(target.clone());
        }
        drop(guard);
        self.default_target.clone().ok_or_else(|| {
            ConnectorError::fatal(format!("no IMAP mailbox configured for tenant `{tenant}`"))
        })
    }

    async fn credentials(
        tenant: &TenantKey,
        target: &ImapConfig,
        secrets: &dyn SecretStore,
    ) -> Result<MailCredentials, ConnectorError> {
        let password = match secrets
            .get_secret(tenant, &target.password_secret_key)
            .await
        {
            Ok(pw) if !pw.is_empty() => pw,
            Ok(_) => {
                return Err(ConnectorError::auth_expired(format!(
                    "empty IMAP app password for `{tenant}`"
                )));
            }
            Err(SecretError::NotFound { key, .. }) => {
                return Err(ConnectorError::auth_expired(format!(
                    "missing IMAP secret `{key}` for `{tenant}`"
                )));
            }
            Err(SecretError::Backend(msg)) => {
                return Err(ConnectorError::transient(format!(
                    "secret store failure reading `{}`: {msg}",
                    target.password_secret_key
                )));
            }
        };
        Ok(MailCredentials {
            username: target.username.trim().to_owned(),
            password,
        })
    }

    fn limits(target: &ImapConfig) -> SessionLimits {
        SessionLimits {
            connect_timeout: Duration::from_secs(target.connect_timeout_secs),
            io_timeout: Duration::from_secs(target.io_timeout_secs),
            max_literal_bytes: usize::try_from(target.max_message_bytes)
                .unwrap_or(usize::MAX)
                .saturating_add(4096),
        }
    }

    async fn open_imap(
        &self,
        tenant: &TenantKey,
        target: &ImapConfig,
        secrets: &dyn SecretStore,
    ) -> Result<Box<dyn ImapSession>, ConnectorError> {
        let credentials = Self::credentials(tenant, target, secrets).await?;
        self.transport
            .connect_imap(&target.imap, &credentials, Self::limits(target))
            .await
    }

    async fn pull_inner(
        &self,
        tenant: &TenantKey,
        cursor: Option<&Cursor>,
        secrets: &dyn SecretStore,
    ) -> Result<SyncBatch, ConnectorError> {
        tenant
            .validate()
            .map_err(|err| ConnectorError::fatal(err.to_string()))?;
        let target = self.resolve_target(tenant)?;
        let previous = ImapCursor::decode(cursor)?.unwrap_or_default();
        let mut session = self.open_imap(tenant, &target, secrets).await?;
        let result = pull_folders(&mut *session, tenant, &target, &previous).await;
        let _ = session.logout().await;
        let (events, next, has_more) = result?;
        let now = Timestamp::now();
        Ok(SyncBatch::new(events, Some(next.encode(now)?), has_more))
    }

    async fn discover_inner(
        &self,
        tenant: &TenantKey,
        secrets: &dyn SecretStore,
    ) -> Result<DiscoverySummary, ConnectorError> {
        let target = self.resolve_target(tenant)?;
        let mut session = self.open_imap(tenant, &target, secrets).await?;
        let result = discover_folders(&mut *session).await;
        let _ = session.logout().await;
        result
    }

    async fn execute_inner(
        &self,
        request: &ActionRequest,
        secrets: &dyn SecretStore,
    ) -> Result<ActionReceipt, ConnectorError> {
        request
            .tenant
            .validate()
            .map_err(|err| ConnectorError::fatal(err.to_string()))?;
        if request.idempotency_key.trim().is_empty() {
            return Err(ConnectorError::fatal(
                "mail actions require an idempotency_key",
            ));
        }
        let target = self.resolve_target(&request.tenant)?;
        match request.action.as_str() {
            ACTION_SEND_EMAIL => self.send_email(request, &target, secrets).await,
            ACTION_CREATE_DRAFT => self.create_draft(request, &target, secrets).await,
            ACTION_SEARCH_MAIL => self.search_mail(request, &target, secrets).await,
            other => Err(ConnectorError::fatal(format!(
                "unsupported IMAP action `{other}` (supported: send_email, create_draft, search_mail)"
            ))),
        }
    }

    fn compose(
        request: &ActionRequest,
        target: &ImapConfig,
        require_recipient: bool,
        now: Timestamp,
    ) -> Result<OutgoingMessage, ConnectorError> {
        let from = target.sender_address();
        let message_id = deterministic_message_id(&request.tenant, &request.idempotency_key, from);
        OutgoingMessage::from_payload(
            &request.payload,
            from,
            target.display_name.as_deref(),
            message_id,
            now,
            require_recipient,
        )
    }

    async fn send_email(
        &self,
        request: &ActionRequest,
        target: &ImapConfig,
        secrets: &dyn SecretStore,
    ) -> Result<ActionReceipt, ConnectorError> {
        let smtp = target.smtp.as_ref().ok_or_else(|| {
            ConnectorError::fatal("send_email needs an SMTP server; none is configured")
        })?;
        let now = Timestamp::now();
        let message = Self::compose(request, target, true, now)?;
        let raw = message.render();
        let recipients = message.envelope_recipients();
        let credentials = Self::credentials(&request.tenant, target, secrets).await?;
        let mut session = self
            .transport
            .connect_smtp(smtp, &credentials, Self::limits(target))
            .await?;
        let sent = session.send(&message.from, &recipients, &raw).await;
        let _ = session.quit().await;
        sent?;
        let mut receipt = ActionReceipt::new(Some(message.message_id.clone()), now);
        receipt
            .metadata
            .insert("message_id".to_owned(), json!(message.message_id));
        receipt
            .metadata
            .insert("recipient_count".to_owned(), json!(recipients.len()));
        Ok(receipt)
    }

    async fn create_draft(
        &self,
        request: &ActionRequest,
        target: &ImapConfig,
        secrets: &dyn SecretStore,
    ) -> Result<ActionReceipt, ConnectorError> {
        let now = Timestamp::now();
        let message = Self::compose(request, target, false, now)?;
        let mut session = self.open_imap(&request.tenant, target, secrets).await?;
        let result = append_draft_once(&mut *session, &target.drafts_folder, &message).await;
        let _ = session.logout().await;
        let (uid, existed) = result?;
        let mut receipt = ActionReceipt::new(Some(message.message_id.clone()), now);
        receipt
            .metadata
            .insert("message_id".to_owned(), json!(message.message_id));
        receipt
            .metadata
            .insert("folder".to_owned(), json!(target.drafts_folder));
        if let Some(uid) = uid {
            receipt.metadata.insert("uid".to_owned(), json!(uid));
        }
        receipt
            .metadata
            .insert("already_existed".to_owned(), json!(existed));
        Ok(receipt)
    }

    async fn search_mail(
        &self,
        request: &ActionRequest,
        target: &ImapConfig,
        secrets: &dyn SecretStore,
    ) -> Result<ActionReceipt, ConnectorError> {
        let payload = &request.payload;
        let text_field = |key: &str| -> Result<Option<String>, ConnectorError> {
            match payload.get(key) {
                None | Some(Value::Null) => Ok(None),
                Some(Value::String(s)) if s.trim().is_empty() => Ok(None),
                Some(Value::String(s)) => Ok(Some(s.trim().to_owned())),
                Some(_) => Err(ConnectorError::fatal(format!("`{key}` must be a string"))),
            }
        };
        let folder = text_field("folder")?.unwrap_or_else(|| target.folders[0].clone());
        let query = SearchQuery {
            text: text_field("query")?.or(text_field("text")?),
            from: text_field("from")?,
            subject: text_field("subject")?,
            since: text_field("since")?.map(|s| iso_to_imap_date(&s).unwrap_or(s)),
            message_id: None,
        };
        let limit = payload
            .get("limit")
            .and_then(Value::as_u64)
            .map_or(10, |n| usize::try_from(n).unwrap_or(SEARCH_RESULT_CAP))
            .clamp(1, SEARCH_RESULT_CAP);
        let mut session = self.open_imap(&request.tenant, target, secrets).await?;
        let result = async {
            session.examine(&folder).await?;
            let uids = session.search(&query).await?;
            let total = uids.len();
            let newest: Vec<u32> = uids.into_iter().rev().take(limit).collect();
            let fetched = session
                .fetch(&newest, SEARCH_FETCH_BYTES.min(target.max_message_bytes))
                .await?;
            Ok::<_, ConnectorError>((total, fetched))
        }
        .await;
        let _ = session.logout().await;
        let (total, fetched) = result?;
        let now = Timestamp::now();
        let mut receipt = ActionReceipt::new(None, now);
        receipt.metadata.insert("folder".to_owned(), json!(folder));
        receipt
            .metadata
            .insert("total_matches".to_owned(), json!(total));
        receipt.metadata.insert(
            "messages".to_owned(),
            Value::Array(
                fetched
                    .iter()
                    .map(|m| summarize_message(m, SEARCH_SNIPPET_CHARS))
                    .collect(),
            ),
        );
        Ok(receipt)
    }
}

type PullResult = (
    Vec<opensecond_connector_core::SignalEvent>,
    ImapCursor,
    bool,
);

async fn pull_folders(
    session: &mut dyn ImapSession,
    tenant: &TenantKey,
    target: &ImapConfig,
    previous: &ImapCursor,
) -> Result<PullResult, ConnectorError> {
    let now = Timestamp::now();
    let mut next = ImapCursor::new();
    let mut events = Vec::new();
    let mut has_more = false;
    let mut budget = target.max_messages_per_pull as usize;

    for (index, folder) in target.folders.iter().enumerate() {
        if budget == 0 {
            // Out of budget: keep untouched checkpoints and ask for another page.
            for rest in &target.folders[index..] {
                if let Some(fc) = previous.folders.get(rest) {
                    next.folders.insert(rest.clone(), *fc);
                }
            }
            has_more = true;
            break;
        }
        let status = session.examine(folder).await?;
        let resume = previous.resume_point(folder, status.uidvalidity);
        let candidates = match resume {
            Some(last_uid) => session.uids_after(last_uid).await?,
            None if status.messages == 0 || target.initial_backfill == 0 => Vec::new(),
            None => {
                let start = status
                    .messages
                    .saturating_sub(target.initial_backfill)
                    .saturating_add(1);
                session.uids_in_range(start, status.messages).await?
            }
        };
        let floor = resume.unwrap_or(0);
        let mut uids: Vec<u32> = candidates.into_iter().filter(|u| *u > floor).collect();
        uids.sort_unstable();
        uids.dedup();
        if uids.len() > budget {
            uids.truncate(budget);
            has_more = true;
        }
        budget -= uids.len();

        let fetched = if uids.is_empty() {
            Vec::new()
        } else {
            session.fetch(&uids, target.max_message_bytes).await?
        };
        let ctx = MessageContext {
            tenant,
            account: &target.username,
            folder,
            uidvalidity: status.uidvalidity,
            provider: target.preset.as_str(),
            max_body_chars: target.max_body_chars as usize,
            now,
        };
        events.extend(fetched.iter().map(|m| normalize_message(&ctx, m)));

        let last_uid = match (uids.last(), resume) {
            (Some(max), _) => *max,
            (None, Some(last)) => last,
            // Fresh folder with nothing to backfill: start after the newest existing message.
            (None, None) => status.uidnext.map_or(0, |n| n.saturating_sub(1)),
        };
        next.folders.insert(
            folder.clone(),
            FolderCursor {
                uidvalidity: status.uidvalidity,
                last_uid,
            },
        );
    }
    Ok((events, next, has_more))
}

async fn discover_folders(
    session: &mut dyn ImapSession,
) -> Result<DiscoverySummary, ConnectorError> {
    let mut folders: Vec<_> = session
        .list_mailboxes()
        .await?
        .into_iter()
        .filter(crate::transport::MailboxInfo::is_selectable)
        .collect();
    folders.sort_by(|a, b| {
        let inbox = |n: &str| !n.eq_ignore_ascii_case("INBOX");
        inbox(&a.name)
            .cmp(&inbox(&b.name))
            .then_with(|| a.name.cmp(&b.name))
    });
    let folder_count = folders.len();
    let mut total_messages = 0_u64;
    let mut total_unseen = 0_u64;
    let mut inbox_unseen = None;
    let mut items = Vec::new();
    for info in folders.iter().take(DISCOVERY_FOLDER_CAP) {
        let Ok(status) = session.status(&info.name).await else {
            continue;
        };
        total_messages += u64::from(status.messages);
        total_unseen += u64::from(status.unseen.unwrap_or(0));
        if info.name.eq_ignore_ascii_case("INBOX") {
            inbox_unseen = status.unseen;
        }
        let mut item = DiscoveredResource::new("folder", info.name.clone(), info.name.clone())
            .with_description(format!(
                "{} messages, {} unread",
                status.messages,
                status.unseen.unwrap_or(0)
            ))
            .with_metadata("messages", json!(status.messages))
            .with_metadata("uidvalidity", json!(status.uidvalidity));
        if let Some(unseen) = status.unseen {
            item = item.with_metadata("unseen", json!(unseen));
        }
        if !info.attributes.is_empty() {
            item = item.with_metadata("attributes", json!(info.attributes));
        }
        items.push(item);
    }
    let mut summary_line = format!(
        "Found {folder_count} {} with {total_messages} {}",
        plural(folder_count as u64, "folder", "folders"),
        plural(total_messages, "message", "messages"),
    );
    if let Some(unseen) = inbox_unseen {
        let _ = write!(summary_line, " ({unseen} unread in INBOX)");
    }
    let mut summary = DiscoverySummary::new(summary_line)
        .with_count("folder", folder_count as u64)
        .with_count("message", total_messages)
        .with_count("unread", total_unseen);
    for item in items {
        summary = summary.with_item(item);
    }
    Ok(summary)
}

async fn append_draft_once(
    session: &mut dyn ImapSession,
    folder: &str,
    message: &OutgoingMessage,
) -> Result<(Option<u32>, bool), ConnectorError> {
    // Idempotency: the Message-ID is derived from the idempotency key, so a retried
    // create_draft finds the earlier append instead of saving a duplicate.
    session.examine(folder).await?;
    let existing = session
        .search(&SearchQuery {
            message_id: Some(message.message_id.clone()),
            ..SearchQuery::default()
        })
        .await?;
    if let Some(uid) = existing.last() {
        return Ok((Some(*uid), true));
    }
    let raw = message.render();
    let uid = session.append(folder, &DRAFT_FLAGS, &raw).await?;
    Ok((uid, false))
}

fn plural(n: u64, one: &'static str, many: &'static str) -> &'static str {
    if n == 1 { one } else { many }
}

/// Converts `YYYY-MM-DD` to an `IMAP` date (`1-Dec-2026`).
fn iso_to_imap_date(iso: &str) -> Option<String> {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let mut parts = iso.split('-');
    let year: u32 = parts.next()?.parse().ok()?;
    let month: usize = parts.next()?.parse().ok()?;
    let day: u32 = parts.next()?.parse().ok()?;
    if parts.next().is_some() || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    Some(format!("{day}-{}-{year:04}", MONTHS[month - 1]))
}

impl IngestConnector for ImapConnector {
    fn manifest(&self) -> &ConnectorManifest {
        &self.manifest
    }

    fn pull<'a>(
        &'a self,
        tenant: &'a TenantKey,
        cursor: Option<&'a Cursor>,
        secrets: &'a dyn SecretStore,
    ) -> BoxFuture<'a, Result<SyncBatch, ConnectorError>> {
        Box::pin(self.pull_inner(tenant, cursor, secrets))
    }

    fn health_check<'a>(
        &'a self,
        tenant: &'a TenantKey,
        secrets: &'a dyn SecretStore,
    ) -> BoxFuture<'a, Result<(), ConnectorError>> {
        Box::pin(async move {
            let target = self.resolve_target(tenant)?;
            let mut session = self.open_imap(tenant, &target, secrets).await?;
            let probe = session.examine(&target.folders[0]).await;
            let _ = session.logout().await;
            probe.map(|_| ())
        })
    }
}

impl ActionConnector for ImapConnector {
    fn manifest(&self) -> &ConnectorManifest {
        &self.manifest
    }

    fn execute<'a>(
        &'a self,
        request: &'a ActionRequest,
        secrets: &'a dyn SecretStore,
    ) -> BoxFuture<'a, Result<ActionReceipt, ConnectorError>> {
        Box::pin(self.execute_inner(request, secrets))
    }
}

impl DiscoveryConnector for ImapConnector {
    fn manifest(&self) -> &ConnectorManifest {
        &self.manifest
    }

    fn discover<'a>(
        &'a self,
        tenant: &'a TenantKey,
        secrets: &'a dyn SecretStore,
    ) -> BoxFuture<'a, Result<DiscoverySummary, ConnectorError>> {
        Box::pin(self.discover_inner(tenant, secrets))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iso_dates_convert() {
        assert_eq!(
            iso_to_imap_date("2026-12-01").as_deref(),
            Some("1-Dec-2026")
        );
        assert_eq!(iso_to_imap_date("2026-13-01"), None);
        assert_eq!(iso_to_imap_date("1-Dec-2026"), None);
    }
}
