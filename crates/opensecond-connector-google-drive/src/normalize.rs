//! Normalization from Google Drive v3 `File` / `Change` `JSON` into canonical
//! [`opensecond_connector_core::SignalEvent`] values, plus a small `RFC 3339` parser.

use opensecond_connector_core::{SignalEvent, SignalKind, TenantKey, Timestamp};
use serde::Deserialize;
use serde_json::{Map, Value, json};

use crate::config::GOOGLE_DRIVE_SOURCE;

/// `MIME` type Drive uses for folders.
pub const FOLDER_MIME_TYPE: &str = "application/vnd.google-apps.folder";

/// `MIME` type of native Google Docs documents.
pub const GOOGLE_DOC_MIME_TYPE: &str = "application/vnd.google-apps.document";

/// Field mask requested for every `File` resource.
pub(crate) const FILE_FIELDS: &str = "id,name,mimeType,parents,modifiedTime,version,webViewLink,trashed,size,description,lastModifyingUser(displayName,emailAddress)";

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct DriveUser {
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub email_address: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct DriveFile {
    pub id: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub mime_type: Option<String>,
    #[serde(default)]
    pub parents: Vec<String>,
    #[serde(default)]
    pub modified_time: Option<String>,
    /// Drive serializes `int64` as a string; accept either.
    #[serde(default)]
    pub version: Option<Value>,
    #[serde(default)]
    pub web_view_link: Option<String>,
    #[serde(default)]
    pub trashed: Option<bool>,
    #[serde(default)]
    pub size: Option<Value>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub last_modifying_user: Option<DriveUser>,
}

impl DriveFile {
    pub(crate) fn is_folder(&self) -> bool {
        self.mime_type.as_deref() == Some(FOLDER_MIME_TYPE)
    }

    pub(crate) fn version_string(&self) -> Option<String> {
        match self.version.as_ref()? {
            Value::String(s) if !s.trim().is_empty() => Some(s.trim().to_owned()),
            Value::Number(n) => Some(n.to_string()),
            _ => None,
        }
    }

    pub(crate) fn size_bytes(&self) -> Option<u64> {
        match self.size.as_ref()? {
            Value::String(s) => s.trim().parse().ok(),
            Value::Number(n) => n.as_u64(),
            _ => None,
        }
    }

    /// Compact `JSON` view returned in action receipts.
    pub(crate) fn to_summary_json(&self) -> Value {
        let mut obj = Map::new();
        obj.insert("id".to_owned(), json!(self.id));
        let mut put = |key: &str, val: Option<Value>| {
            if let Some(v) = val {
                obj.insert(key.to_owned(), v);
            }
        };
        put("name", self.name.clone().map(Value::String));
        put("mime_type", self.mime_type.clone().map(Value::String));
        put(
            "parents",
            (!self.parents.is_empty()).then(|| json!(self.parents)),
        );
        put(
            "modified_time",
            self.modified_time.clone().map(Value::String),
        );
        put(
            "web_view_link",
            self.web_view_link.clone().map(Value::String),
        );
        put("size_bytes", self.size_bytes().map(Value::from));
        put("trashed", self.trashed.map(Value::Bool));
        Value::Object(obj)
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct DriveChange {
    #[serde(default)]
    pub change_type: Option<String>,
    #[serde(default)]
    pub removed: bool,
    #[serde(default)]
    pub file_id: Option<String>,
    #[serde(default)]
    pub file: Option<DriveFile>,
    #[serde(default)]
    pub time: Option<String>,
}

/// How a file reached the event stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ChangeType {
    /// Emitted by the first-pull backfill.
    Backfill,
    /// Created or modified.
    Updated,
    /// Moved to the trash.
    Trashed,
    /// Permanently deleted or access revoked.
    Removed,
}

impl ChangeType {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Backfill => "backfill",
            Self::Updated => "updated",
            Self::Trashed => "trashed",
            Self::Removed => "removed",
        }
    }
}

/// Normalizes a Drive `File` into a [`SignalKind::Document`] event.
pub(crate) fn normalize_file(
    tenant: &TenantKey,
    account: &str,
    file: &DriveFile,
    change: ChangeType,
    change_time: Option<&str>,
    now: Timestamp,
) -> SignalEvent {
    let name = file
        .name
        .as_deref()
        .map(str::trim)
        .filter(|n| !n.is_empty())
        .unwrap_or("(untitled file)");
    let editor = file
        .last_modifying_user
        .as_ref()
        .and_then(|u| u.display_name.as_deref().or(u.email_address.as_deref()));
    let verb = match change {
        ChangeType::Backfill | ChangeType::Updated => "updated",
        ChangeType::Trashed => "moved to trash",
        ChangeType::Removed => "removed",
    };
    let mut body = match editor {
        Some(who) => format!("\"{name}\" {verb} by {who}"),
        None => format!("\"{name}\" {verb}"),
    };
    if let Some(desc) = file.description.as_deref().map(str::trim)
        && !desc.is_empty()
    {
        body.push_str("\n\n");
        body.push_str(desc);
    }

    let modified = file.modified_time.as_deref().or(change_time);
    let occurred = modified.and_then(parse_rfc3339).unwrap_or(now);
    let revision = file
        .version_string()
        .map(|v| format!("v{v}"))
        .or_else(|| modified.map(ToOwned::to_owned))
        .unwrap_or_else(|| "v0".to_owned());
    let revision = if change == ChangeType::Trashed {
        format!("{revision}:trashed")
    } else {
        revision
    };

    let mut event = SignalEvent::new(
        tenant.clone(),
        GOOGLE_DRIVE_SOURCE,
        account,
        format!("{}:{revision}", file.id),
        occurred,
        now,
        SignalKind::Document,
        body,
    )
    .with_thread_key(&file.id)
    .with_header("title", name)
    .with_header("change_type", change.as_str());
    if let Some(email) = file
        .last_modifying_user
        .as_ref()
        .and_then(|u| u.email_address.as_deref())
        .map(str::trim)
        .filter(|e| !e.is_empty())
    {
        event = event.with_sender_key(email.to_ascii_lowercase());
    }
    if let Some(mime) = &file.mime_type {
        event = event.with_header("mime_type", mime);
    }
    if let Some(link) = &file.web_view_link {
        event = event.with_header("web_view_link", link);
    }
    if let Some(ts) = modified {
        event = event.with_header("modified_time", ts);
    }
    event = event.with_metadata("file_id", json!(file.id));
    if !file.parents.is_empty() {
        event = event.with_metadata("parents", json!(file.parents));
    }
    if let Some(size) = file.size_bytes() {
        event = event.with_metadata("size_bytes", json!(size));
    }
    if let Some(version) = file.version_string() {
        event = event.with_metadata("version", json!(version));
    }
    event
}

/// Normalizes a `removed` change (no `File` body available) into a tombstone event.
pub(crate) fn normalize_removed(
    tenant: &TenantKey,
    account: &str,
    file_id: &str,
    change_time: Option<&str>,
    now: Timestamp,
) -> SignalEvent {
    let occurred = change_time.and_then(parse_rfc3339).unwrap_or(now);
    let stamp = change_time.map_or_else(|| occurred.unix_secs().to_string(), ToOwned::to_owned);
    SignalEvent::new(
        tenant.clone(),
        GOOGLE_DRIVE_SOURCE,
        account,
        format!("{file_id}:removed:{stamp}"),
        occurred,
        now,
        SignalKind::Document,
        format!("File {file_id} was removed or is no longer accessible"),
    )
    .with_thread_key(file_id)
    .with_header("change_type", ChangeType::Removed.as_str())
    .with_metadata("file_id", json!(file_id))
}

/// Parses an `RFC 3339` timestamp such as `2026-12-11T10:00:00.123Z` or
/// `2026-12-11T05:00:00-05:00` into a UTC [`Timestamp`] (fractional seconds dropped).
pub fn parse_rfc3339(raw: &str) -> Option<Timestamp> {
    let raw = raw.trim();
    let bytes = raw.as_bytes();
    if bytes.len() < 20 || bytes[4] != b'-' || bytes[7] != b'-' || bytes[13] != b':' {
        return None;
    }
    if !matches!(bytes[10], b'T' | b't' | b' ') || bytes[16] != b':' {
        return None;
    }
    let num = |range: std::ops::Range<usize>| -> Option<u32> {
        let s = raw.get(range)?;
        if s.bytes().all(|b| b.is_ascii_digit()) {
            s.parse().ok()
        } else {
            None
        }
    };
    let year = i32::try_from(num(0..4)?).ok()?;
    let month = u8::try_from(num(5..7)?).ok()?;
    let day = u8::try_from(num(8..10)?).ok()?;
    let hour = u8::try_from(num(11..13)?).ok()?;
    let minute = u8::try_from(num(14..16)?).ok()?;
    let second = u8::try_from(num(17..19)?).ok()?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || minute > 59 {
        return None;
    }
    if second > 60 {
        return None;
    }

    let mut idx = 19;
    if bytes.get(idx) == Some(&b'.') {
        idx += 1;
        let start = idx;
        while bytes.get(idx).is_some_and(u8::is_ascii_digit) {
            idx += 1;
        }
        if idx == start {
            return None;
        }
    }
    let offset_secs: i64 = match bytes.get(idx)? {
        b'Z' | b'z' if idx + 1 == bytes.len() => 0,
        sign @ (b'+' | b'-') if idx + 6 == bytes.len() && bytes[idx + 3] == b':' => {
            let oh = i64::from(num(idx + 1..idx + 3)?);
            let om = i64::from(num(idx + 4..idx + 6)?);
            if oh > 23 || om > 59 {
                return None;
            }
            let secs = oh * 3600 + om * 60;
            if *sign == b'+' { secs } else { -secs }
        }
        _ => return None,
    };
    let base = Timestamp::from_ymdhms(year, month, day, hour, minute, second.min(59));
    Some(base.plus_secs(-offset_secs))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_rfc3339_variants() {
        let utc = Timestamp::from_ymdhms(2026, 12, 11, 10, 0, 0);
        assert_eq!(parse_rfc3339("2026-12-11T10:00:00Z"), Some(utc));
        assert_eq!(parse_rfc3339("2026-12-11T10:00:00.123Z"), Some(utc));
        assert_eq!(parse_rfc3339("2026-12-11T05:00:00-05:00"), Some(utc));
        assert_eq!(parse_rfc3339("2026-12-11T15:30:00+05:30"), Some(utc));
        assert_eq!(parse_rfc3339("2026-12-11"), None);
        assert_eq!(parse_rfc3339("2026-13-11T10:00:00Z"), None);
        assert_eq!(parse_rfc3339("2026-12-11T10:00:00"), None);
        assert_eq!(parse_rfc3339("2026-12-11T10:00:00.Z"), None);
    }

    #[test]
    fn normalizes_file_identity_and_headers() {
        let tenant = TenantKey::owner("drive-1");
        let now = Timestamp::from_ymdhms(2026, 12, 12, 0, 0, 0);
        let file: DriveFile = serde_json::from_value(json!({
            "id": "file-1",
            "name": "Q4 Receipts",
            "mimeType": GOOGLE_DOC_MIME_TYPE,
            "parents": ["folder-receipts"],
            "modifiedTime": "2026-12-11T10:00:00Z",
            "version": "17",
            "webViewLink": "https://docs.example.com/file-1",
            "size": "2048",
            "lastModifyingUser": { "displayName": "Dana Reyes", "emailAddress": "DANA@example.com" }
        }))
        .expect("file json");
        let ev = normalize_file(
            &tenant,
            "dana@example.com",
            &file,
            ChangeType::Updated,
            None,
            now,
        );
        assert_eq!(ev.external_id, "file-1:v17");
        assert_eq!(ev.thread_key.as_deref(), Some("file-1"));
        assert_eq!(ev.sender_key.as_deref(), Some("dana@example.com"));
        assert_eq!(ev.kind, SignalKind::Document);
        assert_eq!(
            ev.occurred_at_utc,
            Timestamp::from_ymdhms(2026, 12, 11, 10, 0, 0)
        );
        assert_eq!(
            ev.headers.get("title").map(String::as_str),
            Some("Q4 Receipts")
        );
        assert_eq!(
            ev.headers.get("change_type").map(String::as_str),
            Some("updated")
        );
        assert!(ev.body.contains("Dana Reyes"));
        assert_eq!(ev.metadata.get("size_bytes"), Some(&json!(2048)));

        let trashed = normalize_file(
            &tenant,
            "dana@example.com",
            &file,
            ChangeType::Trashed,
            None,
            now,
        );
        assert_eq!(trashed.external_id, "file-1:v17:trashed");

        let gone = normalize_removed(
            &tenant,
            "dana@example.com",
            "file-9",
            Some("2026-12-11T10:00:00Z"),
            now,
        );
        assert_eq!(gone.external_id, "file-9:removed:2026-12-11T10:00:00Z");
    }
}
