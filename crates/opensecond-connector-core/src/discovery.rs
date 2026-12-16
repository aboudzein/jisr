//! Post-connect resource discovery summaries ("Found 3 projects and 41 open issues").
//!
//! Right after a connection is authorized, a host can ask an optional
//! [`DiscoveryConnector`](crate::DiscoveryConnector) what it can see and render a
//! short, human-readable summary plus per-kind counts. Discovery is read-only
//! and never mutates upstream state.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::CoreError;

/// One upstream resource surfaced during discovery (a folder, label, repository, channel, ...).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredResource {
    /// Connector-defined resource kind (for example `"label"`, `"repository"`, `"channel"`).
    pub kind: String,
    /// Stable upstream identifier, usable later inside a connection `scope`.
    pub external_id: String,
    /// Human-readable title.
    pub title: String,
    /// Optional short description or secondary text.
    #[serde(default)]
    pub description: Option<String>,
    /// Free-form connector-defined attributes.
    #[serde(default)]
    pub metadata: BTreeMap<String, Value>,
}

impl DiscoveredResource {
    /// Creates a resource with no description or metadata.
    pub fn new(
        kind: impl Into<String>,
        external_id: impl Into<String>,
        title: impl Into<String>,
    ) -> Self {
        Self {
            kind: kind.into(),
            external_id: external_id.into(),
            title: title.into(),
            description: None,
            metadata: BTreeMap::new(),
        }
    }

    /// Sets the optional description.
    #[must_use]
    pub fn with_description(mut self, description: impl Into<String>) -> Self {
        self.description = Some(description.into());
        self
    }

    /// Inserts one metadata attribute.
    #[must_use]
    pub fn with_metadata(mut self, key: impl Into<String>, value: Value) -> Self {
        self.metadata.insert(key.into(), value);
        self
    }
}

/// Read-only snapshot of what a freshly authorized connection can access.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DiscoverySummary {
    /// One-line human summary (for example `"Found 3 repositories and 12 open pull requests"`).
    pub summary: String,
    /// Per-kind counts keyed by resource kind (deterministic `BTreeMap` ordering).
    #[serde(default)]
    pub counts: BTreeMap<String, u64>,
    /// A bounded sample of discovered resources (connectors decide the cap).
    #[serde(default)]
    pub items: Vec<DiscoveredResource>,
}

impl DiscoverySummary {
    /// Creates a summary with no counts or items.
    pub fn new(summary: impl Into<String>) -> Self {
        Self {
            summary: summary.into(),
            counts: BTreeMap::new(),
            items: Vec::new(),
        }
    }

    /// Sets the count for `kind`.
    #[must_use]
    pub fn with_count(mut self, kind: impl Into<String>, count: u64) -> Self {
        self.counts.insert(kind.into(), count);
        self
    }

    /// Appends a discovered resource sample.
    #[must_use]
    pub fn with_item(mut self, item: DiscoveredResource) -> Self {
        self.items.push(item);
        self
    }

    /// Returns the total of all per-kind counts (saturating).
    pub fn total(&self) -> u64 {
        self.counts
            .values()
            .fold(0_u64, |acc, n| acc.saturating_add(*n))
    }

    /// Validates that the summary line and every item's identity fields are non-empty.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::EmptyField`] for a blank summary or item `kind`/`external_id`/`title`.
    pub fn validate(&self) -> Result<(), CoreError> {
        if self.summary.trim().is_empty() {
            return Err(CoreError::EmptyField("discovery.summary"));
        }
        for item in &self.items {
            if item.kind.trim().is_empty() {
                return Err(CoreError::EmptyField("discovery.item.kind"));
            }
            if item.external_id.trim().is_empty() {
                return Err(CoreError::EmptyField("discovery.item.external_id"));
            }
            if item.title.trim().is_empty() {
                return Err(CoreError::EmptyField("discovery.item.title"));
            }
        }
        Ok(())
    }
}
