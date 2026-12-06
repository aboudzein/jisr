//! Multi-tenant isolation primitives ([`ScopeId`] and [`TenantKey`]).
//!
//! Multi-tenancy is baked into every contract from day one:
//!
//! - Single-user desktop/local deployments use [`ScopeId::owner`] (`"owner"`).
//! - Multi-tenant `SaaS` or team deployments assign per-organization or per-user
//!   scopes (for example, `"org_northwind"`).
//! - Combined with `connection_id`, [`TenantKey`] uniquely addresses one external
//!   account bridge inside cursors, deduplication logs, leases, health records,
//!   secret stores, and event sinks.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::error::CoreError;

/// Multi-tenant boundary separating independent owners, workspaces, or organizations.
///
/// Local single-user applications default to [`ScopeId::owner`] (`"owner"`), while
/// hosted multi-tenant systems assign organization or user identifiers such as
/// `"org_northwind"`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ScopeId(String);

impl ScopeId {
    /// Canonical scope value for single-user local applications.
    pub const OWNER: &'static str = "owner";

    /// Creates a new scope identifier from any string-like value.
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    /// Returns the canonical `"owner"` scope used by single-user local deployments.
    pub fn owner() -> Self {
        Self(Self::OWNER.to_owned())
    }

    /// Returns the underlying scope identifier slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Default for ScopeId {
    fn default() -> Self {
        Self::owner()
    }
}

impl fmt::Display for ScopeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl From<&str> for ScopeId {
    fn from(value: &str) -> Self {
        Self::new(value)
    }
}

impl From<String> for ScopeId {
    fn from(value: String) -> Self {
        Self::new(value)
    }
}

/// Composite multi-tenant connection key (`scope`, `connection_id`).
///
/// Every cursor, lease, deduplication marker, health record, secret lookup,
/// and emitted [`SignalEvent`](crate::SignalEvent) is scoped by `TenantKey` so
/// storage layers can enforce isolation uniformly across local SQLite and
/// multi-tenant Postgres backends.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct TenantKey {
    /// Tenant or owner boundary (for example `"owner"` or `"org_northwind"`).
    pub scope: ScopeId,
    /// Stable identifier of the configured connector instance within `scope`.
    pub connection_id: String,
}

impl TenantKey {
    /// Constructs a [`TenantKey`] for an explicit [`ScopeId`] and connection ID.
    pub fn new(scope: impl Into<ScopeId>, connection_id: impl Into<String>) -> Self {
        Self {
            scope: scope.into(),
            connection_id: connection_id.into(),
        }
    }

    /// Convenience constructor targeting [`ScopeId::owner`] (`"owner"`).
    pub fn owner(connection_id: impl Into<String>) -> Self {
        Self::new(ScopeId::owner(), connection_id)
    }

    /// Validates that neither `scope` nor `connection_id` is empty or whitespace-only.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::EmptyField`] if `scope` or `connection_id` is blank.
    pub fn validate(&self) -> Result<(), CoreError> {
        if self.scope.as_str().trim().is_empty() {
            return Err(CoreError::EmptyField("tenant.scope"));
        }
        if self.connection_id.trim().is_empty() {
            return Err(CoreError::EmptyField("tenant.connection_id"));
        }
        Ok(())
    }
}

impl fmt::Display for TenantKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.scope, self.connection_id)
    }
}
