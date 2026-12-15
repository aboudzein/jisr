//! Configuration and strict schema identifier validation for `opensecond-connector-postgres`.

use opensecond_connector_core::StoreError;

/// Configuration governing `PostgreSQL` connection pooling and schema isolation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PostgresConfig {
    /// Target `PostgreSQL` schema name containing all `connector_*` tables (default `"public"`).
    pub schema: String,
    /// When `true`, creates `schema` with `CREATE SCHEMA IF NOT EXISTS` before migrating.
    pub create_schema_if_missing: bool,
    /// Maximum pool connections used by [`crate::PostgresStore::connect`].
    pub max_connections: u32,
}

impl PostgresConfig {
    /// Creates a [`PostgresConfig`] targeting the `"public"` schema with `max_connections = 16`.
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the target `PostgreSQL` schema identifier.
    #[must_use]
    pub fn with_schema(mut self, schema: impl Into<String>) -> Self {
        self.schema = schema.into();
        self
    }

    /// Sets whether missing target schemas should be created automatically.
    #[must_use]
    pub const fn with_create_schema_if_missing(mut self, create: bool) -> Self {
        self.create_schema_if_missing = create;
        self
    }

    /// Sets the maximum pool size used by [`crate::PostgresStore::connect`].
    #[must_use]
    pub const fn with_max_connections(mut self, max_connections: u32) -> Self {
        self.max_connections = max_connections;
        self
    }

    /// Validates `self.schema` as a safe unquoted `PostgreSQL` identifier (`[a-z_][a-z0-9_]{0,62}`).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Backend`] if the schema name is invalid or exceeds 63 bytes.
    pub fn validated_schema(&self) -> Result<&str, StoreError> {
        validate_schema_name(&self.schema)
    }
}

impl Default for PostgresConfig {
    fn default() -> Self {
        Self {
            schema: "public".to_owned(),
            create_schema_if_missing: true,
            max_connections: 16,
        }
    }
}

/// Validates a `PostgreSQL` schema identifier against `[a-z_][a-z0-9_]{0,62}`.
///
/// # Errors
///
/// Returns [`StoreError::Backend`] if `schema` is empty, exceeds 63 bytes, starts with a digit
/// or punctuation, or contains anything outside lowercase `ASCII` letters, digits, and `_`.
pub fn validate_schema_name(schema: &str) -> Result<&str, StoreError> {
    if schema.is_empty() || schema.len() > 63 {
        return Err(StoreError::Backend(format!(
            "invalid PostgreSQL schema identifier `{schema}`: length must be 1..=63"
        )));
    }
    let mut bytes = schema.bytes();
    let Some(first) = bytes.next() else {
        return Err(StoreError::Backend(
            "invalid PostgreSQL schema identifier: empty".to_owned(),
        ));
    };
    if !(first.is_ascii_lowercase() || first == b'_') {
        return Err(StoreError::Backend(format!(
            "invalid PostgreSQL schema identifier `{schema}`: must start with [a-z_]"
        )));
    }
    if !bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_') {
        return Err(StoreError::Backend(format!(
            "invalid PostgreSQL schema identifier `{schema}`: allowed characters are [a-z0-9_]"
        )));
    }
    Ok(schema)
}
