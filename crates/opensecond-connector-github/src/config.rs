//! Declarative manifest, repository targets, and connector configuration for `opensecond-connector-github`.

use std::collections::BTreeMap;
use std::fmt;

use opensecond_connector_core::{AuthFlow, Capabilities, ConnectorManifest, TenantKey, Timestamp};

use crate::error::GitHubError;

/// Canonical `SignalEvent::source` value emitted by `opensecond-connector-github`.
pub const GITHUB_SOURCE: &str = "github";

/// Default GitHub REST API v3 base URL.
pub const DEFAULT_API_BASE_URL: &str = "https://api.github.com";

/// Default `User-Agent` header required by the GitHub REST API.
pub const DEFAULT_USER_AGENT: &str = "opensecond-connector-github/0.1.0";

/// GitHub REST API version header value (`X-GitHub-Api-Version`).
pub const DEFAULT_API_VERSION: &str = "2022-11-28";

/// Default [`SecretStore`](opensecond_connector_core::SecretStore) key holding the read-only API token.
pub const DEFAULT_TOKEN_SECRET_KEY: &str = "github_token";

/// Default [`SecretStore`](opensecond_connector_core::SecretStore) key holding the webhook HMAC-SHA256 secret.
pub const DEFAULT_WEBHOOK_SECRET_KEY: &str = "github_webhook_secret";

/// Default per-request HTTP timeout in seconds (strictly below `opensecond-connector-runtime`'s 30s lease TTL).
pub const DEFAULT_REQUEST_TIMEOUT_SECS: u64 = 15;

/// Default GitHub pagination page size (`1..=100`).
pub const DEFAULT_PER_PAGE: u8 = 50;

/// Returns the declarative [`ConnectorManifest`] describing `opensecond-connector-github`.
///
/// Advertises `Capabilities::read_watch()` (`read: true, watch: true, act: false`),
/// enforcing strict inbound-only isolation with zero outbound writes.
pub fn github_manifest() -> ConnectorManifest {
    ConnectorManifest::new(
        GITHUB_SOURCE,
        "GitHub",
        "Read-only GitHub REST API v3 poller and HMAC-SHA256 webhook receiver",
        AuthFlow::ApiKey,
    )
    .with_capabilities(Capabilities::read_watch())
    .with_setup_steps([
        "Create a fine-grained read-only token (Issues, Pull requests, Checks, Notifications)",
        "Store the API token under secret key `github_token` in SecretStore",
        "Optionally configure a webhook secret under `github_webhook_secret` for X-Hub-Signature-256 verification",
    ])
}

/// Validated GitHub repository reference (`owner/name`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RepoRef {
    /// Repository owner or organization login.
    pub owner: String,
    /// Repository name.
    pub name: String,
}

impl RepoRef {
    /// Creates a repository reference from separate `owner` and `name` segments.
    ///
    /// # Errors
    ///
    /// Returns [`GitHubError::InvalidConfig`] if either segment is blank or contains invalid characters.
    pub fn new(owner: impl Into<String>, name: impl Into<String>) -> Result<Self, GitHubError> {
        let repo = Self {
            owner: owner.into(),
            name: name.into(),
        };
        repo.validate()?;
        Ok(repo)
    }

    /// Parses an `"owner/name"` repository slug.
    ///
    /// # Errors
    ///
    /// Returns [`GitHubError::InvalidConfig`] if the string is not in `owner/name` form.
    pub fn parse(slug: &str) -> Result<Self, GitHubError> {
        let trimmed = slug.trim();
        let (owner, name) = trimmed.split_once('/').ok_or_else(|| {
            GitHubError::InvalidConfig(format!("repository `{slug}` must use `owner/name` format"))
        })?;
        Self::new(owner, name)
    }

    /// Returns the `"owner/name"` display string preserving original casing.
    pub fn full_name(&self) -> String {
        format!("{}/{}", self.owner, self.name)
    }

    /// Returns the lowercased `"owner/name"` identifier used in canonical [`ExternalIdentity::account`](opensecond_connector_core::ExternalIdentity::account).
    pub fn canonical_account(&self) -> String {
        format!(
            "{}/{}",
            self.owner.to_ascii_lowercase(),
            self.name.to_ascii_lowercase()
        )
    }

    /// Validates that `owner` and `name` are non-empty, safe path segments.
    ///
    /// # Errors
    ///
    /// Returns [`GitHubError::InvalidConfig`] if any segment is blank or contains `/`, `..`, `?`, or `#`.
    pub fn validate(&self) -> Result<(), GitHubError> {
        validate_segment(&self.owner, "owner")?;
        validate_segment(&self.name, "name")?;
        Ok(())
    }
}

impl fmt::Display for RepoRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.owner, self.name)
    }
}

fn validate_segment(segment: &str, label: &str) -> Result<(), GitHubError> {
    let trimmed = segment.trim();
    if trimmed.is_empty() || trimmed != segment {
        return Err(GitHubError::InvalidConfig(format!(
            "repository {label} `{segment}` must be non-empty without surrounding whitespace"
        )));
    }
    if segment.contains('/')
        || segment.contains("..")
        || segment.contains('?')
        || segment.contains('#')
        || segment.chars().any(char::is_whitespace)
    {
        return Err(GitHubError::InvalidConfig(format!(
            "repository {label} `{segment}` contains invalid characters"
        )));
    }
    Ok(())
}

/// Per-tenant GitHub REST polling and webhook verification settings.
#[expect(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitHubTargetConfig {
    /// Repositories polled for issues, pull requests, and issue comments.
    pub repos: Vec<RepoRef>,
    /// Whether to poll `/repos/{owner}/{repo}/issues`.
    pub poll_issues: bool,
    /// Whether to poll `/repos/{owner}/{repo}/pulls`.
    pub poll_pulls: bool,
    /// Whether to poll `/repos/{owner}/{repo}/issues/comments`.
    pub poll_issue_comments: bool,
    /// Whether to poll `/notifications`.
    pub poll_notifications: bool,
    /// Whether `/notifications` includes already-read items (`all=true`).
    pub notifications_include_read: bool,
    /// GitHub REST `per_page` parameter (`1..=100`).
    pub per_page: u8,
    /// Logical key read from [`SecretStore`](opensecond_connector_core::SecretStore) for Bearer authentication.
    pub token_secret_key: String,
    /// Logical key read from [`SecretStore`](opensecond_connector_core::SecretStore) for `X-Hub-Signature-256`.
    pub webhook_secret_key: String,
    /// Allows public unauthenticated repository polling when no token exists in `SecretStore`.
    pub allow_unauthenticated: bool,
    /// Optional initial `since` lower bound applied before any cursor has been committed.
    pub initial_since_utc: Option<Timestamp>,
    /// Remaining-quota floor at or below which subsequent pulls proactively defer until `X-RateLimit-Reset`.
    pub rate_limit_floor: u32,
}

impl GitHubTargetConfig {
    /// Targets a single repository with issues, pull requests, and issue comments enabled.
    pub fn for_repo(repo: RepoRef) -> Self {
        Self::for_repos(vec![repo])
    }

    /// Targets multiple repositories with issues, pull requests, and issue comments enabled.
    pub fn for_repos(repos: Vec<RepoRef>) -> Self {
        Self {
            repos,
            poll_issues: true,
            poll_pulls: true,
            poll_issue_comments: true,
            poll_notifications: false,
            notifications_include_read: false,
            per_page: DEFAULT_PER_PAGE,
            token_secret_key: DEFAULT_TOKEN_SECRET_KEY.to_owned(),
            webhook_secret_key: DEFAULT_WEBHOOK_SECRET_KEY.to_owned(),
            allow_unauthenticated: false,
            initial_since_utc: None,
            rate_limit_floor: 0,
        }
    }

    /// Targets only the authenticated user's `/notifications` stream.
    pub fn notifications_only() -> Self {
        Self {
            repos: Vec::new(),
            poll_issues: false,
            poll_pulls: false,
            poll_issue_comments: false,
            poll_notifications: true,
            notifications_include_read: false,
            per_page: DEFAULT_PER_PAGE,
            token_secret_key: DEFAULT_TOKEN_SECRET_KEY.to_owned(),
            webhook_secret_key: DEFAULT_WEBHOOK_SECRET_KEY.to_owned(),
            allow_unauthenticated: false,
            initial_since_utc: None,
            rate_limit_floor: 0,
        }
    }

    /// Enables or disables `/repos/{owner}/{repo}/issues` polling.
    #[must_use]
    pub const fn with_poll_issues(mut self, enabled: bool) -> Self {
        self.poll_issues = enabled;
        self
    }

    /// Enables or disables `/repos/{owner}/{repo}/pulls` polling.
    #[must_use]
    pub const fn with_poll_pulls(mut self, enabled: bool) -> Self {
        self.poll_pulls = enabled;
        self
    }

    /// Enables or disables `/repos/{owner}/{repo}/issues/comments` polling.
    #[must_use]
    pub const fn with_poll_issue_comments(mut self, enabled: bool) -> Self {
        self.poll_issue_comments = enabled;
        self
    }

    /// Enables or disables `/notifications` polling.
    #[must_use]
    pub const fn with_poll_notifications(mut self, enabled: bool) -> Self {
        self.poll_notifications = enabled;
        self
    }

    /// Controls whether `/notifications` requests `all=true` (read + unread) or unread only.
    #[must_use]
    pub const fn with_notifications_include_read(mut self, include_read: bool) -> Self {
        self.notifications_include_read = include_read;
        self
    }

    /// Sets the GitHub REST `per_page` page size (`1..=100`).
    #[must_use]
    pub const fn with_per_page(mut self, per_page: u8) -> Self {
        self.per_page = per_page;
        self
    }

    /// Overrides the [`SecretStore`](opensecond_connector_core::SecretStore) key used for the Bearer API token.
    #[must_use]
    pub fn with_token_secret_key(mut self, key: impl Into<String>) -> Self {
        self.token_secret_key = key.into();
        self
    }

    /// Overrides the [`SecretStore`](opensecond_connector_core::SecretStore) key used for the webhook secret.
    #[must_use]
    pub fn with_webhook_secret_key(mut self, key: impl Into<String>) -> Self {
        self.webhook_secret_key = key.into();
        self
    }

    /// Allows polling without an API token when [`SecretStore`](opensecond_connector_core::SecretStore) returns `NotFound`.
    #[must_use]
    pub const fn with_allow_unauthenticated(mut self, allow: bool) -> Self {
        self.allow_unauthenticated = allow;
        self
    }

    /// Sets an initial `since` timestamp bound applied before a stream commits its own cursor.
    #[must_use]
    pub const fn with_initial_since_utc(mut self, since: Timestamp) -> Self {
        self.initial_since_utc = Some(since);
        self
    }

    /// Sets the `X-RateLimit-Remaining` threshold below or at which pulls proactively defer until reset.
    #[must_use]
    pub const fn with_rate_limit_floor(mut self, floor: u32) -> Self {
        self.rate_limit_floor = floor;
        self
    }

    /// Returns `true` if any repository stream (`issues`, `pulls`, or `issue_comments`) is enabled.
    pub const fn has_repo_streams(&self) -> bool {
        self.poll_issues || self.poll_pulls || self.poll_issue_comments
    }

    /// Validates stream toggles, repository identifiers, `per_page` bounds, and secret key names.
    ///
    /// # Errors
    ///
    /// Returns [`GitHubError::InvalidConfig`] if configuration invariants are violated.
    pub fn validate(&self) -> Result<(), GitHubError> {
        if !self.has_repo_streams() && !self.poll_notifications {
            return Err(GitHubError::InvalidConfig(
                "target must enable at least one GitHub stream".to_owned(),
            ));
        }
        if self.has_repo_streams() && self.repos.is_empty() {
            return Err(GitHubError::InvalidConfig(
                "repository streams require at least one configured RepoRef".to_owned(),
            ));
        }
        for repo in &self.repos {
            repo.validate()?;
        }
        if self.per_page == 0 || self.per_page > 100 {
            return Err(GitHubError::InvalidConfig(format!(
                "per_page must be within 1..=100, got {}",
                self.per_page
            )));
        }
        if self.token_secret_key.trim().is_empty() {
            return Err(GitHubError::InvalidConfig(
                "token_secret_key must not be empty".to_owned(),
            ));
        }
        if self.webhook_secret_key.trim().is_empty() {
            return Err(GitHubError::InvalidConfig(
                "webhook_secret_key must not be empty".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Top-level configuration for [`GitHubConnector`](crate::GitHubConnector).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitHubConnectorConfig {
    /// Base URL for GitHub REST API v3 (default `https://api.github.com`).
    pub api_base_url: String,
    /// `User-Agent` header sent on every GitHub REST request.
    pub user_agent: String,
    /// Per-request HTTP timeout in seconds.
    pub request_timeout_secs: u64,
    /// Fallback target settings used for any tenant without an explicit entry in `targets`.
    pub default_target: Option<GitHubTargetConfig>,
    /// Explicit per-tenant target settings.
    pub targets: BTreeMap<TenantKey, GitHubTargetConfig>,
}

impl GitHubConnectorConfig {
    /// Creates a connector configuration pointing at `https://api.github.com`.
    pub fn new() -> Self {
        Self::default()
    }

    /// Overrides the GitHub REST API base URL (commonly used with local HTTP test servers or GHES).
    #[must_use]
    pub fn with_api_base_url(mut self, base_url: impl Into<String>) -> Self {
        self.api_base_url = base_url.into();
        self
    }

    /// Overrides the `User-Agent` header sent to GitHub.
    #[must_use]
    pub fn with_user_agent(mut self, user_agent: impl Into<String>) -> Self {
        self.user_agent = user_agent.into();
        self
    }

    /// Sets the per-request HTTP timeout in seconds (must be at least `1`).
    #[must_use]
    pub const fn with_request_timeout_secs(mut self, timeout_secs: u64) -> Self {
        self.request_timeout_secs = timeout_secs;
        self
    }

    /// Sets the default [`GitHubTargetConfig`] used when no tenant-specific target is bound.
    #[must_use]
    pub fn with_default_target(mut self, target: GitHubTargetConfig) -> Self {
        self.default_target = Some(target);
        self
    }

    /// Registers a [`GitHubTargetConfig`] for a specific [`TenantKey`].
    #[must_use]
    pub fn with_tenant_target(mut self, tenant: TenantKey, target: GitHubTargetConfig) -> Self {
        self.targets.insert(tenant, target);
        self
    }

    /// Validates base URL, user agent, timeout, and all configured targets.
    ///
    /// # Errors
    ///
    /// Returns [`GitHubError::InvalidConfig`] if any setting is blank or out of range.
    pub fn validate(&self) -> Result<(), GitHubError> {
        if self.api_base_url.trim().is_empty() {
            return Err(GitHubError::InvalidConfig(
                "api_base_url must not be empty".to_owned(),
            ));
        }
        if self.user_agent.trim().is_empty() {
            return Err(GitHubError::InvalidConfig(
                "user_agent must not be empty".to_owned(),
            ));
        }
        if self.request_timeout_secs == 0 {
            return Err(GitHubError::InvalidConfig(
                "request_timeout_secs must be at least 1".to_owned(),
            ));
        }
        if let Some(default_target) = &self.default_target {
            default_target.validate()?;
        }
        for (tenant, target) in &self.targets {
            tenant
                .validate()
                .map_err(|err| GitHubError::InvalidConfig(err.to_string()))?;
            target.validate()?;
        }
        Ok(())
    }
}

impl Default for GitHubConnectorConfig {
    fn default() -> Self {
        Self {
            api_base_url: DEFAULT_API_BASE_URL.to_owned(),
            user_agent: DEFAULT_USER_AGENT.to_owned(),
            request_timeout_secs: DEFAULT_REQUEST_TIMEOUT_SECS,
            default_target: None,
            targets: BTreeMap::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repo_ref_parses_and_rejects_bad_inputs() {
        let repo = RepoRef::parse("Acme-Org/Widget-API").expect("valid repo");
        assert_eq!(repo.owner, "Acme-Org");
        assert_eq!(repo.name, "Widget-API");
        assert_eq!(repo.full_name(), "Acme-Org/Widget-API");
        assert_eq!(repo.canonical_account(), "acme-org/widget-api");

        assert!(RepoRef::parse("missing-slash").is_err());
        assert!(RepoRef::parse("acme/bad/extra").is_err());
        assert!(RepoRef::parse("../secret").is_err());
        assert!(RepoRef::parse("acme/widget?x=1").is_err());
        assert!(RepoRef::new(" acme", "repo").is_err());
    }

    #[test]
    fn target_and_manifest_validation() {
        let manifest = github_manifest();
        manifest.validate().expect("manifest valid");
        assert!(manifest.capabilities.read);
        assert!(manifest.capabilities.watch);
        assert!(!manifest.capabilities.act);

        let target = GitHubTargetConfig::for_repo(RepoRef::parse("acme-org/widget-api").unwrap())
            .with_per_page(100);
        target.validate().expect("valid target");

        let zero_page = target.clone().with_per_page(0);
        assert!(zero_page.validate().is_err());

        let over_page = target.with_per_page(101);
        assert!(over_page.validate().is_err());

        let empty_streams = GitHubTargetConfig::notifications_only().with_poll_notifications(false);
        assert!(empty_streams.validate().is_err());
    }
}
