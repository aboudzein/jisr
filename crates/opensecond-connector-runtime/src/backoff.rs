//! Exponential backoff and `Retry-After` scheduling policy.

use opensecond_connector_core::RetryDirective;

/// Controls retry delays when connectors report transient or rate-limit errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackoffPolicy {
    /// Initial retry delay in seconds for the first transient failure (`failures == 1`).
    pub base_delay_secs: u64,
    /// Upper bound on exponential backoff delay for transient errors.
    pub max_delay_secs: u64,
    /// Safety cap on provider-supplied `429 Retry-After` cooldowns.
    pub max_retry_after_secs: u64,
}

impl Default for BackoffPolicy {
    fn default() -> Self {
        Self {
            base_delay_secs: 2,
            max_delay_secs: 300,
            max_retry_after_secs: 3600,
        }
    }
}

/// Computes the retry delay in seconds for a [`RetryDirective`], or `None` when
/// automated retries must stop (`AuthExpired` or `Fatal`).
pub fn compute_retry_delay(
    policy: &BackoffPolicy,
    directive: &RetryDirective,
    consecutive_failures: u32,
) -> Option<u64> {
    match *directive {
        RetryDirective::RateLimited { retry_after_secs } => {
            Some(retry_after_secs.max(1).min(policy.max_retry_after_secs))
        }
        RetryDirective::Transient => {
            let exp = consecutive_failures.saturating_sub(1).min(16);
            let factor = 1_u64 << exp;
            let raw = policy.base_delay_secs.max(1).saturating_mul(factor);
            Some(raw.min(policy.max_delay_secs))
        }
        RetryDirective::AuthExpired | RetryDirective::Fatal => None,
    }
}
