//! GitHub REST rate-limit inspection, HTTP status classification, and `Link` pagination parsing.

use std::time::UNIX_EPOCH;

use opensecond_connector_core::{ConnectorError, Timestamp};
use reqwest::StatusCode;
use reqwest::header::HeaderMap;

const DEFAULT_RATE_LIMIT_DELAY_SECS: u64 = 60;

/// Rate-limit metadata extracted from GitHub REST response headers.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RateLimitSnapshot {
    /// Remaining requests in the current window (`X-RateLimit-Remaining`).
    pub remaining: Option<u32>,
    /// UTC timestamp when the rate-limit window resets (`X-RateLimit-Reset`).
    pub reset_at_utc: Option<Timestamp>,
    /// Explicit cooldown seconds from `Retry-After` (seconds or HTTP date).
    pub retry_after_secs: Option<u64>,
}

/// Parses an HTTP `Retry-After` header value (delta seconds or RFC 7231 HTTP date).
pub fn parse_retry_after(value: &str, now: Timestamp) -> Option<u64> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(secs) = trimmed.parse::<u64>() {
        return Some(secs.max(1));
    }
    let system_time = httpdate::parse_http_date(trimmed).ok()?;
    let target_unix = match system_time.duration_since(UNIX_EPOCH) {
        Ok(d) => i64::try_from(d.as_secs()).unwrap_or(i64::MAX),
        Err(e) => -i64::try_from(e.duration().as_secs()).unwrap_or(i64::MAX),
    };
    let target = Timestamp::from_unix_secs(target_unix);
    let delta = target.secs_since(now).max(1);
    Some(u64::try_from(delta).unwrap_or(u64::MAX))
}

/// Extracts `X-RateLimit-Remaining`, `X-RateLimit-Reset`, and `Retry-After` from `headers`.
pub fn extract_rate_limit(headers: &HeaderMap, now: Timestamp) -> RateLimitSnapshot {
    let remaining =
        header_str(headers, "x-ratelimit-remaining").and_then(|s| s.parse::<u32>().ok());
    let reset_at_utc = header_str(headers, "x-ratelimit-reset")
        .and_then(|s| s.parse::<i64>().ok())
        .map(Timestamp::from_unix_secs);
    let retry_after_secs =
        header_str(headers, "retry-after").and_then(|s| parse_retry_after(s, now));

    RateLimitSnapshot {
        remaining,
        reset_at_utc,
        retry_after_secs,
    }
}

/// Computes a positive retry delay in seconds from `Retry-After`, `X-RateLimit-Reset`, or fallback.
pub fn compute_rate_limit_delay_secs(snapshot: &RateLimitSnapshot, now: Timestamp) -> u64 {
    if let Some(secs) = snapshot.retry_after_secs {
        return secs.max(1);
    }
    if let Some(reset_at) = snapshot.reset_at_utc {
        let delta = reset_at.secs_since(now).max(1);
        return u64::try_from(delta).unwrap_or(u64::MAX);
    }
    DEFAULT_RATE_LIMIT_DELAY_SECS
}

/// Maps a non-success GitHub REST HTTP status + headers into a typed [`ConnectorError`].
///
/// Follows GitHub's secondary and primary rate-limit conventions:
/// - `429 Too Many Requests` -> [`RetryDirective::RateLimited`](opensecond_connector_core::RetryDirective::RateLimited)
/// - `403 Forbidden` with `Retry-After` or `X-RateLimit-Remaining: 0` -> `RateLimited`
/// - `401 Unauthorized` or non-rate-limit `403` -> `AuthExpired`
/// - `400 | 404 | 410 | 422` -> `Fatal`
/// - `5xx` or `408` -> `Transient`
pub fn classify_error_response(
    status: StatusCode,
    headers: &HeaderMap,
    now: Timestamp,
    endpoint: &str,
) -> ConnectorError {
    let snapshot = extract_rate_limit(headers, now);

    match status {
        StatusCode::TOO_MANY_REQUESTS => {
            let delay = compute_rate_limit_delay_secs(&snapshot, now);
            ConnectorError::rate_limited(
                delay,
                format!("GitHub HTTP 429 rate limit exceeded on {endpoint}"),
            )
        }
        StatusCode::FORBIDDEN => {
            if snapshot.retry_after_secs.is_some() || snapshot.remaining == Some(0) {
                let delay = compute_rate_limit_delay_secs(&snapshot, now);
                ConnectorError::rate_limited(
                    delay,
                    format!("GitHub HTTP 403 rate limit reached on {endpoint}"),
                )
            } else {
                ConnectorError::auth_expired(format!("GitHub HTTP 403 forbidden on {endpoint}"))
            }
        }
        StatusCode::UNAUTHORIZED => {
            ConnectorError::auth_expired(format!("GitHub HTTP 401 unauthorized on {endpoint}"))
        }
        StatusCode::BAD_REQUEST
        | StatusCode::NOT_FOUND
        | StatusCode::GONE
        | StatusCode::UNPROCESSABLE_ENTITY => {
            ConnectorError::fatal(format!("GitHub HTTP {} on {endpoint}", status.as_u16()))
        }
        StatusCode::REQUEST_TIMEOUT => {
            ConnectorError::transient(format!("GitHub HTTP 408 timeout on {endpoint}"))
        }
        _ if status.is_server_error() => ConnectorError::transient(format!(
            "GitHub server error HTTP {} on {endpoint}",
            status.as_u16()
        )),
        _ if status.is_client_error() => {
            ConnectorError::fatal(format!("GitHub HTTP {} on {endpoint}", status.as_u16()))
        }
        _ => ConnectorError::transient(format!(
            "GitHub unexpected status HTTP {} on {endpoint}",
            status.as_u16()
        )),
    }
}

/// Parses GitHub's RFC 8288 `Link` response header and returns the `page` number for `rel="next"`.
pub fn parse_next_page_from_link(link_header: &str) -> Option<u32> {
    for raw_entry in link_header.split(',') {
        let entry = raw_entry.trim();
        let Some(open) = entry.find('<') else {
            continue;
        };
        let Some(rel_close) = entry[open + 1..].find('>') else {
            continue;
        };
        let close = open + 1 + rel_close;
        let url = &entry[open + 1..close];
        let params = &entry[close + 1..];
        if has_rel_next(params) {
            return extract_page_query_param(url);
        }
    }
    None
}

fn has_rel_next(params: &str) -> bool {
    for param in params.split(';') {
        let trimmed = param.trim();
        let Some((key, val)) = trimmed.split_once('=') else {
            continue;
        };
        if key.trim().eq_ignore_ascii_case("rel") {
            let unquoted = val.trim().trim_matches('"');
            if unquoted.split_whitespace().any(|tok| tok == "next") {
                return true;
            }
        }
    }
    false
}

fn extract_page_query_param(url: &str) -> Option<u32> {
    let (_, query) = url.split_once('?')?;
    let query_no_frag = query.split('#').next().unwrap_or(query);
    for pair in query_no_frag.split('&') {
        let Some((k, v)) = pair.split_once('=') else {
            continue;
        };
        if k == "page" {
            return v.parse::<u32>().ok();
        }
    }
    None
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

#[cfg(test)]
mod tests {
    use opensecond_connector_core::RetryDirective;
    use reqwest::header::HeaderValue;

    use super::*;

    #[test]
    fn parses_retry_after_seconds_and_http_date() {
        let now = Timestamp::from_ymdhms(2026, 12, 6, 10, 0, 0);
        assert_eq!(parse_retry_after("45", now), Some(45));
        assert_eq!(parse_retry_after("0", now), Some(1));
        assert_eq!(
            parse_retry_after("Sun, 06 Dec 2026 10:02:00 GMT", now),
            Some(120)
        );
        assert_eq!(
            parse_retry_after("Sun, 06 Dec 2026 09:59:00 GMT", now),
            Some(1)
        );
    }

    #[test]
    fn classifies_429_403_401_404_and_503() {
        let now = Timestamp::from_ymdhms(2026, 12, 6, 10, 0, 0);

        let mut h429 = HeaderMap::new();
        h429.insert("retry-after", HeaderValue::from_static("30"));
        assert_eq!(
            classify_error_response(StatusCode::TOO_MANY_REQUESTS, &h429, now, "issues").directive,
            RetryDirective::RateLimited {
                retry_after_secs: 30
            }
        );

        let mut h403_rl = HeaderMap::new();
        h403_rl.insert("x-ratelimit-remaining", HeaderValue::from_static("0"));
        let reset = format!("{}", now.plus_secs(90).unix_secs());
        h403_rl.insert("x-ratelimit-reset", HeaderValue::from_str(&reset).unwrap());
        assert_eq!(
            classify_error_response(StatusCode::FORBIDDEN, &h403_rl, now, "issues").directive,
            RetryDirective::RateLimited {
                retry_after_secs: 90
            }
        );

        let h403_auth = HeaderMap::new();
        assert_eq!(
            classify_error_response(StatusCode::FORBIDDEN, &h403_auth, now, "issues").directive,
            RetryDirective::AuthExpired
        );
        assert_eq!(
            classify_error_response(StatusCode::UNAUTHORIZED, &h403_auth, now, "issues").directive,
            RetryDirective::AuthExpired
        );
        assert_eq!(
            classify_error_response(StatusCode::NOT_FOUND, &h403_auth, now, "issues").directive,
            RetryDirective::Fatal
        );
        assert_eq!(
            classify_error_response(StatusCode::SERVICE_UNAVAILABLE, &h403_auth, now, "issues")
                .directive,
            RetryDirective::Transient
        );
    }

    #[test]
    fn parses_next_page_from_rfc8288_link_header() {
        let link = r#"<https://api.github.com/repos/acme-org/widget-api/issues?state=all&per_page=2&page=2>; rel="next", <https://api.github.com/repos/acme-org/widget-api/issues?state=all&per_page=2&page=5>; rel="last""#;
        assert_eq!(parse_next_page_from_link(link), Some(2));

        let last_only = r#"<https://api.github.com/repos/acme-org/widget-api/issues?page=1>; rel="prev", <https://api.github.com/repos/acme-org/widget-api/issues?page=1>; rel="first""#;
        assert_eq!(parse_next_page_from_link(last_only), None);
    }
}
