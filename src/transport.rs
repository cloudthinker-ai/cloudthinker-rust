//! HTTP transport, retry policies, and write safety options.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use reqwest::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue};
use reqwest::{Client, Method, Url, redirect};
use uuid::Uuid;

use crate::auth::TokenProvider;
use crate::errors::{ApiError, ConfigError, Error, NetworkError, parse_error_body};
use crate::meta::Meta;
use crate::surface::{SURFACE_HEADER, SurfaceProfile};

/// Current CloudThinker Rust SDK version.
pub const SDK_VERSION: &str = env!("CARGO_PKG_VERSION");

const BASE_BACKOFF_MS: u64 = 500;
const MAX_BACKOFF_MS: u64 = 8_000;
const MAX_WAIT: Duration = Duration::from_secs(60);
const IDEMPOTENCY_KEY_HEADER: &str = "idempotency-key";
const IF_MATCH_HEADER: &str = "if-match";

/// Controls retry behavior when a request encounters a transport or server error.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub enum RetryPolicy {
    /// Standard shared SDK retry contract: retries 429, retryable API errors,
    /// and transport failures with bounded jittered exponential backoff.
    #[default]
    Standard,
    /// Safety-first policy for direct write dispatch/resume operations.
    ///
    /// Never automatically retries after a network error, timeout, or ambiguous
    /// server error (`outcome == "unknown"` or 5xx) where a write may already
    /// have executed on the target system. Only explicit pre-execution
    /// rejections (401 auth refresh, 429 rate limit) may retry.
    NoAutoRetryOnUnknownOutcome,
}

/// Per-request call options shared across read and write operations.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct CallOptions {
    /// Per-request HTTP timeout override.
    pub timeout: Option<Duration>,
    /// Per-request retry policy override.
    pub retry_policy: Option<RetryPolicy>,
}

impl CallOptions {
    /// Creates empty [`CallOptions`] with all overrides unset.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            timeout: None,
            retry_policy: None,
        }
    }

    /// Sets a per-request HTTP timeout override.
    #[must_use]
    pub const fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    /// Sets a per-request [`RetryPolicy`] override.
    #[must_use]
    pub const fn with_retry_policy(mut self, policy: RetryPolicy) -> Self {
        self.retry_policy = Some(policy);
        self
    }
}

/// Controls for write operations (`POST`, `PATCH`, `PUT`, `DELETE`).
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct WriteOptions {
    /// Caller-supplied `Idempotency-Key`. When omitted, a UUID v4 is generated
    /// and kept identical across retries.
    pub key: Option<String>,
    /// Optimistic concurrency ETag sent in `If-Match`.
    pub etag: Option<String>,
    /// Optional retry policy override. When `None`, the operation's default
    /// policy applies (for example [`RetryPolicy::NoAutoRetryOnUnknownOutcome`]
    /// on `connections.writes.create` and `connections.writes.resume`).
    pub retry_policy: Option<RetryPolicy>,
    /// Optional per-request HTTP timeout override.
    pub timeout: Option<Duration>,
    /// Optional target description shown to an interactive [`crate::surface::ConfirmPrompt`].
    pub confirm_target: Option<String>,
    /// Optional summary shown to an interactive [`crate::surface::ConfirmPrompt`].
    pub confirm_summary: Option<String>,
}

impl WriteOptions {
    /// Creates default write options with all overrides unset.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates write options configured with [`RetryPolicy::NoAutoRetryOnUnknownOutcome`].
    #[must_use]
    pub fn no_auto_retry_on_unknown_outcome() -> Self {
        Self {
            retry_policy: Some(RetryPolicy::NoAutoRetryOnUnknownOutcome),
            ..Self::default()
        }
    }

    /// Sets the caller-supplied `Idempotency-Key`.
    #[must_use]
    pub fn with_key(mut self, key: impl Into<String>) -> Self {
        self.key = Some(key.into());
        self
    }

    /// Sets the `If-Match` ETag header.
    #[must_use]
    pub fn with_etag(mut self, etag: impl Into<String>) -> Self {
        self.etag = Some(etag.into());
        self
    }

    /// Sets an explicit [`RetryPolicy`] override.
    #[must_use]
    pub const fn with_retry_policy(mut self, policy: RetryPolicy) -> Self {
        self.retry_policy = Some(policy);
        self
    }

    /// Sets an explicit per-request HTTP timeout override.
    #[must_use]
    pub const fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    /// Sets the target description forwarded to an interactive [`crate::surface::ConfirmPrompt`].
    #[must_use]
    pub fn with_confirm_target(mut self, target: impl Into<String>) -> Self {
        self.confirm_target = Some(target.into());
        self
    }

    /// Sets the summary forwarded to an interactive [`crate::surface::ConfirmPrompt`].
    #[must_use]
    pub fn with_confirm_summary(mut self, summary: impl Into<String>) -> Self {
        self.confirm_summary = Some(summary.into());
        self
    }
}

/// Internal per-request transport controls.
pub(crate) struct SendOptions {
    pub(crate) idempotency_key: Option<String>,
    pub(crate) etag: Option<String>,
    pub(crate) retry_policy: RetryPolicy,
    pub(crate) timeout: Option<Duration>,
    pub(crate) timeout_floor: Option<Duration>,
}

/// Internal raw HTTP response buffered with parsed metadata.
pub(crate) struct RawResponse {
    pub(crate) bytes: Vec<u8>,
    pub(crate) meta: Meta,
}

/// Shared HTTP transport implementing the CloudThinker SDK contract.
pub(crate) struct Transport {
    http: Client,
    base_url: Url,
    base_prefix: String,
    auth: TokenProvider,
    surface: SurfaceProfile,
    retries: usize,
    default_timeout: Option<Duration>,
}

impl Transport {
    pub(crate) fn new(
        base_url: Url,
        auth: TokenProvider,
        surface: SurfaceProfile,
        retries: usize,
        timeout: Duration,
        http_client: Option<Client>,
    ) -> Result<Self, ConfigError> {
        let (http, default_timeout) = match http_client {
            Some(client) => (client, None),
            None => (
                Client::builder()
                    .redirect(redirect::Policy::none())
                    .timeout(timeout)
                    .build()
                    .map_err(|err| {
                        ConfigError::new(format!("failed to build HTTP client: {err}"))
                    })?,
                Some(timeout),
            ),
        };
        let base_prefix = normalize_base_prefix(&base_url);
        Ok(Self {
            http,
            base_url,
            base_prefix,
            auth,
            surface,
            retries,
            default_timeout,
        })
    }

    pub(crate) fn base_url(&self) -> &Url {
        &self.base_url
    }

    pub(crate) fn surface(&self) -> &SurfaceProfile {
        &self.surface
    }

    pub(crate) fn build_url(
        &self,
        path: &str,
        query: &[(String, String)],
    ) -> Result<Url, ConfigError> {
        let base_path = self.base_url.path().trim_end_matches('/');
        let rel = if path.starts_with('/') {
            path
        } else {
            return Err(ConfigError::new(format!(
                "request path must start with '/': {path}"
            )));
        };
        let mut url = self.base_url.clone();
        url.set_path(&format!("{base_path}{rel}"));
        if !query.is_empty() {
            let mut pairs = url.query_pairs_mut();
            for (name, value) in query {
                pairs.append_pair(name, value);
            }
        }
        self.ensure_same_base(&url)?;
        Ok(url)
    }

    pub(crate) fn ensure_same_base(&self, target: &Url) -> Result<(), ConfigError> {
        let target_str = target.as_str();
        let allowed = target_str.starts_with(&self.base_prefix)
            || target_str == self.base_prefix.trim_end_matches('/');
        if !allowed {
            return Err(ConfigError::new(
                "Refusing to send credentials outside the configured API base URL.",
            ));
        }
        Ok(())
    }

    pub(crate) async fn send(
        &self,
        method: Method,
        url: Url,
        body: Option<Vec<u8>>,
        options: SendOptions,
    ) -> Result<RawResponse, Error> {
        self.ensure_same_base(&url)?;

        let SendOptions {
            idempotency_key,
            etag,
            retry_policy,
            timeout,
            timeout_floor,
        } = options;

        let effective_timeout = match (timeout, self.default_timeout, timeout_floor) {
            (Some(explicit), _, _) => Some(explicit),
            (None, Some(default_dur), Some(floor)) => Some(default_dur.max(floor)),
            (None, Some(default_dur), None) => Some(default_dur),
            (None, None, _) => None,
        };

        let is_write = is_write_method(&method);
        let effective_key = if is_write {
            Some(idempotency_key.unwrap_or_else(|| Uuid::new_v4().to_string()))
        } else {
            None
        };

        let mut base_headers = HeaderMap::new();
        base_headers.insert(ACCEPT, HeaderValue::from_static("application/json"));
        let ua_value = HeaderValue::from_str(&self.surface.user_agent(SDK_VERSION))
            .map_err(|err| ConfigError::new(format!("invalid User-Agent header: {err}")))?;
        base_headers.insert(reqwest::header::USER_AGENT, ua_value);
        base_headers.insert(
            HeaderName::from_static(SURFACE_HEADER),
            HeaderValue::from_static(self.surface.surface().as_str()),
        );
        if body.is_some() {
            base_headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        }
        if let Some(key) = effective_key.as_deref() {
            let value = HeaderValue::from_str(key).map_err(|err| {
                ConfigError::new(format!("invalid Idempotency-Key header: {err}"))
            })?;
            base_headers.insert(HeaderName::from_static(IDEMPOTENCY_KEY_HEADER), value);
        }
        if let Some(tag) = etag.as_deref() {
            let value = HeaderValue::from_str(tag)
                .map_err(|err| ConfigError::new(format!("invalid If-Match header: {err}")))?;
            base_headers.insert(HeaderName::from_static(IF_MATCH_HEADER), value);
        }

        let (mut token, mut generation) = self.auth.token(&self.http).await?;
        let mut refreshed = false;
        let mut attempt = 0usize;

        loop {
            let mut headers = base_headers.clone();
            let mut auth_value = HeaderValue::from_str(&format!("Bearer {token}"))
                .map_err(|_| ConfigError::new("invalid Authorization header value"))?;
            auth_value.set_sensitive(true);
            headers.insert(AUTHORIZATION, auth_value);

            let mut request = self
                .http
                .request(method.clone(), url.clone())
                .headers(headers);
            if let Some(dur) = effective_timeout {
                request = request.timeout(dur);
            }
            if let Some(payload) = body.as_ref() {
                request = request.body(payload.clone());
            }

            let response = match request.send().await {
                Ok(resp) => resp,
                Err(err) => {
                    let timed_out = err.is_timeout();
                    let unknown_outcome = is_write;
                    if retry_policy == RetryPolicy::NoAutoRetryOnUnknownOutcome
                        || (timed_out && is_write)
                        || attempt >= self.retries
                    {
                        return Err(Error::Network(NetworkError::new(
                            format!("Could not reach CloudThinker: {err}"),
                            timed_out,
                            unknown_outcome,
                        )));
                    }
                    tokio::time::sleep(jittered_backoff(attempt)).await;
                    attempt += 1;
                    continue;
                }
            };

            let status = response.status().as_u16();
            let resp_headers = response.headers().clone();
            let meta = Meta::from_response(status, &resp_headers);
            let wait = parse_wait_duration(&resp_headers);

            if status == 401 && !refreshed {
                refreshed = true;
                if let Some((next_token, next_gen)) =
                    self.auth.refresh(&self.http, &token, generation).await?
                    && next_token != token
                {
                    token = next_token;
                    generation = next_gen;
                    continue;
                }
            }

            let bytes = match response.bytes().await {
                Ok(bytes) => bytes,
                Err(err) => {
                    let timed_out = err.is_timeout();
                    if retry_policy == RetryPolicy::NoAutoRetryOnUnknownOutcome
                        || (timed_out && is_write)
                        || attempt >= self.retries
                    {
                        return Err(Error::Network(NetworkError::new(
                            format!("Failed to read CloudThinker response: {err}"),
                            timed_out,
                            is_write,
                        )));
                    }
                    tokio::time::sleep(jittered_backoff(attempt)).await;
                    attempt += 1;
                    continue;
                }
            };

            if (200..300).contains(&status) {
                return Ok(RawResponse {
                    bytes: bytes.to_vec(),
                    meta,
                });
            }

            let parsed = parse_error_body(status, &bytes, meta.request_id.as_deref(), wait);
            let retry_decision = should_retry(
                status,
                &parsed.error,
                parsed.payload_present,
                retry_policy,
                attempt,
                self.retries,
                wait,
            );
            if let Some(delay) = retry_decision {
                tokio::time::sleep(delay).await;
                attempt += 1;
                continue;
            }
            return Err(Error::from(parsed.error));
        }
    }
}

/// Validates a CloudThinker API base URL according to the shared SDK contract.
///
/// Requires `https://`, except loopback HTTP (`localhost`, `*.localhost`,
/// `127.0.0.1`, `[::1]`). Rejects embedded credentials, queries, and fragments.
pub fn validate_base_url(raw: &str) -> Result<Url, ConfigError> {
    let url = Url::parse(raw).map_err(|err| ConfigError::new(format!("invalid url: {err}")))?;
    let host = url
        .host_str()
        .map(|h| h.trim_end_matches('.').to_ascii_lowercase())
        .unwrap_or_default();
    let is_local = matches!(host.as_str(), "localhost" | "127.0.0.1" | "::1" | "[::1]")
        || host.ends_with(".localhost");

    let scheme = url.scheme();
    if scheme != "https" && !(is_local && scheme == "http") {
        return Err(ConfigError::new("url must use https."));
    }
    if url.query().is_some()
        || url.fragment().is_some()
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return Err(ConfigError::new(
            "url must not carry credentials, a query or a fragment.",
        ));
    }
    Ok(url)
}

/// Validates a single URL path segment (such as a workspace ID or resource ID).
pub(crate) fn validate_path_segment(name: &str, value: &str) -> Result<String, ConfigError> {
    if value.is_empty()
        || value == "."
        || value == ".."
        || value.contains('/')
        || value.contains('\\')
    {
        return Err(ConfigError::new(format!(
            "Invalid value for path parameter {name}."
        )));
    }
    Ok(value.to_owned())
}

/// Renders a path template by substituting percent-encoded path segments.
pub(crate) fn render_path_template(
    template: &str,
    params: &[(&str, &str)],
) -> Result<String, ConfigError> {
    let mut rendered = template.to_owned();
    for (name, value) in params {
        let checked = validate_path_segment(name, value)?;
        let encoded = encode_path_segment(&checked);
        let placeholder = format!("{{{name}}}");
        rendered = rendered.replace(&placeholder, &encoded);
    }
    if rendered.contains('{') || rendered.contains('}') {
        return Err(ConfigError::new(format!(
            "Missing path parameter in {template}."
        )));
    }
    Ok(rendered)
}

/// Parses retry wait delay from `Retry-After`, falling back to `RateLimit-Reset`.
#[must_use]
pub fn parse_wait_duration(headers: &HeaderMap) -> Option<Duration> {
    parse_delta_header(headers, "retry-after")
        .or_else(|| parse_delta_header(headers, "ratelimit-reset"))
}

fn parse_delta_header(headers: &HeaderMap, name: &str) -> Option<Duration> {
    let raw = headers.get(name)?.to_str().ok()?.trim();
    if raw.is_empty() {
        return None;
    }
    if raw.bytes().all(|b| b.is_ascii_digit()) {
        return raw.parse::<u64>().ok().map(Duration::from_secs);
    }
    let epoch_secs = parse_imf_fixdate_secs(raw)?;
    let now_secs = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs();
    Some(Duration::from_secs(epoch_secs.saturating_sub(now_secs)))
}

fn should_retry(
    status: u16,
    error: &ApiError,
    payload_present: bool,
    policy: RetryPolicy,
    attempt: usize,
    max_retries: usize,
    wait: Option<Duration>,
) -> Option<Duration> {
    if attempt >= max_retries || status < 400 {
        return None;
    }
    let retryable = match policy {
        RetryPolicy::Standard => {
            if payload_present {
                error.retryable
            } else {
                matches!(status, 429 | 502 | 503 | 504)
            }
        }
        RetryPolicy::NoAutoRetryOnUnknownOutcome => {
            // Never retry any ambiguous outcome or server error where a write
            // may have already executed. Only explicit pre-execution 429s retry.
            status == 429 && !error.has_unknown_outcome() && (!payload_present || error.retryable)
        }
    };
    if !retryable {
        return None;
    }
    if let Some(hinted) = wait {
        if hinted > MAX_WAIT {
            return None;
        }
        return Some(hinted);
    }
    Some(jittered_backoff(attempt))
}

fn jittered_backoff(attempt: usize) -> Duration {
    let shift = u32::try_from(attempt).unwrap_or(10).min(10);
    let cap_ms = BASE_BACKOFF_MS
        .saturating_mul(1u64 << shift)
        .min(MAX_BACKOFF_MS);
    let random_bits = u64::from_le_bytes({
        let bytes = *Uuid::new_v4().as_bytes();
        [
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]
    });
    let delay_ms = if cap_ms == 0 { 0 } else { random_bits % cap_ms };
    Duration::from_millis(delay_ms)
}

fn is_write_method(method: &Method) -> bool {
    matches!(
        *method,
        Method::POST | Method::PATCH | Method::PUT | Method::DELETE
    )
}

fn normalize_base_prefix(base_url: &Url) -> String {
    let raw = base_url.as_str();
    if raw.ends_with('/') {
        raw.to_owned()
    } else {
        format!("{raw}/")
    }
}

fn encode_path_segment(segment: &str) -> String {
    let mut out = String::with_capacity(segment.len());
    for byte in segment.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(byte));
        } else {
            out.push('%');
            let hex = b"0123456789ABCDEF";
            out.push(char::from(hex[usize::from(byte >> 4)]));
            out.push(char::from(hex[usize::from(byte & 0x0f)]));
        }
    }
    out
}

/// Parses an RFC 7231 IMF-fixdate (e.g. `Sun, 06 Nov 1994 08:49:37 GMT`) into Unix epoch seconds.
fn parse_imf_fixdate_secs(input: &str) -> Option<u64> {
    let rest = input.split_once(',').map(|(_, after)| after.trim())?;
    let mut parts = rest.split_ascii_whitespace();
    let day = parts.next()?.parse::<u64>().ok()?;
    let month_str = parts.next()?;
    let year = parts.next()?.parse::<i64>().ok()?;
    let time_str = parts.next()?;
    let tz = parts.next()?;
    if tz != "GMT" && tz != "UTC" {
        return None;
    }
    let month = match month_str {
        "Jan" => 1i64,
        "Feb" => 2,
        "Mar" => 3,
        "Apr" => 4,
        "May" => 5,
        "Jun" => 6,
        "Jul" => 7,
        "Aug" => 8,
        "Sep" => 9,
        "Oct" => 10,
        "Nov" => 11,
        "Dec" => 12,
        _ => return None,
    };
    let mut tparts = time_str.split(':');
    let hour = tparts.next()?.parse::<u64>().ok()?;
    let minute = tparts.next()?.parse::<u64>().ok()?;
    let second = tparts.next()?.parse::<u64>().ok()?;
    if tparts.next().is_some()
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }
    let days = days_from_civil(year, month, i64::try_from(day).ok()?)?;
    if days < 0 {
        return None;
    }
    let secs = u64::try_from(days)
        .ok()?
        .checked_mul(86_400)?
        .checked_add(hour * 3_600 + minute * 60 + second)?;
    Some(secs)
}

/// Howard Hinnant's civil-from-days inverse: days since 1970-01-01.
fn days_from_civil(year: i64, month: i64, day: i64) -> Option<i64> {
    if year < 1970 || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146_097 + doe - 719_468)
}
