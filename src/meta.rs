//! HTTP response metadata and response wrapper types.

use reqwest::header::HeaderMap;

/// Response metadata parsed from CloudThinker HTTP headers.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Meta {
    /// HTTP status code of the response.
    pub status: u16,
    /// Server `X-Request-ID` header value, if present.
    pub request_id: Option<String>,
    /// Response `ETag` header value, if present.
    pub etag: Option<String>,
    /// Response `Deprecation` header value, if present.
    pub deprecation: Option<String>,
    /// Response `Sunset` header value, if present.
    pub sunset: Option<String>,
    /// Parsed `RateLimit-Limit` quota ceiling, if present.
    pub limit: Option<u64>,
    /// Parsed `RateLimit-Remaining` quota remaining, if present.
    pub remaining: Option<u64>,
    /// Parsed `RateLimit-Reset` seconds until quota reset, if present.
    pub reset: Option<u64>,
}

impl Meta {
    /// Extracts response metadata from an HTTP status code and response headers.
    #[must_use]
    pub fn from_response(status: u16, headers: &HeaderMap) -> Self {
        Self {
            status,
            request_id: header_string(headers, "x-request-id"),
            etag: header_string(headers, "etag"),
            deprecation: header_string(headers, "deprecation"),
            sunset: header_string(headers, "sunset"),
            limit: header_u64(headers, "ratelimit-limit"),
            remaining: header_u64(headers, "ratelimit-remaining"),
            reset: header_u64(headers, "ratelimit-reset"),
        }
    }
}

/// Successful API response pairing the decoded payload with response metadata.
#[derive(Debug, Clone)]
pub struct Response<T> {
    /// Decoded response body payload.
    pub data: T,
    /// HTTP status and headers parsed into [`Meta`].
    pub meta: Meta,
}

impl<T> Response<T> {
    /// Maps the response payload while preserving metadata.
    #[must_use]
    pub fn map<U>(self, f: impl FnOnce(T) -> U) -> Response<U> {
        Response {
            data: f(self.data),
            meta: self.meta,
        }
    }
}

fn header_string(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned)
}

fn header_u64(headers: &HeaderMap, name: &str) -> Option<u64> {
    let raw = headers.get(name)?.to_str().ok()?.trim();
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    raw.parse::<u64>().ok()
}
