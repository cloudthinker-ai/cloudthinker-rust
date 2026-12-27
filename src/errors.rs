//! Structured error types returned by the CloudThinker SDK.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::executions::ExecutionState;
use crate::meta::Meta;

/// Open enum of CloudThinker API error categories.
///
/// Unknown category values returned by newer API versions decode into
/// [`Category::Unknown`] so older SDK clients keep working.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Category {
    /// Request parameters or body failed validation (`400` / `422`).
    InvalidInput,
    /// Missing, invalid, or expired authentication credentials (`401`).
    Unauthenticated,
    /// Authenticated caller lacks permission for the requested action (`403`).
    Forbidden,
    /// Action was blocked by workspace or organization policy (`403`).
    PolicyBlocked,
    /// Workspace or organization exceeded its plan quota (`402` / `403`).
    PlanLimit,
    /// Requested resource does not exist (`404`).
    NotFound,
    /// Resource state conflict or optimistic concurrency mismatch (`409` / `412`).
    Conflict,
    /// External Connection credentials expired and must be reconnected.
    ReconnectRequired,
    /// Caller exceeded API rate limits (`429`).
    RateLimited,
    /// Upstream dependency or target Connection is temporarily unavailable (`502` / `503`).
    DependencyUnavailable,
    /// Upstream dependency or target Connection timed out (`504`).
    DependencyTimeout,
    /// Unexpected internal server error (`500`).
    Internal,
    /// Unrecognized category string returned by a newer API version.
    Unknown(String),
}

impl Category {
    /// Returns the canonical wire representation of this category.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::InvalidInput => "invalid_input",
            Self::Unauthenticated => "unauthenticated",
            Self::Forbidden => "forbidden",
            Self::PolicyBlocked => "policy_blocked",
            Self::PlanLimit => "plan_limit",
            Self::NotFound => "not_found",
            Self::Conflict => "conflict",
            Self::ReconnectRequired => "reconnect_required",
            Self::RateLimited => "rate_limited",
            Self::DependencyUnavailable => "dependency_unavailable",
            Self::DependencyTimeout => "dependency_timeout",
            Self::Internal => "internal",
            Self::Unknown(raw) => raw.as_str(),
        }
    }

    /// Parses a wire category string into a typed [`Category`].
    #[must_use]
    pub fn from_wire(value: &str) -> Self {
        match value {
            "invalid_input" => Self::InvalidInput,
            "unauthenticated" => Self::Unauthenticated,
            "forbidden" => Self::Forbidden,
            "policy_blocked" => Self::PolicyBlocked,
            "plan_limit" => Self::PlanLimit,
            "not_found" => Self::NotFound,
            "conflict" => Self::Conflict,
            "reconnect_required" => Self::ReconnectRequired,
            "rate_limited" => Self::RateLimited,
            "dependency_unavailable" => Self::DependencyUnavailable,
            "dependency_timeout" => Self::DependencyTimeout,
            "internal" => Self::Internal,
            other => Self::Unknown(other.to_owned()),
        }
    }
}

impl AsRef<str> for Category {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl fmt::Display for Category {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Serialize for Category {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for Category {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Ok(Self::from_wire(&raw))
    }
}

/// Maps an HTTP status code to its default [`Category`].
#[must_use]
pub fn category_for_status(status: u16) -> Category {
    match status {
        401 => Category::Unauthenticated,
        403 => Category::Forbidden,
        404 => Category::NotFound,
        409 | 412 => Category::Conflict,
        429 => Category::RateLimited,
        504 => Category::DependencyTimeout,
        502 | 503 => Category::DependencyUnavailable,
        500..=599 => Category::Internal,
        _ => Category::InvalidInput,
    }
}

/// Path segment in a [`FieldError`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
#[non_exhaustive]
pub enum FieldPathSegment {
    /// Object field key segment.
    Key(String),
    /// Array element index segment.
    Index(i64),
}

/// Field-level validation error returned by the CloudThinker API.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct FieldError {
    /// JSON path segments identifying the invalid field.
    #[serde(default)]
    pub path: Vec<FieldPathSegment>,
    /// Machine-readable validation error code.
    pub code: String,
    /// Human-readable validation error message.
    pub message: String,
}

impl FieldError {
    /// Creates a new [`FieldError`].
    #[must_use]
    pub fn new(
        path: Vec<FieldPathSegment>,
        code: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            path,
            code: code.into(),
            message: message.into(),
        }
    }
}

/// Structured error returned for non-2xx API responses.
#[derive(Debug, Clone, thiserror::Error)]
#[error("{display_message}")]
pub struct ApiError {
    /// HTTP status code returned by the API.
    pub status: u16,
    /// Machine-readable error code.
    pub code: String,
    /// High-level [`Category`] for branching in error handlers.
    pub category: Category,
    /// Human-readable error message.
    pub message: String,
    /// Suggested next action identifier, when provided by the server.
    pub action: Option<String>,
    /// Target identifier associated with [`ApiError::action`], when provided.
    pub action_target: Option<String>,
    /// Role or team responsible for resolving the error, when provided.
    pub owner: Option<String>,
    /// Human-readable recovery guidance, when provided.
    pub recovery: Option<String>,
    /// Operation outcome indicator (for example `"unknown"` or `"blocked"`).
    pub outcome: Option<String>,
    /// Whether the server considers the request safe to retry.
    pub retryable: bool,
    /// Field-level validation errors, if any.
    pub field_errors: Vec<FieldError>,
    /// Server `X-Request-ID` header or body request identifier, if present.
    pub request_id: Option<String>,
    /// Parsed `Retry-After` or `RateLimit-Reset` wait duration, if present.
    pub wait: Option<Duration>,
    display_message: String,
}

/// Structured inputs for constructing an [`ApiError`].
#[derive(Debug, Clone)]
pub struct ApiErrorParts {
    /// HTTP status code returned by the API.
    pub status: u16,
    /// Machine-readable error code.
    pub code: String,
    /// High-level error [`Category`].
    pub category: Category,
    /// Human-readable error message.
    pub message: String,
    /// Suggested next action identifier, when provided.
    pub action: Option<String>,
    /// Target identifier associated with `action`, when provided.
    pub action_target: Option<String>,
    /// Role or team responsible for resolving the error, when provided.
    pub owner: Option<String>,
    /// Human-readable recovery guidance, when provided.
    pub recovery: Option<String>,
    /// Operation outcome indicator, when provided.
    pub outcome: Option<String>,
    /// Whether the server considers the request safe to retry.
    pub retryable: bool,
    /// Field-level validation errors, if any.
    pub field_errors: Vec<FieldError>,
    /// Server request identifier, if present.
    pub request_id: Option<String>,
    /// Parsed retry wait duration, if present.
    pub wait: Option<Duration>,
}

impl ApiError {
    /// Builds an [`ApiError`] with a formatted display message containing the request ID when known.
    #[must_use]
    pub fn new(parts: ApiErrorParts) -> Self {
        let display_message = match parts.request_id.as_deref() {
            Some(req_id) if !req_id.is_empty() => format!("{} (request {req_id})", parts.message),
            _ => parts.message.clone(),
        };
        Self {
            status: parts.status,
            code: parts.code,
            category: parts.category,
            message: parts.message,
            action: parts.action,
            action_target: parts.action_target,
            owner: parts.owner,
            recovery: parts.recovery,
            outcome: parts.outcome,
            retryable: parts.retryable,
            field_errors: parts.field_errors,
            request_id: parts.request_id,
            wait: parts.wait,
            display_message,
        }
    }

    /// Returns `true` when the server indicates the operation outcome is unknown.
    #[must_use]
    pub fn has_unknown_outcome(&self) -> bool {
        self.outcome
            .as_deref()
            .is_some_and(|value| value.eq_ignore_ascii_case("unknown"))
    }
}

/// Transport-level failure while communicating with CloudThinker.
#[derive(Debug, Clone, thiserror::Error)]
#[error("{message}")]
pub struct NetworkError {
    /// Human-readable description of the transport failure.
    pub message: String,
    /// Whether the failure was caused by a request timeout.
    pub timed_out: bool,
    /// Whether a write operation may already have executed before the failure.
    pub unknown_outcome: bool,
}

impl NetworkError {
    /// Creates a new transport error with explicit outcome ambiguity metadata.
    #[must_use]
    pub fn new(message: impl Into<String>, timed_out: bool, unknown_outcome: bool) -> Self {
        Self {
            message: message.into(),
            timed_out,
            unknown_outcome,
        }
    }
}

/// Configuration or caller input error caught before sending a request.
#[derive(Debug, Clone, thiserror::Error)]
#[error("{message}")]
pub struct ConfigError {
    /// Human-readable description of the configuration or input error.
    pub message: String,
}

impl ConfigError {
    /// Creates a new configuration error.
    #[must_use]
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

/// Response deserialization error when a 2xx body cannot be decoded into the target type.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct DecodeError {
    /// Human-readable description of the decode failure.
    pub message: String,
    /// HTTP status code of the response whose payload failed to decode.
    pub status: u16,
    /// Server `X-Request-ID` header, when present.
    pub request_id: Option<String>,
    source: Option<Arc<serde_json::Error>>,
}

impl DecodeError {
    /// Creates a new decode error without an underlying JSON parser error.
    #[must_use]
    pub fn new(message: impl Into<String>, status: u16, request_id: Option<String>) -> Self {
        Self {
            message: message.into(),
            status,
            request_id,
            source: None,
        }
    }

    /// Creates a decode error wrapping a [`serde_json::Error`].
    #[must_use]
    pub fn from_json(
        context: &str,
        err: serde_json::Error,
        status: u16,
        request_id: Option<String>,
    ) -> Self {
        let message = match request_id.as_deref() {
            Some(req_id) if !req_id.is_empty() => format!("{context}: {err} (request {req_id})"),
            _ => format!("{context}: {err}"),
        };
        Self {
            message,
            status,
            request_id,
            source: Some(Arc::new(err)),
        }
    }
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for DecodeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source
            .as_deref()
            .map(|err| err as &(dyn std::error::Error + 'static))
    }
}

/// Top-level error enum returned by the Rust SDK.
#[derive(Debug, Clone, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// Non-2xx response returned by the CloudThinker API.
    #[error(transparent)]
    Api(#[from] Box<ApiError>),
    /// Transport or I/O failure while communicating with CloudThinker.
    #[error(transparent)]
    Network(#[from] NetworkError),
    /// Failure decoding a 2xx response payload into the expected Rust type.
    #[error(transparent)]
    Decode(#[from] DecodeError),
    /// Invalid client configuration or caller-supplied request inputs.
    #[error(transparent)]
    Config(#[from] ConfigError),
    /// Interactive [`crate::surface::ConfirmPrompt`] declined a write operation.
    #[error("operation declined by confirmation prompt: {operation}")]
    ConfirmationDeclined {
        /// Operation identifier or path template that was declined.
        operation: String,
    },
    /// Polling an execution failed after zero or more successful updates.
    #[error("execution poll {poll} failed: {source}")]
    ExecutionPoll {
        /// Underlying API or transport error returned by the poll callback.
        #[source]
        source: Box<Error>,
        /// Last observed cursor before the failure, preserved for safe resumption.
        cursor: Option<String>,
        /// Last observed execution state before the failure, if any.
        last_state: Option<ExecutionState>,
        /// 1-based poll attempt that failed.
        poll: usize,
    },
}

impl From<ApiError> for Error {
    fn from(err: ApiError) -> Self {
        Self::Api(Box::new(err))
    }
}

/// Decodes a 2xx JSON response body, treating an empty `204 No Content` body as JSON `null`
/// so callers deserializing `()` or `Option<T>` succeed cleanly.
pub(crate) fn decode_json_response<R: DeserializeOwned>(
    context: &str,
    bytes: &[u8],
    meta: &Meta,
) -> Result<R, Error> {
    let payload = if meta.status == 204 && bytes.iter().all(u8::is_ascii_whitespace) {
        b"null".as_slice()
    } else {
        bytes
    };
    serde_json::from_slice(payload).map_err(|err| {
        Error::Decode(DecodeError::from_json(
            context,
            err,
            meta.status,
            meta.request_id.clone(),
        ))
    })
}

#[derive(Debug, Default, Deserialize)]
struct WireErrorEnvelope {
    error: Option<WireErrorDetail>,
    request_id: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct WireErrorDetail {
    code: Option<String>,
    category: Option<String>,
    message: Option<String>,
    action: Option<String>,
    action_target: Option<String>,
    owner: Option<String>,
    recovery: Option<String>,
    outcome: Option<String>,
    retryable: Option<bool>,
    field_errors: Option<Vec<FieldError>>,
}

/// Parsed wire error body paired with any embedded request ID.
pub(crate) struct ParsedErrorBody {
    pub(crate) error: ApiError,
    pub(crate) payload_present: bool,
}

/// Parses an API error JSON body into a typed [`ApiError`], falling back to HTTP status defaults.
pub(crate) fn parse_error_body(
    status: u16,
    body_bytes: &[u8],
    header_request_id: Option<&str>,
    wait: Option<Duration>,
) -> ParsedErrorBody {
    let parsed = if body_bytes.is_empty() {
        None
    } else {
        serde_json::from_slice::<WireErrorEnvelope>(body_bytes).ok()
    };
    let payload_present = parsed.is_some();
    let envelope = parsed.unwrap_or_default();
    let detail = envelope.error.unwrap_or_default();
    let category = detail
        .category
        .as_deref()
        .map(Category::from_wire)
        .unwrap_or_else(|| category_for_status(status));
    let code = detail
        .code
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| category.as_str().to_owned());
    let message = detail
        .message
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| format!("HTTP {status}"));
    let retryable = detail
        .retryable
        .unwrap_or(matches!(status, 429 | 502 | 503 | 504));
    let request_id = header_request_id.map(str::to_owned).or(envelope.request_id);

    ParsedErrorBody {
        error: ApiError::new(ApiErrorParts {
            status,
            code,
            category,
            message,
            action: detail.action,
            action_target: detail.action_target,
            owner: detail.owner,
            recovery: detail.recovery,
            outcome: detail.outcome,
            retryable,
            field_errors: detail.field_errors.unwrap_or_default(),
            request_id,
            wait,
        }),
        payload_present,
    }
}

/// Builds the canonical `refresh_failed` error when OAuth token refresh is rejected.
pub(crate) fn refresh_failed_error(status: u16, request_id: Option<String>) -> ApiError {
    ApiError::new(ApiErrorParts {
        status,
        code: "refresh_failed".to_owned(),
        category: Category::Unauthenticated,
        message: "The session expired. Sign in again to get new tokens.".to_owned(),
        action: Some("sign_in".to_owned()),
        action_target: None,
        owner: None,
        recovery: None,
        outcome: None,
        retryable: false,
        field_errors: Vec::new(),
        request_id,
        wait: None,
    })
}
