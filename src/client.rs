//! CloudThinker API client and builder.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use reqwest::Method;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::auth::{OAuthConfig, TokenProvider};
use crate::errors::{ConfigError, DecodeError, Error, decode_json_response};
use crate::meta::Response;
use crate::page::{Page, PageContinuation, PageData};
use crate::surface::{ConfirmDecision, ConfirmRequest, SurfaceProfile};
use crate::transport::{
    CallOptions, RetryPolicy, SendOptions, Transport, WriteOptions, render_path_template,
    validate_base_url, validate_path_segment,
};

/// Default CloudThinker public API base URL.
pub const DEFAULT_URL: &str = "https://app.cloudthinker.io/api/public";
const DEFAULT_RETRIES: usize = 2;
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(60);
const DEFAULT_CONNECTION_EXEC_TIMEOUT_SECS: u64 = 120;
const CONNECTION_TIMEOUT_GRACE_SECS: u64 = 30;
const CONNECTION_RESUME_TIMEOUT_FLOOR: Duration =
    Duration::from_secs(DEFAULT_CONNECTION_EXEC_TIMEOUT_SECS + CONNECTION_TIMEOUT_GRACE_SECS);

#[derive(Deserialize)]
struct ConnectionTimeoutBody {
    #[serde(default)]
    timeout: Option<u64>,
    #[serde(default)]
    run_in_background: Option<bool>,
}

fn connection_timeout_floor(operation_id: &str, body_bytes: Option<&[u8]>) -> Option<Duration> {
    match operation_id {
        "connections.writes.resume" => Some(CONNECTION_RESUME_TIMEOUT_FLOOR),
        "connections.reads.create" | "connections.writes.create" => {
            if let Some(bytes) = body_bytes
                && let Ok(parsed) = serde_json::from_slice::<ConnectionTimeoutBody>(bytes)
            {
                if parsed.run_in_background == Some(true) {
                    return None;
                }
                if let Some(secs) = parsed.timeout.filter(|&v| v > 0) {
                    return Some(Duration::from_secs(
                        secs.saturating_add(CONNECTION_TIMEOUT_GRACE_SECS),
                    ));
                }
            }
            Some(CONNECTION_RESUME_TIMEOUT_FLOOR)
        }
        _ => None,
    }
}

/// Builder for [`CloudThinker`].
#[derive(Default)]
pub struct CloudThinkerBuilder {
    token: Option<String>,
    oauth: Option<OAuthConfig>,
    workspace: Option<String>,
    url: Option<String>,
    retries: Option<usize>,
    timeout: Option<Duration>,
    surface: Option<SurfaceProfile>,
    http_client: Option<reqwest::Client>,
}

impl fmt::Debug for CloudThinkerBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CloudThinkerBuilder")
            .field("token", &self.token.as_ref().map(|_| "[redacted]"))
            .field("oauth", &self.oauth)
            .field("workspace", &self.workspace)
            .field("url", &self.url)
            .field("retries", &self.retries)
            .field("timeout", &self.timeout)
            .field("surface", &self.surface)
            .field("has_http_client", &self.http_client.is_some())
            .finish_non_exhaustive()
    }
}

impl CloudThinkerBuilder {
    /// Creates an empty builder.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets a static bearer token (`ct_sat_`, `ct_wit_`, `ct_pat_`, or `ct_oat_`).
    #[must_use]
    pub fn token(mut self, token: impl Into<String>) -> Self {
        self.token = Some(token.into());
        self
    }

    /// Configures OAuth tokens with single-flight refresh.
    #[must_use]
    pub fn oauth(mut self, oauth: OAuthConfig) -> Self {
        self.oauth = Some(oauth);
        self
    }

    /// Sets the default workspace ID for workspace-scoped operations.
    #[must_use]
    pub fn workspace(mut self, workspace: impl Into<String>) -> Self {
        self.workspace = Some(workspace.into());
        self
    }

    /// Sets the API base URL (defaults to [`DEFAULT_URL`]).
    #[must_use]
    pub fn url(mut self, url: impl Into<String>) -> Self {
        self.url = Some(url.into());
        self
    }

    /// Sets the maximum retry attempts for retryable requests (default: `2`).
    #[must_use]
    pub const fn retries(mut self, retries: usize) -> Self {
        self.retries = Some(retries);
        self
    }

    /// Sets the per-request HTTP timeout (default: 60 seconds).
    #[must_use]
    pub const fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    /// Sets the multi-client [`SurfaceProfile`] (surface header, User-Agent tag,
    /// and optional interactive confirmation hook).
    #[must_use]
    pub fn surface(mut self, profile: SurfaceProfile) -> Self {
        self.surface = Some(profile);
        self
    }

    /// Supplies a pre-configured [`reqwest::Client`] instead of building the default one.
    ///
    /// To prevent bearer tokens from ever being forwarded across origins on a redirect,
    /// configure custom clients with `reqwest::redirect::Policy::none()`. When a custom
    /// client is provided, [`CloudThinkerBuilder::timeout`] is ignored in favor of the
    /// custom client's timeout configuration.
    #[must_use]
    pub fn http_client(mut self, client: reqwest::Client) -> Self {
        self.http_client = Some(client);
        self
    }

    /// Builds a validated [`CloudThinker`] client.
    pub fn build(self) -> Result<CloudThinker, ConfigError> {
        if self.token.is_some() && self.oauth.is_some() {
            return Err(ConfigError::new("Pass token or oauth, not both."));
        }
        let raw_url = self.url.as_deref().unwrap_or(DEFAULT_URL);
        let base_url = validate_base_url(raw_url)?;
        let auth = match (self.oauth, self.token) {
            (Some(oauth), None) => TokenProvider::from_oauth(oauth, &base_url)?,
            (None, Some(token)) => TokenProvider::from_static(&token)?,
            (None, None) => {
                return Err(ConfigError::new("Set token, oauth or CLOUDTHINKER_TOKEN."));
            }
            (Some(_), Some(_)) => {
                return Err(ConfigError::new("Pass token or oauth, not both."));
            }
        };
        let workspace = match self.workspace.as_deref() {
            Some(id) if !id.is_empty() => Some(validate_path_segment("workspace", id)?),
            _ => None,
        };
        let transport = Transport::new(
            base_url,
            auth,
            self.surface.unwrap_or_default(),
            self.retries.unwrap_or(DEFAULT_RETRIES),
            self.timeout.unwrap_or(DEFAULT_TIMEOUT),
            self.http_client,
        )?;
        Ok(CloudThinker {
            transport: Arc::new(transport),
            workspace,
            call_options: CallOptions::new(),
        })
    }
}

/// Async client for the CloudThinker public API.
///
/// Cloning a client is cheap and shares the underlying HTTP pool and
/// single-flight OAuth refresh state.
#[derive(Clone)]
pub struct CloudThinker {
    transport: Arc<Transport>,
    workspace: Option<String>,
    call_options: CallOptions,
}

impl fmt::Debug for CloudThinker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CloudThinker")
            .field("base_url", &self.transport.base_url().as_str())
            .field("workspace", &self.workspace)
            .field("surface", self.transport.surface())
            .finish_non_exhaustive()
    }
}

/// Request descriptor passed by generated operation wrappers.
pub(crate) struct OperationCall<'a> {
    pub(crate) operation_id: &'a str,
    pub(crate) method: Method,
    pub(crate) path_template: &'a str,
    pub(crate) path_params: &'a [(&'a str, &'a str)],
    pub(crate) query: &'a [(String, String)],
    pub(crate) confirm: bool,
    pub(crate) default_retry_policy: RetryPolicy,
}

impl CloudThinker {
    /// Returns a new [`CloudThinkerBuilder`].
    #[must_use]
    pub fn builder() -> CloudThinkerBuilder {
        CloudThinkerBuilder::new()
    }

    /// Builds a client from `CLOUDTHINKER_TOKEN`, `CLOUDTHINKER_URL`, and
    /// `CLOUDTHINKER_WORKSPACE`.
    pub fn from_env() -> Result<Self, ConfigError> {
        let mut builder = Self::builder();
        if let Ok(token) = std::env::var("CLOUDTHINKER_TOKEN") {
            let trimmed = token.trim();
            if !trimmed.is_empty() {
                builder = builder.token(trimmed.to_owned());
            }
        }
        if let Ok(url) = std::env::var("CLOUDTHINKER_URL") {
            let trimmed = url.trim();
            if !trimmed.is_empty() {
                builder = builder.url(trimmed.to_owned());
            }
        }
        if let Ok(workspace) = std::env::var("CLOUDTHINKER_WORKSPACE") {
            let trimmed = workspace.trim();
            if !trimmed.is_empty() {
                builder = builder.workspace(trimmed.to_owned());
            }
        }
        builder.build()
    }

    /// Returns a handle scoped to the given workspace ID while sharing the
    /// underlying HTTP connection pool and auth state.
    pub fn workspace(&self, id: impl AsRef<str>) -> Result<Self, ConfigError> {
        let validated = validate_path_segment("workspace", id.as_ref())?;
        Ok(Self {
            transport: Arc::clone(&self.transport),
            workspace: Some(validated),
            call_options: self.call_options,
        })
    }

    /// Returns a lightweight client handle carrying per-request [`CallOptions`]
    /// overrides while sharing the underlying HTTP pool and auth state.
    #[must_use]
    pub fn with_call_options(&self, options: CallOptions) -> Self {
        Self {
            transport: Arc::clone(&self.transport),
            workspace: self.workspace.clone(),
            call_options: options,
        }
    }

    /// Returns a lightweight client handle with a per-request HTTP timeout override.
    #[must_use]
    pub fn with_timeout(&self, timeout: Duration) -> Self {
        self.with_call_options(self.call_options.with_timeout(timeout))
    }

    /// Returns the configured [`SurfaceProfile`].
    #[must_use]
    pub fn surface(&self) -> &SurfaceProfile {
        self.transport.surface()
    }

    /// Returns the configured default workspace ID, if any.
    #[must_use]
    pub fn workspace_id(&self) -> Option<&str> {
        self.workspace.as_deref()
    }

    /// Executes a spec-driven raw request against the configured base URL.
    ///
    /// Empty `204 No Content` response bodies decode cleanly into `()` or `Option<T>`.
    pub async fn raw_request<B, R>(
        &self,
        method: Method,
        path_template: &str,
        path_params: &[(&str, &str)],
        query: &[(String, String)],
        body: Option<&B>,
        write_options: Option<&WriteOptions>,
    ) -> Result<Response<R>, Error>
    where
        B: Serialize + Sync,
        R: DeserializeOwned,
    {
        let rendered_path = self.render_scoped_path(path_template, path_params)?;
        if self.transport.surface().has_confirm_hook() && is_write_method(&method) {
            let (target, summary) = match write_options {
                Some(opts) => (opts.confirm_target.clone(), opts.confirm_summary.clone()),
                None => (None, None),
            };
            let operation = format!("{} {path_template}", method.as_str());
            self.run_confirm(&operation, method.as_str(), &rendered_path, target, summary)?;
        }
        let body_bytes = match body {
            Some(payload) => Some(serde_json::to_vec(payload).map_err(|err| {
                ConfigError::new(format!("failed to serialize request body: {err}"))
            })?),
            None => None,
        };
        let url = self.transport.build_url(&rendered_path, query)?;
        let (key, etag, explicit_retry, explicit_timeout) = match write_options {
            Some(opts) => (
                opts.key.clone(),
                opts.etag.clone(),
                opts.retry_policy,
                opts.timeout,
            ),
            None => (None, None, None, None),
        };
        let retry_policy = explicit_retry
            .or(self.call_options.retry_policy)
            .unwrap_or(RetryPolicy::Standard);
        let timeout = explicit_timeout.or(self.call_options.timeout);
        let raw = self
            .transport
            .send(
                method,
                url,
                body_bytes,
                SendOptions {
                    idempotency_key: key,
                    etag,
                    retry_policy,
                    timeout,
                    timeout_floor: None,
                },
            )
            .await?;
        let data: R = decode_json_response("Failed to decode API response", &raw.bytes, &raw.meta)?;
        Ok(Response {
            data,
            meta: raw.meta,
        })
    }

    /// Executes a spec-driven cursor-paginated request and returns the first [`Page`].
    pub async fn raw_page<I>(
        &self,
        method: Method,
        path_template: &str,
        path_params: &[(&str, &str)],
        query: &[(String, String)],
        retry_policy: RetryPolicy,
    ) -> Result<Page<I>, Error>
    where
        I: DeserializeOwned,
    {
        let rendered_path = self.render_scoped_path(path_template, path_params)?;
        let url = self.transport.build_url(&rendered_path, query)?;
        let effective_policy = self.call_options.retry_policy.unwrap_or(retry_policy);
        let timeout = self.call_options.timeout;
        let raw = self
            .transport
            .send(
                method.clone(),
                url,
                None,
                SendOptions {
                    idempotency_key: None,
                    etag: None,
                    retry_policy: effective_policy,
                    timeout,
                    timeout_floor: None,
                },
            )
            .await?;
        let data: PageData<I> = serde_json::from_slice(&raw.bytes).map_err(|err| {
            Error::Decode(DecodeError::from_json(
                "Failed to decode paginated response",
                err,
                raw.meta.status,
                raw.meta.request_id.clone(),
            ))
        })?;
        Ok(Page::new(
            data,
            raw.meta,
            PageContinuation {
                transport: Arc::clone(&self.transport),
                method,
                path: rendered_path,
                base_query: query.to_vec(),
                retry_policy: effective_policy,
                timeout,
            },
        ))
    }

    /// Internal helper used by generated operations to invoke a single-object endpoint.
    pub(crate) async fn call_operation<B, R>(
        &self,
        call: OperationCall<'_>,
        body: Option<&B>,
        write_options: Option<&WriteOptions>,
    ) -> Result<Response<R>, Error>
    where
        B: Serialize + Sync,
        R: DeserializeOwned,
    {
        let rendered_path = self.render_scoped_path(call.path_template, call.path_params)?;
        if self.transport.surface().has_confirm_hook()
            && (call.confirm || is_write_method(&call.method))
        {
            let (target, summary) = match write_options {
                Some(opts) => (opts.confirm_target.clone(), opts.confirm_summary.clone()),
                None => (None, None),
            };
            self.run_confirm(
                call.operation_id,
                call.method.as_str(),
                &rendered_path,
                target,
                summary,
            )?;
        }
        let body_bytes = match body {
            Some(payload) => Some(serde_json::to_vec(payload).map_err(|err| {
                ConfigError::new(format!("failed to serialize request body: {err}"))
            })?),
            None => None,
        };
        let url = self.transport.build_url(&rendered_path, call.query)?;
        let (key, etag, explicit_retry, explicit_timeout) = match write_options {
            Some(opts) => (
                opts.key.clone(),
                opts.etag.clone(),
                opts.retry_policy,
                opts.timeout,
            ),
            None => (None, None, None, None),
        };
        let retry_policy = explicit_retry
            .or(self.call_options.retry_policy)
            .unwrap_or(call.default_retry_policy);
        let timeout = explicit_timeout.or(self.call_options.timeout);
        let timeout_floor = if timeout.is_none() {
            connection_timeout_floor(call.operation_id, body_bytes.as_deref())
        } else {
            None
        };
        let raw = self
            .transport
            .send(
                call.method,
                url,
                body_bytes,
                SendOptions {
                    idempotency_key: key,
                    etag,
                    retry_policy,
                    timeout,
                    timeout_floor,
                },
            )
            .await?;
        let data: R = decode_json_response("Failed to decode API response", &raw.bytes, &raw.meta)?;
        Ok(Response {
            data,
            meta: raw.meta,
        })
    }

    fn render_scoped_path(
        &self,
        path_template: &str,
        path_params: &[(&str, &str)],
    ) -> Result<String, ConfigError> {
        let mut params: Vec<(&str, &str)> = Vec::with_capacity(path_params.len() + 1);
        if path_template.contains("{workspace_id}") {
            let ws = self.workspace.as_deref().ok_or_else(|| {
                ConfigError::new(
                    "No workspace: pass workspace to the builder, set CLOUDTHINKER_WORKSPACE or call .workspace(id).",
                )
            })?;
            params.push(("workspace_id", ws));
        }
        params.extend_from_slice(path_params);
        render_path_template(path_template, &params)
    }

    fn run_confirm(
        &self,
        operation: &str,
        method: &str,
        path: &str,
        target: Option<String>,
        summary: Option<String>,
    ) -> Result<(), Error> {
        let req = ConfirmRequest {
            surface: self.transport.surface().surface(),
            operation: operation.to_owned(),
            method: method.to_owned(),
            path: path.to_owned(),
            target,
            summary,
        };
        match self.transport.surface().confirm(&req) {
            ConfirmDecision::Allow => Ok(()),
            ConfirmDecision::Deny => Err(Error::ConfirmationDeclined {
                operation: operation.to_owned(),
            }),
        }
    }
}

fn is_write_method(method: &Method) -> bool {
    matches!(
        *method,
        Method::POST | Method::PATCH | Method::PUT | Method::DELETE
    )
}
