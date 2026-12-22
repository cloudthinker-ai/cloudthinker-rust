//! Token validation, OAuth configuration, and single-flight token refresh.

use std::fmt;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use reqwest::header::{ACCEPT, CONTENT_TYPE};
use reqwest::{Client, Url};
use serde::Deserialize;
use tokio::sync::Mutex;

use crate::errors::{ConfigError, Error, NetworkError, refresh_failed_error};

const EXPIRY_SKEW: Duration = Duration::from_secs(60);
const DEFAULT_OAUTH_ENDPOINT: &str = "/api/oauth/token";

/// Validated CloudThinker token set for OAuth sessions.
#[derive(Clone)]
#[non_exhaustive]
pub struct Tokens {
    /// OAuth access token (`ct_oat_...`).
    pub access: String,
    /// OAuth refresh token (`ct_ort_...`).
    pub refresh: String,
    /// Optional timestamp when [`Tokens::access`] expires.
    pub expires_at: Option<SystemTime>,
}

impl Tokens {
    /// Creates a new [`Tokens`] pair without an expiry timestamp.
    #[must_use]
    pub fn new(access: impl Into<String>, refresh: impl Into<String>) -> Self {
        Self {
            access: access.into(),
            refresh: refresh.into(),
            expires_at: None,
        }
    }

    /// Sets the access token expiry timestamp.
    #[must_use]
    pub const fn with_expires_at(mut self, expires_at: SystemTime) -> Self {
        self.expires_at = Some(expires_at);
        self
    }
}

impl fmt::Debug for Tokens {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Tokens")
            .field("access", &"[redacted]")
            .field("refresh", &"[redacted]")
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

/// Callback invoked whenever OAuth single-flight refresh rotates tokens.
pub trait TokenStore: Send + Sync {
    /// Persists the rotated [`Tokens`] returned by an OAuth refresh.
    fn save(&self, tokens: &Tokens);
}

/// OAuth token configuration for single-flight refresh against the API origin.
#[derive(Clone)]
#[non_exhaustive]
pub struct OAuthConfig {
    /// Initial OAuth access token (`ct_oat_...`).
    pub access: String,
    /// Initial OAuth refresh token (`ct_ort_...`).
    pub refresh: String,
    /// OAuth client identifier registered with CloudThinker.
    pub client_id: String,
    /// Optional timestamp when [`OAuthConfig::access`] expires.
    pub expires_at: Option<SystemTime>,
    /// Optional custom refresh endpoint path on the same origin as the API base URL.
    pub endpoint: Option<String>,
    /// Optional persistence callback notified whenever tokens rotate.
    pub store: Option<Arc<dyn TokenStore>>,
}

impl fmt::Debug for OAuthConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuthConfig")
            .field("access", &"[redacted]")
            .field("refresh", &"[redacted]")
            .field("client_id", &self.client_id)
            .field("expires_at", &self.expires_at)
            .field("endpoint", &self.endpoint)
            .field("has_store", &self.store.is_some())
            .finish_non_exhaustive()
    }
}

impl OAuthConfig {
    /// Creates an OAuth configuration with required token and client identifiers.
    #[must_use]
    pub fn new(
        access: impl Into<String>,
        refresh: impl Into<String>,
        client_id: impl Into<String>,
    ) -> Self {
        Self {
            access: access.into(),
            refresh: refresh.into(),
            client_id: client_id.into(),
            expires_at: None,
            endpoint: None,
            store: None,
        }
    }

    /// Sets the access token expiry timestamp used for the 60-second refresh skew.
    #[must_use]
    pub const fn with_expires_at(mut self, expires_at: SystemTime) -> Self {
        self.expires_at = Some(expires_at);
        self
    }

    /// Overrides the refresh endpoint path (must remain on the API origin).
    #[must_use]
    pub fn with_endpoint(mut self, endpoint: impl Into<String>) -> Self {
        self.endpoint = Some(endpoint.into());
        self
    }

    /// Installs a persistence callback notified after each successful token refresh.
    #[must_use]
    pub fn with_store(mut self, store: Arc<dyn TokenStore>) -> Self {
        self.store = Some(store);
        self
    }
}

/// Validates a CloudThinker access token (`ct_sat_`, `ct_wit_`, `ct_pat_`, or `ct_oat_`).
pub fn validate_access_token(value: &str, label: &str) -> Result<String, ConfigError> {
    let valid_prefix = ["ct_sat_", "ct_wit_", "ct_pat_", "ct_oat_"]
        .iter()
        .any(|prefix| {
            value
                .strip_prefix(prefix)
                .is_some_and(is_token_suffix_valid)
        });
    if !valid_prefix {
        return Err(ConfigError::new(format!(
            "{label} is not a CloudThinker token of the expected kind."
        )));
    }
    Ok(value.to_owned())
}

/// Validates a CloudThinker OAuth refresh token (`ct_ort_`).
pub fn validate_refresh_token(value: &str, label: &str) -> Result<String, ConfigError> {
    let valid = value
        .strip_prefix("ct_ort_")
        .is_some_and(is_token_suffix_valid);
    if !valid {
        return Err(ConfigError::new(format!(
            "{label} is not a CloudThinker token of the expected kind."
        )));
    }
    Ok(value.to_owned())
}

fn is_token_suffix_valid(suffix: &str) -> bool {
    !suffix.is_empty()
        && suffix
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
}

fn resolve_same_origin_endpoint(
    base_url: &Url,
    endpoint: Option<&str>,
) -> Result<Url, ConfigError> {
    let raw = endpoint.unwrap_or(DEFAULT_OAUTH_ENDPOINT);
    let resolved = base_url
        .join(raw)
        .map_err(|err| ConfigError::new(format!("invalid oauth.endpoint: {err}")))?;
    let same_origin = resolved.scheme() == base_url.scheme()
        && resolved.host_str() == base_url.host_str()
        && resolved.port_or_known_default() == base_url.port_or_known_default();
    if !same_origin {
        return Err(ConfigError::new(
            "oauth.endpoint must be on the API origin.",
        ));
    }
    if !resolved.username().is_empty() || resolved.password().is_some() {
        return Err(ConfigError::new(
            "oauth.endpoint must not carry credentials.",
        ));
    }
    Ok(resolved)
}

#[derive(Debug, Deserialize)]
struct TokenResponse {
    access_token: String,
    refresh_token: String,
    expires_in: Option<f64>,
}

struct OAuthState {
    tokens: Tokens,
    generation: u64,
}

pub(crate) struct OAuthProvider {
    endpoint: Url,
    client_id: String,
    store: Option<Arc<dyn TokenStore>>,
    state: Mutex<OAuthState>,
}

impl OAuthProvider {
    fn new(config: OAuthConfig, base_url: &Url) -> Result<Self, ConfigError> {
        let access = validate_access_token(&config.access, "oauth.access")?;
        let refresh = validate_refresh_token(&config.refresh, "oauth.refresh")?;
        let endpoint = resolve_same_origin_endpoint(base_url, config.endpoint.as_deref())?;
        if config.client_id.trim().is_empty() {
            return Err(ConfigError::new("oauth.client_id must not be empty."));
        }
        Ok(Self {
            endpoint,
            client_id: config.client_id,
            store: config.store,
            state: Mutex::new(OAuthState {
                tokens: Tokens {
                    access,
                    refresh,
                    expires_at: config.expires_at,
                },
                generation: 0,
            }),
        })
    }

    fn needs_refresh(expires_at: Option<SystemTime>) -> bool {
        let Some(expires) = expires_at else {
            return false;
        };
        let now = SystemTime::now();
        match expires.duration_since(now) {
            Ok(remaining) => remaining <= EXPIRY_SKEW,
            Err(_) => true,
        }
    }

    async fn current_token(&self, http: &Client) -> Result<(String, u64), Error> {
        let mut guard = self.state.lock().await;
        if Self::needs_refresh(guard.tokens.expires_at) {
            let refreshed = self.exchange_locked(http, &mut guard).await?;
            return Ok((refreshed, guard.generation));
        }
        Ok((guard.tokens.access.clone(), guard.generation))
    }

    async fn refresh_after_reject(
        &self,
        http: &Client,
        rejected_token: &str,
        observed_generation: u64,
    ) -> Result<Option<(String, u64)>, Error> {
        let mut guard = self.state.lock().await;
        if guard.generation != observed_generation || guard.tokens.access != rejected_token {
            return Ok(Some((guard.tokens.access.clone(), guard.generation)));
        }
        let refreshed = self.exchange_locked(http, &mut guard).await?;
        Ok(Some((refreshed, guard.generation)))
    }

    async fn exchange_locked(
        &self,
        http: &Client,
        guard: &mut OAuthState,
    ) -> Result<String, Error> {
        let encoded = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("grant_type", "refresh_token")
            .append_pair("refresh_token", &guard.tokens.refresh)
            .append_pair("client_id", &self.client_id)
            .finish();

        let response = http
            .post(self.endpoint.clone())
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(ACCEPT, "application/json")
            .body(encoded)
            .send()
            .await
            .map_err(|err| {
                NetworkError::new(
                    format!("Token refresh failed to reach CloudThinker: {err}"),
                    err.is_timeout(),
                    false,
                )
            })?;

        let status = response.status().as_u16();
        let request_id = response
            .headers()
            .get("x-request-id")
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        let bytes = response.bytes().await.map_err(|err| {
            NetworkError::new(
                format!("Failed to read token refresh response: {err}"),
                err.is_timeout(),
                false,
            )
        })?;

        if !(200..300).contains(&status) {
            return Err(Error::from(refresh_failed_error(status, request_id)));
        }
        let payload: TokenResponse = serde_json::from_slice(&bytes)
            .map_err(|_| Error::from(refresh_failed_error(status, request_id.clone())))?;
        let access = validate_access_token(&payload.access_token, "access_token")?;
        let refresh = validate_refresh_token(&payload.refresh_token, "refresh_token")?;
        let expires_at = match payload.expires_in {
            Some(secs) => {
                if !secs.is_finite() || secs < 0.0 {
                    return Err(Error::from(refresh_failed_error(status, request_id)));
                }
                let ttl = Duration::try_from_secs_f64(secs)
                    .map_err(|_| Error::from(refresh_failed_error(status, request_id.clone())))?;
                let expires = SystemTime::now()
                    .checked_add(ttl)
                    .ok_or_else(|| Error::from(refresh_failed_error(status, request_id.clone())))?;
                Some(expires)
            }
            None => None,
        };

        let next_tokens = Tokens {
            access: access.clone(),
            refresh,
            expires_at,
        };
        guard.tokens = next_tokens.clone();
        guard.generation = guard.generation.wrapping_add(1);
        if let Some(store) = self.store.as_ref() {
            store.save(&next_tokens);
        }
        Ok(access)
    }
}

/// Static-dispatch authentication provider supporting static tokens or single-flight OAuth.
pub(crate) enum TokenProvider {
    Static(String),
    OAuth(Box<OAuthProvider>),
}

impl fmt::Debug for TokenProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Static(_) => f.write_str("TokenProvider::Static([redacted])"),
            Self::OAuth(_) => f.write_str("TokenProvider::OAuth([redacted])"),
        }
    }
}

impl TokenProvider {
    pub(crate) fn from_static(token: &str) -> Result<Self, ConfigError> {
        Ok(Self::Static(validate_access_token(token, "token")?))
    }

    pub(crate) fn from_oauth(config: OAuthConfig, base_url: &Url) -> Result<Self, ConfigError> {
        Ok(Self::OAuth(Box::new(OAuthProvider::new(config, base_url)?)))
    }

    pub(crate) async fn token(&self, http: &Client) -> Result<(String, u64), Error> {
        match self {
            Self::Static(value) => Ok((value.clone(), 0)),
            Self::OAuth(provider) => provider.current_token(http).await,
        }
    }

    pub(crate) async fn refresh(
        &self,
        http: &Client,
        rejected_token: &str,
        observed_generation: u64,
    ) -> Result<Option<(String, u64)>, Error> {
        match self {
            Self::Static(_) => Ok(None),
            Self::OAuth(provider) => {
                provider
                    .refresh_after_reject(http, rejected_token, observed_generation)
                    .await
            }
        }
    }
}
