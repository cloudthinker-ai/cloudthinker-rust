//! Multi-client surface identification and interactive confirmation hooks.

use std::fmt;
use std::str::FromStr;
use std::sync::Arc;

use serde::{Deserialize, Serialize};

/// Canonical header sent on every SDK request to identify the caller surface.
pub const SURFACE_HEADER: &str = "x-cloudthinker-surface";

/// Multi-client surface seam covering all CloudThinker distribution surfaces.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum ClientSurface {
    /// Direct programmatic API or SDK integration.
    #[default]
    Api,
    /// CloudThinker command-line interface.
    Cli,
    /// Model Context Protocol (MCP) server or host.
    Mcp,
    /// CloudThinker desktop application.
    Desktop,
    /// Continuous integration or delivery pipeline.
    CiCd,
    /// Embedded third-party or partner UI surface.
    Embed,
    /// Mobile application surface.
    Mobile,
}

impl ClientSurface {
    /// Returns the lowercase wire string sent in `X-CloudThinker-Surface` and `User-Agent`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Api => "api",
            Self::Cli => "cli",
            Self::Mcp => "mcp",
            Self::Desktop => "desktop",
            Self::CiCd => "cicd",
            Self::Embed => "embed",
            Self::Mobile => "mobile",
        }
    }
}

impl AsRef<str> for ClientSurface {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl fmt::Display for ClientSurface {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Error returned when parsing an unrecognized [`ClientSurface`] string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseSurfaceError {
    input: String,
}

impl ParseSurfaceError {
    /// Returns the unrecognized surface string that failed to parse.
    #[must_use]
    pub fn input(&self) -> &str {
        &self.input
    }
}

impl fmt::Display for ParseSurfaceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "unknown client surface: {}", self.input)
    }
}

impl std::error::Error for ParseSurfaceError {}

impl FromStr for ClientSurface {
    type Err = ParseSurfaceError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "api" => Ok(Self::Api),
            "cli" => Ok(Self::Cli),
            "mcp" => Ok(Self::Mcp),
            "desktop" => Ok(Self::Desktop),
            "cicd" | "ci_cd" | "ci-cd" => Ok(Self::CiCd),
            "embed" => Ok(Self::Embed),
            "mobile" => Ok(Self::Mobile),
            other => Err(ParseSurfaceError {
                input: other.to_owned(),
            }),
        }
    }
}

/// Result of a client-side confirmation hook.
///
/// Client-side confirmation is an interactive UX guard only; it never bypasses
/// server-side policy or approval enforcement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ConfirmDecision {
    /// Allow the write request to proceed to the server.
    Allow,
    /// Decline the write request locally before sending any network traffic.
    Deny,
}

/// Context passed to a [`ConfirmPrompt`] hook before an interactive write runs.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ConfirmRequest {
    /// Caller surface initiating the write.
    pub surface: ClientSurface,
    /// Operation identifier or path template being invoked.
    pub operation: String,
    /// HTTP method (`POST`, `PATCH`, `PUT`, `DELETE`).
    pub method: String,
    /// Rendered request path.
    pub path: String,
    /// Optional human-readable target description supplied in [`crate::WriteOptions`].
    pub target: Option<String>,
    /// Optional human-readable summary supplied in [`crate::WriteOptions`].
    pub summary: Option<String>,
}

impl ConfirmRequest {
    /// Creates a new [`ConfirmRequest`] with optional target and summary initially unset.
    #[must_use]
    pub fn new(
        surface: ClientSurface,
        operation: impl Into<String>,
        method: impl Into<String>,
        path: impl Into<String>,
    ) -> Self {
        Self {
            surface,
            operation: operation.into(),
            method: method.into(),
            path: path.into(),
            target: None,
            summary: None,
        }
    }

    /// Sets the target description shown to the confirmation prompt.
    #[must_use]
    pub fn with_target(mut self, target: impl Into<String>) -> Self {
        self.target = Some(target.into());
        self
    }

    /// Sets the action summary shown to the confirmation prompt.
    #[must_use]
    pub fn with_summary(mut self, summary: impl Into<String>) -> Self {
        self.summary = Some(summary.into());
        self
    }
}

/// Interactive confirmation hook plugged in by Desktop, Embed, Mobile, or CLI hosts.
///
/// SDK and CI/CD surfaces default to [`NoopConfirm`].
pub trait ConfirmPrompt: Send + Sync {
    /// Decides whether the requested write operation may proceed.
    fn confirm(&self, request: &ConfirmRequest) -> ConfirmDecision;
}

/// Default non-interactive confirmation hook that allows requests to proceed to
/// server-side policy checks without prompting.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopConfirm;

impl ConfirmPrompt for NoopConfirm {
    fn confirm(&self, _request: &ConfirmRequest) -> ConfirmDecision {
        ConfirmDecision::Allow
    }
}

/// Surface identity and optional confirmation hook shared across SDK requests.
#[derive(Clone)]
pub struct SurfaceProfile {
    surface: ClientSurface,
    app_name: Option<String>,
    app_version: Option<String>,
    confirm: Arc<dyn ConfirmPrompt>,
    enforce_confirm: bool,
}

impl fmt::Debug for SurfaceProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SurfaceProfile")
            .field("surface", &self.surface)
            .field("app_name", &self.app_name)
            .field("app_version", &self.app_version)
            .field("enforce_confirm", &self.enforce_confirm)
            .finish_non_exhaustive()
    }
}

impl Default for SurfaceProfile {
    fn default() -> Self {
        Self::new(ClientSurface::Api)
    }
}

impl SurfaceProfile {
    /// Creates a profile for the given [`ClientSurface`] with [`NoopConfirm`].
    #[must_use]
    pub fn new(surface: ClientSurface) -> Self {
        Self {
            surface,
            app_name: None,
            app_version: None,
            confirm: Arc::new(NoopConfirm),
            enforce_confirm: false,
        }
    }

    /// Attaches optional host application metadata appended to `User-Agent`.
    ///
    /// Both `name` and `version` are sanitized to ASCII graphic tokens without
    /// parentheses; empty values after sanitization are ignored.
    #[must_use]
    pub fn with_app(mut self, name: impl Into<String>, version: impl Into<String>) -> Self {
        let name = sanitize_ua_token(&name.into());
        let version = sanitize_ua_token(&version.into());
        if !name.is_empty() {
            self.app_name = Some(name);
        }
        if !version.is_empty() {
            self.app_version = Some(version);
        }
        self
    }

    /// Installs an interactive confirmation hook invoked before write operations
    /// flagged for confirmation.
    #[must_use]
    pub fn with_confirm(mut self, prompt: Arc<dyn ConfirmPrompt>) -> Self {
        self.confirm = prompt;
        self.enforce_confirm = true;
        self
    }

    /// Returns the configured [`ClientSurface`].
    #[must_use]
    pub const fn surface(&self) -> ClientSurface {
        self.surface
    }

    /// Returns `true` when a custom confirmation hook is installed.
    #[must_use]
    pub const fn has_confirm_hook(&self) -> bool {
        self.enforce_confirm
    }

    /// Evaluates the configured confirmation hook.
    #[must_use]
    pub fn confirm(&self, request: &ConfirmRequest) -> ConfirmDecision {
        self.confirm.confirm(request)
    }

    /// Formats the `User-Agent` header containing the SDK version, surface tag,
    /// and optional host application tag.
    #[must_use]
    pub fn user_agent(&self, sdk_version: &str) -> String {
        let mut ua = format!(
            "cloudthinker-sdk-rust/{sdk_version} (surface={})",
            self.surface.as_str()
        );
        if let Some(name) = self.app_name.as_deref() {
            ua.push(' ');
            ua.push_str(name);
            if let Some(version) = self.app_version.as_deref() {
                ua.push('/');
                ua.push_str(version);
            }
        }
        ua
    }
}

fn sanitize_ua_token(raw: &str) -> String {
    raw.trim()
        .chars()
        .filter(|ch| ch.is_ascii_graphic() && !matches!(ch, '(' | ')'))
        .collect()
}
