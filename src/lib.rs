#![forbid(unsafe_code)]
#![warn(missing_docs)]
#![deny(
    rustdoc::broken_intra_doc_links,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::allow_attributes_without_reason
)]

//! Typed async Rust SDK for the CloudThinker public API.
//!
//! `cloudthinker-sdk` implements the shared CloudThinker public API client contract
//! over `reqwest` (pure-Rust `rustls`), `serde`, and `tokio`:
//!
//! - **Security by default**: HTTPS enforcement (loopback HTTP allowed for local development),
//!   same-origin redirect suppression, sensitive `Authorization` headers, and secret redaction
//!   in `Debug` output.
//! - **Authentication**: Static workspace/workload/OAuth access tokens (`ct_sat_`, `ct_wit_`,
//!   `ct_pat_`, `ct_oat_`) and single-flight OAuth refresh (`ct_ort_`).
//! - **Write safety**: Automatic `Idempotency-Key` generation preserved across retries,
//!   optimistic concurrency via `If-Match`, and [`RetryPolicy::NoAutoRetryOnUnknownOutcome`]
//!   for direct write dispatch and resume.
//! - **Multi-client surfaces**: [`ClientSurface`], [`SurfaceProfile`], and [`ConfirmPrompt`]
//!   hooks for interactive surfaces.
//! - **Execution streaming**: [`wait_for_execution`] polls cursor-based Connection executions
//!   with bounded exponential backoff, cancellation, and immediate exit on terminal or
//!   approval-required states.
//!
//! # Examples
//!
//! ```no_run
//! use cloudthinker_sdk::operations::ReviewReviewsListQuery;
//! use cloudthinker_sdk::{CloudThinker, Error};
//! use serde::Deserialize;
//!
//! #[derive(Deserialize)]
//! struct Review {
//!     id: String,
//! }
//!
//! #[tokio::main]
//! async fn main() -> Result<(), Error> {
//!     let client = CloudThinker::from_env()?;
//!     let query = ReviewReviewsListQuery::new().limit(5);
//!     let page = client.review().reviews().list::<Review>(Some(&query)).await?;
//!     println!("fetched {} reviews", page.len());
//!     Ok(())
//! }
//! ```

#[cfg(test)]
use wiremock as _;

pub mod auth;
pub mod client;
pub mod errors;
pub mod executions;
#[path = "gen/mod.rs"]
mod generated;
pub use generated::operations;
pub mod meta;
pub mod page;
pub mod surface;
pub mod transport;

pub use auth::{OAuthConfig, TokenStore, Tokens};
pub use client::{CloudThinker, CloudThinkerBuilder, DEFAULT_URL};
pub use errors::{
    ApiError, Category, ConfigError, DecodeError, Error, FieldError, FieldPathSegment, NetworkError,
};
pub use executions::{
    ExecutionPollUpdate, ExecutionState, ExecutionStopReason, ExecutionWaitConfig,
    ExecutionWaitResult, wait_for_execution,
};
pub use meta::{Meta, Response};
pub use operations::{OPERATIONS, OperationMeta};
pub use page::{Page, PageData};
pub use reqwest::{Client as HttpClient, Method};
pub use surface::{
    ClientSurface, ConfirmDecision, ConfirmPrompt, ConfirmRequest, NoopConfirm, ParseSurfaceError,
    SurfaceProfile,
};
pub use transport::{CallOptions, RetryPolicy, SDK_VERSION, WriteOptions};

/// Convenience re-exports of the most commonly used CloudThinker SDK types.
pub mod prelude {
    pub use crate::auth::{OAuthConfig, TokenStore, Tokens};
    pub use crate::client::{CloudThinker, CloudThinkerBuilder};
    pub use crate::errors::{ApiError, Category, ConfigError, DecodeError, Error, NetworkError};
    pub use crate::executions::{
        ExecutionPollUpdate, ExecutionState, ExecutionStopReason, ExecutionWaitConfig,
        ExecutionWaitResult, wait_for_execution,
    };
    pub use crate::meta::{Meta, Response};
    pub use crate::page::Page;
    pub use crate::surface::{
        ClientSurface, ConfirmDecision, ConfirmPrompt, ConfirmRequest, ParseSurfaceError,
        SurfaceProfile,
    };
    pub use crate::transport::{CallOptions, RetryPolicy, WriteOptions};
}
