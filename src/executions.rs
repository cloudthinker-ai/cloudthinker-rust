//! Cursor-streaming poller for direct CloudThinker Connection executions.

use std::fmt;
use std::future::Future;
use std::time::Duration;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use tokio::sync::watch;
use tokio::time::Instant;

use crate::errors::Error;
use crate::meta::Meta;

/// Lifecycle state of a direct Connection Execution.
///
/// Open enum: unrecognized future backend states decode into [`ExecutionState::Other`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ExecutionState {
    /// Execution has been accepted and is waiting to start.
    Queued,
    /// Execution is actively running against the target Connection.
    Running,
    /// Execution paused pending human approval before write execution.
    AwaitingApproval,
    /// Execution write was approved and is ready for explicit resume.
    Approved,
    /// Execution completed successfully.
    Succeeded,
    /// Execution finished with an error.
    Failed,
    /// Execution was cancelled before completion.
    Cancelled,
    /// Execution was denied by workspace or organization policy.
    Denied,
    /// Execution approval request was declined by a reviewer.
    Declined,
    /// Execution approval window expired before a decision was made.
    Expired,
    /// Execution outcome could not be verified after dispatch.
    OutcomeUnknown,
    /// Unrecognized future execution state returned by the server.
    Other(String),
}

impl ExecutionState {
    /// Returns the canonical wire string for this execution state.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::Queued => "queued",
            Self::Running => "running",
            Self::AwaitingApproval => "awaiting_approval",
            Self::Approved => "approved",
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
            Self::Denied => "denied",
            Self::Declined => "declined",
            Self::Expired => "expired",
            Self::OutcomeUnknown => "outcome_unknown",
            Self::Other(raw) => raw.as_str(),
        }
    }

    /// Parses a wire execution state string.
    #[must_use]
    pub fn from_wire(value: &str) -> Self {
        match value.trim().to_ascii_lowercase().as_str() {
            "queued" | "pending" => Self::Queued,
            "running" | "in_progress" => Self::Running,
            "awaiting_approval" => Self::AwaitingApproval,
            "approved" => Self::Approved,
            "succeeded" | "completed" => Self::Succeeded,
            "failed" => Self::Failed,
            "cancelled" | "canceled" => Self::Cancelled,
            "denied" => Self::Denied,
            "declined" => Self::Declined,
            "expired" => Self::Expired,
            "outcome_unknown" => Self::OutcomeUnknown,
            other => Self::Other(other.to_owned()),
        }
    }

    /// Returns `true` when polling must stop immediately because the execution
    /// reached a terminal state or requires human approval.
    #[must_use]
    pub const fn is_terminal(&self) -> bool {
        matches!(
            self,
            Self::AwaitingApproval
                | Self::Approved
                | Self::Succeeded
                | Self::Failed
                | Self::Cancelled
                | Self::Denied
                | Self::Declined
                | Self::Expired
                | Self::OutcomeUnknown
        )
    }
}

impl AsRef<str> for ExecutionState {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl fmt::Display for ExecutionState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Serialize for ExecutionState {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for ExecutionState {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Ok(Self::from_wire(&raw))
    }
}

/// Configuration for [`wait_for_execution`].
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct ExecutionWaitConfig {
    /// Delay before the second poll (default: 250 ms).
    pub initial_interval: Duration,
    /// Upper bound for exponential backoff between polls (default: 5 s).
    pub max_interval: Duration,
    /// Multiplier applied to the poll interval after each non-terminal poll (default: `1.5`).
    pub backoff_factor: f64,
    /// Maximum total time to wait across all polls (default: 120 s).
    pub timeout: Duration,
    /// Optional cap on the number of poll attempts.
    pub max_polls: Option<usize>,
    /// Optional starting cursor for resuming polling after an error or pause.
    pub initial_cursor: Option<String>,
    /// Optional watch channel that cancels polling when its value becomes `true`.
    pub cancel: Option<watch::Receiver<bool>>,
}

impl Default for ExecutionWaitConfig {
    fn default() -> Self {
        Self {
            initial_interval: Duration::from_millis(250),
            max_interval: Duration::from_secs(5),
            backoff_factor: 1.5,
            timeout: Duration::from_secs(120),
            max_polls: None,
            initial_cursor: None,
            cancel: None,
        }
    }
}

impl ExecutionWaitConfig {
    /// Creates an [`ExecutionWaitConfig`] with default polling intervals and timeout.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the initial delay between polls.
    #[must_use]
    pub const fn with_initial_interval(mut self, interval: Duration) -> Self {
        self.initial_interval = interval;
        self
    }

    /// Sets the maximum delay between polls.
    #[must_use]
    pub const fn with_max_interval(mut self, interval: Duration) -> Self {
        self.max_interval = interval;
        self
    }

    /// Sets the exponential backoff multiplier applied after each poll.
    #[must_use]
    pub const fn with_backoff_factor(mut self, factor: f64) -> Self {
        self.backoff_factor = factor;
        self
    }

    /// Sets the overall wait timeout.
    #[must_use]
    pub const fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Caps the maximum number of poll attempts.
    #[must_use]
    pub const fn with_max_polls(mut self, max_polls: usize) -> Self {
        self.max_polls = Some(max_polls);
        self
    }

    /// Sets the starting cursor for resuming polling from a prior observation.
    #[must_use]
    pub fn with_initial_cursor(mut self, cursor: impl Into<String>) -> Self {
        self.initial_cursor = Some(cursor.into());
        self
    }

    /// Installs a cancellation watch receiver; sending `true` stops polling immediately.
    #[must_use]
    pub fn with_cancel(mut self, cancel: watch::Receiver<bool>) -> Self {
        self.cancel = Some(cancel);
        self
    }
}

/// Snapshot emitted after each cursor poll in [`wait_for_execution`].
#[derive(Debug, Clone)]
pub struct ExecutionPollUpdate<T> {
    /// 1-based poll attempt counter.
    pub poll: usize,
    /// Cursor returned by this poll to advance the next request.
    pub cursor: Option<String>,
    /// Parsed [`ExecutionState`] observed on this poll.
    pub state: ExecutionState,
    /// Decoded execution payload returned by the caller's `fetch` closure.
    pub payload: T,
    /// HTTP response metadata from this poll.
    pub meta: Meta,
}

/// Reason [`wait_for_execution`] returned control to the caller.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ExecutionStopReason {
    /// Execution reached a terminal or approval-required [`ExecutionState`].
    Terminal(ExecutionState),
    /// Configured [`ExecutionWaitConfig::timeout`] elapsed before completion.
    TimedOut,
    /// Cancellation receiver signaled `true`.
    Cancelled,
    /// Configured [`ExecutionWaitConfig::max_polls`] limit was reached.
    MaxPollsReached,
}

/// Result of [`wait_for_execution`], pairing the stop reason with the last update.
///
/// `final_update` is `None` when the wait is cancelled or times out before any
/// poll completes.
#[derive(Debug, Clone)]
pub struct ExecutionWaitResult<T> {
    /// Why polling stopped.
    pub stop_reason: ExecutionStopReason,
    /// Last observed [`ExecutionPollUpdate`], if at least one poll completed.
    pub final_update: Option<ExecutionPollUpdate<T>>,
}

fn poll_cursor(current: Option<String>, received: Option<String>) -> Option<String> {
    let Some(candidate) = received.as_deref() else {
        return current;
    };
    let Some(previous) = current.as_deref() else {
        return received;
    };
    if [previous, candidate]
        .iter()
        .any(|s| s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()))
    {
        return received;
    }
    let previous = previous.trim_start_matches('0');
    let candidate = candidate.trim_start_matches('0');
    if (candidate.len(), candidate) < (previous.len(), previous) {
        current
    } else {
        received
    }
}

/// Cursor-streaming execution poller shared across CLI, Desktop, MCP, Embed,
/// Mobile, and API clients.
///
/// Advances the caller-supplied cursor across polls with bounded exponential
/// backoff, honors timeout and cancellation immediately (including while a poll
/// request is in flight), and stops right away when the execution enters any
/// terminal state (`awaiting_approval`, `denied`, `declined`, `expired`,
/// `outcome_unknown`, `succeeded`, `failed`, `cancelled`).
pub async fn wait_for_execution<T, Fetch, Fut, OnUpdate>(
    config: &ExecutionWaitConfig,
    mut fetch: Fetch,
    mut on_update: OnUpdate,
) -> Result<ExecutionWaitResult<T>, Error>
where
    Fetch: FnMut(Option<&str>) -> Fut,
    Fut: Future<Output = Result<(ExecutionState, Option<String>, T, Meta), Error>>,
    OnUpdate: FnMut(&ExecutionPollUpdate<T>),
{
    let deadline = Instant::now().checked_add(config.timeout);
    let mut interval = config.initial_interval;
    let mut cursor: Option<String> = config.initial_cursor.clone();
    let mut poll = 0usize;
    let mut cancel_rx = config.cancel.clone();
    let mut last_update: Option<ExecutionPollUpdate<T>> = None;

    loop {
        if cancel_rx.as_ref().is_some_and(|rx| *rx.borrow()) {
            return Ok(ExecutionWaitResult {
                stop_reason: ExecutionStopReason::Cancelled,
                final_update: last_update,
            });
        }
        if deadline.is_some_and(|d| Instant::now() >= d) {
            return Ok(ExecutionWaitResult {
                stop_reason: ExecutionStopReason::TimedOut,
                final_update: last_update,
            });
        }

        let (state, next_cursor, payload, meta) = tokio::select! {
            biased;
            () = wait_cancelled(&mut cancel_rx) => {
                return Ok(ExecutionWaitResult {
                    stop_reason: ExecutionStopReason::Cancelled,
                    final_update: last_update,
                });
            }
            () = wait_deadline(deadline) => {
                return Ok(ExecutionWaitResult {
                    stop_reason: ExecutionStopReason::TimedOut,
                    final_update: last_update,
                });
            }
            fetched = fetch(cursor.as_deref()) => match fetched {
                Ok(values) => values,
                Err(err) => {
                    return Err(Error::ExecutionPoll {
                        source: Box::new(err),
                        cursor,
                        last_state: last_update.as_ref().map(|u| u.state.clone()),
                        poll: poll + 1,
                    });
                }
            },
        };
        cursor = poll_cursor(cursor, next_cursor);
        poll += 1;
        let update = ExecutionPollUpdate {
            poll,
            cursor: cursor.clone(),
            state: state.clone(),
            payload,
            meta,
        };
        on_update(&update);

        if state.is_terminal() {
            return Ok(ExecutionWaitResult {
                stop_reason: ExecutionStopReason::Terminal(state),
                final_update: Some(update),
            });
        }
        if config.max_polls.is_some_and(|limit| poll >= limit) {
            return Ok(ExecutionWaitResult {
                stop_reason: ExecutionStopReason::MaxPollsReached,
                final_update: Some(update),
            });
        }

        last_update = Some(update);
        let sleep_for = match deadline {
            Some(d) => {
                let now = Instant::now();
                if now >= d {
                    return Ok(ExecutionWaitResult {
                        stop_reason: ExecutionStopReason::TimedOut,
                        final_update: last_update,
                    });
                }
                interval.min(d.saturating_duration_since(now))
            }
            None => interval,
        };

        let cancelled = tokio::select! {
            biased;
            () = wait_cancelled(&mut cancel_rx) => true,
            () = tokio::time::sleep(sleep_for) => false,
        };
        if cancelled {
            return Ok(ExecutionWaitResult {
                stop_reason: ExecutionStopReason::Cancelled,
                final_update: last_update,
            });
        }

        interval = next_interval(interval, config.max_interval, config.backoff_factor);
    }
}

async fn wait_cancelled(rx: &mut Option<watch::Receiver<bool>>) {
    let Some(receiver) = rx.as_mut() else {
        std::future::pending::<()>().await;
        return;
    };
    loop {
        if *receiver.borrow() {
            return;
        }
        if receiver.changed().await.is_err() {
            std::future::pending::<()>().await;
            return;
        }
    }
}

async fn wait_deadline(deadline: Option<Instant>) {
    match deadline {
        Some(target) => tokio::time::sleep_until(target).await,
        None => std::future::pending::<()>().await,
    }
}

fn next_interval(current: Duration, max: Duration, factor: f64) -> Duration {
    let safe_factor = if factor.is_finite() && factor >= 1.0 {
        factor
    } else {
        1.0
    };
    let scaled = current.as_secs_f64() * safe_factor;
    if !scaled.is_finite() || scaled >= max.as_secs_f64() {
        return max;
    }
    Duration::try_from_secs_f64(scaled).map_or(max, |next| next.min(max))
}
