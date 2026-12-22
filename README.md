# CloudThinker Rust SDK

Official async Rust client (`cloudthinker-sdk`) for the CloudThinker public API. Built on `reqwest` (pure-Rust `rustls`), `serde`, and `tokio`, with typed operation modules, single-flight OAuth refresh, idempotent write guards, multi-client surface support, and cursor-streaming execution polling.

## Installation

Add `cloudthinker-sdk` alongside `tokio` and `serde`:

```bash
cargo add cloudthinker-sdk serde --features serde/derive
cargo add tokio --features macros,rt-multi-thread
```

On Windows PowerShell:

```powershell
cargo add cloudthinker-sdk serde --features serde/derive
cargo add tokio --features macros,rt-multi-thread
```

## Supported Rust Versions (MSRV)

- **MSRV**: Rust **1.90** (`rust-version = "1.90"`), **Edition 2024**.
- **TLS**: Pure-Rust `rustls` is enabled by default with no OpenSSL or system C dependency.
- MSRV bumps are treated as minor releases while on `0.x` and documented in [CHANGELOG.md](CHANGELOG.md).

## Quickstart

Supply credentials via environment variables (from your secret manager):

| Variable | Description |
| --- | --- |
| `CLOUDTHINKER_TOKEN` | Workspace API token (`ct_sat_`), workload identity (`ct_wit_`), legacy (`ct_pat_`), or OAuth (`ct_oat_`) access token. |
| `CLOUDTHINKER_URL` | Optional HTTPS API base URL (defaults to `https://app.cloudthinker.io/api/public`). Loopback HTTP (`localhost`, `*.localhost`, `127.0.0.1`, `[::1]`) is allowed for local development. |
| `CLOUDTHINKER_WORKSPACE` | Default workspace UUID for workspace-scoped endpoints. |

```rust
use cloudthinker_sdk::operations::ReviewReviewsListQuery;
use cloudthinker_sdk::{CloudThinker, Error};
use serde::Deserialize;

#[derive(Deserialize)]
struct Review {
    id: String,
}

#[tokio::main]
async fn main() -> Result<(), Error> {
    let client = CloudThinker::from_env()?;
    let query = ReviewReviewsListQuery::new().limit(5);
    let page = client.review().reviews().list::<Review>(Some(&query)).await?;
    println!("items={} request_id={:?}", page.len(), page.meta.request_id);

    // Scope requests to another workspace without duplicating the HTTP pool:
    let scoped = client.workspace("ws_123")?;
    let _ = scoped.workspace_id();
    Ok(())
}
```

Run the bundled example:

```bash
cargo run --example read_reviews
```

On Windows PowerShell:

```powershell
cargo run --example read_reviews
```

## Direct Connection Execution (Read + Approval-Gated Write)

Use `WriteOptions::no_auto_retry_on_unknown_outcome()` when dispatching or resuming Connection reads and writes, and `wait_for_execution` to stream progress until the execution finishes or pauses for approval (`ExecutionState::AwaitingApproval`):

```rust
use std::time::Duration;

use cloudthinker_sdk::operations::ConnectionsExecutionsGetQuery;
use cloudthinker_sdk::{
    CloudThinker, Error, ExecutionState, ExecutionWaitConfig, WriteOptions, wait_for_execution,
};
use serde::{Deserialize, Serialize};

#[derive(Serialize)]
struct WriteRequest<'a> {
    targets: &'a [&'a str],
    script: &'a str,
}

#[derive(Deserialize)]
struct ExecutionRecord {
    id: String,
    status: String,
    next_cursor: Option<i64>,
}

async fn run_write(client: &CloudThinker) -> Result<(), Error> {
    let opts = WriteOptions::no_auto_retry_on_unknown_outcome()
        .with_confirm_target("prod-db")
        .with_confirm_summary("Apply index migration");

    let started = client
        .connections()
        .writes()
        .create::<WriteRequest<'_>, ExecutionRecord>(
            &WriteRequest {
                targets: &["prod-db"],
                script: "CREATE INDEX CONCURRENTLY idx_orders_created ON orders(created_at);",
            },
            &opts,
        )
        .await?;

    let wait_cfg = ExecutionWaitConfig::new()
        .with_initial_interval(Duration::from_millis(250))
        .with_max_interval(Duration::from_secs(5))
        .with_timeout(Duration::from_secs(120));

    let execution_id = started.data.id.as_str();
    let result = wait_for_execution(
        &wait_cfg,
        |cursor| {
            let since = cursor.and_then(|raw| raw.parse::<i64>().ok()).unwrap_or(0);
            let connections = client.connections();
            async move {
                let query = ConnectionsExecutionsGetQuery::new().since(since);
                let poll = connections
                    .executions()
                    .get::<ExecutionRecord>(execution_id, Some(&query))
                    .await?;
                let state = ExecutionState::from_wire(&poll.data.status);
                let next = poll.data.next_cursor.map(|v| v.to_string());
                Ok((state, next, poll.data, poll.meta))
            }
        },
        |update| {
            println!("poll={} state={}", update.poll, update.state);
        },
    )
    .await?;

    println!("stopped: {:?}", result.stop_reason);
    Ok(())
}
```

## Surface Profiles & Confirmation Hook

All 7 CloudThinker surfaces are modeled by `ClientSurface` (`Api`, `Cli`, `Mcp`, `Desktop`, `CiCd`, `Embed`, `Mobile`). Attach a `SurfaceProfile` to tag `X-CloudThinker-Surface` and `User-Agent`, and optionally install an interactive `ConfirmPrompt` hook for write operations on interactive surfaces:

```rust
use std::sync::Arc;

use cloudthinker_sdk::{
    ClientSurface, CloudThinker, ConfirmDecision, ConfirmPrompt, ConfirmRequest, SurfaceProfile,
};

struct InteractivePrompt;

impl ConfirmPrompt for InteractivePrompt {
    fn confirm(&self, request: &ConfirmRequest) -> ConfirmDecision {
        println!("Approve {} {}?", request.method, request.path);
        ConfirmDecision::Allow
    }
}

let client = CloudThinker::builder()
    .token("ct_sat_example")
    .workspace("ws_123")
    .surface(
        SurfaceProfile::new(ClientSurface::Cli)
            .with_app("my-cli", "1.0.0")
            .with_confirm(Arc::new(InteractivePrompt)),
    )
    .build()?;
```

Non-interactive surfaces (`Api`, `CiCd`) default to `NoopConfirm`. Client-side confirmation is a UX guard only and never bypasses server-side policy or approval enforcement.

## Retries & Idempotency

- **Idempotency & concurrency**: Every write (`POST`, `PATCH`, `PUT`, `DELETE`) sends an `Idempotency-Key` (caller-supplied via `WriteOptions::with_key` or an auto-generated UUID v4 kept identical across retries) and `If-Match` when `WriteOptions::with_etag` is set.
- **`RetryPolicy::Standard`** (default): Retries `429`, retryable API errors, and transport failures up to `retries` times (default: `2`) using `Retry-After` / `RateLimit-Reset` hints (capped at 60 s) or jittered exponential backoff.
- **`RetryPolicy::NoAutoRetryOnUnknownOutcome`**: Never automatically retries network errors, timeouts, or ambiguous server outcomes (`outcome == "unknown"` or `5xx`) where a write may already have executed. Only pre-execution `401` token refreshes and explicit `429` rate limits may retry.
- **Custom HTTP client**: Supply a pre-configured `HttpClient` via `CloudThinkerBuilder::http_client(...)`. Configure `reqwest::redirect::Policy::none()` so bearer credentials are never forwarded across origins.

## Error Handling

All fallible SDK calls return `Result<_, cloudthinker_sdk::Error>`:

- `Error::Api(Box<ApiError>)`: Non-2xx response with `status`, `code`, `category` (`Category`), `message`, `request_id`, `action`, `recovery`, `outcome`, `retryable`, `field_errors`, and `wait`.
- `Error::Network(NetworkError)`: Transport or timeout failure with `timed_out` and `unknown_outcome` flags.
- `Error::Decode(DecodeError)`: 2xx response body failed JSON deserialization (retains `status`, `request_id`, and the underlying `serde_json::Error` via `std::error::Error::source`).
- `Error::Config(ConfigError)`: Invalid URL, token, workspace, or input caught before sending a request.
- `Error::ConfirmationDeclined { operation }`: Interactive `ConfirmPrompt` denied the write locally.

```rust
use cloudthinker_sdk::{Category, Error};

fn handle_error(err: Error) {
    match err {
        Error::Api(api) if api.category == Category::RateLimited => {
            eprintln!("Rate limited; retry after {:?}", api.wait);
        }
        Error::Api(api) if api.category == Category::PolicyBlocked => {
            eprintln!("Blocked by policy: {} (request {:?})", api.message, api.request_id);
        }
        Error::Decode(decode) => {
            eprintln!("Response decode failed (status {}): {}", decode.status, decode);
        }
        other => eprintln!("SDK error: {other}"),
    }
}
```

## Semantic Versioning & `#[non_exhaustive]` Policy

`cloudthinker-sdk` follows [Semantic Versioning 2.0.0](https://semver.org/):

- Public enums (`Error`, `Category`, `FieldPathSegment`, `ExecutionState`, `ExecutionStopReason`, `ClientSurface`, `ConfirmDecision`, `RetryPolicy`) and public option/config/metadata/query structs (`Meta`, `FieldError`, `DecodeError`, `ExecutionWaitConfig`, `WriteOptions`, `ConfirmRequest`, `Tokens`, `OAuthConfig`, `OperationMeta`, and all generated `*Query` structs) are marked `#[non_exhaustive]`.
- Construct option and query structs with their `::new(...)` constructors and fluent builder methods rather than struct literals, and include a wildcard `_` arm when matching on SDK enums.
- Adding new API operations, enum variants, or optional fields on `#[non_exhaustive]` structs is a backwards-compatible minor change.

## Contributing

Bug reports, API contract feedback, and pull requests are welcome at [github.com/cloudthinker-ai/cloudthinker-rust](https://github.com/cloudthinker-ai/cloudthinker-rust). See [CHANGELOG.md](CHANGELOG.md) for release history.

## Security

- Credentials are validated before network calls, never sent outside the configured base URL, marked sensitive in HTTP headers, and redacted in `Debug` output.
- To report a security vulnerability privately, contact `security@cloudthinker.io` rather than opening a public issue.

## License

Licensed under the [Apache License, Version 2.0](https://www.apache.org/licenses/LICENSE-2.0).
