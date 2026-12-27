# Changelog

All notable changes to `cloudthinker-sdk` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this crate adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Library: `library.items.list`, `library.items.get`, `library.items.create` and `library.items.update` list, search, read and save Library pages and files.

## [0.1.0] - 2026-12-22

### Added

- Initial official CloudThinker Rust SDK (`cloudthinker-sdk`, Edition 2024, MSRV 1.90) with `#![forbid(unsafe_code)]`, pure-Rust `rustls` TLS (no system OpenSSL), and `Send + Sync` client/error bounds.
- Full coverage of all 79 Public API v1 operations (including direct Connection execution) with `#[non_exhaustive]` enums/structs and fluent `#[must_use]` builders across all 28 generated `*Query` types.
- `CloudThinker::builder()` supporting static tokens, single-flight OAuth refresh (`TokenStore`), custom `reqwest::Client` injection (`.http_client()`), HTTPS/loopback validation, redacted `Debug` output, and sensitive `Authorization` headers.
- Multi-client `SurfaceProfile` seam (`api`, `cli`, `mcp`, `desktop`, `cicd`, `embed`, `mobile`), typed `ParseSurfaceError`, optional `ConfirmPrompt`, and `RetryPolicy::NoAutoRetryOnUnknownOutcome`.
- Structured `Error` enum with `ApiError`, `DecodeError`, `NetworkError`, `ConfigError`, `ConfirmationDeclined`, clean `204 No Content` handling, cursor pagination (`Page<T>`), and cursor-streaming `wait_for_execution`.
