//! Integration and contract tests for `cloudthinker-sdk`.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime};

use cloudthinker_sdk::operations::{
    ConnectionsExecutionsGetQuery, OptimizeOverviewGetQuery, OrgUsageGetQuery,
    ReviewReviewsListQuery,
};
use cloudthinker_sdk::{
    CallOptions, Category, ClientSurface, CloudThinker, ConfirmDecision, ConfirmPrompt,
    ConfirmRequest, Error, ExecutionState, ExecutionStopReason, ExecutionWaitConfig, HttpClient,
    Meta, Method, OAuthConfig, OPERATIONS, Page, ParseSurfaceError, RetryPolicy, SurfaceProfile,
    TokenStore, Tokens, WriteOptions, wait_for_execution,
};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use serde::{Deserialize, Serialize};
use thiserror as _;
use tokio::sync::watch;
use url as _;
use uuid as _;
use wiremock::matchers::{header, header_exists, method, path, query_param};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
struct Item {
    id: String,
    name: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct Payload {
    value: String,
}

struct RecordingStore {
    saves: AtomicUsize,
}

impl TokenStore for RecordingStore {
    fn save(&self, _tokens: &Tokens) {
        self.saves.fetch_add(1, Ordering::SeqCst);
    }
}

struct ScriptedConfirm {
    decision: ConfirmDecision,
    calls: AtomicUsize,
}

impl ConfirmPrompt for ScriptedConfirm {
    fn confirm(&self, _request: &ConfirmRequest) -> ConfirmDecision {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.decision
    }
}

#[test]
fn url_validation_enforces_https_and_loopback_rules() {
    let valid_urls = [
        "https://app.cloudthinker.io/api/public",
        "http://localhost:8000/api/public",
        "http://dev.localhost:8000/api/public",
        "http://127.0.0.1:8080/api/public",
        "http://[::1]:8080/api/public",
    ];
    for url in valid_urls {
        let client = CloudThinker::builder()
            .url(url)
            .token("ct_sat_valid_123")
            .build();
        assert!(client.is_ok(), "expected URL to be accepted: {url}");
    }

    let invalid_urls = [
        "http://app.cloudthinker.io/api/public",
        "http://example.com/api/public",
        "https://user:pass@app.cloudthinker.io/api/public",
        "https://user@app.cloudthinker.io/api/public",
        "https://app.cloudthinker.io/api/public?foo=bar",
        "https://app.cloudthinker.io/api/public#frag",
        "ftp://app.cloudthinker.io/api/public",
    ];
    for url in invalid_urls {
        let client = CloudThinker::builder()
            .url(url)
            .token("ct_sat_valid_123")
            .build();
        assert!(client.is_err(), "expected URL to be rejected: {url}");
    }
}

#[test]
fn auth_rejects_invalid_tokens_and_cross_origin_oauth_endpoint() {
    assert!(
        CloudThinker::builder()
            .url("https://app.cloudthinker.io/api/public")
            .token("invalid_prefix_123")
            .build()
            .is_err()
    );
    assert!(
        CloudThinker::builder()
            .url("https://app.cloudthinker.io/api/public")
            .token("ct_ort_refresh_not_access")
            .build()
            .is_err()
    );
    assert!(
        CloudThinker::builder()
            .url("https://app.cloudthinker.io/api/public")
            .oauth(
                OAuthConfig::new("ct_oat_abc", "ct_ort_xyz", "client-1")
                    .with_endpoint("https://evil.example.com/token")
            )
            .build()
            .is_err()
    );
    assert!(
        CloudThinker::builder()
            .url("https://app.cloudthinker.io/api/public")
            .token("ct_sat_abc")
            .oauth(OAuthConfig::new("ct_oat_abc", "ct_ort_xyz", "client-1"))
            .build()
            .is_err()
    );
}

#[tokio::test]
async fn single_flight_oauth_refresh_runs_once_under_concurrency() {
    let server = MockServer::start().await;
    let refresh_calls = Arc::new(AtomicUsize::new(0));
    let refresh_counter = Arc::clone(&refresh_calls);

    Mock::given(method("POST"))
        .and(path("/api/oauth/token"))
        .respond_with(move |_req: &Request| {
            refresh_counter.fetch_add(1, Ordering::SeqCst);
            ResponseTemplate::new(200)
                .set_delay(Duration::from_millis(40))
                .set_body_json(serde_json::json!({
                    "access_token": "ct_oat_fresh_token",
                    "refresh_token": "ct_ort_fresh_refresh",
                    "expires_in": 3600
                }))
        })
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/api/public/v1/token"))
        .and(header("authorization", "Bearer ct_oat_old_token"))
        .respond_with(ResponseTemplate::new(401).set_body_json(serde_json::json!({
            "error": {
                "code": "unauthenticated",
                "category": "unauthenticated",
                "message": "expired",
                "retryable": false
            }
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/api/public/v1/token"))
        .and(header("authorization", "Bearer ct_oat_fresh_token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "value": "ok"
        })))
        .mount(&server)
        .await;

    let store = Arc::new(RecordingStore {
        saves: AtomicUsize::new(0),
    });
    let client = CloudThinker::builder()
        .url(format!("{}/api/public", server.uri()))
        .oauth(
            OAuthConfig::new("ct_oat_old_token", "ct_ort_old_refresh", "cli-test")
                .with_expires_at(SystemTime::now() + Duration::from_secs(3600))
                .with_store(Arc::clone(&store) as Arc<dyn TokenStore>),
        )
        .build()
        .unwrap();

    let mut handles = Vec::new();
    for _ in 0..8 {
        let cloned = client.clone();
        handles.push(tokio::spawn(async move {
            cloned.token().get::<Payload>().await
        }));
    }
    for handle in handles {
        let resp = handle.await.unwrap().unwrap();
        assert_eq!(resp.data.value, "ok");
    }

    assert_eq!(refresh_calls.load(Ordering::SeqCst), 1);
    assert_eq!(store.saves.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn refuses_to_send_credentials_outside_base_url() {
    let server = MockServer::start().await;
    let client = CloudThinker::builder()
        .url(format!("{}/api/public", server.uri()))
        .token("ct_sat_secret_token")
        .build()
        .unwrap();

    let err = client
        .raw_request::<(), Payload>(Method::GET, "v1/token", &[], &[], None, None)
        .await
        .unwrap_err();
    assert!(matches!(err, Error::Config(_)));
}

#[tokio::test]
async fn idempotency_key_stays_identical_across_429_retries_and_parses_meta() {
    let server = MockServer::start().await;
    let seen_keys = Arc::new(tokio::sync::Mutex::new(Vec::<String>::new()));
    let keys_ref = Arc::clone(&seen_keys);
    let attempts = Arc::new(AtomicUsize::new(0));
    let attempts_ref = Arc::clone(&attempts);

    Mock::given(method("POST"))
        .and(path("/api/public/v1/workspaces/ws-1/items"))
        .and(header_exists("idempotency-key"))
        .and(header("if-match", "\"etag-v1\""))
        .respond_with(move |req: &Request| {
            let key = req
                .headers
                .get("idempotency-key")
                .unwrap()
                .to_str()
                .unwrap()
                .to_owned();
            if let Ok(mut guard) = keys_ref.try_lock() {
                guard.push(key);
            }
            let n = attempts_ref.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                ResponseTemplate::new(429)
                    .insert_header("Retry-After", "0")
                    .set_body_json(serde_json::json!({
                        "error": {
                            "code": "rate_limited",
                            "category": "rate_limited",
                            "message": "slow down",
                            "retryable": true
                        }
                    }))
            } else {
                ResponseTemplate::new(201)
                    .insert_header("X-Request-ID", "req-abc")
                    .insert_header("ETag", "\"etag-v2\"")
                    .insert_header("Deprecation", "true")
                    .insert_header("Sunset", "Wed, 01 Jan 2030 00:00:00 GMT")
                    .insert_header("RateLimit-Limit", "100")
                    .insert_header("RateLimit-Remaining", "98")
                    .insert_header("RateLimit-Reset", "30")
                    .set_body_json(serde_json::json!({ "value": "created" }))
            }
        })
        .mount(&server)
        .await;

    let client = CloudThinker::builder()
        .url(format!("{}/api/public", server.uri()))
        .workspace("ws-1")
        .token("ct_sat_abc")
        .retries(2)
        .build()
        .unwrap();

    let opts = WriteOptions::default().with_etag("\"etag-v1\"");
    let resp = client
        .raw_request::<Payload, Payload>(
            Method::POST,
            "/v1/workspaces/{workspace_id}/items",
            &[],
            &[],
            Some(&Payload {
                value: "hello".to_owned(),
            }),
            Some(&opts),
        )
        .await
        .unwrap();

    assert_eq!(resp.data.value, "created");
    assert_eq!(resp.meta.status, 201);
    assert_eq!(resp.meta.request_id.as_deref(), Some("req-abc"));
    assert_eq!(resp.meta.etag.as_deref(), Some("\"etag-v2\""));
    assert_eq!(resp.meta.deprecation.as_deref(), Some("true"));
    assert_eq!(resp.meta.limit, Some(100));
    assert_eq!(resp.meta.remaining, Some(98));
    assert_eq!(resp.meta.reset, Some(30));

    let keys = seen_keys.lock().await;
    assert_eq!(keys.len(), 2);
    assert_eq!(keys[0], keys[1]);
    assert!(!keys[0].is_empty());
}

#[tokio::test]
async fn no_auto_retry_on_unknown_outcome_refuses_retry_on_503_and_timeout() {
    let server = MockServer::start().await;
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_ref = Arc::clone(&hits);

    Mock::given(method("POST"))
        .and(path("/api/public/v1/workspaces/ws-1/dispatch"))
        .respond_with(move |_req: &Request| {
            hits_ref.fetch_add(1, Ordering::SeqCst);
            ResponseTemplate::new(503).set_body_json(serde_json::json!({
                "error": {
                    "code": "dependency_unavailable",
                    "category": "dependency_unavailable",
                    "message": "outcome unknown",
                    "outcome": "unknown",
                    "retryable": true
                }
            }))
        })
        .mount(&server)
        .await;

    let client = CloudThinker::builder()
        .url(format!("{}/api/public", server.uri()))
        .workspace("ws-1")
        .token("ct_sat_abc")
        .retries(3)
        .timeout(Duration::from_millis(200))
        .build()
        .unwrap();

    let opts = WriteOptions::no_auto_retry_on_unknown_outcome();
    let err = client
        .raw_request::<Payload, Payload>(
            Method::POST,
            "/v1/workspaces/{workspace_id}/dispatch",
            &[],
            &[],
            Some(&Payload {
                value: "run".to_owned(),
            }),
            Some(&opts),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, Error::Api(api) if api.has_unknown_outcome()));
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    let timeout_hits = Arc::new(AtomicUsize::new(0));
    let timeout_hits_ref = Arc::clone(&timeout_hits);
    Mock::given(method("POST"))
        .and(path("/api/public/v1/workspaces/ws-1/dispatch-timeout"))
        .respond_with(move |_req: &Request| {
            timeout_hits_ref.fetch_add(1, Ordering::SeqCst);
            ResponseTemplate::new(200)
                .set_delay(Duration::from_millis(500))
                .set_body_json(serde_json::json!({ "value": "late" }))
        })
        .mount(&server)
        .await;

    let err = client
        .raw_request::<Payload, Payload>(
            Method::POST,
            "/v1/workspaces/{workspace_id}/dispatch-timeout",
            &[],
            &[],
            Some(&Payload {
                value: "run".to_owned(),
            }),
            Some(&opts),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, Error::Network(net) if net.timed_out && net.unknown_outcome));
    assert_eq!(timeout_hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn surface_profile_sends_header_and_runs_confirm_hook() {
    let server = MockServer::start().await;
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_ref = Arc::clone(&hits);

    Mock::given(method("POST"))
        .and(path("/api/public/v1/workspaces/ws-1/act"))
        .and(header("x-cloudthinker-surface", "desktop"))
        .respond_with(move |req: &Request| {
            let ua = req.headers.get("user-agent").unwrap().to_str().unwrap();
            assert!(ua.contains("surface=desktop"));
            assert!(ua.contains("CloudThinkerDesktop/1.2.3"));
            hits_ref.fetch_add(1, Ordering::SeqCst);
            ResponseTemplate::new(200).set_body_json(serde_json::json!({ "value": "done" }))
        })
        .mount(&server)
        .await;

    let allow_hook = Arc::new(ScriptedConfirm {
        decision: ConfirmDecision::Allow,
        calls: AtomicUsize::new(0),
    });
    let client_allow = CloudThinker::builder()
        .url(format!("{}/api/public", server.uri()))
        .workspace("ws-1")
        .token("ct_sat_abc")
        .surface(
            SurfaceProfile::new(ClientSurface::Desktop)
                .with_app("CloudThinkerDesktop", "1.2.3")
                .with_confirm(Arc::clone(&allow_hook) as Arc<dyn ConfirmPrompt>),
        )
        .build()
        .unwrap();

    let res = client_allow
        .raw_request::<Payload, Payload>(
            Method::POST,
            "/v1/workspaces/{workspace_id}/act",
            &[],
            &[],
            Some(&Payload {
                value: "go".to_owned(),
            }),
            Some(&WriteOptions::default()),
        )
        .await
        .unwrap();
    assert_eq!(res.data.value, "done");
    assert_eq!(allow_hook.calls.load(Ordering::SeqCst), 1);
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    let deny_hook = Arc::new(ScriptedConfirm {
        decision: ConfirmDecision::Deny,
        calls: AtomicUsize::new(0),
    });
    let client_deny = CloudThinker::builder()
        .url(format!("{}/api/public", server.uri()))
        .workspace("ws-1")
        .token("ct_sat_abc")
        .surface(
            SurfaceProfile::new(ClientSurface::Mobile)
                .with_confirm(Arc::clone(&deny_hook) as Arc<dyn ConfirmPrompt>),
        )
        .build()
        .unwrap();

    let err = client_deny
        .raw_request::<Payload, Payload>(
            Method::POST,
            "/v1/workspaces/{workspace_id}/act",
            &[],
            &[],
            Some(&Payload {
                value: "go".to_owned(),
            }),
            Some(&WriteOptions::default()),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, Error::ConfirmationDeclined { .. }));
    assert_eq!(deny_hook.calls.load(Ordering::SeqCst), 1);
    // Network was never hit on deny.
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    // Default surface skips confirmation.
    let default_client = CloudThinker::builder()
        .url(format!("{}/api/public", server.uri()))
        .workspace("ws-1")
        .token("ct_sat_abc")
        .build()
        .unwrap();
    assert!(!default_client.surface().has_confirm_hook());
    assert_eq!(default_client.surface().surface(), ClientSurface::Api);
}

#[tokio::test]
async fn page_cursor_pagination_walks_multiple_pages() {
    let server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/api/public/v1/workspaces/ws-1/items"))
        .and(query_param("limit", "2"))
        .and(query_param("cursor", "page-2"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "items": [{ "id": "3", "name": "three" }],
            "next_cursor": null
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/api/public/v1/workspaces/ws-1/items"))
        .and(query_param("limit", "2"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "items": [
                { "id": "1", "name": "one" },
                { "id": "2", "name": "two" }
            ],
            "next_cursor": "page-2"
        })))
        .mount(&server)
        .await;

    let client = CloudThinker::builder()
        .url(format!("{}/api/public", server.uri()))
        .workspace("ws-1")
        .token("ct_sat_abc")
        .build()
        .unwrap();

    let first = client
        .raw_page::<Item>(
            Method::GET,
            "/v1/workspaces/{workspace_id}/items",
            &[],
            &[("limit".to_owned(), "2".to_owned())],
            RetryPolicy::Standard,
        )
        .await
        .unwrap();
    assert_eq!(first.items.len(), 2);
    assert!(first.has_next());

    let second = first.next().await.unwrap().unwrap();
    assert_eq!(second.items.len(), 1);
    assert_eq!(second.items[0].id, "3");
    assert!(!second.has_next());
    assert!(second.next().await.unwrap().is_none());
}

#[tokio::test]
async fn api_error_decodes_wire_fields_and_open_categories() {
    let server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/api/public/v1/token"))
        .respond_with(
            ResponseTemplate::new(403)
                .insert_header("X-Request-ID", "req-err-1")
                .set_body_json(serde_json::json!({
                    "error": {
                        "code": "blocked_by_policy",
                        "category": "future_custom_category",
                        "message": "Action blocked.",
                        "action": "request_approval",
                        "action_target": "policy-42",
                        "owner": "workspace_admin",
                        "recovery": "Ask an admin to update policy.",
                        "outcome": "blocked",
                        "retryable": false,
                        "field_errors": [
                            { "path": ["body", 0, "cmd"], "code": "denied", "message": "not allowed" }
                        ]
                    }
                })),
        )
        .mount(&server)
        .await;

    let client = CloudThinker::builder()
        .url(format!("{}/api/public", server.uri()))
        .token("ct_sat_abc")
        .build()
        .unwrap();

    let err = client.token().get::<Payload>().await.unwrap_err();
    let Error::Api(api) = err else {
        panic!("expected Api error");
    };
    assert_eq!(api.status, 403);
    assert_eq!(api.code, "blocked_by_policy");
    assert_eq!(
        api.category,
        Category::Unknown("future_custom_category".to_owned())
    );
    assert_eq!(api.request_id.as_deref(), Some("req-err-1"));
    assert_eq!(api.action.as_deref(), Some("request_approval"));
    assert_eq!(api.action_target.as_deref(), Some("policy-42"));
    assert_eq!(api.owner.as_deref(), Some("workspace_admin"));
    assert_eq!(api.outcome.as_deref(), Some("blocked"));
    assert_eq!(api.field_errors.len(), 1);
    assert_eq!(api.field_errors[0].code, "denied");
    assert!(!api.retryable);
    assert!(api.to_string().contains("req-err-1"));
}

#[tokio::test]
async fn wait_for_execution_stops_immediately_on_terminal_and_cancel() {
    let seen = Arc::new(AtomicUsize::new(0));
    let seen_ref = Arc::clone(&seen);
    let config = ExecutionWaitConfig::new()
        .with_initial_interval(Duration::from_millis(5))
        .with_max_interval(Duration::from_millis(10))
        .with_backoff_factor(1.5)
        .with_timeout(Duration::from_secs(2))
        .with_max_polls(10);
    let mut headers = HeaderMap::new();
    headers.insert(
        HeaderName::from_static("x-request-id"),
        HeaderValue::from_static("r1"),
    );
    let meta = Meta::from_response(200, &headers);

    let result = wait_for_execution(
        &config,
        move |cursor| {
            let step = seen_ref.fetch_add(1, Ordering::SeqCst);
            let meta = meta.clone();
            let cursor_owned = cursor.map(str::to_owned);
            async move {
                if step == 0 {
                    assert!(cursor_owned.is_none());
                    Ok((ExecutionState::Running, Some("c1".to_owned()), step, meta))
                } else {
                    assert_eq!(cursor_owned.as_deref(), Some("c1"));
                    Ok((
                        ExecutionState::AwaitingApproval,
                        Some("c2".to_owned()),
                        step,
                        meta,
                    ))
                }
            }
        },
        |_update| {},
    )
    .await
    .unwrap();

    assert_eq!(
        result.stop_reason,
        ExecutionStopReason::Terminal(ExecutionState::AwaitingApproval)
    );
    assert_eq!(result.final_update.unwrap().poll, 2);

    let (tx, rx) = watch::channel(true);
    drop(tx);
    let cancel_config = config.clone().with_cancel(rx);
    let cancel_calls = Arc::new(AtomicUsize::new(0));
    let cancel_calls_ref = Arc::clone(&cancel_calls);
    let cancelled = wait_for_execution(
        &cancel_config,
        move |_cursor| {
            cancel_calls_ref.fetch_add(1, Ordering::SeqCst);
            async move {
                Ok((
                    ExecutionState::Running,
                    None,
                    0usize,
                    Meta::from_response(200, &HeaderMap::new()),
                ))
            }
        },
        |_update| {},
    )
    .await
    .unwrap();
    assert_eq!(cancelled.stop_reason, ExecutionStopReason::Cancelled);
    assert!(cancelled.final_update.is_none());
    assert_eq!(cancel_calls.load(Ordering::SeqCst), 0);

    // Ensure generated operation table is populated.
    assert!(!OPERATIONS.is_empty());
    assert!(OPERATIONS.iter().any(|op| op.id == "token.get"));
}

#[tokio::test]
async fn wait_for_execution_bounds_in_flight_fetch_by_timeout_and_cancel() {
    let timeout_cfg = ExecutionWaitConfig::new()
        .with_initial_interval(Duration::from_millis(10))
        .with_max_interval(Duration::from_millis(20))
        .with_backoff_factor(1.5)
        .with_timeout(Duration::from_millis(50));
    let timed_out = tokio::time::timeout(
        Duration::from_secs(1),
        wait_for_execution(
            &timeout_cfg,
            |_cursor| {
                std::future::pending::<
                    Result<
                        (
                            ExecutionState,
                            Option<String>,
                            usize,
                            cloudthinker_sdk::Meta,
                        ),
                        Error,
                    >,
                >()
            },
            |_update| {},
        ),
    )
    .await
    .expect("timeout should stop in-flight fetch promptly")
    .unwrap();
    assert_eq!(timed_out.stop_reason, ExecutionStopReason::TimedOut);
    assert!(timed_out.final_update.is_none());

    let (tx, rx) = watch::channel(false);
    let cancel_cfg = timeout_cfg
        .clone()
        .with_timeout(Duration::from_secs(30))
        .with_cancel(rx);
    let canceller = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(30)).await;
        let _ = tx.send(true);
    });
    let cancelled = tokio::time::timeout(
        Duration::from_secs(1),
        wait_for_execution(
            &cancel_cfg,
            |_cursor| {
                std::future::pending::<
                    Result<
                        (
                            ExecutionState,
                            Option<String>,
                            usize,
                            cloudthinker_sdk::Meta,
                        ),
                        Error,
                    >,
                >()
            },
            |_update| {},
        ),
    )
    .await
    .expect("cancel should stop in-flight fetch promptly")
    .unwrap();
    canceller.await.unwrap();
    assert_eq!(cancelled.stop_reason, ExecutionStopReason::Cancelled);
    assert!(cancelled.final_update.is_none());
}

#[tokio::test]
async fn oauth_refresh_rejects_overflowing_expires_in_without_panicking() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/oauth/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "access_token": "ct_oat_fresh_token",
            "refresh_token": "ct_ort_fresh_refresh",
            "expires_in": 1e20
        })))
        .mount(&server)
        .await;

    let client = CloudThinker::builder()
        .url(format!("{}/api/public", server.uri()))
        .oauth(
            OAuthConfig::new("ct_oat_old_token", "ct_ort_old_refresh", "cli-test")
                .with_expires_at(SystemTime::now()),
        )
        .build()
        .unwrap();

    let err = client.token().get::<Payload>().await.unwrap_err();
    match err {
        Error::Api(api) => assert_eq!(api.code, "refresh_failed"),
        other => panic!("expected Api refresh_failed error, got {other:?}"),
    }
}

#[tokio::test]
async fn raw_request_runs_confirm_hook_even_without_write_options() {
    let server = MockServer::start().await;
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_ref = Arc::clone(&hits);

    Mock::given(method("POST"))
        .and(path("/api/public/v1/workspaces/ws-1/act-no-opts"))
        .respond_with(move |_req: &Request| {
            hits_ref.fetch_add(1, Ordering::SeqCst);
            ResponseTemplate::new(200).set_body_json(serde_json::json!({ "value": "done" }))
        })
        .mount(&server)
        .await;

    let deny_hook = Arc::new(ScriptedConfirm {
        decision: ConfirmDecision::Deny,
        calls: AtomicUsize::new(0),
    });
    let client = CloudThinker::builder()
        .url(format!("{}/api/public", server.uri()))
        .workspace("ws-1")
        .token("ct_sat_abc")
        .surface(
            SurfaceProfile::new(ClientSurface::Mobile)
                .with_confirm(Arc::clone(&deny_hook) as Arc<dyn ConfirmPrompt>),
        )
        .build()
        .unwrap();

    let err = client
        .raw_request::<Payload, Payload>(
            Method::POST,
            "/v1/workspaces/{workspace_id}/act-no-opts",
            &[],
            &[],
            Some(&Payload {
                value: "go".to_owned(),
            }),
            None,
        )
        .await
        .unwrap_err();
    assert!(matches!(err, Error::ConfirmationDeclined { .. }));
    assert_eq!(deny_hook.calls.load(Ordering::SeqCst), 1);
    assert_eq!(hits.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn body_read_failure_retries_only_under_standard_policy() {
    use std::io::{Read, Write};
    use std::net::TcpListener;

    fn spawn_truncated_then_ok_server(
        max_conns: usize,
    ) -> (String, Arc<AtomicUsize>, std::thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_ref = Arc::clone(&hits);
        let handle = std::thread::spawn(move || {
            for idx in 0..max_conns {
                let (mut stream, _) = listener.accept().unwrap();
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let mut buf = [0u8; 4096];
                let mut total = 0usize;
                while total < buf.len() {
                    match stream.read(&mut buf[total..]) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            total += n;
                            if buf[..total].windows(4).any(|w| w == b"\r\n\r\n") {
                                break;
                            }
                        }
                    }
                }
                hits_ref.fetch_add(1, Ordering::SeqCst);
                if idx == 0 {
                    let truncated = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 50\r\nConnection: close\r\n\r\n{\"value\":\"trunc";
                    let _ = stream.write_all(truncated);
                    let _ = stream.flush();
                } else {
                    let ok = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 14\r\nConnection: close\r\n\r\n{\"value\":\"ok\"}";
                    let _ = stream.write_all(ok);
                    let _ = stream.flush();
                }
            }
        });
        (format!("http://{addr}/api/public"), hits, handle)
    }

    let (standard_url, standard_hits, standard_handle) = spawn_truncated_then_ok_server(2);
    let standard_client = CloudThinker::builder()
        .url(standard_url)
        .token("ct_sat_abc")
        .retries(2)
        .build()
        .unwrap();
    let resp = standard_client
        .raw_request::<(), Payload>(Method::GET, "/v1/token", &[], &[], None, None)
        .await
        .unwrap();
    assert_eq!(resp.data.value, "ok");
    standard_handle.join().unwrap();
    assert_eq!(standard_hits.load(Ordering::SeqCst), 2);

    let (strict_url, strict_hits, strict_handle) = spawn_truncated_then_ok_server(1);
    let strict_client = CloudThinker::builder()
        .url(strict_url)
        .workspace("ws-1")
        .token("ct_sat_abc")
        .retries(2)
        .build()
        .unwrap();
    let opts = WriteOptions::no_auto_retry_on_unknown_outcome();
    let err = strict_client
        .raw_request::<(), Payload>(
            Method::POST,
            "/v1/workspaces/{workspace_id}/dispatch",
            &[],
            &[],
            None,
            Some(&opts),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, Error::Network(net) if net.unknown_outcome));
    strict_handle.join().unwrap();
    assert_eq!(strict_hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn connections_generated_operations_cover_all_six_endpoints() {
    let expected_ops = [
        "connections.targets.list",
        "connections.reads.create",
        "connections.executions.get",
        "connections.executions.cancel",
        "connections.writes.create",
        "connections.writes.resume",
    ];
    for op_id in expected_ops {
        assert!(
            OPERATIONS.iter().any(|op| op.id == op_id),
            "missing generated operation: {op_id}"
        );
    }

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/public/v1/workspaces/ws-1/connections/targets"))
        .and(header("x-cloudthinker-surface", "cli"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "items": [{ "id": "conn-1", "name": "pg-main" }]
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/public/v1/workspaces/ws-1/connections/reads"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "value": "read-ok"
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(
            "/api/public/v1/workspaces/ws-1/connections/executions/exec-1",
        ))
        .and(query_param("since", "12"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "value": "running"
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(
            "/api/public/v1/workspaces/ws-1/connections/executions/exec-1/cancel",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "value": "cancelled"
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/public/v1/workspaces/ws-1/connections/writes"))
        .respond_with(ResponseTemplate::new(202).set_body_json(serde_json::json!({
            "value": "awaiting_approval"
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(
            "/api/public/v1/workspaces/ws-1/connections/writes/exec-w1/resume",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "value": "resumed"
        })))
        .mount(&server)
        .await;

    let client = CloudThinker::builder()
        .url(format!("{}/api/public", server.uri()))
        .workspace("ws-1")
        .token("ct_sat_abc")
        .surface(SurfaceProfile::new(ClientSurface::Cli))
        .build()
        .unwrap();

    #[derive(Deserialize)]
    struct TargetList {
        items: Vec<Item>,
    }

    let targets = client
        .connections()
        .targets()
        .list::<TargetList>()
        .await
        .unwrap();
    assert_eq!(targets.data.items[0].id, "conn-1");

    let safe_opts = WriteOptions::no_auto_retry_on_unknown_outcome();
    let read = client
        .connections()
        .reads()
        .create::<Payload, Payload>(
            &Payload {
                value: "SELECT 1".to_owned(),
            },
            &safe_opts,
        )
        .await
        .unwrap();
    assert_eq!(read.data.value, "read-ok");

    let query = ConnectionsExecutionsGetQuery::new().since(12);
    let polled = client
        .connections()
        .executions()
        .get::<Payload>("exec-1", Some(&query))
        .await
        .unwrap();
    assert_eq!(polled.data.value, "running");

    let cancelled = client
        .connections()
        .executions()
        .cancel::<Payload>("exec-1", &safe_opts)
        .await
        .unwrap();
    assert_eq!(cancelled.data.value, "cancelled");

    let write = client
        .connections()
        .writes()
        .create::<Payload, Payload>(
            &Payload {
                value: "UPDATE t SET a = 1".to_owned(),
            },
            &safe_opts,
        )
        .await
        .unwrap();
    assert_eq!(write.data.value, "awaiting_approval");

    let resumed = client
        .connections()
        .writes()
        .resume::<Payload, Payload>(
            "exec-w1",
            Some(&Payload {
                value: "sha256:def".to_owned(),
            }),
            &safe_opts,
        )
        .await
        .unwrap();
    assert_eq!(resumed.data.value, "resumed");
}

#[tokio::test]
async fn wait_for_execution_clamps_huge_backoff_factor_without_panicking() {
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_ref = Arc::clone(&calls);
    let cfg = ExecutionWaitConfig::new()
        .with_initial_interval(Duration::from_millis(5))
        .with_max_interval(Duration::from_millis(10))
        .with_backoff_factor(1e20)
        .with_timeout(Duration::from_secs(2));

    let outcome = wait_for_execution(
        &cfg,
        move |_cursor| {
            let step = calls_ref.fetch_add(1, Ordering::SeqCst);
            async move {
                let state = if step == 0 {
                    ExecutionState::Running
                } else {
                    ExecutionState::Succeeded
                };
                Ok((
                    state,
                    None,
                    step,
                    Meta::from_response(200, &HeaderMap::new()),
                ))
            }
        },
        |_update| {},
    )
    .await
    .unwrap();
    assert_eq!(
        outcome.stop_reason,
        ExecutionStopReason::Terminal(ExecutionState::Succeeded)
    );
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}

#[test]
fn core_types_are_send_and_sync() {
    fn assert_send_sync<T: Send + Sync>() {}

    assert_send_sync::<CloudThinker>();
    assert_send_sync::<Error>();
    assert_send_sync::<Page<serde_json::Value>>();
    assert_send_sync::<ParseSurfaceError>();
}

#[test]
fn debug_formatting_redacts_secrets_across_builder_client_and_oauth_types() {
    let static_secret = "ct_sat_super_secret_token_987654";
    let oauth_access = "ct_oat_super_secret_access_123456";
    let oauth_refresh = "ct_ort_super_secret_refresh_654321";

    let builder = CloudThinker::builder()
        .url("https://app.cloudthinker.io/api/public")
        .token(static_secret)
        .workspace("ws-debug");
    let builder_dbg = format!("{builder:?}");
    assert!(!builder_dbg.contains(static_secret));
    assert!(builder_dbg.contains("[redacted]"));

    let client = builder.build().unwrap();
    let client_dbg = format!("{client:?}");
    assert!(!client_dbg.contains(static_secret));

    let tokens = Tokens::new(oauth_access, oauth_refresh);
    let tokens_dbg = format!("{tokens:?}");
    assert!(!tokens_dbg.contains(oauth_access));
    assert!(!tokens_dbg.contains(oauth_refresh));
    assert!(tokens_dbg.contains("[redacted]"));

    let oauth = OAuthConfig::new(oauth_access, oauth_refresh, "client-debug");
    let oauth_dbg = format!("{oauth:?}");
    assert!(!oauth_dbg.contains(oauth_access));
    assert!(!oauth_dbg.contains(oauth_refresh));
    assert!(oauth_dbg.contains("[redacted]"));

    let oauth_builder = CloudThinker::builder()
        .url("https://app.cloudthinker.io/api/public")
        .oauth(oauth);
    let oauth_builder_dbg = format!("{oauth_builder:?}");
    assert!(!oauth_builder_dbg.contains(oauth_access));
    assert!(!oauth_builder_dbg.contains(oauth_refresh));
    assert!(oauth_builder_dbg.contains("[redacted]"));
}

#[test]
fn parse_surface_error_implements_std_error_and_surface_helpers() {
    let parsed: ClientSurface = "ci-cd".parse().unwrap();
    assert_eq!(parsed, ClientSurface::CiCd);
    assert_eq!(parsed.as_ref(), "cicd");
    assert_eq!(
        ExecutionState::AwaitingApproval.as_ref(),
        "awaiting_approval"
    );
    assert_eq!(Category::PolicyBlocked.as_ref(), "policy_blocked");

    let err: ParseSurfaceError = "not-a-surface".parse::<ClientSurface>().unwrap_err();
    assert_eq!(err.input(), "not-a-surface");
    assert!(err.to_string().contains("not-a-surface"));
    let dyn_err: &dyn std::error::Error = &err;
    assert!(dyn_err.source().is_none());

    // Sanitizing app tokens before non-empty check prevents trailing spaces in User-Agent.
    let profile = SurfaceProfile::new(ClientSurface::Api).with_app("()", "  () ");
    let ua = profile.user_agent("0.1.0");
    assert_eq!(ua, "cloudthinker-sdk-rust/0.1.0 (surface=api)");

    // Generated query builders handle both optional and required query structs.
    let reviews_query = ReviewReviewsListQuery::new()
        .limit(10)
        .state(["open", "merged"]);
    assert_eq!(
        reviews_query.to_query_pairs(),
        vec![
            ("state".to_owned(), "open".to_owned()),
            ("state".to_owned(), "merged".to_owned()),
            ("limit".to_owned(), "10".to_owned()),
        ]
    );
    let overview_query = OptimizeOverviewGetQuery::new("conn-42");
    assert_eq!(
        overview_query.to_query_pairs(),
        vec![("connection_id".to_owned(), "conn-42".to_owned())]
    );
    let usage_query = OrgUsageGetQuery::new("2026-01-01", "2026-01-31").workspace_id("ws-1");
    assert_eq!(
        usage_query.to_query_pairs(),
        vec![
            ("since".to_owned(), "2026-01-01".to_owned()),
            ("until".to_owned(), "2026-01-31".to_owned()),
            ("workspace_id".to_owned(), "ws-1".to_owned()),
        ]
    );
}

#[tokio::test]
async fn decode_error_204_no_content_and_custom_http_client_work_cleanly() {
    let server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/api/public/v1/broken-json"))
        .and(header("x-custom-probe", "yes"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("X-Request-ID", "req-decode-1")
                .set_body_string("{not-valid-json"),
        )
        .mount(&server)
        .await;

    Mock::given(method("DELETE"))
        .and(path("/api/public/v1/workspaces/ws-1/items/item-1"))
        .respond_with(ResponseTemplate::new(204).insert_header("X-Request-ID", "req-no-content-1"))
        .mount(&server)
        .await;

    let mut default_headers = HeaderMap::new();
    default_headers.insert(
        HeaderName::from_static("x-custom-probe"),
        HeaderValue::from_static("yes"),
    );
    let custom_http = HttpClient::builder()
        .redirect(reqwest::redirect::Policy::none())
        .default_headers(default_headers)
        .build()
        .unwrap();

    let client = CloudThinker::builder()
        .url(format!("{}/api/public", server.uri()))
        .workspace("ws-1")
        .token("ct_sat_abc")
        .http_client(custom_http)
        .build()
        .unwrap();

    let decode_err = client
        .raw_request::<(), Payload>(Method::GET, "/v1/broken-json", &[], &[], None, None)
        .await
        .unwrap_err();
    let Error::Decode(decode) = decode_err else {
        panic!("expected Error::Decode, got {decode_err:?}");
    };
    assert_eq!(decode.status, 200);
    assert_eq!(decode.request_id.as_deref(), Some("req-decode-1"));
    assert!(std::error::Error::source(&decode).is_some());

    let deleted = client
        .raw_request::<(), ()>(
            Method::DELETE,
            "/v1/workspaces/{workspace_id}/items/{id}",
            &[("id", "item-1")],
            &[],
            None,
            Some(
                &WriteOptions::new()
                    .with_confirm_target("item-1")
                    .with_confirm_summary("delete"),
            ),
        )
        .await
        .unwrap();
    assert_eq!(deleted.meta.status, 204);
    assert_eq!(deleted.meta.request_id.as_deref(), Some("req-no-content-1"));

    let deleted_opt = client
        .raw_request::<(), Option<Payload>>(
            Method::DELETE,
            "/v1/workspaces/{workspace_id}/items/{id}",
            &[("id", "item-1")],
            &[],
            None,
            Some(&WriteOptions::new()),
        )
        .await
        .unwrap();
    assert!(deleted_opt.data.is_none());
    assert_eq!(deleted_opt.meta.status, 204);
}

#[tokio::test]
async fn execution_cursor_never_regresses() {
    let replies = [
        Some("9"),
        Some("10"),
        Some("09"),
        None,
        Some("11"),
        Some("1"),
    ];
    let mut seen = Vec::new();
    let mut updates = Vec::new();
    let config = ExecutionWaitConfig::new()
        .with_initial_interval(Duration::ZERO)
        .with_max_polls(replies.len());
    let result = wait_for_execution(
        &config,
        |cursor| {
            seen.push(cursor.map(str::to_owned));
            let poll = seen.len();
            async move {
                let state = if poll == replies.len() {
                    ExecutionState::Succeeded
                } else {
                    ExecutionState::Running
                };
                let meta =
                    cloudthinker_sdk::Meta::from_response(200, &reqwest::header::HeaderMap::new());
                Ok((state, replies[poll - 1].map(str::to_owned), poll, meta))
            }
        },
        |update| updates.push(update.cursor.clone()),
    )
    .await
    .unwrap();
    assert_eq!(
        seen.iter().map(Option::as_deref).collect::<Vec<_>>(),
        [
            None,
            Some("9"),
            Some("10"),
            Some("10"),
            Some("10"),
            Some("11")
        ]
    );
    assert_eq!(
        updates.iter().map(Option::as_deref).collect::<Vec<_>>(),
        [
            Some("9"),
            Some("10"),
            Some("10"),
            Some("10"),
            Some("11"),
            Some("11")
        ]
    );
    assert_eq!(
        result.stop_reason,
        ExecutionStopReason::Terminal(ExecutionState::Succeeded)
    );
    assert_eq!(result.final_update.unwrap().cursor.as_deref(), Some("11"));
}

#[tokio::test]
async fn writes_default_no_auto_retry_x_confirm_and_write_timeouts_never_retry() {
    let create_meta = OPERATIONS
        .iter()
        .find(|op| op.id == "connections.writes.create")
        .expect("connections.writes.create metadata");
    assert!(create_meta.confirm);
    assert_eq!(
        create_meta.default_retry_policy,
        RetryPolicy::NoAutoRetryOnUnknownOutcome
    );

    let resume_meta = OPERATIONS
        .iter()
        .find(|op| op.id == "connections.writes.resume")
        .expect("connections.writes.resume metadata");
    assert_eq!(
        resume_meta.default_retry_policy,
        RetryPolicy::NoAutoRetryOnUnknownOutcome
    );

    let server = MockServer::start().await;
    let create_hits = Arc::new(AtomicUsize::new(0));
    let create_hits_ref = Arc::clone(&create_hits);
    Mock::given(method("POST"))
        .and(path("/api/public/v1/workspaces/ws-1/connections/writes"))
        .respond_with(move |_req: &Request| {
            create_hits_ref.fetch_add(1, Ordering::SeqCst);
            ResponseTemplate::new(503).set_body_json(serde_json::json!({
                "error": {
                    "code": "dependency_unavailable",
                    "category": "dependency_unavailable",
                    "message": "unknown write outcome",
                    "outcome": "unknown",
                    "retryable": true
                }
            }))
        })
        .mount(&server)
        .await;

    let resume_hits = Arc::new(AtomicUsize::new(0));
    let resume_hits_ref = Arc::clone(&resume_hits);
    Mock::given(method("POST"))
        .and(path(
            "/api/public/v1/workspaces/ws-1/connections/writes/exec-1/resume",
        ))
        .respond_with(move |_req: &Request| {
            let n = resume_hits_ref.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                ResponseTemplate::new(503).set_body_json(serde_json::json!({
                    "error": {
                        "code": "dependency_unavailable",
                        "category": "dependency_unavailable",
                        "message": "unknown resume outcome",
                        "outcome": "unknown",
                        "retryable": true
                    }
                }))
            } else {
                ResponseTemplate::new(200).set_body_json(serde_json::json!({ "value": "resumed" }))
            }
        })
        .mount(&server)
        .await;

    let client = CloudThinker::builder()
        .url(format!("{}/api/public", server.uri()))
        .workspace("ws-1")
        .token("ct_sat_abc")
        .retries(3)
        .build()
        .unwrap();

    // Default WriteOptions::new() on writes.create must NOT retry unknown outcome.
    let err = client
        .connections()
        .writes()
        .create::<Payload, Payload>(
            &Payload {
                value: "run".to_owned(),
            },
            &WriteOptions::new(),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, Error::Api(api) if api.has_unknown_outcome()));
    assert_eq!(create_hits.load(Ordering::SeqCst), 1);

    // Default WriteOptions::new() on writes.resume must NOT retry unknown outcome.
    let err = client
        .connections()
        .writes()
        .resume::<Payload, Payload>("exec-1", None, &WriteOptions::new())
        .await
        .unwrap_err();
    assert!(matches!(err, Error::Api(api) if api.has_unknown_outcome()));
    assert_eq!(resume_hits.load(Ordering::SeqCst), 1);

    // Explicit RetryPolicy::Standard override allows retrying writes.resume.
    resume_hits.store(0, Ordering::SeqCst);
    let resumed = client
        .connections()
        .writes()
        .resume::<Payload, Payload>(
            "exec-1",
            None,
            &WriteOptions::new().with_retry_policy(RetryPolicy::Standard),
        )
        .await
        .unwrap();
    assert_eq!(resumed.data.value, "resumed");
    assert_eq!(resume_hits.load(Ordering::SeqCst), 2);

    // Write client timeout must NEVER auto-retry even under RetryPolicy::Standard.
    let timeout_hits = Arc::new(AtomicUsize::new(0));
    let timeout_hits_ref = Arc::clone(&timeout_hits);
    Mock::given(method("POST"))
        .and(path("/api/public/v1/workspaces/ws-1/slow-write"))
        .respond_with(move |_req: &Request| {
            timeout_hits_ref.fetch_add(1, Ordering::SeqCst);
            ResponseTemplate::new(200)
                .set_delay(Duration::from_millis(250))
                .set_body_json(serde_json::json!({ "value": "late" }))
        })
        .mount(&server)
        .await;

    let timeout_err = client
        .raw_request::<Payload, Payload>(
            Method::POST,
            "/v1/workspaces/{workspace_id}/slow-write",
            &[],
            &[],
            Some(&Payload {
                value: "go".to_owned(),
            }),
            Some(
                &WriteOptions::new()
                    .with_retry_policy(RetryPolicy::Standard)
                    .with_timeout(Duration::from_millis(50)),
            ),
        )
        .await
        .unwrap_err();
    assert!(matches!(timeout_err, Error::Network(net) if net.timed_out && net.unknown_outcome));
    assert_eq!(timeout_hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn call_options_timeout_and_connection_timeout_floor() {
    #[derive(Serialize)]
    struct ReadBody {
        targets: Vec<String>,
        script: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        run_in_background: Option<bool>,
    }

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/public/v1/token"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(Duration::from_millis(140))
                .set_body_json(serde_json::json!({ "value": "ok" })),
        )
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/public/v1/workspaces/ws-1/connections/reads"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(Duration::from_millis(140))
                .set_body_json(serde_json::json!({ "value": "read-ok" })),
        )
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(
            "/api/public/v1/workspaces/ws-1/connections/writes/exec-1/resume",
        ))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(Duration::from_millis(140))
                .set_body_json(serde_json::json!({ "value": "resume-ok" })),
        )
        .mount(&server)
        .await;

    let client = CloudThinker::builder()
        .url(format!("{}/api/public", server.uri()))
        .workspace("ws-1")
        .token("ct_sat_abc")
        .retries(0)
        .timeout(Duration::from_millis(50))
        .build()
        .unwrap();

    // Default 50ms client timeout fails on 140ms GET.
    let err = client.token().get::<Payload>().await.unwrap_err();
    assert!(matches!(err, Error::Network(net) if net.timed_out));

    // CallOptions::with_timeout overrides client timeout to allow 140ms GET.
    let ok = client
        .with_call_options(CallOptions::new().with_timeout(Duration::from_millis(500)))
        .token()
        .get::<Payload>()
        .await
        .unwrap();
    assert_eq!(ok.data.value, "ok");

    // Sync connections.reads.create and writes.resume automatically get >= 150s floor.
    let read_ok = client
        .connections()
        .reads()
        .create::<ReadBody, Payload>(
            &ReadBody {
                targets: vec!["pg-main".to_owned()],
                script: "SELECT 1".to_owned(),
                run_in_background: None,
            },
            &WriteOptions::new(),
        )
        .await
        .unwrap();
    assert_eq!(read_ok.data.value, "read-ok");

    let resume_ok = client
        .connections()
        .writes()
        .resume::<Payload, Payload>("exec-1", None, &WriteOptions::new())
        .await
        .unwrap();
    assert_eq!(resume_ok.data.value, "resume-ok");

    // Background read does NOT get sync floor -> times out at client 50ms.
    let bg_err = client
        .connections()
        .reads()
        .create::<ReadBody, Payload>(
            &ReadBody {
                targets: vec!["pg-main".to_owned()],
                script: "SELECT 1".to_owned(),
                run_in_background: Some(true),
            },
            &WriteOptions::new(),
        )
        .await
        .unwrap_err();
    assert!(matches!(bg_err, Error::Network(net) if net.timed_out));

    // Explicit per-request WriteOptions::with_timeout overrides floor.
    let explicit_err = client
        .connections()
        .writes()
        .resume::<Payload, Payload>(
            "exec-1",
            None,
            &WriteOptions::new().with_timeout(Duration::from_millis(50)),
        )
        .await
        .unwrap_err();
    assert!(matches!(explicit_err, Error::Network(net) if net.timed_out));
}

#[tokio::test]
async fn approved_state_is_terminal_and_poll_error_preserves_cursor_and_state() {
    assert_eq!(
        ExecutionState::from_wire("approved"),
        ExecutionState::Approved
    );
    assert_eq!(ExecutionState::Approved.as_str(), "approved");
    assert!(ExecutionState::Approved.is_terminal());

    let approved = wait_for_execution(
        &ExecutionWaitConfig::new().with_initial_interval(Duration::from_millis(5)),
        |_cursor| async {
            Ok((
                ExecutionState::Approved,
                Some("7".to_owned()),
                "ready",
                Meta::from_response(200, &HeaderMap::new()),
            ))
        },
        |_update| {},
    )
    .await
    .unwrap();
    assert_eq!(
        approved.stop_reason,
        ExecutionStopReason::Terminal(ExecutionState::Approved)
    );
    assert_eq!(approved.final_update.unwrap().cursor.as_deref(), Some("7"));

    // Poll error on attempt 2 preserves cursor and last_state from attempt 1.
    let step = Arc::new(AtomicUsize::new(0));
    let step_ref = Arc::clone(&step);
    let err = wait_for_execution(
        &ExecutionWaitConfig::new().with_initial_interval(Duration::from_millis(5)),
        move |cursor| {
            let n = step_ref.fetch_add(1, Ordering::SeqCst);
            let seen = cursor.map(str::to_owned);
            async move {
                if n == 0 {
                    assert!(seen.is_none());
                    Ok((
                        ExecutionState::Running,
                        Some("10".to_owned()),
                        1usize,
                        Meta::from_response(200, &HeaderMap::new()),
                    ))
                } else {
                    assert_eq!(seen.as_deref(), Some("10"));
                    Err(Error::Network(cloudthinker_sdk::NetworkError::new(
                        "transient 503",
                        false,
                        false,
                    )))
                }
            }
        },
        |_update| {},
    )
    .await
    .unwrap_err();

    match err {
        Error::ExecutionPoll {
            source,
            cursor,
            last_state,
            poll,
        } => {
            assert_eq!(poll, 2);
            assert_eq!(cursor.as_deref(), Some("10"));
            assert_eq!(last_state, Some(ExecutionState::Running));
            assert!(matches!(*source, Error::Network(_)));

            // Resume using preserved cursor.
            let resumed = wait_for_execution(
                &ExecutionWaitConfig::new()
                    .with_initial_interval(Duration::from_millis(5))
                    .with_initial_cursor(cursor.unwrap()),
                |c| {
                    let seen = c.map(str::to_owned);
                    async move {
                        assert_eq!(seen.as_deref(), Some("10"));
                        Ok((
                            ExecutionState::Succeeded,
                            Some("12".to_owned()),
                            2usize,
                            Meta::from_response(200, &HeaderMap::new()),
                        ))
                    }
                },
                |_update| {},
            )
            .await
            .unwrap();
            assert_eq!(
                resumed.stop_reason,
                ExecutionStopReason::Terminal(ExecutionState::Succeeded)
            );
            assert_eq!(resumed.final_update.unwrap().cursor.as_deref(), Some("12"));
        }
        other => panic!("expected Error::ExecutionPoll, got {other:?}"),
    }
}
