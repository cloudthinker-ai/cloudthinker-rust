//! Example demonstrating a direct Connection read and cursor-streamed execution polling.

use cloudthinker_sdk::{
    ClientSurface, CloudThinker, ConfigError, Error, ExecutionState, ExecutionWaitConfig,
    SurfaceProfile, WriteOptions, operations::ConnectionsExecutionsGetQuery, wait_for_execution,
};
use reqwest as _;
use serde::{Deserialize, Serialize};
use thiserror as _;
use url as _;
use uuid as _;
use wiremock as _;

#[derive(Debug, Deserialize)]
struct TargetList {
    items: Vec<TargetItem>,
}

#[derive(Debug, Deserialize)]
struct TargetItem {
    prefix: String,
    read_enabled: bool,
}

#[derive(Debug, Serialize)]
struct ReadRequest<'a> {
    targets: &'a [&'a str],
    script: &'a str,
    timeout: u64,
    run_in_background: bool,
}

#[derive(Debug, Deserialize)]
struct ExecutionRecord {
    id: String,
    status: String,
    return_code: Option<i64>,
    next_cursor: Option<i64>,
}

#[derive(Debug, Serialize)]
struct DirectReadSummary {
    target: String,
    execution_id: String,
    status: String,
    return_code: Option<i64>,
    request_id: Option<String>,
}

#[tokio::main]
async fn main() -> Result<(), Error> {
    let token = std::env::var("CLOUDTHINKER_TOKEN")
        .map_err(|_| ConfigError::new("Set CLOUDTHINKER_TOKEN."))?;
    let workspace = std::env::var("CLOUDTHINKER_WORKSPACE")
        .map_err(|_| ConfigError::new("Set CLOUDTHINKER_WORKSPACE."))?;
    let mut builder = CloudThinker::builder()
        .token(token)
        .workspace(workspace)
        .surface(SurfaceProfile::new(ClientSurface::Api).with_app("direct-read-example", "1.0.0"));
    if let Ok(url) = std::env::var("CLOUDTHINKER_URL") {
        builder = builder.url(url);
    }
    let client = builder.build()?;

    let targets = client.connections().targets().list::<TargetList>().await?;
    let Some(target) = targets
        .data
        .items
        .into_iter()
        .find(|item| item.read_enabled)
    else {
        return Err(ConfigError::new("No readable Connection target found.").into());
    };

    let target_prefixes = [target.prefix.as_str()];
    let request = ReadRequest {
        targets: &target_prefixes,
        script: "echo \"direct read ok\"",
        timeout: 120,
        run_in_background: false,
    };
    let write_opts = WriteOptions::no_auto_retry_on_unknown_outcome();
    let started = client
        .connections()
        .reads()
        .create::<ReadRequest<'_>, ExecutionRecord>(&request, &write_opts)
        .await?;

    let execution_id = started.data.id.clone();
    let (final_exec, final_request_id) =
        if ExecutionState::from_wire(&started.data.status).is_terminal() {
            (started.data, started.meta.request_id)
        } else {
            let result = wait_for_execution(
                &ExecutionWaitConfig::new(),
                |cursor| {
                    let since = cursor.and_then(|raw| raw.parse::<i64>().ok()).unwrap_or(0);
                    let id = execution_id.as_str();
                    let connections = client.connections();
                    async move {
                        let query = ConnectionsExecutionsGetQuery::new().since(since);
                        let poll = connections
                            .executions()
                            .get::<ExecutionRecord>(id, Some(&query))
                            .await?;
                        let state = ExecutionState::from_wire(&poll.data.status);
                        let next_cursor = poll.data.next_cursor.map(|value| value.to_string());
                        Ok((state, next_cursor, poll.data, poll.meta))
                    }
                },
                |_update| {},
            )
            .await?;
            match result.final_update {
                Some(final_update) => {
                    let req_id = final_update.meta.request_id.or(started.meta.request_id);
                    (final_update.payload, req_id)
                }
                None => (started.data, started.meta.request_id),
            }
        };

    let summary = DirectReadSummary {
        target: target.prefix,
        execution_id: final_exec.id,
        status: final_exec.status,
        return_code: final_exec.return_code,
        request_id: final_request_id,
    };
    if let Ok(json) = serde_json::to_string(&summary) {
        println!("{json}");
    }
    Ok(())
}
