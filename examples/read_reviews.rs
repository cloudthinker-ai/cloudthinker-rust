//! Example demonstrating token inspection and paginated review listing.

use cloudthinker_sdk::{CloudThinker, operations::ReviewReviewsListQuery};
use reqwest as _;
use serde::Deserialize;
use thiserror as _;
use url as _;
use uuid as _;
use wiremock as _;

#[derive(Debug, Deserialize)]
struct TokenSummary {
    role: String,
    workspace_ids: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct ReviewSummary {
    id: String,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let client = CloudThinker::from_env()?;
    let token = client.token().get::<TokenSummary>().await?;
    let query = ReviewReviewsListQuery::new().limit(5);
    let page = client
        .review()
        .reviews()
        .list::<ReviewSummary>(Some(&query))
        .await?;

    let review_ids: Vec<&str> = page.items.iter().map(|item| item.id.as_str()).collect();
    let output = serde_json::json!({
        "workspace_count": token.data.workspace_ids.len(),
        "role": token.data.role,
        "review_ids": review_ids,
        "review_count": page.items.len(),
        "request_id": page.meta.request_id,
    });
    println!("{output}");
    Ok(())
}
