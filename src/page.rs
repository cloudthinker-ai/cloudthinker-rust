//! Cursor-based pagination types.

use std::sync::Arc;

use reqwest::Method;
use serde::Deserialize;
use serde::de::DeserializeOwned;

use crate::errors::{DecodeError, Error};
use crate::meta::Meta;
use crate::transport::{RetryPolicy, Transport};

/// Wire payload shape for cursor-paginated CloudThinker API endpoints.
#[derive(Debug, Clone, Deserialize)]
pub struct PageData<T> {
    /// Items returned on this page.
    pub items: Vec<T>,
    /// Opaque cursor token for fetching the next page, when more items exist.
    pub next_cursor: Option<String>,
}

/// A single page of results from a cursor-paginated endpoint, retaining the
/// continuation state needed to fetch subsequent pages via [`Page::next`].
#[derive(Clone)]
pub struct Page<T> {
    /// Decoded items contained in this page.
    pub items: Vec<T>,
    /// Opaque continuation cursor for the next page, if any.
    pub cursor: Option<String>,
    /// HTTP response metadata for this page request.
    pub meta: Meta,
    transport: Arc<Transport>,
    method: Method,
    path: String,
    base_query: Vec<(String, String)>,
    retry_policy: RetryPolicy,
}

impl<T: std::fmt::Debug> std::fmt::Debug for Page<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Page")
            .field("items", &self.items)
            .field("cursor", &self.cursor)
            .field("meta", &self.meta)
            .finish_non_exhaustive()
    }
}

impl<T> Page<T> {
    pub(crate) fn new(
        data: PageData<T>,
        meta: Meta,
        transport: Arc<Transport>,
        method: Method,
        path: String,
        base_query: Vec<(String, String)>,
        retry_policy: RetryPolicy,
    ) -> Self {
        Self {
            items: data.items,
            cursor: data.next_cursor,
            meta,
            transport,
            method,
            path,
            base_query,
            retry_policy,
        }
    }

    /// Returns the number of items in this page.
    #[must_use]
    pub fn len(&self) -> usize {
        self.items.len()
    }

    /// Returns `true` when there are no items in this page.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// Returns `true` when another page is available via [`Page::next`].
    #[must_use]
    pub fn has_next(&self) -> bool {
        self.cursor.is_some()
    }

    /// Fetches the next page using the stored cursor, or returns `Ok(None)` when exhausted.
    pub async fn next(&self) -> Result<Option<Page<T>>, Error>
    where
        T: DeserializeOwned,
    {
        let Some(cursor) = self.cursor.as_deref() else {
            return Ok(None);
        };
        let mut query = Vec::with_capacity(self.base_query.len() + 1);
        for (name, value) in &self.base_query {
            if name != "cursor" {
                query.push((name.clone(), value.clone()));
            }
        }
        query.push(("cursor".to_owned(), cursor.to_owned()));

        let url = self.transport.build_url(&self.path, &query)?;
        let raw = self
            .transport
            .send(
                self.method.clone(),
                url,
                None,
                None,
                None,
                self.retry_policy,
            )
            .await?;
        let data: PageData<T> = serde_json::from_slice(&raw.bytes).map_err(|err| {
            Error::Decode(DecodeError::from_json(
                "Failed to decode paginated response",
                err,
                raw.meta.status,
                raw.meta.request_id.clone(),
            ))
        })?;
        Ok(Some(Page::new(
            data,
            raw.meta,
            Arc::clone(&self.transport),
            self.method.clone(),
            self.path.clone(),
            self.base_query.clone(),
            self.retry_policy,
        )))
    }
}
