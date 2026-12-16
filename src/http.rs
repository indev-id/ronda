//! HTTP client with retries, rate limiting and errors that never leak secrets.

use std::time::Duration;

use reqwest::{Client, RequestBuilder, Response, StatusCode};
use serde::de::DeserializeOwned;
use tokio::sync::Mutex;
use tokio::time::{Instant, sleep, sleep_until};

use crate::model::{clean_text, truncate};

const MAX_ATTEMPTS: u32 = 4;
const MAX_WAIT: Duration = Duration::from_secs(60);

#[derive(Debug, thiserror::Error)]
pub enum HttpError {
    #[error("not found")]
    NotFound,
    #[error("rate limit exceeded")]
    RateLimited,
    #[error("server answered {status}{}", if .body.is_empty() { String::new() } else { format!(": {}", .body) })]
    Status { status: StatusCode, body: String },
    #[error("{0}")]
    Transport(String),
    #[error("unexpected response: {0}")]
    Decode(String),
}

impl From<reqwest::Error> for HttpError {
    fn from(error: reqwest::Error) -> Self {
        // Webhook URLs and bot tokens live in URLs, so the URL is always dropped.
        let error = error.without_url();
        let mut message = error.to_string();
        let mut source = std::error::Error::source(&error);
        while let Some(cause) = source {
            message = format!("{message}: {cause}");
            source = cause.source();
        }
        if error.is_decode() {
            Self::Decode(message)
        } else {
            Self::Transport(message)
        }
    }
}

pub type Result<T> = std::result::Result<T, HttpError>;

#[derive(Debug, Clone)]
pub struct Http {
    client: Client,
    /// First retry delay; doubled on every attempt.
    backoff: Duration,
}

impl Http {
    pub fn new() -> anyhow::Result<Self> {
        Self::with_backoff(Duration::from_secs(1))
    }

    pub fn with_backoff(backoff: Duration) -> anyhow::Result<Self> {
        // `ring` needs no C toolchain beyond a compiler, which keeps static builds
        // simple. Installing fails only if a provider exists, which is just as good.
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        let client = Client::builder()
            .user_agent(concat!("ronda/", env!("CARGO_PKG_VERSION")))
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(60))
            .build()?;
        Ok(Self { client, backoff })
    }

    pub fn client(&self) -> &Client {
        &self.client
    }

    pub fn get(&self, url: &str) -> RequestBuilder {
        self.client.get(url)
    }

    pub async fn json<T: DeserializeOwned>(&self, request: RequestBuilder) -> Result<T> {
        Ok(self.send(request).await?.json().await?)
    }

    pub async fn text(&self, request: RequestBuilder) -> Result<String> {
        Ok(self.send(request).await?.text().await?)
    }

    /// Sends a request, retrying transient failures, and rejects error statuses.
    pub async fn send(&self, request: RequestBuilder) -> Result<Response> {
        let response = self.send_raw(request).await?;
        let status = response.status();
        if status.is_success() {
            return Ok(response);
        }
        if status == StatusCode::NOT_FOUND || status == StatusCode::GONE {
            return Err(HttpError::NotFound);
        }
        if is_rate_limited(&response) {
            return Err(HttpError::RateLimited);
        }
        let body = response.text().await.unwrap_or_default();
        Err(HttpError::Status {
            status,
            // Error pages in HTML say nothing useful.
            body: if body.trim_start().starts_with('<') {
                String::new()
            } else {
                truncate(&clean_text(&body), 200)
            },
        })
    }

    /// Like [`Self::send`], but hands back error statuses once retries are used up.
    pub async fn send_raw(&self, request: RequestBuilder) -> Result<Response> {
        let mut attempt = 1;
        loop {
            let current = request
                .try_clone()
                .ok_or_else(|| HttpError::Transport("request cannot be retried".into()))?;
            let wait = match current.send().await {
                Ok(response) => {
                    let status = response.status();
                    let transient = is_rate_limited(&response) || status.is_server_error();
                    if !transient || attempt == MAX_ATTEMPTS {
                        return Ok(response);
                    }
                    match retry_after(&response) {
                        // Waiting for an hourly quota would hang the scan.
                        Some(wait) if wait > MAX_WAIT => return Ok(response),
                        Some(wait) => wait,
                        None => self.backoff * 2u32.pow(attempt - 1),
                    }
                }
                Err(error) if attempt < MAX_ATTEMPTS && is_transient(&error) => {
                    self.backoff * 2u32.pow(attempt - 1)
                }
                Err(error) => return Err(error.into()),
            };
            tracing::debug!(attempt, wait_ms = wait.as_millis(), "retrying request");
            sleep(wait).await;
            attempt += 1;
        }
    }
}

fn is_transient(error: &reqwest::Error) -> bool {
    error.is_connect() || error.is_timeout() || error.is_request()
}

fn header_u64(response: &Response, name: &str) -> Option<u64> {
    response.headers().get(name)?.to_str().ok()?.parse().ok()
}

fn is_rate_limited(response: &Response) -> bool {
    response.status() == StatusCode::TOO_MANY_REQUESTS
        || (response.status() == StatusCode::FORBIDDEN
            && (header_u64(response, "x-ratelimit-remaining") == Some(0)
                || response.headers().contains_key("retry-after")))
}

fn retry_after(response: &Response) -> Option<Duration> {
    if let Some(seconds) = header_u64(response, "retry-after") {
        return Some(Duration::from_secs(seconds));
    }
    if header_u64(response, "x-ratelimit-remaining") == Some(0) {
        let reset = header_u64(response, "x-ratelimit-reset")?;
        let now = u64::try_from(chrono::Utc::now().timestamp()).ok()?;
        return Some(Duration::from_secs(reset.saturating_sub(now)));
    }
    None
}

/// Spaces calls evenly for services that publish a request budget.
#[derive(Debug)]
pub struct Throttle {
    interval: Duration,
    next: Mutex<Instant>,
}

impl Throttle {
    pub fn new(interval: Duration) -> Self {
        Self {
            interval,
            next: Mutex::new(Instant::now()),
        }
    }

    pub async fn wait(&self) {
        let slot = {
            let mut next = self.next.lock().await;
            let slot = (*next).max(Instant::now());
            *next = slot + self.interval;
            slot
        };
        sleep_until(slot).await;
    }
}
