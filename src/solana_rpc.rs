//! Shared read-only transport for the chain fetcher and the fork. Preserve
//! upstream errors separately from successful responses with a null value.
use anyhow::{ensure, Context, Result};
use reqwest::{Client, Url};
use serde::{de::DeserializeOwned, Deserialize};
use serde_json::{json, Value};
use std::time::Duration;

const RESPONSE_LIMIT: usize = 96 * 1024 * 1024;

#[derive(Debug, Deserialize, thiserror::Error)]
#[error("RPC error {code}: {message}")]
pub(crate) struct UpstreamError {
    pub code: i64,
    pub message: String,
}

#[derive(Clone)]
pub(crate) struct SolanaRpc {
    url: Url,
    client: Client,
}

impl SolanaRpc {
    pub fn new(url: &str) -> Result<Self> {
        let url = Url::parse(url).context("invalid Solana RPC URL")?;
        ensure!(
            matches!(url.scheme(), "http" | "https"),
            "RPC URL must use HTTP or HTTPS"
        );
        Ok(Self {
            url,
            client: Client::builder()
                .timeout(Duration::from_secs(35))
                .redirect(reqwest::redirect::Policy::none())
                .build()?,
        })
    }

    /// Method names come from the local implementation. RPC clients cannot
    /// select a method to forward or provide an upstream URL.
    pub async fn call<T: DeserializeOwned>(
        &self,
        method: &'static str,
        params: Value,
    ) -> Result<T> {
        let body = json!({"jsonrpc":"2.0", "id":1, "method":method, "params":params});
        for retry in 0..=3 {
            let mut response = self
                .client
                .post(self.url.clone())
                .json(&body)
                .send()
                .await
                .map_err(reqwest::Error::without_url)
                .with_context(|| format!("upstream {method}"))?;
            let status = response.status();
            if (status.as_u16() == 429 || status.is_server_error()) && retry < 3 {
                let delay = response
                    .headers()
                    .get("retry-after")
                    .and_then(|v| v.to_str().ok())
                    .and_then(|v| v.parse::<u64>().ok())
                    .unwrap_or(1 << retry)
                    .min(10);
                tokio::time::sleep(Duration::from_secs(delay)).await;
                continue;
            }
            ensure!(
                status.is_success(),
                "upstream {method} returned HTTP {status}"
            );
            let mut bytes = Vec::new();
            while let Some(chunk) = response
                .chunk()
                .await
                .map_err(reqwest::Error::without_url)?
            {
                ensure!(
                    bytes.len() + chunk.len() <= RESPONSE_LIMIT,
                    "upstream {method} result too large"
                );
                bytes.extend_from_slice(&chunk);
            }
            let mut envelope: Value =
                serde_json::from_slice(&bytes).context("invalid RPC response")?;
            ensure!(
                envelope["jsonrpc"] == "2.0" && envelope["id"] == 1,
                "invalid upstream RPC envelope"
            );
            if let Some(error) = envelope.get("error") {
                if error["code"] == 429 && retry < 3 {
                    tokio::time::sleep(Duration::from_secs(1 << retry)).await;
                    continue;
                }
                if error["code"] == -32016 && retry < 3 {
                    tokio::time::sleep(Duration::from_millis(400)).await;
                    continue;
                }
                let error: UpstreamError = serde_json::from_value(error.clone())?;
                return Err(error).with_context(|| format!("upstream {method} failed"));
            }
            ensure!(envelope.get("result").is_some(), "missing {method} result");
            return serde_json::from_value(envelope["result"].take())
                .with_context(|| format!("invalid {method} response"));
        }
        unreachable!()
    }
}
