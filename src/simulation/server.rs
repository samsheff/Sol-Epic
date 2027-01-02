//! A deliberately read-only JSON-RPC surface. No transaction submission or
//! generic upstream forwarding path. Each simulation owns a fresh VM.
use super::{
    balances::{token_mint, View},
    fork::{rent, Accounts},
    programs::Cache,
    simulate,
    wire::{decode_fee_message, decode_transaction, message_fee, Config, TraceOptions},
    ForkArgs, Source,
};
use anyhow::{Context, Result};
use axum::{
    body::Bytes,
    extract::{DefaultBodyLimit, State},
    http::{header, StatusCode},
    response::{IntoResponse, Response},
    routing::post,
    Json, Router,
};
use clap::Args;
use serde_json::{json, Value};
use solana_account_decoder::{UiAccountEncoding, UiDataSliceConfig};
use solana_address::Address;
use solana_address_lookup_table_interface::error::AddressLookupError;
use std::{collections::BTreeSet, io, net::SocketAddr, sync::Arc};
use tokio::sync::Semaphore;

// A 64 MiB account response expands to ~85 MiB as base64. A batch shares
// this budget, even when each of its requests would fit by itself.
const RESULT_LIMIT: usize = 96 * 1024 * 1024;

#[derive(Args)]
pub struct RpcCmd {
    #[command(flatten)]
    fork: ForkArgs,
    /// Local HTTP address. The server provides no authentication.
    #[arg(long, default_value = "127.0.0.1:8899")]
    bind: SocketAddr,
    /// Concurrent fork and simulation jobs. Large programs can require substantial RAM.
    #[arg(long, default_value_t = 2, value_parser = clap::value_parser!(u16).range(1..=32))]
    jobs: u16,
}

struct Service {
    source: Source,
    cache: Cache,
    jobs: Arc<Semaphore>,
}

impl RpcCmd {
    pub async fn run(&self) -> Result<()> {
        let service = Service {
            source: self.fork.open()?,
            cache: Cache::default(),
            jobs: Arc::new(Semaphore::new(self.jobs.into())),
        };
        let listener = tokio::net::TcpListener::bind(self.bind).await?;
        eprintln!(
            "Read-only Solana RPC listening at http://{}",
            listener.local_addr()?
        );
        axum::serve(listener, service.router())
            .with_graceful_shutdown(async {
                let _ = tokio::signal::ctrl_c().await;
            })
            .await?;
        Ok(())
    }
}

struct RpcError(i64, String);

fn invalid(message: impl std::fmt::Display) -> RpcError {
    RpcError(-32602, message.to_string())
}

impl From<anyhow::Error> for RpcError {
    fn from(e: anyhow::Error) -> Self {
        if e.is::<AddressLookupError>() {
            return invalid(format!("{e:#}"));
        }
        if let Some(upstream) = e.downcast_ref::<crate::solana_rpc::UpstreamError>() {
            return Self(upstream.code, upstream.message.clone());
        }
        Self(-32000, format!("{e:#}"))
    }
}

type RpcResult = std::result::Result<Value, RpcError>;

fn config(input: Option<&Value>, source: &Source) -> Result<Config, RpcError> {
    let mut input = input
        .filter(|v| !v.is_null())
        .cloned()
        .unwrap_or_else(|| json!({}));
    let obj = input
        .as_object_mut()
        .ok_or_else(|| invalid("expected an options object"))?;
    // SDK clients commonly serialize unset optional fields as null.
    obj.retain(|_, value| !value.is_null());
    if let Some(fork) = source.snapshot() {
        obj.entry("commitment").or_insert(json!(fork.commitment));
    }
    let cfg: Config = serde_json::from_value(input).map_err(invalid)?;
    cfg.validate().map_err(invalid)?;
    if let Some(fork) = source.snapshot() {
        if cfg.min_context_slot > fork.context.slot {
            return Err(RpcError(
                -32016,
                "Minimum context slot has not been reached".into(),
            ));
        }
        if cfg.commitment != fork.commitment {
            return Err(invalid("commitment differs from the recorded snapshot"));
        }
    }
    Ok(cfg)
}

impl Service {
    fn router(self) -> Router {
        Router::new()
            .route("/", post(handle))
            .layer(DefaultBodyLimit::max(256 * 1024))
            .with_state(Arc::new(self))
    }

    fn permit(&self) -> Result<tokio::sync::OwnedSemaphorePermit, RpcError> {
        self.jobs
            .clone()
            .try_acquire_owned()
            .map_err(|_| RpcError(-32005, "simulation capacity reached, retry later".into()))
    }

    async fn run(self: &Arc<Self>, method: &str, params: &[Value]) -> RpcResult {
        match method {
            "getHealth" => Ok(json!("ok")),
            "getVersion" => Ok(json!({
                "solana-core":"4.3.2",
                "feature-set":u32::from_le_bytes(agave_feature_set::ID.as_ref()[..4].try_into().unwrap()),
                "sol-azy":env!("CARGO_PKG_VERSION"),
            })),
            "getFeeForMessage" => {
                if !(1..=2).contains(&params.len()) {
                    return Err(invalid("expected [base64Message, options?]"));
                }
                let cfg = config(params.get(1), &self.source)?;
                let message = params[0]
                    .as_str()
                    .ok_or_else(|| invalid("expected base64 message"))?;
                let tx = decode_fee_message(message).map_err(invalid)?;
                let _permit = self.permit()?;
                let (context, features) = match &self.source {
                    Source::Live(client) => client.fee_context(&cfg).await?,
                    Source::Frozen(fork) => (fork.context.clone(), fork.features.runtime()),
                };
                Ok(json!({"context":context, "value":message_fee(tx,&features)}))
            }
            "getMinimumBalanceForRentExemption" => {
                if !(1..=2).contains(&params.len()) {
                    return Err(invalid("expected [dataLength, options?]"));
                }
                let size = params[0]
                    .as_u64()
                    .ok_or_else(|| invalid("expected account size in bytes"))?;
                if size > solana_system_interface::MAX_PERMITTED_DATA_LENGTH {
                    return Err(RpcError(-32600, "account data exceeds 10 MiB".into()));
                }
                let cfg = config(params.get(1), &self.source)?;
                let _permit = self.permit()?;
                let rent = match &self.source {
                    Source::Live(client) => {
                        let (_, accounts) = client
                            .batch(
                                vec![solana_sdk_ids::sysvar::rent::ID],
                                cfg.commitment,
                                cfg.min_context_slot,
                            )
                            .await?;
                        rent(&accounts)?
                    }
                    Source::Frozen(fork) => rent(&fork.accounts)?,
                };
                Ok(json!(rent
                    .try_minimum_balance(size as usize)
                    .context("invalid rent parameters")?
                    .max(1)))
            }
            "getSlot" | "getLatestBlockhash" | "getBlockHeight" => {
                let _permit = self.permit()?;
                if params.len() > 1 {
                    return Err(invalid("expected at most one options object"));
                }
                let cfg = config(params.first(), &self.source)?;
                let (context, latest) = match &self.source {
                    Source::Live(client) => {
                        client.latest(cfg.commitment, cfg.min_context_slot).await?
                    }
                    Source::Frozen(fork) => (fork.context.clone(), fork.latest.clone()),
                };
                if method == "getSlot" {
                    Ok(json!(context.slot))
                } else if method == "getBlockHeight" {
                    Ok(json!(latest
                        .last_valid_block_height
                        .saturating_sub(solana_clock::MAX_PROCESSING_AGE as u64)))
                } else {
                    Ok(json!({"context":context,"value":latest}))
                }
            }
            "getAccountInfo"
            | "getMultipleAccounts"
            | "getBalance"
            | "getTokenAccountBalance"
            | "getTokenSupply" => self.accounts(method, params).await,
            "simulateTransaction" | "debugTransaction" => {
                if !(1..=2).contains(&params.len()) {
                    return Err(invalid("expected [encodedTransaction, options?]"));
                }
                let mut cfg = config(params.get(1), &self.source)?;
                if method == "debugTransaction" {
                    cfg.trace.get_or_insert_with(TraceOptions::default);
                }
                let encoded = params[0]
                    .as_str()
                    .ok_or_else(|| invalid("expected transaction string"))?;
                let tx = decode_transaction(encoded, cfg.encoding).map_err(invalid)?;
                cfg.validate_for(&tx).map_err(invalid)?;
                let permit = self.permit()?;
                let bank = self.source.load(&tx, &cfg).await?;
                let service = self.clone();
                // Hold the permit until the VM exits, even on client disconnect.
                let result = tokio::task::spawn_blocking(move || {
                    let _permit = permit;
                    simulate(&bank, tx, &cfg, &service.cache, None, None)
                })
                .await
                .context("simulation worker failed")??;
                Ok(result)
            }
            _ => Err(RpcError(-32601, "Method not found".into())),
        }
    }

    async fn accounts(&self, method: &str, params: &[Value]) -> RpcResult {
        if !(1..=2).contains(&params.len()) {
            return Err(invalid("expected address(es) and options"));
        }
        let many = method == "getMultipleAccounts";
        let token = matches!(method, "getTokenAccountBalance" | "getTokenSupply");
        let mut opts = params
            .get(1)
            .filter(|v| !v.is_null())
            .cloned()
            .unwrap_or_else(|| json!({}));
        let obj = opts
            .as_object_mut()
            .ok_or_else(|| invalid("expected account options"))?;
        let encoding: Option<UiAccountEncoding> =
            serde_json::from_value(obj.remove("encoding").unwrap_or_default()).map_err(invalid)?;
        let slice: Option<UiDataSliceConfig> =
            serde_json::from_value(obj.remove("dataSlice").unwrap_or_default()).map_err(invalid)?;
        let cfg = config(Some(&opts), &self.source)?;
        let encoding = encoding.unwrap_or(if many {
            UiAccountEncoding::Base64
        } else {
            UiAccountEncoding::Binary
        });
        let keys = if many {
            params[0]
                .as_array()
                .ok_or_else(|| invalid("expected addresses"))?
                .as_slice()
        } else {
            &params[..1]
        };
        if keys.is_empty() || keys.len() > 100 {
            return Err(invalid("expected 1..100 addresses"));
        }
        let keys: Vec<Address> = keys
            .iter()
            .map(|key| {
                key.as_str()
                    .ok_or_else(|| invalid("expected base58 address"))?
                    .parse()
                    .map_err(invalid)
            })
            .collect::<Result<_, _>>()?;
        let _permit = self.permit()?;
        let fetched;
        let (context, accounts) = match &self.source {
            Source::Live(client) => {
                let initial: BTreeSet<_> = keys.iter().copied().collect();
                let mut needed = initial.clone();
                if token {
                    needed.insert(solana_sdk_ids::sysvar::clock::ID);
                }
                let mut min_slot = cfg.min_context_slot;
                let mut attempts = 0;
                loop {
                    let (bank, accounts) =
                        client.read_bank(&needed, cfg.commitment, min_slot).await?;
                    if token || encoding == UiAccountEncoding::JsonParsed {
                        let mut extra = BTreeSet::new();
                        for key in &initial {
                            if let Some(mint) = accounts[key].as_ref().and_then(token_mint) {
                                extra.insert(mint);
                                extra.insert(solana_sdk_ids::sysvar::clock::ID);
                            }
                        }
                        if !extra.is_subset(&needed) {
                            if attempts >= 3 {
                                return Err(invalid("token mints changed during capture"));
                            }
                            attempts += 1;
                            needed.extend(extra);
                            min_slot = bank.slot;
                            continue;
                        }
                    }
                    fetched = accounts;
                    break (bank, &fetched);
                }
            }
            Source::Frozen(fork) => {
                for key in &keys {
                    if !fork.accounts.contains_key(key) {
                        return Err(invalid(format!("snapshot does not cover {key}")));
                    }
                }
                (fork.context.clone(), &fork.accounts)
            }
        };
        let value = if method == "getBalance" {
            json!(accounts[&keys[0]].as_ref().map_or(0, |a| a.lamports))
        } else {
            let view = View {
                fork: accounts,
                writes: &Accounts::new(),
            };
            if token {
                view.token_amount(&keys[0], method == "getTokenSupply")
                    .map_err(invalid)?
            } else {
                let mut values = view
                    .encoded(&keys, encoding, slice, None)
                    .map_err(invalid)?;
                if many {
                    Value::Array(values)
                } else {
                    values.pop().unwrap_or_default()
                }
            }
        };
        let mut response = json!({"context":context});
        response["value"] = value;
        Ok(response)
    }

    async fn request(self: &Arc<Self>, request: &Value) -> Option<Value> {
        let id = &request["id"];
        if request["jsonrpc"] != "2.0"
            || !request["method"].is_string()
            || !(id.is_null() || id.is_string() || id.is_number())
        {
            return Some(error(&Value::Null, -32600, "Invalid Request"));
        }
        let method = request["method"].as_str().unwrap();
        let result = match request.get("params") {
            None | Some(Value::Null) => self.run(method, &[]).await,
            Some(Value::Array(params)) => self.run(method, params).await,
            _ => Err(invalid("expected positional params")),
        };
        request.get("id")?;
        Some(match result {
            Ok(value) => {
                let mut response = json!({"jsonrpc":"2.0","id":id});
                response["result"] = value;
                response
            }
            Err(RpcError(code, message)) => error(id, code, &message),
        })
    }
}

fn error(id: &Value, code: i64, message: &str) -> Value {
    json!({"jsonrpc":"2.0","id":id,"error":{"code":code,"message":message}})
}

/// Serialize each result immediately. If a result would exceed the shared
/// limit, roll back that entry only and keep its id in the error response.
struct ResponseBytes {
    bytes: Vec<u8>,
    limit: usize,
}

impl io::Write for ResponseBytes {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if data.len() > self.limit.saturating_sub(self.bytes.len()) {
            return Err(io::ErrorKind::FileTooLarge.into());
        }
        self.bytes.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl ResponseBytes {
    fn append(&mut self, value: &Value) {
        let start = self.bytes.len();
        if serde_json::to_writer(&mut *self, value).is_err() {
            self.bytes.truncate(start);
            let err = error(
                &value["id"],
                -32000,
                "response exceeds 96 MiB. Request fewer accounts, steps or batch entries",
            );
            // Error envelopes may use a small amount of space beyond the
            // budget. The request body limit bounds their combined id sizes.
            serde_json::to_writer(&mut self.bytes, &err).expect("JSON error into Vec");
        }
    }
}

async fn handle(State(service): State<Arc<Service>>, body: Bytes) -> Response {
    let Ok(request) = serde_json::from_slice::<Value>(&body) else {
        return Json(error(&Value::Null, -32700, "Parse error")).into_response();
    };
    let mut output = ResponseBytes {
        bytes: Vec::new(),
        limit: RESULT_LIMIT,
    };
    if let Some(batch) = request.as_array() {
        if batch.is_empty() || batch.len() > 16 {
            return Json(error(
                &Value::Null,
                -32600,
                "Batch must contain 1..16 requests",
            ))
            .into_response();
        }
        for request in batch {
            if let Some(value) = service.request(request).await {
                output
                    .bytes
                    .push(if output.bytes.is_empty() { b'[' } else { b',' });
                output.append(&value);
            }
        }
        if !output.bytes.is_empty() {
            output.bytes.push(b']');
        }
    } else if let Some(value) = service.request(&request).await {
        output.append(&value);
    }
    if output.bytes.is_empty() {
        StatusCode::NO_CONTENT.into_response()
    } else {
        ([(header::CONTENT_TYPE, "application/json")], output.bytes).into_response()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn large_batch_member_is_replaced_without_corrupting_previous_results() {
        let mut output = ResponseBytes {
            bytes: vec![b'['],
            limit: 80,
        };
        let first = json!({"id":1,"result":"ok","jsonrpc":"2.0"});
        output.append(&first);
        output.bytes.push(b',');
        output.append(&json!({"id":"result2","result":"long".repeat(100)}));
        output.bytes.push(b']');
        let replies: Value = serde_json::from_slice(&output.bytes).unwrap();
        assert_eq!(replies[0], first);
        assert_eq!(replies[1]["id"], "result2");
        assert_eq!(replies[1]["error"]["code"], -32000);
        assert!(replies[1].get("result").is_none());
    }
}
