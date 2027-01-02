//! A read-only upstream with deliberately inconsistent discovery responses.
//! Exercise the real client and CLI, including final reads over 100 keys.
use super::fixture::*;
use axum::{extract::State, routing::post, Json, Router};
use serde_json::{json, Value};
use solana_account::Account;
use solana_address::Address;
use solana_address_lookup_table_interface::state::{AddressLookupTable, LookupTableMeta};
use solana_instruction::AccountMeta;
use solana_message::{v0, AddressLookupTableAccount, VersionedMessage};
use solana_sdk_ids::{address_lookup_table, feature};
use std::{
    fs,
    process::Output,
    sync::{Arc, Mutex},
};

#[derive(Clone, Copy)]
enum Mode {
    Refresh,
    Drift,
    ShortRead,
    NoProgramAccounts,
    Reference,
    DifferentResult,
    DifferentSlot,
}

struct Upstream {
    bank: Value,
    mode: Mode,
    requests: Mutex<Vec<Value>>,
    programdata: Address,
    reference: Option<Value>,
}

async fn serve(State(state): State<Arc<Upstream>>, Json(request): Json<Value>) -> Json<Value> {
    let params = &request["params"];
    state.requests.lock().unwrap().push(request.clone());
    let mut slot = state.bank["context"]["slot"].as_u64().unwrap();
    let value = match request["method"].as_str().unwrap() {
        "simulateTransaction" => {
            let mut value = state
                .reference
                .clone()
                .expect("unexpected transaction disclosure");
            if matches!(state.mode, Mode::DifferentResult) {
                value["unitsConsumed"] = json!(99999);
            }
            if matches!(state.mode, Mode::DifferentSlot) {
                slot = params[1]["minContextSlot"].as_u64().unwrap() + 1;
            }
            value
        }
        "getLatestBlockhash" => state.bank["latest"].clone(),
        "getTransaction" => {
            return Json(json!({"id":1,"jsonrpc":"2.0","result":{
                "slot":1,"transaction":[state.bank["transaction"],"base64"]
            }}))
        }
        "getProgramAccounts" => {
            if matches!(state.mode, Mode::NoProgramAccounts) {
                return Json(
                    json!({"id":1,"jsonrpc":"2.0","error":{"code":-32601,"message":"disabled"}}),
                );
            }
            let active = state.bank["features"]["active"].as_object().unwrap();
            Value::Array(
                active
                    .keys()
                    .map(|key| {
                        json!({
                            "pubkey":key, "account":state.bank["accounts"][key]
                        })
                    })
                    .collect(),
            )
        }
        "getMultipleAccounts" => {
            if matches!(state.mode, Mode::DifferentSlot) {
                slot = params[1]["minContextSlot"].as_u64().unwrap().max(slot);
            }
            let keys = params[0].as_array().unwrap();
            let mut values: Vec<Value> = keys
                .iter()
                .map(|key| {
                    let key = key.as_str().unwrap();
                    let mut account = state.bank["accounts"][key].clone();
                    if matches!(state.mode, Mode::Refresh)
                        && key == PAYER.to_string()
                        && !keys.contains(&json!(state.programdata.to_string()))
                    {
                        // The payer in discovery is intentionally underfunded.
                        // The final complete account read must replace it.
                        account["lamports"] = json!(1);
                    }
                    account
                })
                .collect();
            match state.mode {
                Mode::ShortRead => {
                    values.pop();
                }
                Mode::Drift => {
                    slot = params[1]["minContextSlot"].as_u64().unwrap()
                        + u64::from(keys.len() == 100);
                }
                _ => {}
            }
            Value::Array(values)
        }
        method => panic!("unexpected upstream method {method}"),
    };
    Json(json!({"id":1,"jsonrpc":"2.0","result":{"context":{"slot":slot},"value":value}}))
}

async fn run(bank: &Bank, mode: Mode, input: &[&str]) -> (Output, Vec<Value>) {
    let mut data = bank.data.clone();
    for (key, slot) in bank.data["features"]["active"].as_object().unwrap() {
        let account = Account {
            owner: feature::ID,
            lamports: 1,
            data: wincode::serialize(&slot.as_u64()).unwrap(),
            ..Account::default()
        };
        data["accounts"][key] = encoded(&account, &key.parse().unwrap());
    }
    let reference = matches!(
        mode,
        Mode::Reference | Mode::DifferentResult | Mode::DifferentSlot
    )
    .then(|| {
        let mut result = bank.simulate(&[])["value"].take();
        result.as_object_mut().unwrap().remove("trace");
        result
    });
    let state = Arc::new(Upstream {
        bank: data,
        mode,
        requests: Mutex::new(vec![]),
        programdata: bank.programdata,
        reference,
    });
    let app = Router::new()
        .route("/", post(serve))
        .with_state(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let mut command = cli();
    command
        .args([
            "simulate",
            "--rpc-url",
            &url,
            "--json",
            "--replace-recent-blockhash",
            "--out-dir",
            bank.dir.path().to_str().unwrap(),
            "--min-context-slot",
            "100",
        ])
        .args(input);
    let output = tokio::process::Command::from(command)
        .output()
        .await
        .unwrap();
    server.abort();
    let requests = std::mem::take(&mut *state.requests.lock().unwrap());
    (output, requests)
}

#[tokio::test]
async fn mainnet_style_discovery_refreshes_all_bytes_and_replays_without_upstream() {
    let bank = Bank::new();
    let signature = bs58::encode([0; 64]).into_string();
    let (output, requests) = run(&bank, Mode::Refresh, &["--signature", &signature]).await;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let live: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(live["value"]["trace"]["originalTransactionSlot"], 1);
    assert!(live["value"]["err"].is_null());
    assert_eq!(live["value"]["preBalances"][0], FUNDS);
    assert_eq!(
        requests
            .iter()
            .map(|r| r["method"].as_str().unwrap())
            .collect::<Vec<_>>(),
        [
            "getTransaction",
            "getLatestBlockhash",
            "getMultipleAccounts",
            "getMultipleAccounts",
            "getProgramAccounts"
        ]
    );
    assert_eq!(requests[1]["params"][0]["minContextSlot"], 100);
    let key = json!(bank.programdata.to_string());
    assert!(!requests[2]["params"][0].as_array().unwrap().contains(&key));
    assert!(requests[3]["params"][0].as_array().unwrap().contains(&key));
    for request in &requests {
        assert!(!request
            .to_string()
            .contains(bank.data["transaction"].as_str().unwrap()));
    }
    let saved: Value = serde_json::from_slice(&fs::read(&bank.file).unwrap()).unwrap();
    assert_eq!(saved["accounts"][PAYER.to_string()]["lamports"], FUNDS);
    assert_eq!(saved["originalTransactionSlot"], 1);
    assert_eq!(live, bank.simulate(&[]));
    // A different transaction in the same bank has no landing slot.
    let dir = bank.dir.path().join("other");
    let other = bank.simulate(&[
        "--transaction",
        &wire(&[sum(1, 2)]),
        "--replace-recent-blockhash",
        "--out-dir",
        dir.to_str().unwrap(),
    ]);
    assert!(other["value"]["trace"]
        .get("originalTransactionSlot")
        .is_none());
    let saved: Value =
        serde_json::from_slice(&fs::read(dir.join("snapshot.json")).unwrap()).unwrap();
    assert!(saved.get("originalTransactionSlot").is_none());
}

#[tokio::test]
async fn validator_comparison_is_opt_in_reports_differences_and_rejects_drift() {
    for mode in [Mode::Reference, Mode::DifferentResult, Mode::DifferentSlot] {
        let bank = Bank::new();
        let tx = bank.data["transaction"].as_str().unwrap();
        let (output, requests) =
            run(&bank, mode, &["--transaction", tx, "--verify-with-rpc"]).await;
        let reference = requests
            .iter()
            .find(|r| r["method"] == "simulateTransaction")
            .unwrap();
        assert_eq!(reference["params"][0], tx);
        assert_eq!(reference["params"][1]["encoding"], "base64");
        assert!(reference["params"][1].get("trace").is_none());
        assert!(!requests.iter().any(|r| r["method"] == "sendTransaction"));
        assert_eq!(
            output.status.success(),
            matches!(mode, Mode::Reference),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let path = bank.dir.path().join("validator.json");
        if matches!(mode, Mode::DifferentSlot) {
            assert!(!path.exists());
            assert!(output.stdout.is_empty());
            assert!(String::from_utf8_lossy(&output.stderr).contains("different slots"));
            continue;
        }
        let result: Value = serde_json::from_slice(&output.stdout).unwrap();
        let comparison = &result["value"]["trace"]["comparison"];
        assert!(path.exists());
        assert_eq!(comparison["matched"], matches!(mode, Mode::Reference));
        assert_eq!(comparison["slot"], bank.data["context"]["slot"]);
        assert_eq!(comparison["fields"].as_array().unwrap().len(), 14);
        if matches!(mode, Mode::DifferentResult) {
            assert_eq!(comparison["differences"][0]["path"], "/value/unitsConsumed");
            assert_eq!(comparison["differences"][0]["validator"], 99999);
        }
    }
}

#[tokio::test]
async fn reads_known_feature_accounts_when_the_provider_disables_program_scans() {
    let bank = Bank::new();
    let (output, requests) = run(
        &bank,
        Mode::NoProgramAccounts,
        &["--transaction", bank.data["transaction"].as_str().unwrap()],
    )
    .await;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let saved: Value = serde_json::from_slice(&fs::read(&bank.file).unwrap()).unwrap();
    assert_eq!(saved["features"]["knownOnly"], true);
    assert!(saved["features"]["active"].as_object().unwrap().len() > 100);
    assert!(
        requests
            .iter()
            .filter(|r| r["method"] == "getMultipleAccounts")
            .count()
            > 3
    );
    assert!(serde_json::from_slice::<Value>(&output.stdout).unwrap()["value"]["err"].is_null());
}

#[tokio::test]
async fn rejects_short_responses_and_persistent_cross_batch_slot_drift() {
    let mut bank = Bank::new();
    let (output, _) = run(
        &bank,
        Mode::ShortRead,
        &["--transaction", bank.data["transaction"].as_str().unwrap()],
    )
    .await;
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("incomplete getMultipleAccounts"));
    let key = Address::new_from_array([9; 32]);
    let addresses: Vec<_> = (20..=119)
        .map(|i| Address::new_from_array([i; 32]))
        .collect();
    let table = AddressLookupTable {
        addresses: addresses.clone().into(),
        meta: LookupTableMeta::default(),
    };
    bank.data["accounts"][key.to_string()] = encoded(
        &Account {
            lamports: FUNDS,
            owner: address_lookup_table::ID,
            data: table.serialize_for_tests().unwrap(),
            ..Account::default()
        },
        &key,
    );
    let mut ix = sum(1, 2);
    ix.accounts.extend(
        addresses
            .iter()
            .map(|&key| AccountMeta::new_readonly(key, false)),
    );
    let tx = message(VersionedMessage::V0(
        v0::Message::try_compile(
            &PAYER,
            &[ix],
            &[AddressLookupTableAccount { key, addresses }],
            Default::default(),
        )
        .unwrap(),
    ));
    let (output, requests) = run(&bank, Mode::Drift, &["--transaction", &tx]).await;
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(
        !output.status.success() && error.contains("Refusing a mixed fork"),
        "{error}"
    );
    assert_eq!(
        requests
            .iter()
            .filter(|r| r["method"] == "getMultipleAccounts")
            .count(),
        9
    );
    assert!(output.stdout.is_empty());
}
