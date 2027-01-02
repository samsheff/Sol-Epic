use super::fixture::*;
use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use reqwest::{Client, StatusCode};
use serde_json::{json, Value};
use solana_address::Address;
use std::{
    io::{BufRead, BufReader},
    process::{Child, Stdio},
    time::Duration,
};

struct Server {
    child: Child,
    url: String,
    client: Client,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Server {
    fn start(bank: &Bank) -> Self {
        let mut child = bank
            .command("rpc")
            .args(["--bind", "127.0.0.1:0"])
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut line = String::new();
        BufReader::new(child.stderr.as_mut().unwrap())
            .read_line(&mut line)
            .unwrap();
        let url = line
            .trim()
            .strip_prefix("Read-only Solana RPC listening at ")
            .unwrap()
            .into();
        Self {
            child,
            url,
            client: Client::builder()
                .timeout(Duration::from_secs(30))
                .build()
                .unwrap(),
        }
    }

    async fn post(&self, body: Value) -> Value {
        self.client
            .post(&self.url)
            .json(&body)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap()
    }

    async fn send(&self, method: &str, params: Value) -> Value {
        let response = self
            .post(json!({"jsonrpc":"2.0","id":"abc","method":method,"params":params}))
            .await;
        assert_eq!(response["id"], "abc");
        assert_eq!(response["jsonrpc"], "2.0");
        response
    }
}

#[tokio::test]
async fn supports_clients_batches_notifications_and_consistent_bank_reads() {
    let bank = Bank::new();
    let server = Server::start(&bank);
    let responses = server.post(json!([
        {"jsonrpc":"2.0","id":10,"method":"getSlot"},
        {"jsonrpc":"2.0","method":"getHealth"},
        {"jsonrpc":"2.0","id":"b","method":"getLatestBlockhash","params":[null]},
        {"jsonrpc":"2.0","id":11,"method":"getBalance","params":[PAYER.to_string()]},
        {"jsonrpc":"2.0","id":12,"method":"getAccountInfo","params":[PROGRAM.to_string(),{"encoding":"base64","dataSlice":{"offset":0,"length":4}}]},
        {"jsonrpc":"2.0","id":13,"method":"getMultipleAccounts","params":[[PAYER.to_string(),DEST.to_string(),PAYER.to_string()]]},
        {"jsonrpc":"2.0","id":14,"method":"sendTransaction","params":[bank.data["transaction"]]},
        {"jsonrpc":"2.0","id":15,"method":"getSlot","params":[{"minContextSlot":u64::MAX}]},
        {"jsonrpc":"2.0","id":16,"method":"getAccountInfo","params":[Address::new_from_array([99;32]).to_string()]},
        {"jsonrpc":"2.0","id":17,"method":"getBlockHeight"}
    ])).await;
    assert_eq!(responses.as_array().unwrap().len(), 9);
    assert_eq!(responses[0]["result"], bank.data["context"]["slot"]);
    assert_eq!(responses[1]["id"], "b");
    assert_eq!(responses[1]["result"]["value"], bank.data["latest"]);
    assert_eq!(responses[2]["result"]["value"], FUNDS);
    assert_eq!(
        responses[3]["result"]["value"]["data"],
        json!(["AgAAAA==", "base64"])
    );
    assert_eq!(responses[3]["result"]["value"]["space"], 36);
    let accounts = &responses[4]["result"]["value"];
    assert_eq!(accounts[0], accounts[2]);
    assert_eq!(accounts[1], Value::Null);
    assert_eq!(responses[5]["error"]["code"], -32601);
    assert_eq!(responses[6]["error"]["code"], -32016);
    assert_eq!(responses[7]["error"]["code"], -32602);
    assert_eq!(responses[8]["result"], 8850);
    let notification = server
        .client
        .post(&server.url)
        .json(&json!({"jsonrpc":"2.0","method":"getVersion"}))
        .send()
        .await
        .unwrap();
    assert_eq!(notification.status(), StatusCode::NO_CONTENT);
    let bad = server
        .client
        .post(&server.url)
        .body("{")
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    assert_eq!(bad["error"]["code"], -32700);
    assert_eq!(server.post(json!([])).await["error"]["code"], -32600);
    assert_eq!(
        server
            .post(json!({"jsonrpc":"1.0","method":"getHealth","id":1}))
            .await["error"]["code"],
        -32600
    );
}

#[tokio::test]
async fn sdk_reads_use_the_recorded_rent_and_report_the_local_runtime() {
    use solana_account::Account;
    use solana_sdk_ids::sysvar;
    use solana_sysvar::rent::Rent;

    let mut bank = Bank::new();
    let key = sysvar::rent::ID;
    let rent = Rent::free();
    bank.data["accounts"][key.to_string()] = encoded(
        &Account {
            owner: sysvar::ID,
            lamports: 1,
            data: wincode::serialize(&rent).unwrap(),
            ..Default::default()
        },
        &key,
    );
    bank.save();
    let server = Server::start(&bank);
    let method = "getMinimumBalanceForRentExemption";
    let free = server
        .send(method, json!([165, {"commitment":"finalized"}]))
        .await;
    assert_eq!(free["result"], 1);
    assert_eq!(
        server.send(method, json!([-1])).await["error"]["code"],
        -32602
    );
    assert_eq!(
        server.send(method, json!([10_485_761])).await["error"]["code"],
        -32600
    );
    let version = server.send("getVersion", json!([])).await;
    assert!(version["result"]["feature-set"].is_u64());
    assert_eq!(version["result"]["solana-core"], "4.3.2");
}

#[tokio::test]
async fn repeated_simulations_are_isolated_and_tracing_is_opt_in() {
    let bank = Bank::new();
    let server = Server::start(&bank);
    let tx = wire(&[transfer(1_000_000), sum(1336, 1)]);
    let mut config = json!({
        "encoding":"base64","replaceRecentBlockhash":true,"commitment":null,"minContextSlot":null,
        "innerInstructions":true,"accounts":{"addresses":[PAYER.to_string(), DEST.to_string()]}
    });
    let first = server
        .send("simulateTransaction", json!([tx, config]))
        .await;
    let plain = &first["result"]["value"];
    assert!(first.get("error").is_none(), "{first}");
    assert!(plain.get("trace").is_none());
    assert_eq!(plain["err"], Value::Null);
    assert_eq!(plain["accounts"][0]["lamports"], FUNDS - 1_005_000);
    assert_eq!(plain["accounts"][1]["lamports"], 1_000_000);
    let base58 = bs58::encode(BASE64.decode(&tx).unwrap()).into_string();
    config["encoding"] = Value::Null;
    config["trace"] = json!({"level":"full","maxSteps":2,"instructionIndex":1});
    let mut debug = server
        .send("debugTransaction", json!([base58, config]))
        .await;
    let trace = debug["result"]["value"]
        .as_object_mut()
        .unwrap()
        .remove("trace")
        .unwrap();
    assert_eq!(trace["steps"].as_array().unwrap().len(), 2);
    assert_eq!(trace["steps"][0]["frame"], 1);
    assert_eq!(debug, first);
    let repeated = server
        .send("simulateTransaction", json!([base58, config]))
        .await;
    assert_eq!(repeated["result"]["value"]["trace"], trace);
    config["trace"] = json!({"pc":51,"frame":1});
    let selected = server
        .send("debugTransaction", json!([base58, config]))
        .await;
    let trace = &selected["result"]["value"]["trace"];
    assert_eq!(trace["matchingSteps"], 1);
    assert_eq!(trace["steps"][0]["frame"], 1);
    assert_eq!(trace["steps"][0]["pc"], 51);
    assert_eq!(trace["steps"][0]["branch"]["left"], "1337");
    let balance = server.send("getBalance", json!([PAYER.to_string()])).await;
    assert_eq!(balance["result"]["value"], FUNDS);
    let account = server
        .send("getAccountInfo", json!([DEST.to_string()]))
        .await;
    assert!(account["result"]["value"].is_null());
}

#[tokio::test]
async fn invalid_params_cannot_start_execution_or_request_excessive_output() {
    let bank = Bank::new();
    let server = Server::start(&bank);
    let tx = &bank.data["transaction"];
    let limit = solana_instruction::Instruction::new_with_bytes(
        solana_sdk_ids::compute_budget::ID,
        &[2, 0x10, 0x27, 0, 0],
        vec![],
    );
    let malformed = wire(&[limit.clone(), limit]);
    let duplicate = server
        .send(
            "simulateTransaction",
            json!([malformed, {"encoding":"base64"}]),
        )
        .await;
    assert_eq!(duplicate["error"]["code"], -32602);
    assert!(duplicate["error"]["message"]
        .as_str()
        .unwrap()
        .contains("duplicate instruction (1)"));
    for params in [
        json!([]),
        json!(["garbage"]),
        json!([tx,{"encoding":"nonexistent"}]),
        json!([tx,{"encoding":"base64","sigVerify":true,"replaceRecentBlockhash":true}]),
        json!([tx,{"encoding":"base64","accounts":{"addresses":[],"encoding":"base58"}}]),
        json!([tx,{"encoding":"base64","accounts":{"addresses":vec![PAYER.to_string();3]}}]),
        json!([tx,{"encoding":"base64","trace":{"maxSteps":20_001}}]),
        json!([tx,{"encoding":"base64","trace":{"programId":"bad"}}]),
        json!([tx,{"encoding":"base64","innerInstructionsEncoding":"base64"}]),
        json!([tx,{"encoding":"base64","minContextSlot":"-2"}]),
        json!([tx,{"encoding":"base64","rpcUrl":"http://localhost"}]),
        json!([tx,{"encoding":"base64","commitment":"processed"}]),
    ] {
        let response = server.send("debugTransaction", params.clone()).await;
        assert_eq!(
            response["error"]["code"], -32602,
            "{params} returned {response}"
        );
        assert!(response.get("result").is_none());
    }
}

#[tokio::test]
async fn message_estimates_cover_precompiles_priority_fees_and_missing_lookups() {
    use solana_instruction::Instruction;
    use solana_message::{v0, v1, Message, VersionedMessage};
    let bank = Bank::new();
    let server = Server::start(&bank);
    let method = "getFeeForMessage";
    let precompile =
        Instruction::new_with_bytes(solana_sdk_ids::ed25519_program::ID, &[2, 0], vec![]);
    let mut price = vec![3];
    price.extend(10_000u64.to_le_bytes());
    let set_price = Instruction::new_with_bytes(solana_sdk_ids::compute_budget::ID, &price, vec![]);
    let limit = Instruction::new_with_bytes(
        solana_sdk_ids::compute_budget::ID,
        &[2, 0x40, 0x0d, 0x03, 0],
        vec![],
    );
    let legacy = Message::new(&[set_price.clone(), limit, precompile], Some(&PAYER));
    let duplicate = Message::new(&[set_price.clone(), set_price], Some(&PAYER));
    let v1_tx = v1::Message::try_compile_with_config(
        &PAYER,
        &[transfer(10)],
        Default::default(),
        v1::TransactionConfig::empty().with_priority_fee(333),
    )
    .unwrap();
    let mut v0_tx =
        v0::Message::try_compile(&PAYER, &[transfer(9)], &[], Default::default()).unwrap();
    // A fee estimate needs no dynamic account contents. The lookup address
    // is deliberately absent from this bank.
    v0_tx
        .address_table_lookups
        .push(v0::MessageAddressTableLookup {
            account_key: Address::new_from_array([41; 32]),
            writable_indexes: vec![1],
            readonly_indexes: vec![],
        });
    for (message, fee) in [
        (VersionedMessage::Legacy(legacy), json!(17_000)),
        (VersionedMessage::V0(v0_tx), json!(5000)),
        (VersionedMessage::V1(v1_tx), json!(5333)),
        (VersionedMessage::Legacy(duplicate), Value::Null),
    ] {
        let wire = BASE64.encode(wincode::serialize(&message).unwrap());
        let reply = server.send(method, json!([wire])).await;
        assert_eq!(
            reply["result"]["context"]["slot"], bank.data["context"]["slot"],
            "{reply}"
        );
        assert_eq!(reply["result"]["value"], fee, "{reply}");
    }
    let bad = server.send(method, json!(["not a message"])).await;
    assert_eq!(bad["error"]["code"], -32602);
}

#[tokio::test]
async fn token_reads_resolve_the_mint_and_reject_unrelated_accounts() {
    use solana_account::Account;
    let mut bank = Bank::new();
    let mint = Address::new_from_array([45; 32]);
    let token = Address::new_from_array([46; 32]);
    let mut mint_data = vec![0; 82];
    mint_data[36..44].copy_from_slice(&41_000_000u64.to_le_bytes());
    mint_data[44] = 6;
    mint_data[45] = 1;
    let mut token_data = vec![0; 165];
    token_data[..32].copy_from_slice(mint.as_ref());
    token_data[32..64].copy_from_slice(PAYER.as_ref());
    token_data[64..72].copy_from_slice(&1_234_567u64.to_le_bytes());
    token_data[108] = 1;
    for (key, data) in [(mint, mint_data), (token, token_data)] {
        bank.data["accounts"][key.to_string()] = encoded(
            &Account {
                owner: spl_token_interface::ID,
                lamports: 1_000_000,
                data,
                ..Default::default()
            },
            &key,
        );
    }
    bank.save();
    let server = Server::start(&bank);
    for (method, key, amount, ui) in [
        ("getTokenSupply", mint, "41000000", "41"),
        ("getTokenAccountBalance", token, "1234567", "1.234567"),
    ] {
        let result = server.send(method, json!([key.to_string()])).await;
        let value = &result["result"]["value"];
        assert_eq!(value["amount"], amount, "{result}");
        assert_eq!(value["decimals"], 6);
        assert_eq!(value["uiAmountString"], ui);
        for invalid in [PAYER, DEST] {
            let bad = server.send(method, json!([invalid.to_string()])).await;
            assert_eq!(bad["error"]["code"], -32602);
        }
    }
}
