//! End-to-end CLI tests run against the same transaction and RPC formats
//! used by real clients. No validator, wallet, SDK tools or network required.
mod fixture;
mod fork;
mod rpc;

use fixture::*;
use serde_json::{json, Value};
use std::fs;

#[test]
fn maps_actual_control_flow_to_the_existing_decompiler() {
    let bank = Bank::new();
    let dir = bank.dir.path().join("result");
    let result = bank.simulate(&[
        "--level",
        "full",
        "--max-steps",
        "20000",
        "--out-dir",
        dir.to_str().unwrap(),
    ]);
    let value = &result["value"];
    assert_eq!(value["err"], Value::Null, "{value}");
    assert!(value["logs"]
        .as_array()
        .unwrap()
        .contains(&json!("Program log: You win!")));
    let trace = &value["trace"];
    assert_eq!(trace["warnings"], json!([]));
    let program = &trace["programs"][PROGRAM.to_string()];
    assert_eq!(program["mapped"], true);
    assert_eq!(program["programDataAddress"], bank.programdata.to_string());
    assert_eq!(
        program["loaderId"],
        solana_sdk_ids::bpf_loader_upgradeable::ID.to_string()
    );
    assert_eq!(
        program["deploymentSlot"],
        bank.data["context"]["slot"].as_u64().unwrap() - 1
    );
    assert_eq!(program["elfBytes"], ELF.len());
    assert_eq!(trace["accountKeys"][0]["address"], PAYER.to_string());
    assert_eq!(trace["accountKeys"][0]["signer"], true);
    assert_eq!(trace["transactionVersion"], "legacy");
    let steps = trace["steps"].as_array().unwrap();
    assert_eq!(trace["stepCount"], steps.len());
    assert_eq!(trace["frames"][0]["stepCount"], steps.len());
    assert_eq!(trace["frames"][0]["firstStep"], 0);
    assert_eq!(trace["frames"][0]["lastStep"], steps.len() - 1);
    assert_eq!(steps[0]["pc"], program["entrypointPc"]);
    assert!(steps
        .windows(2)
        .all(|pair| pair[0]["nextPc"] == pair[1]["pc"]));
    assert!(steps
        .iter()
        .all(|step| step["registers"].as_array().unwrap().len() == 11));
    assert!(steps
        .iter()
        .any(|step| step["memory"]["address"].is_string()));
    for (offset, value) in [(0, "0x532"), (4, "0x7")] {
        let read = steps
            .iter()
            .find(|step| {
                let source = &step["memory"]["source"];
                source["field"] == "instructionData" && source["offset"] == offset
            })
            .unwrap();
        assert_eq!(read["memory"]["value"], value);
        assert_eq!(read["memory"]["bytes"], 4);
    }
    let test = steps
        .iter()
        .find(|step| step["branch"]["right"] == "1337")
        .unwrap();
    assert_eq!(test["branch"]["left"], "1337");
    // The compared sum was computed. It is not a direct read of either
    // operand, even when one operand is zero.
    assert!(test["branch"].get("leftSource").is_none());
    assert_eq!(test["branch"]["taken"], false);
    assert_eq!(test["branch"]["pseudocodeCondition"], true);
    assert_eq!(program["sources"]["51"]["conditionInverted"], true);
    assert!(program["sources"]["51"]["pseudocode"]
        .as_str()
        .unwrap()
        .contains("== 1337"));
    assert_eq!(test["nextPc"], 52);
    let win = steps.iter().find(|s| s["pc"] == 52).unwrap();
    assert_eq!(win["nextPc"], 54, "lddw occupies two slots");
    assert!(steps
        .iter()
        .any(|s| s["pc"] == 55 && s["syscall"] == "sol_log_"));
    assert!(!steps.iter().any(|s| s["pc"] == 61));
    let output = dir.join(PROGRAM.to_string());
    assert_eq!(fs::read(output.join("program.so")).unwrap(), ELF);
    let code = fs::read_to_string(output.join("pseudocode.c")).unwrap();
    let coverage = fs::read_to_string(output.join("coverage.c")).unwrap();
    let lines: Vec<_> = code.lines().collect();
    assert_eq!(lines.len(), coverage.lines().count());
    for (pc, site) in program["sources"].as_object().unwrap() {
        assert_eq!(site["pc"], pc.parse::<usize>().unwrap());
        assert!(site["statement"].is_string());
        if let Some(n) = site["line"].as_u64() {
            assert_eq!(lines[n as usize - 1].trim(), site["pseudocode"]);
            assert!(coverage
                .lines()
                .nth(n as usize - 1)
                .unwrap()
                .starts_with("/*"));
        }
    }
    assert_eq!(
        serde_json::from_slice::<Value>(&fs::read(dir.join("trace.json")).unwrap()).unwrap(),
        result
    );
    let other = bank.simulate_ixs(&[sum(1, 2)]);
    let events = other["value"]["trace"]["steps"].as_array().unwrap();
    let loss = events
        .iter()
        .find(|event| event["branch"]["right"] == "1337")
        .unwrap();
    assert_eq!(loss["branch"]["left"], "3");
    assert_eq!(loss["branch"]["taken"], true);
    assert_eq!(loss["branch"]["pseudocodeCondition"], false);
    assert_eq!(loss["nextPc"], 58);
    assert!(events
        .iter()
        .any(|s| s["pc"] == 61 && s["syscall"] == "sol_log_"));
    assert!(!events.iter().any(|s| s["pc"] == 55));
}

#[test]
fn html_embeds_the_selected_page_and_the_corresponding_listing() {
    let bank = Bank::new();
    let output = bank.dir.path().join("view");
    let report = bank.simulate(&[
        "--level",
        "full",
        "--offset",
        "1",
        "--max-steps",
        "4",
        "--html",
        "--out-dir",
        output.to_str().unwrap(),
    ]);
    let html = fs::read_to_string(output.join("trace.html")).unwrap();
    let data = html
        .split_once(r#"<script type="application/json" id="report">"#)
        .unwrap()
        .1
        .split_once("</script>")
        .unwrap()
        .0;
    let page: Value = serde_json::from_str(data).unwrap();
    assert_eq!(page["slot"], bank.data["context"]["slot"]);
    assert_eq!(page["trace"], report["value"]["trace"]);
    assert_eq!(page["logs"], report["value"]["logs"]);
    assert_eq!(page["trace"]["steps"].as_array().unwrap().len(), 4);
    assert_eq!(page["trace"]["steps"][0]["step"], 1);
    assert_eq!(page["trace"]["nextOffset"], 5);
    let id = PROGRAM.to_string();
    let code = fs::read_to_string(output.join(&id).join("pseudocode.c")).unwrap();
    let lines = page["lines"][&id].as_object().unwrap();
    assert!(!lines.is_empty());
    for (line, text) in lines {
        let n = line.parse::<usize>().unwrap();
        assert_eq!(code.lines().nth(n - 1).unwrap(), text);
    }
    for site in page["trace"]["programs"][&id]["sources"]
        .as_object()
        .unwrap()
        .values()
    {
        if let Some(n) = site["line"].as_u64() {
            assert_eq!(
                lines[&n.to_string()].as_str().unwrap().trim(),
                site["pseudocode"]
            );
        }
    }
}

#[test]
fn memory_map_tracks_duplicates_and_account_fields_after_an_earlier_write() {
    use solana_instruction::AccountMeta;
    let bank = Bank::new();
    let mut check = sum(1, 2);
    check.accounts = vec![
        AccountMeta::new(PAYER, true),
        AccountMeta::new_readonly(PAYER, true),
        AccountMeta::new(DEST, false),
        AccountMeta::new_readonly(PROGRAM, false),
    ];
    let result = bank.simulate(&[
        "--transaction",
        &wire(&[transfer(1_000_000), check]),
        "--replace-recent-blockhash",
        "--level",
        "full",
        "--max-steps",
        "20000",
    ]);
    let trace = &result["value"]["trace"];
    assert_eq!(result["value"]["err"], Value::Null);
    let mut duplicate = false;
    let mut fields = std::collections::BTreeSet::new();
    for event in trace["steps"].as_array().unwrap() {
        let source = &event["memory"]["source"];
        let Some(account) = source["account"].as_str() else {
            continue;
        };
        let index = source["accountIndex"].as_u64().unwrap();
        assert_eq!(trace["accountKeys"][index as usize]["address"], account);
        if source["field"] == "duplicateAccount" {
            duplicate = true;
            assert_eq!(account, PAYER.to_string());
        }
        if source["field"] == "dataLength" {
            fields.insert(account.to_string());
            assert_eq!(
                event["memory"]["value"],
                if account == PROGRAM.to_string() {
                    "0x24"
                } else {
                    "0x0"
                }
            );
        }
    }
    assert!(duplicate);
    assert_eq!(
        fields,
        [PAYER, DEST, PROGRAM]
            .into_iter()
            .map(|k| k.to_string())
            .collect()
    );
}

#[test]
fn error_keeps_its_location_and_rolls_back_earlier_instructions() {
    let bank = Bank::new();
    let invalid = wire(&[transfer(2_000_000), check(vec![0; 7]), sum(1337, 0)]);
    let result = bank.simulate(&[
        "--transaction",
        &invalid,
        "--replace-recent-blockhash",
        "--account",
        &DEST.to_string(),
        "--level",
        "full",
        "--max-steps",
        "1",
    ]);
    let value = &result["value"];
    assert_eq!(
        value["err"],
        json!({"InstructionError":[1, "InvalidInstructionData"]})
    );
    assert_eq!(value["accounts"], json!([null]));
    assert_eq!(value["fee"], 5000);
    assert_eq!(value["preBalances"][0], FUNDS);
    assert_eq!(value["postBalances"][0], FUNDS - 5000);
    let trace = &value["trace"];
    let frames = trace["frames"].as_array().unwrap();
    assert_eq!(frames.len(), 2);
    assert_eq!(frames[0]["stepCount"], 0);
    assert!(frames[0]["accounts"][0]["signer"].as_bool().unwrap());
    assert_eq!(frames[0]["accounts"][1]["address"], DEST.to_string());
    assert_eq!(frames[0]["decoded"]["parsed"]["type"], "transfer");
    assert_eq!(
        frames[0]["decoded"]["parsed"]["info"]["destination"],
        DEST.to_string()
    );
    assert!(frames[1]["lastPc"].is_number());
    assert_eq!(trace["accountChanges"].as_array().unwrap().len(), 1);
    assert_eq!(trace["accountChanges"][0]["lamportDelta"], "-5000");
    let discarded = trace["rolledBackChanges"].as_array().unwrap();
    assert_eq!(discarded.len(), 2);
    assert_eq!(discarded[0]["address"], PAYER.to_string());
    assert_eq!(discarded[0]["lamportDelta"], "-2000000");
    assert_eq!(discarded[1]["address"], DEST.to_string());
    assert_eq!(discarded[1]["lamportDelta"], "2000000");
    assert_eq!(discarded[1]["before"], Value::Null);
    assert_eq!(trace["nextOffset"], 1);
    let failure = &trace["failure"];
    assert_eq!(failure["stage"], "instruction");
    assert_eq!(failure["rolledBack"], true);
    assert_eq!(failure["instructionIndex"], 1);
    assert_eq!(failure["frame"], 1);
    assert_eq!(failure["programId"], PROGRAM.to_string());
    assert_eq!(failure["lastPc"], frames[1]["lastPc"]);
    assert!(failure["lastLocation"]["statement"].is_string());
    assert!(failure["logEvidence"]
        .to_string()
        .contains("Not enough data"));
    assert!(!failure["decisions"].as_array().unwrap().is_empty());
    assert_eq!(value["innerInstructions"], json!([]));
}

#[test]
fn explains_rent_and_compute_failures_at_their_distinct_stages() {
    use solana_message::{v1, VersionedMessage};
    let bank = Bank::new();
    let result = bank.simulate_ixs(&[transfer(1)]);
    let rent = &result["value"]["trace"]["failure"];
    assert_eq!(rent["stage"], "postExecution");
    assert_eq!(rent["account"], DEST.to_string());
    assert_eq!(rent["observedLamports"], 1);
    assert!(rent["minimumBalance"].as_u64().unwrap() > 1);
    assert!(rent["hint"].as_str().unwrap().contains("1 lamport."));
    assert!(rent.get("frame").is_none());

    let config = v1::TransactionConfig::empty()
        .with_compute_unit_limit(45)
        .with_loaded_accounts_data_size_limit(4096);
    let tx = message(VersionedMessage::V1(
        v1::Message::try_compile_with_config(
            &PAYER,
            &[transfer(1_000_000)],
            Default::default(),
            config,
        )
        .unwrap(),
    ));
    let result = bank.simulate(&["--transaction", &tx, "--replace-recent-blockhash"]);
    let failure = &result["value"]["trace"]["failure"];
    assert_eq!(failure["stage"], "instruction");
    assert_eq!(failure["instructionError"], "ComputationalBudgetExceeded");
    assert!(failure["hint"].as_str().unwrap().contains("45 CU"));
}

#[test]
fn branch_provenance_survives_a_spill_and_is_independent_of_the_trace_page() {
    let bank = Bank::new();
    let input = wire(&[check(vec![0; 7])]);
    let run = |level, limit| {
        bank.simulate(&[
            "--transaction",
            &input,
            "--replace-recent-blockhash",
            "--level",
            level,
            "--max-steps",
            limit,
        ])
    };
    let full = run("full", "20000");
    let trace = &full["value"]["trace"];
    let steps = trace["steps"].as_array().unwrap();
    let branch = steps.iter().find(|e| e["pc"] == 11).unwrap();
    let src = &branch["branch"]["rightSource"];
    assert_eq!(src["field"], "instructionLength");
    assert_eq!(src["bytes"], 8);
    assert_eq!(src["value"], "0x7");
    assert_eq!(branch["branch"]["right"], "7");
    assert_eq!(branch["branch"]["taken"], true);
    let load = &steps[src["step"].as_u64().unwrap() as usize];
    assert_eq!(load["kind"], "load");
    assert_eq!(load["pc"], src["pc"]);
    assert_eq!(load["memory"]["address"], src["address"]);
    assert_eq!(load["memory"]["source"]["field"], src["field"]);
    assert_eq!(load["memory"]["value"], src["value"]);
    let path = run("path", "1");
    let path = &path["value"]["trace"];
    assert_eq!(path["steps"].as_array().unwrap().len(), 1);
    let test = path["failure"]["decisions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["pc"] == 11)
        .unwrap();
    assert_eq!(test["branch"], branch["branch"]);
}

#[test]
fn rpc_account_output_preserves_loaded_zero_balances_and_the_instructions_sysvar() {
    use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
    use solana_instruction::AccountMeta;
    use solana_sdk_ids::{system_program, sysvar};
    let mut bank = Bank::new();
    let instructions = sysvar::instructions::ID;
    bank.data["accounts"][instructions.to_string()] = Value::Null;
    bank.save();
    let mut ix = transfer(0);
    ix.accounts
        .push(AccountMeta::new_readonly(instructions, false));
    let result = bank.simulate(&[
        "--transaction",
        &wire(&[ix.clone(), ix]),
        "--replace-recent-blockhash",
        "--account",
        &DEST.to_string(),
        "--account",
        &instructions.to_string(),
        "--account",
        &PROGRAM.to_string(),
    ]);
    let value = &result["value"];
    assert_eq!(value["err"], Value::Null);
    let accounts = &value["accounts"];
    assert_eq!(accounts[0]["lamports"], 0);
    assert_eq!(accounts[0]["rentEpoch"], json!(u64::MAX));
    assert_eq!(accounts[0]["owner"], system_program::ID.to_string());
    assert_eq!(accounts[0]["data"], json!(["", "base64"]));
    assert_eq!(accounts[1]["owner"], sysvar::ID.to_string());
    let bytes = BASE64
        .decode(accounts[1]["data"][0].as_str().unwrap())
        .unwrap();
    assert_eq!(&bytes[..2], &2u16.to_le_bytes());
    assert_eq!(&bytes[bytes.len() - 2..], &1u16.to_le_bytes());
    assert_eq!(accounts[2], bank.data["accounts"][PROGRAM.to_string()]);
    let changes = value["trace"]["accountChanges"].as_array().unwrap();
    assert_eq!(changes.len(), 1);
    assert_eq!(changes[0]["address"], PAYER.to_string());
}

#[test]
fn validation_is_separate_from_charged_load_failures() {
    let bank = Bank::new();
    let tx = &wire(&[sum(4, 5)]);
    let expired = bank.simulate(&["--transaction", tx]);
    let stale = &expired["value"];
    assert_eq!(stale["err"], "BlockhashNotFound");
    assert_eq!(stale["fee"], Value::Null);
    assert_eq!(stale["preBalances"], stale["postBalances"]);
    assert_eq!(stale["preBalances"][0], FUNDS);
    assert_eq!(stale["innerInstructions"], Value::Null);
    assert_eq!(stale["trace"]["failure"]["stage"], "validation");
    assert_eq!(stale["trace"]["frames"], json!([]));
    let signature = bank.simulate(&["--transaction", tx, "--sig-verify"]);
    assert_eq!(signature["value"]["err"], "SignatureFailure");
    for key in [
        "preBalances",
        "postBalances",
        "preTokenBalances",
        "postTokenBalances",
        "innerInstructions",
        "fee",
    ] {
        assert!(signature["value"][key].is_null());
    }
    let missing = bank.simulate_ixs(&[solana_instruction::Instruction::new_with_bytes(
        DEST,
        &[],
        vec![],
    )]);
    assert_eq!(missing["value"]["err"], "ProgramAccountNotFound");
    assert_eq!(missing["value"]["postBalances"][0], FUNDS - 5000);
    assert_eq!(missing["value"]["fee"], 5000);
    assert_eq!(
        missing["value"]["trace"]["failure"]["stage"],
        "accountLoading"
    );
    assert_eq!(
        missing["value"]["trace"]["failure"]["programId"],
        DEST.to_string()
    );
    assert_eq!(missing["value"]["trace"]["failure"]["instructionIndex"], 0);
    assert_eq!(missing["value"]["innerInstructions"], Value::Null);
    let mut bank = bank;
    bank.data["accounts"][PAYER.to_string()] = Value::Null;
    bank.save();
    let missing = bank.simulate(&[]);
    assert_eq!(missing["value"]["err"], "InvalidAccountForFee");
    assert_eq!(missing["value"]["fee"], Value::Null);
}

#[test]
fn levels_and_filters_only_change_the_explanation() {
    let bank = Bank::new();
    let result = bank.simulate(&["--max-steps", "4"]);
    let path = &result["value"]["trace"];
    let page = bank.simulate(&["--offset", "2", "--max-steps", "2"]);
    assert_eq!(
        page["value"]["trace"]["steps"]
            .as_array()
            .unwrap()
            .as_slice(),
        &path["steps"].as_array().unwrap()[2..4]
    );
    let mut plain = result["value"].clone();
    plain.as_object_mut().unwrap().remove("trace");
    for opts in [
        &["--level", "summary"],
        &["--level", "calls"],
        &["--program-id", &DEST.to_string()],
        &["--instruction-index", "1"],
        &["--frame", "1"],
        &["--pc", "999999"],
    ] {
        let mut value = bank.simulate(opts)["value"].take();
        let trace = value.as_object_mut().unwrap().remove("trace").unwrap();
        assert_eq!(value, plain);
        match trace["level"].as_str().unwrap() {
            "summary" => assert!(trace.get("frames").is_none()),
            "calls" => {
                assert_eq!(trace["frames"][0]["lastPc"], path["frames"][0]["lastPc"]);
                assert!(trace.get("steps").is_none());
            }
            _ => {
                assert_eq!(trace["matchingSteps"], 0);
                assert_eq!(trace["stepCount"], path["stepCount"]);
            }
        }
    }
}

#[test]
fn scopes_pc_visits_to_one_invocation_without_renumbering() {
    let bank = Bank::new();
    let tx = wire(&[sum(1337, 0), sum(0, 1)]);
    let run = |extra: &[&str]| {
        let mut args = vec!["--transaction", &tx, "--replace-recent-blockhash"];
        args.extend_from_slice(extra);
        bank.simulate(&args)
    };
    let full = run(&["--level", "full"]);
    let trace = &full["value"]["trace"];
    let all = trace["steps"].as_array().unwrap();
    let visits: Vec<_> = all.iter().filter(|e| e["pc"] == 51).collect();
    assert_eq!(visits.len(), 2);
    assert_ne!(visits[0]["branch"]["taken"], visits[1]["branch"]["taken"]);
    let both = run(&[
        "--program-id",
        &PROGRAM.to_string(),
        "--pc",
        "51",
        "--level",
        "full",
    ]);
    assert_eq!(both["value"]["trace"]["steps"], json!(visits));
    let single = run(&["--frame", "1", "--pc", "51", "--level", "full"]);
    let selected = &single["value"]["trace"];
    assert_eq!(selected["frames"], trace["frames"]);
    assert_eq!(selected["stepCount"], trace["stepCount"]);
    assert_eq!(selected["steps"], json!([visits[1]]));
    assert_eq!(selected["filters"]["frame"], 1);
    assert_eq!(selected["filters"]["pc"], 51);
    // A PC request can also find a load outside the usual path events.
    let load = all
        .iter()
        .find(|e| e["frame"] == 1 && e["kind"] == "load")
        .unwrap();
    let result = run(&["--frame", "1", "--pc", &load["pc"].to_string()]);
    assert_eq!(result["value"]["trace"]["steps"][0]["step"], load["step"]);
    assert_eq!(
        result["value"]["trace"]["steps"][0]["memory"],
        load["memory"]
    );
}

#[test]
fn upgrading_a_program_becomes_visible_in_the_next_slot() {
    use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
    let mut bank = Bank::new();
    let slot = bank.data["context"]["slot"].as_u64().unwrap();
    let data = &mut bank.data["accounts"][bank.programdata.to_string()]["data"][0];
    let mut bytes = BASE64.decode(data.as_str().unwrap()).unwrap();
    // Loader-v3 ProgramData has an enum tag followed by the deployment slot.
    bytes[4..12].copy_from_slice(&slot.to_le_bytes());
    *data = json!(BASE64.encode(bytes));
    bank.save();
    let run = bank.simulate(&[]);
    assert!(run["value"]["err"].is_object());
    assert_eq!(run["value"]["trace"]["stepCount"], 0);
    assert!(!run["value"]["logs"].to_string().contains("You win"));
}

#[test]
fn rejects_partial_banks_and_corrupt_or_incompatible_input() {
    let mut bank = Bank::new();
    let tx = bank.data["transaction"].as_str().unwrap();
    let malformed = format!("{}abcd", tx);
    for opts in [
        &["--min-context-slot", "18446744073709551615"][..],
        &["--transaction", &malformed],
        &["--transaction", "not a transaction"],
        &["--commitment", "processed"],
        &["--max-steps", "0"],
        &["--sig-verify", "--replace-recent-blockhash"],
        &["--transaction", tx, "--transaction-file", "-"],
        &["--rpc-url", "file:///tmp/invalid"],
    ] {
        let output = bank.command("simulate").args(opts).output().unwrap();
        assert!(!output.status.success(), "{opts:?}");
        assert!(output.stdout.is_empty());
    }
    let original = bank.data.clone();
    for key in [PROGRAM, bank.programdata, solana_sdk_ids::sysvar::clock::ID] {
        bank.data = original.clone();
        bank.data["accounts"]
            .as_object_mut()
            .unwrap()
            .remove(&key.to_string());
        bank.save();
        let output = bank.command("simulate").output().unwrap();
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains(&key.to_string()));
    }
    bank.data = original;
    bank.data["context"]["slot"] = json!(1);
    bank.save();
    assert!(!bank.command("simulate").output().unwrap().status.success());
}

#[test]
fn debugger_stops_before_the_branch_and_can_read_registers_and_memory() {
    use std::{io::Write, process::Stdio};
    let bank = Bank::new();
    let reference = bank.simulate(&[]);
    let line = reference["value"]["trace"]["programs"][PROGRAM.to_string()]["sources"]["51"]
        ["line"]
        .as_u64()
        .unwrap();
    let mut child = bank
        .command("debug")
        .arg("--json")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    write!(
        child.stdin.take().unwrap(),
        "b @{line}\nbreaks\nc\nregs\nx r10-32 16\ninput\naccounts\nlist\ns\nd 51\nq\n"
    )
    .unwrap();
    let output = child.wait_with_output().unwrap();
    let prompt = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{prompt}");
    for stop in [
        "Breakpoint set",
        "PC 51",
        "1337",
        "PC 52",
        "r10",
        "0x",
        "pseudocode.c",
        "3205000007000000",
        "0 instruction accounts",
    ] {
        assert!(prompt.contains(stop), "missing {stop} in {prompt}");
    }
    assert_eq!(
        serde_json::from_slice::<Value>(&output.stdout).unwrap(),
        reference
    );
}

#[test]
fn debugger_reads_live_instruction_accounts_after_a_transfer() {
    use solana_instruction::AccountMeta;
    use std::{io::Write, process::Stdio};
    let bank = Bank::new();
    let mut check = sum(2, 3);
    check.accounts = vec![
        AccountMeta::new(PAYER, true),
        AccountMeta::new_readonly(PAYER, true),
        AccountMeta::new(DEST, false),
        AccountMeta::new_readonly(PROGRAM, false),
    ];
    let input = wire(&[transfer(1_000_000), check]);
    let mut child = bank
        .command("debug")
        .args([
            "--transaction",
            &input,
            "--replace-recent-blockhash",
            "--json",
            "--break-at",
            &format!("{PROGRAM}:51"),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    writeln!(
        child.stdin.take().unwrap(),
        "input 4 4\naccounts\naccount 3 4 16\naccount 4\naccount 0 0 1\nq"
    )
    .unwrap();
    let out = child.wait_with_output().unwrap();
    let prompt = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{prompt}");
    for expected in [
        "03000000",
        "4 instruction accounts",
        "same as [0]",
        "8995000 lamports",
        "1000000 lamports",
        &hex::encode(&bank.programdata.as_ref()[..16]),
        &solana_sdk_ids::bpf_loader_upgradeable::ID.to_string(),
        "account index outside this invocation",
        "read exceeds data length",
    ] {
        assert!(prompt.contains(expected), "missing {expected} in {prompt}");
    }
    let result = serde_json::from_slice::<Value>(&out.stdout).unwrap();
    assert!(result["value"]["err"].is_null());
}

#[test]
fn debugger_seeks_an_exact_step_or_the_failed_invocation_on_the_same_bank() {
    let bank = Bank::new();
    let tx = wire(&[sum(1330, 7), check(vec![0; 1])]);
    let options = [
        "--transaction",
        &tx,
        "--replace-recent-blockhash",
        "--max-steps",
        "20000",
    ];
    let reference = bank.simulate(&options);
    let failure = &reference["value"]["trace"]["failure"];
    assert_eq!(failure["instructionIndex"], 1);
    let test = failure["decisions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["pc"] == 11)
        .unwrap();
    let step = test["step"].as_u64().unwrap().to_string();
    let last = failure["lastPc"].as_u64().unwrap();
    for (args, pc) in [
        (vec!["--break-step", step.as_str()], 11),
        (vec!["--break-on-error"], last),
    ] {
        let out = bank
            .command("debug")
            .args(options)
            .args(args)
            .arg("--json")
            .output()
            .unwrap();
        let prompt = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{prompt}");
        assert!(
            prompt.contains(&format!("Reached ix 1  f1  {PROGRAM}  PC {pc}.")),
            "{prompt}"
        );
        assert!(prompt.contains("All registers match the trace."));
        assert_eq!(
            serde_json::from_slice::<Value>(&out.stdout).unwrap(),
            reference
        );
    }
    let past = bank
        .command("debug")
        .args(["--break-step", "999999"])
        .output()
        .unwrap();
    assert!(!past.status.success());
    assert!(String::from_utf8_lossy(&past.stderr).contains("outside this transaction"));
    let success = bank
        .command("debug")
        .arg("--break-on-error")
        .output()
        .unwrap();
    assert!(success.status.success());
    assert!(String::from_utf8_lossy(&success.stderr).contains("Transaction succeeded"));
    let native = bank
        .command("debug")
        .args([
            "--break-on-error",
            "--transaction",
            &wire(&[transfer(FUNDS)]),
            "--replace-recent-blockhash",
        ])
        .output()
        .unwrap();
    assert!(native.status.success());
    assert!(String::from_utf8_lossy(&native.stderr).contains("no sBPF instruction"));
}

#[test]
fn debugger_can_start_at_a_named_program_or_specific_pc_and_resume_on_eof() {
    use std::{io::Write, process::Stdio};
    let bank = Bank::new();
    let expected = bank.simulate(&["--level", "summary"]);
    let mut child = bank
        .command("debug")
        .args([
            "--break-at",
            &format!("{PROGRAM}:51"),
            "--level",
            "summary",
            "--json",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    writeln!(
        child.stdin.take().unwrap(),
        "bt\nx r99 20\nx r1 257\nhandlers\ns"
    )
    .unwrap();
    let output = child.wait_with_output().unwrap();
    let stops = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stops}");
    assert!(stops.contains(&format!("#1 {PROGRAM}  PC 51")), "{stops}");
    assert!(stops.contains("unknown register"));
    assert!(stops.contains("read 1..256 bytes"));
    assert!(stops.contains("PC 52"));
    assert_eq!(
        serde_json::from_slice::<Value>(&output.stdout).unwrap(),
        expected
    );
    let output = bank
        .command("debug")
        .args(["--break-at", &PROGRAM.to_string(), "--json"])
        .output()
        .unwrap();
    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("entrypoint"));
    for invalid in [
        format!("{PROGRAM}:53"),
        format!("{PROGRAM}:no_handler"),
        DEST.to_string(),
    ] {
        let output = bank
            .command("debug")
            .args(["--break-at", &invalid])
            .output()
            .unwrap();
        assert!(!output.status.success(), "accepted {invalid}");
    }
}

#[test]
fn resolves_writable_lookups_and_rejects_not_yet_active_indexes() {
    use solana_account::Account;
    use solana_address::Address;
    use solana_address_lookup_table_interface::state::{AddressLookupTable, LookupTableMeta};
    use solana_message::{v0, AddressLookupTableAccount, VersionedMessage};
    let mut bank = Bank::new();
    let table = Address::new_from_array([5; 32]);
    let addresses = vec![DEST];
    let tx = v0::Message::try_compile(
        &PAYER,
        &[transfer(1_000_000)],
        &[AddressLookupTableAccount {
            key: table,
            addresses: addresses.clone(),
        }],
        Default::default(),
    )
    .unwrap();
    let tx = message(VersionedMessage::V0(tx));
    let table_data = |slot| {
        let table_account = AddressLookupTable {
            meta: LookupTableMeta {
                last_extended_slot: slot,
                ..LookupTableMeta::default()
            },
            addresses: addresses.clone().into(),
        };
        encoded(
            &Account {
                lamports: 10_000_000,
                owner: solana_sdk_ids::address_lookup_table::ID,
                data: table_account.serialize_for_tests().unwrap(),
                ..Account::default()
            },
            &table,
        )
    };
    bank.data["accounts"][table.to_string()] = table_data(0);
    bank.save();
    let args = [
        "--transaction",
        &tx,
        "--replace-recent-blockhash",
        "--account",
        &DEST.to_string(),
    ];
    let value = &bank.simulate(&args)["value"];
    assert_eq!(value["err"], Value::Null);
    assert_eq!(
        value["loadedAddresses"],
        json!({"writable":[DEST.to_string()], "readonly":[]})
    );
    assert_eq!(value["accounts"][0]["lamports"], 1_000_000);
    assert_eq!(value["postBalances"][2], 1_000_000);
    assert_eq!(value["trace"]["transactionVersion"], 0);
    assert_eq!(
        value["trace"]["accountKeys"][2]["lookup"],
        json!({
            "table":table.to_string(),"index":0,"writable":true
        })
    );
    let slot = bank.data["context"]["slot"].as_u64().unwrap();
    for account in [
        table_data(slot),
        Value::Null,
        bank.data["accounts"][PROGRAM.to_string()].clone(),
    ] {
        bank.data["accounts"][table.to_string()] = account;
        bank.save();
        let output = bank.command("simulate").args(args).output().unwrap();
        assert!(!output.status.success());
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(
            error.contains("lookup table") && error.contains(&table.to_string()),
            "{error}"
        );
    }
}

#[test]
fn validates_and_advances_a_durable_nonce_on_a_failed_transaction() {
    use solana_account::Account;
    use solana_hash::Hash;
    use solana_instruction::{AccountMeta, Instruction};
    use solana_message::{Message, VersionedMessage};
    use solana_nonce::{
        state::{DurableNonce, State},
        versions::Versions,
    };
    use solana_sdk_ids::{system_program, sysvar};
    let mut bank = Bank::new();
    let nonce = DurableNonce::from_blockhash(&Hash::new_from_array([12; 32]));
    let account = Account {
        lamports: FUNDS,
        rent_epoch: u64::MAX,
        data: wincode::serialize(&Versions::new(State::new_initialized(&PAYER, nonce, 5000)))
            .unwrap(),
        ..Account::default()
    };
    bank.data["accounts"][DEST.to_string()] = encoded(&account, &DEST);
    bank.save();
    let advance = Instruction::new_with_bytes(
        system_program::ID,
        &4u32.to_le_bytes(),
        vec![
            AccountMeta::new(DEST, false),
            AccountMeta::new_readonly(sysvar::recent_blockhashes::ID, false),
            AccountMeta::new_readonly(PAYER, true),
        ],
    );
    let tx = |ixs: &[Instruction]| {
        message(VersionedMessage::Legacy(Message::new_with_blockhash(
            ixs,
            Some(&PAYER),
            nonce.as_hash(),
        )))
    };
    let success = bank.simulate(&["--transaction", &tx(&[advance.clone(), sum(1, 2)])]);
    assert_eq!(success["value"]["err"], Value::Null);
    let failed = bank.simulate(&["--transaction", &tx(&[advance, check(vec![])])]);
    assert_eq!(
        failed["value"]["err"],
        json!({"InstructionError":[1, "InvalidInstructionData"]})
    );
    let changes = &failed["value"]["trace"]["accountChanges"];
    assert_eq!(changes.as_array().unwrap().len(), 2);
    assert_eq!(changes, &success["value"]["trace"]["accountChanges"]);
    assert_eq!(changes[1]["address"], DEST.to_string());
    assert!(changes[1]["firstDataChange"].is_object());
}

#[test]
fn blockhash_queue_reserves_forwarding_delay_with_inclusive_max_age() {
    use solana_account::Account;
    use solana_hash::Hash;
    use solana_message::{Message, VersionedMessage};
    use solana_sdk_ids::sysvar;
    let mut bank = Bank::new();
    let hashes = (0u8..150)
        .map(|i| Hash::new_from_array([i + 1; 32]))
        .collect::<Vec<_>>();
    #[allow(deprecated)]
    let data = {
        use solana_sysvar::recent_blockhashes::{IterItem, RecentBlockhashes};
        let recent = RecentBlockhashes::from_iter(
            hashes
                .iter()
                .enumerate()
                .map(|(age, hash)| IterItem(1000 - age as u64, hash, 5000)),
        );
        wincode::serialize(&recent).unwrap()
    };
    let key = sysvar::recent_blockhashes::ID;
    bank.data["latest"]["blockhash"] = json!(hashes[0].to_string());
    bank.data["accounts"][key.to_string()] = encoded(
        &Account {
            owner: sysvar::ID,
            lamports: 1,
            data,
            ..Account::default()
        },
        &key,
    );
    bank.save();
    for (age, err) in [
        (0, Value::Null),
        (144, Value::Null),
        (145, json!("BlockhashNotFound")),
    ] {
        let tx = message(VersionedMessage::Legacy(Message::new_with_blockhash(
            &[transfer(1_000_000)],
            Some(&PAYER),
            &hashes[age],
        )));
        let value = &bank.simulate(&["--transaction", &tx])["value"];
        assert_eq!(value["err"], err);
        assert!(value["replacementBlockhash"].is_null());
    }
}

#[test]
fn stream_includes_every_matching_step_even_on_a_small_tail_page() {
    let bank = Bank::new();
    let output = bank.dir.path().join("complete");
    let trace = &bank.simulate(&[
        "--tail",
        "--level",
        "full",
        "--max-steps",
        "3",
        "--export-steps",
        "--out-dir",
        output.to_str().unwrap(),
    ])["value"]["trace"];
    let lines = fs::read_to_string(output.join("steps.jsonl")).unwrap();
    let all = lines
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(trace["matchingSteps"], all.len());
    assert_eq!(trace["offset"], all.len() - 3);
    assert!(trace["nextOffset"].is_null());
    for (index, row) in all.iter().enumerate() {
        assert_eq!(row["step"], index);
        assert_eq!(row["programId"], PROGRAM.to_string());
        assert_eq!(row["instructionIndex"], 0);
        assert_eq!(row["location"]["pc"], row["pc"]);
    }
    let last = all.last().unwrap();
    assert_eq!(last["kind"], "return");
    assert_eq!(last["pc"], trace["steps"][2]["pc"]);
    assert_eq!(last["registers"], trace["steps"][2]["registers"]);
    let wide = all.iter().find(|s| s["pc"] == 52).unwrap();
    assert_eq!(
        wide["location"]["instructionHex"].as_str().unwrap().len(),
        32
    );
}

#[test]
fn version_one_is_decoded_with_its_own_wire_layout_and_feature_gated() {
    use solana_message::{v1, VersionedMessage};
    let mut bank = Bank::new();
    let gate = agave_feature_set::enable_tx_v1::ID.to_string();
    let tx = message(VersionedMessage::V1(
        v1::Message::try_compile_with_config(
            &PAYER,
            &[transfer(1_000_000)],
            Default::default(),
            v1::TransactionConfig::empty(),
        )
        .unwrap(),
    ));
    let args = ["--transaction", &tx, "--replace-recent-blockhash"];
    bank.data["features"]["active"]
        .as_object_mut()
        .unwrap()
        .remove(&gate);
    bank.save();
    let rejected = bank.command("simulate").args(args).output().unwrap();
    assert!(!rejected.status.success());
    assert!(String::from_utf8_lossy(&rejected.stderr).contains("v1 is inactive"));
    bank.data["features"]["active"][&gate] = json!(1);
    bank.save();
    let no_budget = bank.simulate(&args);
    assert_eq!(
        no_budget["value"]["err"],
        "MaxLoadedAccountsDataSizeExceeded"
    );
    assert_eq!(no_budget["value"]["loadedAccountsDataSize"], 0);
    assert_eq!(no_budget["value"]["fee"], 5000);
    let config = v1::TransactionConfig::empty()
        .with_priority_fee(333)
        .with_compute_unit_limit(200_000)
        .with_loaded_accounts_data_size_limit(4096);
    let tx = message(VersionedMessage::V1(
        v1::Message::try_compile_with_config(
            &PAYER,
            &[transfer(1_000_000)],
            Default::default(),
            config,
        )
        .unwrap(),
    ));
    let result = bank.simulate(&["--transaction", &tx, "--replace-recent-blockhash"]);
    assert_eq!(result["value"]["err"], Value::Null);
    assert_eq!(result["value"]["postBalances"][1], 1_000_000);
    assert_eq!(result["value"]["fee"], 5333);
    assert_eq!(
        result["value"]["trace"]["budget"]["priorityFeeLamports"],
        333
    );
}
