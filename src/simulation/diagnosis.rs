//! Attribute an error to its invocation. Keep runtime results, optional
//! program messages and static recognizer predictions distinct.
use super::{fork::Snapshot, inspect::Frame, programs::Programs, runtime::Execution, steps::Step};
use crate::reverse::decompiler::semantic::AnnotationKind;
use serde_json::{json, Value};
use solana_address::Address;
use solana_message::AccountKeys;
use solana_transaction::versioned::VersionedTransaction;
use solana_transaction_error::TransactionError;
use std::collections::{BTreeMap, BTreeSet};

fn known_error(program: &Address, code: u32) -> Option<Value> {
    fn describe(error: impl std::fmt::Debug + std::fmt::Display) -> Value {
        json!({"name":format!("{error:?}"), "message":error.to_string()})
    }
    if program == &solana_sdk_ids::system_program::ID {
        Some(describe(
            solana_system_interface::error::SystemError::try_from(code).ok()?,
        ))
    } else if program == &spl_token_interface::ID {
        Some(describe(
            spl_token_interface::error::TokenError::try_from(code).ok()?,
        ))
    } else if program == &spl_token_2022_interface::ID {
        Some(describe(
            spl_token_2022_interface::error::TokenError::try_from(code).ok()?,
        ))
    } else {
        None
    }
}

fn panic_source(reason: &str) -> Option<Value> {
    let (file, position) = reason
        .strip_prefix("SBF program Panicked in ")?
        .rsplit_once(" at ")?;
    let (line, column) = position.split_once(':')?;
    Some(
        json!({"file":file, "line":line.parse::<u64>().ok()?, "column":column.parse::<u64>().ok()?}),
    )
}

fn anchor_log(line: &str, code: u64) -> Option<Value> {
    let line = line.strip_prefix("Program log: AnchorError")?;
    let (origin, rest) = line.split_once("Error Code: ")?;
    let (name, rest) = rest.split_once(". Error Number: ")?;
    let (number, message) = rest.split_once(". Error Message: ")?;
    if number.parse::<u64>().ok()? != code {
        return None;
    }
    let mut log = json!({"code":code,"name":name,"message":message});
    if let Some(account) = origin.trim().strip_prefix("caused by account: ") {
        log["account"] = json!(account.trim_end_matches('.'));
    } else if let Some(source) = origin.trim().strip_prefix("thrown in ") {
        log["source"] = json!(source.trim_end_matches('.'));
    }
    Some(log)
}

fn created_address(frame: &Frame) -> Option<&str> {
    if frame.program_id != solana_sdk_ids::system_program::ID {
        return None;
    }
    let ix = &frame.decoded.as_ref()?.parsed;
    if !matches!(
        ix["type"].as_str()?,
        "createAccount" | "createAccountWithSeed"
    ) {
        return None;
    }
    ix["info"]["newAccount"].as_str()
}

/// Use only successful System calls for the very same account. In particular,
/// an inner account creation can succeed even though its caller later fails.
fn account_in_use(
    report: &mut Value,
    frame: &Frame,
    frames: &[Frame],
    timeline: &BTreeMap<usize, Value>,
    fork: &Snapshot,
) {
    let Some(address) = created_address(frame) else {
        return;
    };
    report["account"] = json!(address);
    let earlier = frames
        .iter()
        .take_while(|f| f.id != frame.id)
        .filter(|f| {
            f.last_log.is_some() && f.failure.is_none() && created_address(f) == Some(address)
        })
        .last();
    if let Some(previous) = earlier {
        report["earlierCreation"] = json!({
            "instructionIndex":previous.instruction_index, "frame":previous.id,
            "callerStep":timeline.get(&previous.id).and_then(|f| f.get("callerStep")),
        });
        report["hint"] = json!(format!(
            "Instruction {} (frame {}) already created this account. Instruction {} (frame {}) tried to create it again.",
            previous.instruction_index, previous.id, frame.instruction_index, frame.id
        ));
    } else if let Some(account) = address
        .parse::<Address>()
        .ok()
        .and_then(|key| fork.accounts.get(&key)?.as_ref())
    {
        report["hint"] = json!(format!(
            "The address already had {} lamports and {} data bytes before this transaction. Its owner was {}.",
            account.lamports, account.data.len(), account.owner,
        ));
    }
}

/// An error converter may run on an internal path that later recovers.
/// Only present matching, actually visited PCs as candidate origins.
fn matching_sites(frame: &Frame, run: &Execution, programs: &Programs, code: u64) -> Vec<Value> {
    let Some(listing) = programs
        .get(&frame.program_id)
        .and_then(|p| p.listing.as_deref())
    else {
        return Vec::new();
    };
    let image = &run.capture.images[&frame.program_id];
    let mut found = BTreeSet::new();
    frame.registers.iter().rev().filter_map(|regs| {
        let step = Step { image, listing:Some(listing), regs, next:None };
        let annotation = step.site()?.annotations.iter().find(|a| match &a.operation {
            AnnotationKind::AnchorError { code: n, .. } | AnnotationKind::RequireAccount { error: Some(n), .. } => *n == code,
            _ => false,
        })?;
        if !found.insert(step.pc()) { return None }
        Some(json!({"location":step.location(), "recognizer":annotation.recognizer, "confidence":annotation.confidence}))
    }).take(8).collect()
}

/// Runtime error messages can be absent when logs have been truncated.
/// In that case the top-level failing instruction is still known.
pub fn origin(frames: &[Frame], index: usize) -> Option<&Frame> {
    frames
        .iter()
        .filter(|f| f.instruction_index == index && (f.parent.is_none() || f.failure.is_some()))
        .max_by_key(|f| f.depth)
}

/// Do not blame the last completed program for errors outside instruction
/// execution, e.g. invalid blockhash, insufficient fee or post-execution rent.
pub fn explain(
    run: &Execution,
    timeline: &BTreeMap<usize, Value>,
    tx: &VersionedTransaction,
    keys: &AccountKeys,
    programs: &Programs,
    fork: &Snapshot,
) -> Value {
    use TransactionError::*;
    let Some(error) = &run.error else {
        return Value::Null;
    };
    let mut report = json!({
        "stage": if run.capture.entered { "postExecution" }
            else if run.fee.is_some() { "accountLoading" } else { "validation" },
        "message": error.to_string(),
        "chargedFeeLamports":run.fee,
        "rolledBack":run.capture.entered,
    });
    let payer = tx.message.static_account_keys()[0];
    match error {
        InstructionError(index, error) => {
            let index = *index as usize;
            report["instructionIndex"] = json!(index);
            report["instructionError"] = json!(error);
            let frames = &run.capture.frames;
            let Some(origin) = origin(frames, index) else {
                // For example, invalid compute budget instructions can fail
                // while the message is still being processed.
                if let Some(ix) = tx.message.instructions().get(index) {
                    report["programId"] = json!(keys
                        .get(ix.program_id_index as usize)
                        .map(ToString::to_string));
                }
                return report;
            };
            report["stage"] = json!("instruction");
            report["frame"] = json!(origin.id);
            report["programId"] = json!(origin.program_id.to_string());
            if let Some(ix) = &origin.decoded {
                report["decoded"] = json!(ix);
            }
            report["runtimeReason"] = json!(origin.failure);
            report["lastPc"] = json!(origin.last_pc);
            if let Some(details) = timeline.get(&origin.id) {
                for key in [
                    "lastLocation",
                    "lastStep",
                    "lastMemory",
                    "lastBranch",
                    "activeCalls",
                    "decisions",
                    "callerPc",
                    "callerStep",
                    "callerLocation",
                ] {
                    if let Some(value) = details.get(key) {
                        report[key] = value.clone()
                    }
                }
            }
            let mut stack = Vec::new();
            let mut frame = Some(origin);
            while let Some(f) = frame {
                let mut entry = json!({"frame": f.id, "programId":f.program_id.to_string(), "lastPc":f.last_pc});
                if let Some(details) = timeline.get(&f.id) {
                    for key in ["callerPc", "callerStep", "lastStep"] {
                        if let Some(value) = details.get(key) {
                            entry[key] = value.clone()
                        }
                    }
                }
                stack.push(entry);
                frame = f.parent.and_then(|id| frames.iter().find(|f| f.id == id));
            }
            stack.reverse();
            report["invocationStack"] = json!(stack);
            // Program messages are evidence, not trusted runtime error codes.
            let messages: Vec<_> = origin
                .message_indexes
                .iter()
                .map(|&i| run.meta.logs[i].as_str())
                .collect();
            report["logEvidence"] = json!(&messages[messages.len().saturating_sub(8)..]);
            if let Some(source) = origin.failure.as_deref().and_then(panic_source) {
                report["panicSource"] = source;
            }
            if report["instructionError"] == "ComputationalBudgetExceeded" {
                if let Some(budget) = &run.budget {
                    report["hint"] = json!(format!(
                        "The runtime exhausted its compute budget at instruction {index}. The transaction limit was {} CU and the meter reported {} CU consumed.",
                        budget.compute_unit_limit, run.meta.compute_units_consumed
                    ));
                }
            }
            if let Some(code) = report["instructionError"]["Custom"].as_u64() {
                report["customCodeHex"] = json!(format!("0x{code:x}"));
                if let Some(decoded) = known_error(&origin.program_id, code as u32) {
                    report["knownError"] = decoded;
                }
                if report["knownError"]["name"] == "AccountAlreadyInUse" {
                    account_in_use(&mut report, origin, frames, timeline, fork);
                }
                if let Some(anchor) = messages
                    .iter()
                    .rev()
                    .find_map(|line| anchor_log(line, code))
                {
                    report["anchorLog"] = anchor;
                }
                let sites = matching_sites(origin, run, programs, code);
                if !sites.is_empty() {
                    report["inferredErrorSites"] = Value::Array(sites);
                }
            }
        }
        MaxLoadedAccountsDataSizeExceeded => {
            report["hint"] = json!("The transaction exceeded its loaded account data limit, including program data and table overhead. Check the transaction budget. Omitted v1 limits default to zero.");
        }
        ProgramAccountNotFound | InvalidProgramForExecution => {
            use solana_program_runtime::program_cache_entry::ProgramCacheEntryOwner;
            // Reproduce the loader's ordered program-key check. Supplying
            // the address is useful even before the VM has a first PC.
            let checks_flag = !fork
                .features
                .active
                .contains_key(&agave_feature_set::remove_accounts_executable_flag_checks::ID);
            for (index, ix) in tx.message.instructions().iter().enumerate() {
                let Some(key) = keys.get(ix.program_id_index as usize) else {
                    continue;
                };
                if *key == solana_sdk_ids::native_loader::ID {
                    continue;
                }
                let account = fork.accounts.get(key).and_then(Option::as_ref);
                let matches = match (error, account) {
                    (ProgramAccountNotFound, None) => true,
                    (InvalidProgramForExecution, Some(a)) => {
                        (checks_flag && !a.executable)
                            || ProgramCacheEntryOwner::try_from(&a.owner).is_err()
                    }
                    _ => false,
                };
                if matches {
                    report["instructionIndex"] = json!(index);
                    report["programId"] = json!(key.to_string());
                    report["owner"] = json!(account.map(|a| a.owner.to_string()));
                    report["hint"] = json!(if account.is_none() {
                        "The program account is absent in this bank. Check the cluster, slot and program ID."
                    } else {
                        "This address is not a runnable program. Check its owner and the program ID in the instruction."
                    });
                    break;
                }
            }
        }
        AccountLoadedTwice => {
            let mut first_index = BTreeMap::new();
            for (index, key) in keys.iter().enumerate() {
                if let Some(first) = first_index.insert(key, index) {
                    report["account"] = json!(key.to_string());
                    report["duplicateIndexes"] = json!([first, index]);
                    break;
                }
            }
        }
        DuplicateInstruction(index) => {
            report["instructionIndex"] = json!(index);
            report["hint"] = json!("The transaction sets a compute budget option more than once.");
        }
        TooManyAccountLocks => {
            report["accountCount"] = json!(keys.len());
            report["hint"] = json!("The resolved account count exceeds the bank's lock limit. Lookup table entries also count.");
        }
        BlockhashNotFound => {
            report["hint"] = json!("The blockhash is outside the captured recent queue and no valid durable nonce was found. Use replaceRecentBlockhash for a fresh unsigned replay.");
        }
        SignatureFailure => {
            report["hint"] = json!("The signatures do not verify against this message. Only disable sigVerify for unsigned simulation.");
        }
        InsufficientFundsForFee | InvalidAccountForFee | AccountNotFound => {
            report["feePayer"] = json!(payer.to_string());
            let account = fork.accounts.get(&payer).and_then(Option::as_ref);
            report["payerLamports"] = json!(account.map_or(0, |a| a.lamports));
            report["owner"] = json!(account.map(|a| a.owner.to_string()));
            report["hint"] = json!("Check that the fee payer is funded, is system-owned or a nonce account, and can pay the transaction fee.");
        }
        InvalidAddressLookupTableData
        | InvalidAddressLookupTableIndex
        | InvalidAddressLookupTableOwner
        | AddressLookupTableNotFound => {
            report["lookupTables"] = json!(tx
                .message
                .address_table_lookups()
                .unwrap_or_default()
                .iter()
                .map(|l| l.account_key.to_string())
                .collect::<Vec<_>>());
        }
        InsufficientFundsForRent { account_index } => {
            if let Some(key) = keys.get(*account_index as usize) {
                report["account"] = json!(key.to_string());
                if let (Some(Some(observed)), Ok(rent)) = (
                    run.capture.observed.get(key),
                    super::fork::rent(&fork.accounts),
                ) {
                    let len = observed.data.len();
                    if let Some(required) = rent.try_minimum_balance(len) {
                        report["minimumBalance"] = json!(required);
                        report["observedLamports"] = json!(observed.lamports);
                        report["hint"] = json!(format!(
                            "Before rollback this account held {} {}. Rent exemption for {len} bytes at this slot requires {required} lamports.",
                            observed.lamports, if observed.lamports == 1 { "lamport" } else { "lamports" },
                        ));
                    }
                }
            }
        }
        ProgramExecutionTemporarilyRestricted { account_index } => {
            report["account"] = json!(keys.get(*account_index as usize).map(ToString::to_string));
        }
        _ => {}
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn respects_program_identity_and_reported_error_number() {
        let message = "Program log: AnchorError caused by account: mint. Error Code: ConstraintSeeds. Error Number: 2006. Error Message: A seeds constraint was violated.";
        let detail = anchor_log(message, 2006).unwrap();
        assert_eq!(detail["name"], "ConstraintSeeds");
        assert_eq!(detail["account"], "mint");
        assert!(anchor_log(message, 6000).is_none());
        assert!(known_error(&Address::new_from_array([44; 32]), 0).is_none());
        assert_eq!(
            known_error(&solana_sdk_ids::system_program::ID, 0).unwrap()["name"],
            "AccountAlreadyInUse"
        );
        assert_eq!(
            known_error(&spl_token_interface::ID, 1).unwrap()["name"],
            "InsufficientFunds"
        );
        assert_eq!(
            known_error(&spl_token_2022_interface::ID, 3).unwrap()["name"],
            "MintMismatch"
        );
    }
}
