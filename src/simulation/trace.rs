//! Interleave per-invocation register traces at CPI instructions. Frame IDs
//! are the runtime's trace indices, not positions in the displayed array.
use super::{
    balances::View,
    fork::Snapshot,
    input::{Origins, Registers},
    inspect::{Capture, Frame},
    programs::Programs,
    runtime::Execution,
    steps::Step,
    wire::{Config, Level, TraceOptions},
};
use anyhow::Result;
use serde_json::{json, Value};
use solana_address::Address;
use solana_message::{AccountKeys, VersionedMessage};
use solana_transaction::versioned::VersionedTransaction;
use solana_transaction_status::parse_ui_instruction;
use std::{
    collections::{BTreeMap, VecDeque},
    fs::File,
    io::{BufWriter, Write},
};

#[derive(Clone, Copy)]
struct Event<'a> {
    step: Step<'a>,
    number: usize,
    frame: &'a Frame,
    call_depth: usize,
    child: Option<usize>,
    origins: Origins,
}

impl Event<'_> {
    fn decision(&self) -> Value {
        let mut decision = self.details(false);
        decision["location"] = self.step.location();
        decision
    }

    fn details(&self, full: bool) -> Value {
        let mut event = self.step.mapped_details(full, Some(&self.frame.input));
        self.origins.annotate(&mut event, &self.frame.input);
        event["step"] = json!(self.number);
        event["frame"] = json!(self.frame.id);
        event["callDepth"] = json!(self.call_depth);
        if let Some(id) = self.child {
            event["cpiFrame"] = json!(id);
        }
        event
    }

    fn export(&self, writer: &mut BufWriter<File>, full: bool) -> Result<()> {
        let mut event = self.details(full);
        event["programId"] = json!(self.frame.program_id.to_string());
        event["instructionIndex"] = json!(self.frame.instruction_index);
        event["location"] = self.step.location();
        serde_json::to_writer(&mut *writer, &event)?;
        writer.write_all(b"\n")?;
        Ok(())
    }
}

#[derive(Default)]
struct Timeline<'a> {
    count: usize,
    matched: usize,
    page: VecDeque<Event<'a>>,
    writer: Option<BufWriter<File>>,
    frames: BTreeMap<usize, Value>,
    warnings: Vec<String>,
    failed_instruction: Option<usize>,
}

impl<'a> Timeline<'a> {
    fn visit(
        &mut self,
        frame: &'a Frame,
        capture: &'a Capture,
        programs: &'a Programs,
        options: &TraceOptions,
    ) -> Result<()> {
        let mut children = capture.children(frame);
        let mut info = json!(frame);
        let selected = options.program_id.is_none_or(|id| id == frame.program_id)
            && options.frame.is_none_or(|id| id == frame.id)
            && options
                .instruction_index
                .is_none_or(|ix| ix == frame.instruction_index);
        let key = frame.program_id;
        if let Some(image) = capture.images.get(&key) {
            let listing = programs.get(&key).and_then(|p| p.listing.as_deref());
            let make_step = |i| Step {
                image,
                listing,
                regs: &frame.registers[i],
                next: frame.registers.get(i + 1),
            };
            let mut stack = Vec::new();
            let mut decisions = vec![None];
            let mut input_tests = VecDeque::<Event<'_>>::new();
            let mut last_branch = None;
            let mut handlers = BTreeMap::new();
            let mut registers = Registers::default();
            for i in 0..frame.registers.len() {
                let step = make_step(i);
                let pc = step.pc();
                let number = self.count;
                self.count += 1;
                if i == 0 {
                    info["firstStep"] = json!(number);
                }
                if step.next.is_none() {
                    info["lastStep"] = json!(number);
                }
                let child = if step.is_cpi() { children.next() } else { None };
                let kind = step.kind();
                let origins = registers.observe(&step, number);
                let event = Event {
                    step,
                    number,
                    frame,
                    call_depth: stack.len(),
                    child: child.map(|f| f.id),
                    origins,
                };
                if kind == "branch" {
                    last_branch = Some(event);
                    *decisions.last_mut().unwrap() = last_branch;
                    // A function can return an error through many checks in
                    // cleanup code. Keep recent distinct input decisions even
                    // after the compiler's error path has unwound the stack.
                    if self.failed_instruction == Some(frame.instruction_index)
                        && origins.has_input()
                    {
                        input_tests
                            .retain(|e| e.step.pc() != pc || e.step.next_pc() != step.next_pc());
                        if input_tests.len() == 8 {
                            input_tests.pop_front();
                        }
                        input_tests.push_back(event);
                    }
                    if let Some(listing) = listing {
                        for h in
                            listing.program.handlers.iter().filter(|h| {
                                h.branch_pc == pc && Some(h.match_block) == step.next_pc()
                            })
                        {
                            handlers.entry(pc).or_insert_with(|| {
                                json!({
                                    "name":h.name, "discriminator":h.discriminator,
                                    "branchPc":pc, "matchBlock":h.match_block,
                                    "basis":h.basis, "confidence":h.confidence,
                                })
                            });
                        }
                    }
                }
                // An explicit PC query also finds instructions omitted by
                // the compact path view, such as an individual load or store.
                let include = match options.pc {
                    Some(query) => query == pc,
                    None => {
                        options.level == Level::Full
                            || i == 0
                            || step.next.is_none()
                            || matches!(kind, "branch" | "jump" | "call" | "syscall" | "return")
                    }
                };
                if selected && include {
                    if let Some(writer) = &mut self.writer {
                        event.export(writer, options.level == Level::Full)?;
                    }
                    // Retain lightweight references until the requested page
                    // is known. Even a tail query never builds the full JSON.
                    if options.tail && self.page.len() == options.max_steps {
                        self.page.pop_front();
                    }
                    if self.matched >= options.offset && self.page.len() < options.max_steps {
                        self.page.push_back(event);
                    }
                    self.matched += 1;
                }
                if let Some(child) = child {
                    self.visit(child, capture, programs, options)?;
                    let callee = self.frames.get_mut(&child.id).unwrap();
                    callee["callerPc"] = json!(pc);
                    callee["callerStep"] = json!(number);
                    callee["callerLocation"] = step.location();
                }
                if step.next.is_some() {
                    match kind {
                        "call" => {
                            stack.push(i);
                            decisions.push(None);
                        }
                        "return" if !stack.is_empty() => {
                            stack.pop();
                            decisions.pop();
                        }
                        _ => {}
                    }
                } else {
                    info["lastLocation"] = step.location();
                    if matches!(kind, "load" | "store") {
                        info["lastMemory"] =
                            step.mapped_details(false, Some(&frame.input))["memory"].take();
                    }
                    if kind == "return" {
                        info["returnRegister"] = json!(format!("{:#x}", step.regs[0]));
                    }
                }
            }
            info["handlers"] = json!(handlers.into_values().collect::<Vec<_>>());
            if let Some(event) = last_branch {
                info["lastBranch"] = event.decision();
            }
            if !stack.is_empty() {
                info["activeCalls"] = json!(stack
                    .into_iter()
                    .map(|i| make_step(i).location())
                    .collect::<Vec<_>>());
            }
            if frame.failure.is_some()
                || (self.failed_instruction == Some(frame.instruction_index)
                    && frame.parent.is_none())
            {
                let mut evidence: Vec<_> = decisions
                    .into_iter()
                    .flatten()
                    .chain(input_tests)
                    .chain(last_branch)
                    .collect();
                evidence.sort_unstable_by_key(|e| e.number);
                evidence.dedup_by_key(|e| e.number);
                info["decisions"] = Value::Array(evidence.iter().map(Event::decision).collect());
            }
        }
        for child in children {
            // A native program has no sBPF call site. For an unrecognized
            // sBPF invocation, make uncertainty explicit instead of guessing.
            if !frame.registers.is_empty() {
                self.warnings.push(format!(
                    "CPI frame {} has no identified caller PC. Its steps follow frame {}.",
                    child.id, frame.id
                ));
            }
            self.visit(child, capture, programs, options)?;
        }
        self.frames.insert(frame.id, info);
        Ok(())
    }
}

/// Index both balance arrays and the actual CPI privileges into the same
/// ordered set of addresses. v0 appends all writable lookups before readonly.
fn account_keys(tx: &VersionedTransaction, keys: &AccountKeys, fork: &Snapshot) -> Value {
    let tables = tx.message.address_table_lookups().unwrap_or_default();
    let mut lookups = [true, false].into_iter().flat_map(|writable| {
        tables.iter().flat_map(move |table| {
            let indexes = if writable {
                &table.writable_indexes
            } else {
                &table.readonly_indexes
            };
            indexes.iter().map(move |index| {
                json!({
                    "table":table.account_key.to_string(), "index":index, "writable":writable
                })
            })
        })
    });
    let signers = tx.message.header().num_required_signatures as usize;
    Value::Array(keys.iter().enumerate().map(|(i,key)| {
        let account = fork.accounts.get(key).and_then(Option::as_ref);
        let mut result = json!({
            "address":key.to_string(), "signer":i < signers,
            "owner":account.map(|a|a.owner.to_string()), "dataLength":account.map(|a|a.data.len()),
            "executable":account.is_some_and(|a|a.executable),
        });
        if i >= tx.message.static_account_keys().len() {
            result["lookup"] = lookups.next().unwrap_or_default();
        }
        result
    }).collect())
}

pub fn build(
    run: &Execution,
    programs: &Programs,
    tx: &VersionedTransaction,
    config: &Config,
    fork: &Snapshot,
    keys: &AccountKeys,
    sink: Option<File>,
) -> Result<Value> {
    let options = config.trace.as_ref().expect("tracing enabled");
    let capture = &run.capture;
    let mut timeline = Timeline {
        writer: sink.map(BufWriter::new),
        failed_instruction: match &run.error {
            Some(solana_transaction_error::TransactionError::InstructionError(index, _)) => {
                Some(*index as usize)
            }
            _ => None,
        },
        ..Timeline::default()
    };
    if matches!(options.level, Level::Path | Level::Full) {
        for frame in capture.frames.iter().filter(|f| f.parent.is_none()) {
            timeline.visit(frame, capture, programs, options)?;
        }
    }
    if let Some(writer) = &mut timeline.writer {
        writer.flush()?;
    }
    if fork.features.known_only {
        timeline.warnings.push("Provider did not return a feature scan. Read all feature addresses known to this runtime.".into());
    }
    if !fork.vote_stakes.is_empty() {
        timeline
            .warnings
            .push("Epoch stakes came from getVoteAccounts, which has no slot context.".into());
    }
    let mut result = json!({
        "version":1,
        "level":options.level,
        "transactionVersion":match tx.message {
            VersionedMessage::Legacy(_) => json!("legacy"),
            VersionedMessage::V0(_) => json!(0),
            VersionedMessage::V1(_) => json!(1),
        },
        "signatureVerification":config.sig_verify,
        "feePayer":tx.message.static_account_keys()[0].to_string(),
        "blockhash":tx.message.recent_blockhash().to_string(),
        "commitment":fork.commitment,
        "featureSlot":fork.features.slot,
        "activeFeatures":fork.features.active.len(),
        "runtime":{
            "engine":"LiteSVM 0.18.6", "agave":"4.3.2",
            "upstreamApiVersion":fork.context.api_version,
            "knownFeaturesOnly":fork.features.known_only,
            "recognizedActiveFeatures":fork.features.active.keys()
                .filter(|key|agave_feature_set::FEATURE_NAMES.contains_key(*key)).count(),
            "epochStakeSource":(!fork.vote_stakes.is_empty()).then_some("getVoteAccounts"),
        },
        "budget":run.budget.as_ref().map(|budget| json!({
            "computeUnitLimit":budget.compute_unit_limit,
            "priorityFeeLamports":budget.priority_fee_lamports,
            "loadedAccountsDataSizeLimit":budget.loaded_accounts_data_size_limit,
            "heapBytes":budget.updated_heap_bytes,
        })),
        "accountCount":fork.accounts.len(),
        "failure":super::diagnosis::explain(run, &timeline.frames, tx, keys, programs, fork),
        "accountChanges":View { fork:&fork.accounts, writes:&run.writes }.changes_from(&Default::default()),
        "warnings":capture.warnings.iter().chain(&timeline.warnings).collect::<Vec<_>>(),
    });
    if options.level == Level::Summary {
        return Ok(result);
    }
    if run.error.is_some() && capture.entered {
        // Diff the last observed transaction state against the final state,
        // excluding retained fees and the durable nonce from discarded writes.
        result["rolledBackChanges"] = json!(View {
            fork: &fork.accounts,
            writes: &capture.observed,
        }
        .changes_from(&run.writes));
    }
    result["accountKeys"] = account_keys(tx, keys, fork);
    result["frames"] = Value::Array(
        capture
            .frames
            .iter()
            .map(|f| timeline.frames.remove(&f.id).unwrap_or_else(|| json!(f)))
            .collect(),
    );
    if !run.capture.frames.is_empty() {
        result["instructions"] = Value::Array(
            tx.message
                .instructions()
                .iter()
                .map(|ix| json!(parse_ui_instruction(ix, keys, Some(1))))
                .collect(),
        );
    }
    if options.level == Level::Calls {
        return Ok(result);
    }
    let offset = if options.tail {
        timeline.matched.saturating_sub(timeline.page.len())
    } else {
        options.offset
    };
    let mut locations: BTreeMap<Address, BTreeMap<usize, Value>> = BTreeMap::new();
    let page: Vec<_> = timeline
        .page
        .into_iter()
        .map(|event| {
            locations
                .entry(event.frame.program_id)
                .or_default()
                .entry(event.step.pc())
                .or_insert_with(|| event.step.location());
            event.details(options.level == Level::Full)
        })
        .collect();
    let mut images = json!({});
    for (key, program) in programs {
        let image = &capture.images[key];
        let mut sources = locations.remove(key).unwrap_or_default();
        for (pc, site) in &mut sources {
            site["hits"] = json!(program.hits.get(pc));
        }
        images[key.to_string()] = json!({
            "elfSha256":program.elf_hash, "entrypointPc":image.entrypoint,
            "elfBytes":program.elf_len, "textFileOffset":image.file_offset,
            "loaderId":fork.accounts[key].as_ref().map(|a|a.owner.to_string()),
            "deploymentSlot":program.deployment.as_ref().map(|d|d.slot),
            "programDataAddress":program.deployment.as_ref().and_then(|d|d.program_data).map(|k|k.to_string()),
            "pseudocodeSha256":program.listing.as_ref().map(|l|&l.program.pseudocode_sha256),
            "textVmAddress":format!("{:#x}",image.text_address), "sbpfVersion":image.version,
            "mapped":program.listing.is_some(), "uniquePcs":program.hits.len(),
            "sources":sources,
        });
    }
    result["programs"] = images;
    let filters = json!({
        "programId": options.program_id.map(|p|p.to_string()),
        "instructionIndex": options.instruction_index,
        "frame": options.frame,
        "pc": options.pc,
    });
    if filters
        .as_object()
        .is_some_and(|obj| obj.values().any(|val| !val.is_null()))
    {
        result["filters"] = filters;
    }
    let next = offset.saturating_add(page.len());
    result["stepCount"] = json!(timeline.count);
    result["matchingSteps"] = json!(timeline.matched);
    result["offset"] = json!(offset);
    result["nextOffset"] = json!((next < timeline.matched).then_some(next));
    result["steps"] = Value::Array(page);
    Ok(result)
}
