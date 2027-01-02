//! Capture runtime-owned instruction indices, including CPIs. Log lines are
//! only used for diagnostics and timings, never to invent frames or PCs.
use super::programs::Image;
use litesvm::{InvocationInspectCallback, LiteSVM};
use serde::Serialize;
use serde_with::{serde_as, DisplayFromStr};
use solana_account::{Account, ReadableAccount};
use solana_address::Address;
use solana_message::{compiled_instruction::CompiledInstruction, AccountKeys};
use solana_program_runtime::invoke_context::InvokeContext;
use solana_transaction::sanitized::SanitizedTransaction;
use solana_transaction_context::{instruction::InstructionContext, IndexOfAccount};
use solana_transaction_status::parse_instruction::{parse, ParsedInstruction};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
};

#[serde_as]
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountMeta {
    pub index: u16,
    #[serde_as(as = "DisplayFromStr")]
    pub address: Address,
    pub signer: bool,
    pub writable: bool,
}

#[serde_as]
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Frame {
    pub id: usize,
    pub parent: Option<usize>,
    pub instruction_index: usize,
    pub depth: usize,
    #[serde_as(as = "DisplayFromStr")]
    pub program_id: Address,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decoded: Option<ParsedInstruction>,
    pub data_hex: String,
    pub accounts: Vec<AccountMeta>,
    pub first_log: Option<usize>,
    pub last_log: Option<usize>,
    pub instruction_log: Option<String>,
    pub message_indexes: Vec<usize>,
    pub units_consumed: Option<u64>,
    pub failure: Option<String>,
    pub step_count: usize,
    pub last_pc: Option<usize>,
    #[serde(skip)]
    pub registers: Vec<[u64; 12]>,
    #[serde(skip)]
    pub input: super::input::Layout,
}

impl Frame {
    fn read(ctx: InstructionContext, instruction_index: usize, keys: &AccountKeys) -> Option<Self> {
        let depth = ctx.get_stack_height();
        let accounts = (0..ctx.get_number_of_instruction_accounts())
            .map(|i| {
                Some(AccountMeta {
                    index: ctx
                        .get_index_of_instruction_account_in_transaction(i)
                        .ok()?,
                    address: *ctx.get_key_of_instruction_account(i).ok()?,
                    signer: ctx.is_instruction_account_signer(i).ok()?,
                    writable: ctx.is_instruction_account_writable(i).ok()?,
                })
            })
            .collect::<Option<Vec<_>>>()?;
        let program_id = *ctx.get_program_key().ok()?;
        let ix = CompiledInstruction {
            program_id_index: ctx
                .get_index_of_program_account_in_transaction()
                .ok()?
                .try_into()
                .ok()?,
            accounts: accounts
                .iter()
                .map(|a| u8::try_from(a.index))
                .collect::<Result<_, _>>()
                .ok()?,
            data: ctx.get_instruction_data().to_vec(),
        };
        Some(Self {
            id: ctx.get_index_in_trace(),
            parent: (depth > 1).then(|| ctx.get_index_of_caller()),
            instruction_index,
            depth,
            accounts,
            program_id,
            decoded: parse(&program_id, &ix, keys, Some(depth as u32)).ok(),
            data_hex: hex::encode(&ix.data),
            first_log: None,
            last_log: None,
            instruction_log: None,
            message_indexes: vec![],
            failure: None,
            units_consumed: None,
            registers: vec![],
            input: Default::default(),
            step_count: 0,
            last_pc: None,
        })
    }
}

#[derive(Default)]
pub struct Capture {
    pub entered: bool,
    pub frames: Vec<Frame>,
    pub images: BTreeMap<Address, Image>,
    pub warnings: Vec<String>,
    /// Zero-lamport entries still exist in Agave's simulated transaction
    /// context, notably the synthesized Instructions sysvar. They are
    /// returned by the accounts option but never written to the bank.
    pub transient: super::fork::Accounts,
    /// Writable accounts at the end of process_message, before transaction
    /// rollback and the final rent check. Never exposed as committed data.
    pub observed: super::fork::Accounts,
    initial_lengths: Vec<Option<u64>>,
}

impl Capture {
    pub fn children(&self, frame: &Frame) -> impl Iterator<Item = &Frame> {
        let id = frame.id;
        self.frames.iter().filter(move |f| f.parent == Some(id))
    }

    pub fn attach_logs(&mut self, logs: &[String]) {
        // A program's own output is prefixed with "Program log:" or "Program
        // data:". Only consume runtime envelopes with an actual program key.
        let mut stack: Vec<usize> = Vec::new();
        let mut next = 0;
        for (index, line) in logs.iter().enumerate() {
            if let Some(&id) = stack.last() {
                if line.starts_with("Program log: ")
                    || line.starts_with("Program data: ")
                    || !line.starts_with("Program ")
                {
                    self.frames[id].message_indexes.push(index);
                }
            }
            if let (Some(&id), Some(label)) = (
                stack.last(),
                line.strip_prefix("Program log: Instruction: "),
            ) {
                self.frames[id]
                    .instruction_log
                    .get_or_insert_with(|| label.to_owned());
            }
            if line == "Log truncated" {
                self.warnings.push(
                    "The runtime log limit was reached. Some outcomes and costs are unavailable."
                        .into(),
                );
            }
            let Some((program, message)) = line
                .strip_prefix("Program ")
                .and_then(|s| s.split_once(' '))
            else {
                continue;
            };
            let Ok(program) = program.parse::<Address>() else {
                continue;
            };
            if let Some(depth) = message
                .strip_prefix("invoke [")
                .and_then(|s| s.strip_suffix(']'))
                .and_then(|s| s.parse::<usize>().ok())
            {
                let Some(id) = (next..self.frames.len()).find(|&i| {
                    self.frames[i].program_id == program && self.frames[i].depth == depth
                }) else {
                    continue;
                };
                stack.push(id);
                self.frames[id].first_log = Some(index);
                next = id + 1;
                continue;
            }
            let Some(&id) = stack.last() else { continue };
            let frame = &mut self.frames[id];
            if frame.program_id != program {
                continue;
            }
            if let Some(value) = message.strip_prefix("consumed ") {
                frame.units_consumed = value.split_once(' ').and_then(|(n, _)| n.parse().ok());
            } else if message == "success" || message.starts_with("failed: ") {
                frame.last_log = Some(index);
                frame.failure = message.strip_prefix("failed: ").map(str::to_owned);
                stack.pop();
            }
        }
    }
}

#[derive(Clone, Default)]
pub struct Inspector {
    pub capture: Arc<Mutex<Capture>>,
    pub debug_port: Option<u16>,
    pub keep_steps: bool,
}

impl InvocationInspectCallback for Inspector {
    fn before_invocation(
        &self,
        svm: &LiteSVM,
        tx: &SanitizedTransaction,
        _: &[IndexOfAccount],
        ctx: &mut InvokeContext,
        _: bool,
    ) {
        super::runtime::enforce_visibility(svm, tx, ctx);
        ctx.debug_port = self.debug_port;
        if self.keep_steps {
            let bank = &ctx.transaction_context;
            self.capture.lock().unwrap().initial_lengths = (0..bank.get_number_of_accounts())
                .map(|i| {
                    bank.accounts()
                        .try_borrow(i)
                        .ok()
                        .map(|a| a.data().len() as u64)
                })
                .collect();
        }
    }

    fn after_invocation(
        &self,
        svm: &LiteSVM,
        tx: &SanitizedTransaction,
        _: &[IndexOfAccount],
        ctx: &InvokeContext,
        tracing: bool,
    ) {
        let bank = &ctx.transaction_context;
        let outer = tx.message().instructions().len();
        let keys = tx.message().account_keys();
        let mut frames = BTreeMap::new();
        let mut capture = self.capture.lock().unwrap();
        capture.entered = true;
        for (i, key) in keys.iter().enumerate() {
            if let Ok(a) = bank.accounts().try_borrow(i as IndexOfAccount) {
                let copy = || Account {
                    lamports: a.lamports(),
                    owner: *a.owner(),
                    executable: a.executable(),
                    rent_epoch: a.rent_epoch(),
                    data: a.data().to_vec(),
                };
                if a.lamports() == 0 {
                    capture.transient.insert(*key, Some(copy()));
                }
                if tracing && tx.message().is_writable(i) {
                    let original = svm.accounts_db().get_account_ref(key);
                    if a.lamports() == 0 {
                        if original.is_some() {
                            capture.observed.insert(*key, None);
                        }
                    } else if i == 0 || original.is_none_or(|before| *a != *before) {
                        capture.observed.insert(*key, Some(copy()));
                    }
                }
            }
        }
        // Agave places *all* transaction instructions at the start of the
        // trace, followed by CPIs. Exclude the unexecuted suffix on failure.
        for id in (0..bank.next_top_level_instruction_index())
            .chain(outer..bank.get_instruction_trace_length())
        {
            let frame = bank
                .get_instruction_context_at_index_in_trace(id)
                .ok()
                .and_then(|ix| {
                    let root = if id < outer {
                        id
                    } else {
                        let parent: &Frame = frames.get(&ix.get_index_of_caller())?;
                        parent.instruction_index
                    };
                    Frame::read(ix, root, &keys)
                });
            if let Some(frame) = frame {
                frames.insert(id, frame);
            } else {
                capture
                    .warnings
                    .push(format!("Could not decode runtime frame {id}"));
            }
        }
        if tracing {
            // The callback visits completed children before their callers.
            let frames = std::cell::RefCell::new(&mut frames);
            let images = std::cell::RefCell::new(&mut capture.images);
            ctx.iterate_vm_traces(&|ix, executable, trace| {
                if let Some(frame) = frames.borrow_mut().get_mut(&ix.get_index_in_trace()) {
                    if self.keep_steps {
                        images
                            .borrow_mut()
                            .entry(frame.program_id)
                            .or_insert_with(|| Image::read(executable));
                        frame.registers = trace.to_vec();
                    }
                    frame.step_count = trace.len();
                    frame.last_pc = trace.last().map(|r| r[11] as usize);
                }
            });
        }
        capture.frames = frames.into_values().collect();
        capture.frames.sort_by_key(|f| (f.instruction_index, f.id));
        if self.keep_steps {
            let Capture {
                frames,
                images,
                initial_lengths,
                ..
            } = &mut *capture;
            for frame in frames {
                if let Some(image) = images.get(&frame.program_id) {
                    let legacy = svm
                        .accounts_db()
                        .get_account_ref(&frame.program_id)
                        .is_some_and(|a| a.owner() == &solana_sdk_ids::bpf_loader_deprecated::ID);
                    frame.input = super::input::Layout::read(frame, image, initial_lengths, legacy);
                }
                // Later instructions (including nested calls) may see a
                // different size. Never reuse these lengths after a write.
                for account in frame.accounts.iter().filter(|a| a.writable) {
                    if let Some(len) = initial_lengths.get_mut(account.index as usize) {
                        *len = None;
                    }
                }
            }
        }
    }
}
