//! Resolve observed VM addresses into Solana input fields. The ABI places
//! accounts before instruction data. A previous instruction or CPI can resize
//! accounts, so a fork's original account lengths alone are insufficient.
use super::{
    inspect::{AccountMeta, Frame},
    programs::Image,
    steps::{eval, Step},
};
use crate::reverse::decompiler::low_ir::{Expression, LowOperation as Op};
use serde_json::{json, Value};
use solana_address::Address;
use solana_sbpf::ebpf::{MM_HEAP_START, MM_INPUT_START, MM_REGION_SIZE, MM_STACK_START};
use solana_transaction_context::{MAX_ACCOUNT_DATA_GROWTH_PER_INSTRUCTION, MAX_ACCOUNT_DATA_LEN};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug)]
struct Range {
    end: u64,
    field: &'static str,
    account: Option<(u16, Address)>,
}

#[derive(Debug, Default)]
pub struct Layout(BTreeMap<u64, Range>);

#[derive(Clone, Copy)]
struct Read {
    number: usize,
    pc: usize,
    address: u64,
    bytes: u8,
    value: u64,
}

/// A branch may test a value fetched many steps earlier. Track direct
/// copies, including compiler spills to stack or heap. Equal numbers alone
/// do not establish provenance after arithmetic or an intervening write.
#[derive(Default)]
pub struct Registers {
    words: [Option<Read>; 11],
    saved: Vec<[Option<Read>; 4]>,
    spills: BTreeMap<u64, Read>,
}

#[derive(Clone, Copy, Default)]
pub struct Origins([Option<Read>; 2]);

impl Origins {
    pub fn has_input(self) -> bool {
        self.0.iter().any(Option::is_some)
    }

    pub fn annotate(&self, event: &mut Value, layout: &Layout) {
        for (field, read) in ["leftSource", "rightSource"].into_iter().zip(self.0) {
            let Some(read) = read else { continue };
            let mut source = layout.describe(read.address, read.bytes);
            source["step"] = json!(read.number);
            source["pc"] = json!(read.pc);
            source["address"] = json!(format!("{:#x}", read.address));
            source["bytes"] = json!(read.bytes);
            source["value"] = json!(format!("{:#x}", read.value));
            event["branch"][field] = source;
        }
    }
}

impl Registers {
    fn store(&mut self, address: u64, bytes: u8, source: Option<Read>) {
        if !(MM_STACK_START..MM_INPUT_START).contains(&address) {
            return;
        }
        // A previous spill can start up to seven bytes before this write.
        // Even a partial write of the same value invalidates the link.
        let end = address + u64::from(bytes);
        for start in address - 7..end {
            if self
                .spills
                .get(&start)
                .is_some_and(|r| start + u64::from(r.bytes) > address)
            {
                self.spills.remove(&start);
            }
        }
        if let Some(read) = source.filter(|r| r.bytes == bytes) {
            if self.spills.len() < 8192 {
                self.spills.insert(address, read);
            }
        }
    }

    pub fn observe(&mut self, step: &Step, number: usize) -> Origins {
        let source = |expr: &Expression| match expr {
            Expression::Register { register } => self.words[register.0 as usize]
                .filter(|r| r.value == step.regs[register.0 as usize]),
            _ => None,
        };
        match step.operation().as_deref() {
            Some(Op::Branch { condition, .. }) => {
                return Origins([source(&condition.left), source(&condition.right)]);
            }
            Some(Op::Assign { destination, value }) => {
                self.words[destination.0 as usize] = source(value);
            }
            Some(Op::Load {
                address,
                width,
                destination,
            }) => {
                let i = destination.0 as usize;
                self.words[i] =
                    eval(address, step.regs)
                        .zip(step.next)
                        .and_then(|(address, regs)| {
                            let bytes = width.bytes();
                            let value = regs[i];
                            if address / MM_REGION_SIZE == MM_INPUT_START / MM_REGION_SIZE {
                                Some(Read {
                                    number,
                                    pc: step.pc(),
                                    address,
                                    bytes,
                                    value,
                                })
                            } else {
                                self.spills
                                    .get(&address)
                                    .copied()
                                    .filter(|r| r.bytes == bytes && r.value == value)
                            }
                        });
            }
            Some(Op::Store {
                address,
                value,
                width,
            }) => {
                if let Some(address) = eval(address, step.regs) {
                    self.store(address, width.bytes(), source(value));
                } else {
                    self.spills.clear();
                }
            }
            Some(Op::Call { .. }) => {
                self.saved.push(self.words[6..10].try_into().unwrap());
                self.words[10] = None;
            }
            Some(Op::Return { .. }) => {
                self.words[1..].fill(None);
                if let Some(saved) = self.saved.pop() {
                    self.words[6..10].copy_from_slice(&saved);
                }
            }
            Some(Op::Syscall { .. }) => {
                self.words[..6].fill(None);
                self.spills.clear();
            }
            Some(Op::Jump { .. }) => {}
            _ => {
                self.words.fill(None);
                self.spills.clear();
                self.saved.fill([None; 4]);
            }
        }
        Origins::default()
    }
}

/// Look for reads of the serialized length word at program entry. Only
/// trust loads before a syscall, unrecognized instruction or overlapping
/// input write. Rust programs often write the reserved word immediately
/// after reading a length and before proceeding to the next account.
/// The register after a successful load contains the actual initial value.
fn early_reads(frame: &Frame, image: &Image, end: u64) -> BTreeMap<u64, u64> {
    let mut reads = BTreeMap::new();
    let mut written = BTreeSet::new();
    // This pass is only a hint for resolving accounts that could have
    // changed size. Bound both work and memory independently of CU limits.
    for pair in frame.registers.windows(2).take(65_536) {
        if written.len() >= 8192 || reads.len() >= 4096 {
            break;
        }
        let regs = &pair[0];
        match image.operation(regs[11] as usize) {
            Some(Op::Load {
                address,
                destination,
                width,
            }) if width.bytes() == 8 => {
                let Some(address) = eval(&address, regs) else {
                    continue;
                };
                let value = pair[1][destination.0 as usize];
                if (MM_INPUT_START..end).contains(&address)
                    && value <= MAX_ACCOUNT_DATA_LEN
                    && written.range(address..address + 8).next().is_none()
                {
                    reads.insert(address, value);
                }
            }
            Some(Op::Store { address, width, .. }) => {
                let Some(address) = eval(&address, regs) else {
                    break;
                };
                let past = address.saturating_add(width.bytes() as u64);
                written.extend(address.max(MM_INPUT_START)..past.min(end));
            }
            Some(Op::Unknown { .. } | Op::Syscall { .. }) | None => break,
            _ => {}
        }
    }
    reads
}

impl Layout {
    fn add(&mut self, start: u64, len: u64, field: &'static str, meta: Option<&AccountMeta>) {
        if len > 0 {
            self.0.insert(
                start,
                Range {
                    end: start + len,
                    field,
                    account: meta.map(|a| (a.index, a.address)),
                },
            );
        }
    }

    pub fn read(frame: &Frame, image: &Image, lengths: &[Option<u64>], legacy: bool) -> Self {
        let mut layout = Self::default();
        let Some(regs) = frame.registers.first() else {
            return layout;
        };
        // The Agave VM initializes r1 with the input base and r2 with the
        // instruction bytes' address, including for a zero length payload.
        let data = regs[2];
        if regs[1] != MM_INPUT_START
            || !(MM_INPUT_START + 16..MM_INPUT_START + MM_REGION_SIZE).contains(&data)
        {
            return layout;
        }
        let len = frame.data_hex.len() as u64 / 2;
        layout.add(MM_INPUT_START, 8, "accountCount", None);
        layout.add(data - 8, 8, "instructionLength", None);
        layout.add(data, len, "instructionData", None);
        layout.add(data + len, 32, "programId", None);

        let known = |a: &AccountMeta| lengths.get(a.index as usize).copied().flatten();
        let observed = if frame.accounts.iter().any(|a| known(a).is_none()) {
            early_reads(frame, image, data - 8)
        } else {
            BTreeMap::new()
        };

        // Mirror Agave's serialize_parameters_for_abiv0 (deprecated loader)
        // and serialize_parameters_for_abiv1. Direct mapping changes host
        // addresses but preserves these virtual offsets.
        let mut cursor = MM_INPUT_START + 8;
        let mut accounts = Self::default();
        let mut seen = BTreeSet::new();
        for a in &frame.accounts {
            if !seen.insert(a.index) {
                let size = if legacy { 1 } else { 8 };
                accounts.add(cursor, size, "duplicateAccount", Some(a));
                cursor += size;
                continue;
            }
            let mut field = |size, name| {
                accounts.add(cursor, size, name, Some(a));
                cursor += size;
            };
            field(1, "duplicateMarker");
            field(1, "signer");
            field(1, "writable");
            if !legacy {
                field(1, "executable");
                field(4, "reserved");
            }
            field(32, "key");
            if !legacy {
                field(32, "owner");
            }
            field(8, "lamports");
            field(8, "dataLength");
            let Some(size) = known(a).or_else(|| observed.get(&(cursor - 8)).copied()) else {
                // This header and its predecessors are known. Any subsequent
                // account boundary would be speculative.
                if cursor <= data - 8 {
                    layout.0.append(&mut accounts.0);
                }
                return layout;
            };
            accounts.add(cursor, size, "data", Some(a));
            cursor += size;
            if legacy {
                accounts.add(cursor, 32, "owner", Some(a));
                accounts.add(cursor + 32, 1, "executable", Some(a));
                cursor += 33;
            } else {
                let growth = MAX_ACCOUNT_DATA_GROWTH_PER_INSTRUCTION as u64;
                accounts.add(cursor, growth, "growth", Some(a));
                cursor = (cursor + growth).next_multiple_of(8);
            }
            accounts.add(cursor, 8, "rentEpoch", Some(a));
            cursor += 8;
        }
        if cursor == data - 8 {
            layout.0.append(&mut accounts.0);
        }
        layout
    }

    pub fn describe(&self, address: u64, bytes: u8) -> Value {
        let region = match address / MM_REGION_SIZE {
            0 | 1 => "program",
            n if n == MM_STACK_START / MM_REGION_SIZE => "stack",
            n if n == MM_HEAP_START / MM_REGION_SIZE => "heap",
            n if n == MM_INPUT_START / MM_REGION_SIZE => "input",
            _ => "unknown",
        };
        let mut result = json!({"region":region});
        if region == "input" {
            if let Some((&start, range)) = self.0.range(..=address).next_back() {
                let past = address + u64::from(bytes);
                let field = if past <= range.end {
                    Some((range.field, start))
                } else {
                    // Some programs read the packed flags as a single word.
                    // Only combine within the same account's flags header.
                    let base = start
                        - match range.field {
                            "duplicateMarker" => 0,
                            "signer" => 1,
                            "writable" => 2,
                            "executable" => 3,
                            _ => return result,
                        };
                    (past <= base + 8
                        && self
                            .0
                            .get(&base)
                            .is_some_and(|r| r.field == "duplicateMarker")
                        && self
                            .0
                            .get(&(base + 4))
                            .is_some_and(|r| r.field == "reserved"))
                    .then_some(("header", base))
                };
                if let Some((field, base)) = field {
                    result["field"] = json!(field);
                    result["offset"] = json!(address - base);
                    if let Some((index, key)) = range.account {
                        result["accountIndex"] = json!(index);
                        result["account"] = json!(key.to_string());
                    }
                }
            }
        }
        result
    }
}
