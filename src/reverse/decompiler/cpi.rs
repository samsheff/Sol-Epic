//! Recover the instruction passed to an actual invoke syscall. An instruction
//! tag alone is ambiguous across programs, as are program IDs found in rodata.

mod wrappers;
pub(super) use wrappers::CpiWrapperRecognizer;

use super::{
    low_ir::{AddressRange, Expression, LowFunction, LowInstruction, LowOperation},
    recognizers::RecognizerContext,
    semantic::{semantic_expression, SemanticExpression},
};
use serde::{Deserialize, Serialize};
use solana_sdk::pubkey::Pubkey;
use std::{
    collections::{BTreeMap, BTreeSet},
    rc::Rc,
};

const TOKEN: &str = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";
const TOKEN_2022: &str = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb";
const SYSTEM: &str = "11111111111111111111111111111111";

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct CpiInstruction {
    pub confidence: f32,
    pub program_id: Option<String>,
    pub account_metas: Option<SemanticExpression>,
    pub account_count: Option<SemanticExpression>,
    pub data: Option<SemanticExpression>,
    pub data_length: Option<SemanticExpression>,
    pub data_tag: Option<u8>,
    pub action: Option<CpiAction>,
    pub evidence: Vec<AddressRange>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CpiAction {
    TokenTransfer {
        accounts: Vec<TransferAccount>,
        variant: TokenTransferKind,
        amount: Option<SemanticExpression>,
        decimals: Option<SemanticExpression>,
        fee: Option<SemanticExpression>,
    },
    SystemTransfer {
        accounts: Vec<TransferAccount>,
        lamports: Option<SemanticExpression>,
    },
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TokenTransferKind {
    Transfer,
    TransferChecked,
    TransferCheckedWithFee,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferRole {
    Source,
    Mint,
    Destination,
    Authority,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct TransferAccount {
    pub index: usize,
    pub role: TransferRole,
    pub pubkey: Option<String>,
    pub pubkey_pointer: Option<SemanticExpression>,
    pub is_signer: Option<bool>,
    pub is_writable: Option<bool>,
}

impl TokenTransferKind {
    fn roles(self) -> &'static [TransferRole] {
        use TransferRole::*;
        match self {
            Self::Transfer => &[Source, Destination, Authority],
            Self::TransferChecked | Self::TransferCheckedWithFee => {
                &[Source, Mint, Destination, Authority]
            }
        }
    }
}

impl CpiAction {
    pub fn accounts(&self) -> &[TransferAccount] {
        match self {
            Self::TokenTransfer { accounts, .. } | Self::SystemTransfer { accounts, .. } => {
                accounts
            }
        }
    }
}

// Keep byte-level provenance for unaligned, packed and partially overwritten
// fields. A dynamic u64 (e.g. an amount) is usable only if all its bytes agree.
#[derive(Clone)]
enum Byte {
    Known(u8),
    Part(Rc<Expression>, usize),
}

#[derive(Clone)]
struct Cell {
    byte: Byte,
    sources: Rc<BTreeSet<AddressRange>>,
}

struct Memory<'a> {
    rodata: &'a [u8],
    base: u64,
    stack: BTreeMap<i64, Cell>,
    evidence: BTreeSet<AddressRange>,
}

fn constant(expression: &Expression) -> Option<u64> {
    match expression {
        Expression::Constant { value, .. } => Some(*value),
        Expression::RodataReference { address } => Some(*address),
        _ => None,
    }
}

impl Memory<'_> {
    fn read(&mut self, pointer: &Expression, offset: usize, len: usize) -> Option<Vec<Byte>> {
        if let Expression::StackAddress { offset: stack } = pointer {
            let start = stack.checked_add(offset as i64)?;
            let cells = (0..len)
                .map(|i| self.stack.get(&start.checked_add(i as i64)?))
                .collect::<Option<Vec<_>>>()?;
            self.evidence
                .extend(cells.iter().flat_map(|cell| cell.sources.iter().copied()));
            return Some(cells.into_iter().map(|cell| cell.byte.clone()).collect());
        }
        let start = constant(pointer)?.checked_add(offset as u64)?;
        let end = start.checked_add(len as u64)?;
        let bytes = self
            .rodata
            .get(start.checked_sub(self.base)? as usize..end.checked_sub(self.base)? as usize)?;
        self.evidence.insert(AddressRange { start, end });
        Some(bytes.iter().copied().map(Byte::Known).collect())
    }

    fn scalar(&mut self, pointer: &Expression, offset: usize, len: usize) -> Option<Expression> {
        let bytes = self.read(pointer, offset, len)?;
        let mut raw = [0u8; 8];
        match bytes.first()? {
            Byte::Known(_) => {
                for (i, byte) in bytes.iter().enumerate() {
                    let Byte::Known(value) = byte else { return None };
                    raw[i] = *value;
                }
                Some(Expression::constant(u64::from_le_bytes(raw), None, (len * 8) as u8))
            }
            Byte::Part(expression, 0) if bytes.iter().enumerate().all(|(i, byte)| {
                matches!(byte, Byte::Part(other, index) if Rc::ptr_eq(expression, other) && i == *index)
            }) => {
                let value = (**expression).clone();
                let width = (len * 8) as u8;
                // A one-byte field read out of a larger symbolic store
                // contains only the low byte, not the entire input register.
                if len == 8 || matches!(value, Expression::Cast { width: bits, signed: false, .. } if bits == width) {
                    Some(value)
                } else {
                    Some(Expression::Cast { value: Box::new(value), width, signed: false })
                }
            }
            _ => None,
        }
    }

    fn pubkey(&mut self, pointer: &Expression, offset: usize) -> Option<String> {
        let bytes = self.read(pointer, offset, 32)?;
        let mut key = [0u8; 32];
        for (i, byte) in bytes.into_iter().enumerate() {
            let Byte::Known(value) = byte else {
                return None;
            };
            key[i] = value;
        }
        Some(Pubkey::new_from_array(key).to_string())
    }

    fn write(&mut self, start: i64, bytes: Vec<Byte>, source: AddressRange) {
        self.evidence.insert(source);
        let sources = Rc::new(std::mem::take(&mut self.evidence));
        for (i, byte) in bytes.into_iter().enumerate() {
            if let Some(offset) = start.checked_add(i as i64) {
                self.stack.insert(
                    offset,
                    Cell {
                        byte,
                        sources: sources.clone(),
                    },
                );
            }
        }
    }

    fn observe(&mut self, instruction: &LowInstruction) {
        self.evidence.clear();
        match &instruction.operation {
            LowOperation::Store {
                address: Expression::StackAddress { offset },
                value,
                width,
            } => {
                let len = width.bytes() as usize;
                let bytes = if let Some(value) = constant(value) {
                    value.to_le_bytes()[..len]
                        .iter()
                        .copied()
                        .map(Byte::Known)
                        .collect()
                } else if let Expression::Load {
                    address,
                    width: loaded,
                    ..
                } = value
                {
                    if *loaded == *width && constant(address).is_some() {
                        self.read(address, 0, len)
                            .unwrap_or_else(|| symbolic(value, len))
                    } else {
                        symbolic(value, len)
                    }
                } else {
                    symbolic(value, len)
                };
                self.write(*offset, bytes, instruction.range());
            }
            LowOperation::Syscall {
                name, arguments, ..
            } if matches!(
                name.as_str(),
                "sol_memcpy_" | "sol_memmove_" | "sol_memset_"
            ) =>
            {
                let [Expression::StackAddress { offset }, src, size] = arguments.as_slice() else {
                    self.stack.clear();
                    return;
                };
                // Never allocate an untrusted, unbounded copy length.
                let Some(len) = constant(size).filter(|n| *n <= 4096) else {
                    self.stack.clear();
                    return;
                };
                let bytes = if name == "sol_memset_" {
                    constant(src).map(|b| vec![Byte::Known(b as u8); len as usize])
                } else {
                    self.read(src, 0, len as usize)
                };
                if let Some(bytes) = bytes {
                    self.write(*offset, bytes, instruction.range());
                } else {
                    self.stack
                        .retain(|k, _| *k < *offset || *k >= offset.saturating_add(len as i64));
                }
            }
            LowOperation::Syscall { name, .. } if name.starts_with("sol_log_") => {}
            // Do not guess about aliases or writes through opaque calls.
            LowOperation::Store { .. }
            | LowOperation::Unknown { .. }
            | LowOperation::Call { .. }
            | LowOperation::Syscall { .. } => self.stack.clear(),
            _ => {}
        }
    }
}

fn symbolic(value: &Expression, len: usize) -> Vec<Byte> {
    let value = Rc::new(value.clone());
    (0..len)
        .map(|index| Byte::Part(value.clone(), index))
        .collect()
}

/// Walk only a unique predecessor chain. A join, loop or unknown write
/// cannot supply a trustworthy instruction from one arbitrarily chosen path.
pub(super) fn preceding(function: &LowFunction, pc: usize) -> Vec<&LowInstruction> {
    let mut trace = Vec::new();
    let mut seen = BTreeSet::new();
    let index = function.blocks.partition_point(|b| b.start_pc <= pc);
    let Some(mut block) = function.blocks[..index].last() else {
        return trace;
    };
    let mut end = block
        .instructions
        .partition_point(|insn| insn.address.pc < pc);
    while seen.insert(block.start_pc) {
        trace.extend(
            block.instructions[..end]
                .iter()
                .rev()
                .take(512 - trace.len()),
        );
        if trace.len() == 512 || block.start_pc == function.start_pc {
            break;
        }
        let [pred] = block.predecessors.as_slice() else {
            break;
        };
        let Ok(index) = function.blocks.binary_search_by_key(pred, |b| b.start_pc) else {
            break;
        };
        block = &function.blocks[index];
        end = block.instructions.len();
    }
    trace.reverse();
    trace
}

pub(super) fn decode_instruction(
    context: &RecognizerContext,
    function: &LowFunction,
    pc: usize,
    syscall: &str,
    pointer: &Expression,
) -> Option<Box<CpiInstruction>> {
    let layout = match syscall {
        "sol_invoke_signed_c" => Layout::C,
        "sol_invoke_signed_rust" => Layout::Stable,
        _ => return None,
    };
    decode_layout(context, function, pc, layout, pointer)
}

#[derive(Clone, Copy)]
enum Layout {
    C,
    Stable,
    // Pre-conversion Rust Instruction, only when we observe the wrapper
    // reading the vector pointer at +32 instead of StableVec's +24.
    RustVec,
}

fn decode_layout(
    context: &RecognizerContext,
    function: &LowFunction,
    pc: usize,
    layout: Layout,
    pointer: &Expression,
) -> Option<Box<CpiInstruction>> {
    let mut memory = Memory {
        rodata: context.rodata_bytes,
        base: context.rodata_vm_address,
        stack: BTreeMap::new(),
        evidence: BTreeSet::new(),
    };
    for instruction in preceding(function, pc) {
        memory.observe(instruction);
    }

    memory.evidence.clear();

    // C SolInstruction has a program-ID pointer. Rust StableInstruction
    // has two StableVecs (addr, capacity, length) and an inline Pubkey.
    let (program_id, meta_offset, data_offset, len_offset) = match layout {
        Layout::C => {
            let id = memory
                .scalar(pointer, 0, 8)
                .and_then(|ptr| memory.pubkey(&ptr, 0));
            (id, 8, 24, 32)
        }
        Layout::Stable => (memory.pubkey(pointer, 48), 0, 24, 40),
        Layout::RustVec => (memory.pubkey(pointer, 48), 8, 32, 40),
    };
    let account_metas = memory.scalar(pointer, meta_offset, 8);
    let account_count = memory.scalar(pointer, 16, 8);
    let data = memory.scalar(pointer, data_offset, 8);
    let data_length = memory.scalar(pointer, len_offset, 8);
    if program_id.is_none()
        && account_metas.is_none()
        && data.is_none()
        && data_length.is_none()
        && account_count.is_none()
    {
        return None;
    }
    let lift = |expr: &Expression| semantic_expression(context, function, expr);
    let length = data_length.as_ref().and_then(constant);
    let data_tag = data
        .as_ref()
        .filter(|_| length.is_some_and(|n| n > 0))
        .and_then(|ptr| memory.scalar(ptr, 0, 1))
        .as_ref()
        .and_then(constant)
        .map(|v| v as u8);
    let mut action = if let (Some(id), Some(data), Some(length), Some(tag)) =
        (program_id.as_deref(), data.as_ref(), length, data_tag)
    {
        let metas = account_count.as_ref().and_then(constant);
        let mut read = |offset, len| memory.scalar(data, offset, len);
        match (id, tag, length) {
            (TOKEN | TOKEN_2022, 3, 9) if metas.is_none_or(|n| n >= 3) => {
                Some(CpiAction::TokenTransfer {
                    accounts: Vec::new(),
                    variant: TokenTransferKind::Transfer,
                    amount: read(1, 8).as_ref().map(lift),
                    decimals: None,
                    fee: None,
                })
            }
            (TOKEN | TOKEN_2022, 12, 10) if metas.is_none_or(|n| n >= 4) => {
                Some(CpiAction::TokenTransfer {
                    accounts: Vec::new(),
                    variant: TokenTransferKind::TransferChecked,
                    amount: read(1, 8).as_ref().map(lift),
                    decimals: read(9, 1).as_ref().map(lift),
                    fee: None,
                })
            }
            (TOKEN_2022, 26, 19)
                if metas.is_none_or(|n| n >= 4)
                    && read(1, 1).as_ref().and_then(constant) == Some(1) =>
            {
                Some(CpiAction::TokenTransfer {
                    accounts: Vec::new(),
                    variant: TokenTransferKind::TransferCheckedWithFee,
                    amount: read(2, 8).as_ref().map(lift),
                    decimals: read(10, 1).as_ref().map(lift),
                    fee: read(11, 8).as_ref().map(lift),
                })
            }
            (SYSTEM, 2, 12)
                if metas.is_none_or(|n| n >= 2)
                    && read(0, 4).as_ref().and_then(constant) == Some(2) =>
            {
                Some(CpiAction::SystemTransfer {
                    accounts: Vec::new(),
                    lamports: read(4, 8).as_ref().map(lift),
                })
            }
            _ => None,
        }
    } else {
        None
    };

    if let (Some(action), Some(metas), Some(count)) = (
        &mut action,
        &account_metas,
        account_count.as_ref().and_then(constant),
    ) {
        use TransferRole::*;
        // Decode only the fixed prefix. Additional entries can be multisig
        // signers or transfer-hook accounts and cannot safely be named here.
        let (accounts, roles): (_, &[TransferRole]) = match action {
            CpiAction::TokenTransfer {
                variant, accounts, ..
            } => (accounts, variant.roles()),
            CpiAction::SystemTransfer { accounts, .. } => (accounts, &[Source, Destination]),
        };
        for (index, &role) in roles.iter().take(count as usize).enumerate() {
            let (pubkey, pubkey_pointer, signer, writable) = match layout {
                Layout::C => {
                    // SolAccountMeta is a pointer, writable, signer, padding.
                    let start = index * 16;
                    let ptr = memory.scalar(metas, start, 8);
                    let key = ptr.as_ref().and_then(|p| memory.pubkey(p, 0));
                    (key, ptr.as_ref().map(lift), start + 9, start + 8)
                }
                Layout::Stable | Layout::RustVec => {
                    // Rust AccountMeta has an inline key, signer, writable.
                    let start = index * 34;
                    (memory.pubkey(metas, start), None, start + 32, start + 33)
                }
            };
            let mut flag =
                |offset| match memory.scalar(metas, offset, 1).as_ref().and_then(constant) {
                    Some(0) => Some(false),
                    Some(1) => Some(true),
                    _ => None,
                };
            let is_signer = flag(signer);
            let is_writable = flag(writable);
            if pubkey.is_some()
                || pubkey_pointer.is_some()
                || is_signer.is_some()
                || is_writable.is_some()
            {
                accounts.push(TransferAccount {
                    index,
                    role,
                    pubkey,
                    pubkey_pointer,
                    is_signer,
                    is_writable,
                });
            }
        }
    }
    Some(Box::new(CpiInstruction {
        confidence: 0.95,
        program_id,
        account_metas: account_metas.as_ref().map(lift),
        account_count: account_count.as_ref().map(lift),
        data: data.as_ref().map(lift),
        data_length: data_length.as_ref().map(lift),
        data_tag,
        action,
        evidence: memory.evidence.into_iter().collect(),
    }))
}
