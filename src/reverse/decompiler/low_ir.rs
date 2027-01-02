use crate::reverse::syscalls::{is_terminal, resolve_syscall_name, syscall_arity};
use serde::{Deserialize, Serialize};
use solana_sbpf::{
    ebpf::{self, Insn},
    elf::Executable,
    program::SBPFVersion,
    static_analysis::Analysis,
    vm::ContextObject,
};
use std::collections::BTreeMap;

pub const LOW_IR_SCHEMA_VERSION: u32 = 2;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct InstructionAddress {
    pub pc: usize,
    pub vm_address: u64,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub struct AddressRange {
    pub start: u64,
    pub end: u64,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub struct Register(pub u8);

#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ValueLocation {
    Register { register: Register },
    Stack { offset: i64 },
    Memory,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MemoryWidth {
    U8,
    U16,
    U32,
    U64,
}

impl MemoryWidth {
    pub fn bytes(self) -> u8 {
        match self {
            Self::U8 => 1,
            Self::U16 => 2,
            Self::U32 => 4,
            Self::U64 => 8,
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BinaryOperator {
    Add,
    Subtract,
    Multiply,
    UnsignedMultiplyHigh,
    SignedMultiplyHigh,
    Divide,
    SignedDivide,
    Modulo,
    SignedModulo,
    BitAnd,
    BitOr,
    HighOr,
    BitXor,
    ShiftLeft,
    ShiftRight,
    ArithmeticShiftRight,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum UnaryOperator {
    Negate,
    ByteSwap,
    LittleEndian,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ComparisonOperator {
    Equal,
    NotEqual,
    GreaterThan,
    GreaterOrEqual,
    LessThan,
    LessOrEqual,
    SignedGreaterThan,
    SignedGreaterOrEqual,
    SignedLessThan,
    SignedLessOrEqual,
    BitSet,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Expression {
    Unknown {
        reason: String,
    },
    Register {
        register: Register,
    },
    Constant {
        value: u64,
        signed_value: Option<i64>,
        width: u8,
    },
    StackAddress {
        offset: i64,
    },
    RodataReference {
        address: u64,
    },
    Address {
        base: Box<Expression>,
        offset: i64,
    },
    Binary {
        operator: BinaryOperator,
        left: Box<Expression>,
        right: Box<Expression>,
        width: u8,
    },
    Unary {
        operator: UnaryOperator,
        value: Box<Expression>,
        width: u8,
    },
    Cast {
        value: Box<Expression>,
        width: u8,
        signed: bool,
    },
    Load {
        /// The read that produced this value, even if the slot was later reused.
        pc: usize,
        address: Box<Expression>,
        width: MemoryWidth,
    },
    CallResult {
        address: InstructionAddress,
    },
    /// Link to a prior value instead of recursively expanding an oversized expression.
    Definition {
        address: InstructionAddress,
        register: Register,
    },
    Phi {
        block: usize,
        location: ValueLocation,
    },
}

impl Expression {
    pub fn constant(value: u64, signed_value: Option<i64>, width: u8) -> Self {
        Self::Constant {
            value,
            signed_value,
            width,
        }
    }

    pub fn register(register: u8) -> Self {
        Self::Register {
            register: Register(register),
        }
    }

    pub fn unknown(reason: impl Into<String>) -> Self {
        Self::Unknown {
            reason: reason.into(),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Condition {
    pub operator: ComparisonOperator,
    pub left: Expression,
    pub right: Expression,
    pub width: u8,
}

impl Condition {
    /// Operand compared with a constant, before any integer cast. The
    /// cast must be applied again when replaying the comparison.
    pub(super) fn subject(&self) -> Option<&Expression> {
        let e = match (&self.left, &self.right) {
            (e, Expression::Constant { .. }) | (Expression::Constant { .. }, e) => e,
            _ => return None,
        };
        match e {
            Expression::Cast { value, .. } => Some(value),
            _ => Some(e),
        }
    }

    pub(super) fn test_subject(&self, subject: &Expression, value: u64) -> Option<bool> {
        let apply = |e: &Expression| match e {
            Expression::Cast {
                value: inner,
                width,
                signed,
            } if inner.as_ref() == subject => Some(cast_integer(value, *width, *signed)),
            _ if e == subject => Some(value),
            _ => None,
        };
        match (&self.left, &self.right) {
            (e, Expression::Constant { value: n, .. }) => Some(self.compare(apply(e)?, *n)),
            (Expression::Constant { value: n, .. }, e) => Some(self.compare(*n, apply(e)?)),
            _ => None,
        }
    }

    /// Evaluate a comparison of one specific read with a known constant.
    /// Signed jump operands are interpreted at the encoded jump width.
    pub(super) fn test_load(&self, pc: usize, value: u64) -> Option<bool> {
        let subject = self.subject()?;
        match subject {
            Expression::Load { pc: read, .. } if *read == pc => self.test_subject(subject, value),
            _ => None,
        }
    }

    pub(super) fn compare(&self, left: u64, right: u64) -> bool {
        let (a, b, sa, sb) = if self.width == 32 {
            (
                left as u32 as u64,
                right as u32 as u64,
                left as i32 as i64,
                right as i32 as i64,
            )
        } else {
            (left, right, left as i64, right as i64)
        };
        use ComparisonOperator::*;
        match self.operator {
            Equal => a == b,
            NotEqual => a != b,
            GreaterThan => a > b,
            GreaterOrEqual => a >= b,
            LessThan => a < b,
            LessOrEqual => a <= b,
            SignedGreaterThan => sa > sb,
            SignedGreaterOrEqual => sa >= sb,
            SignedLessThan => sa < sb,
            SignedLessOrEqual => sa <= sb,
            BitSet => a & b != 0,
        }
    }
}

pub(super) fn cast_integer(value: u64, width: u8, signed: bool) -> u64 {
    if signed {
        ((value << (64 - width)) as i64 >> (64 - width)) as u64
    } else {
        value & (u64::MAX >> (64 - width))
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CallTarget {
    Function { pc: usize, name: String },
    Unknown { key: u32 },
    Indirect { register: Register },
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum LowOperation {
    Assign {
        destination: Register,
        value: Expression,
    },
    Load {
        destination: Register,
        address: Expression,
        width: MemoryWidth,
    },
    Store {
        address: Expression,
        value: Expression,
        width: MemoryWidth,
    },
    Branch {
        condition: Condition,
        taken: usize,
        fallthrough: usize,
    },
    Jump {
        target: usize,
    },
    Call {
        target: CallTarget,
        /// Value of the callx register before any ABI clobbers.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target_value: Option<Box<Expression>>,
        arguments: Vec<Expression>,
        result: Register,
    },
    Syscall {
        name: String,
        hash: u32,
        arguments: Vec<Expression>,
        result: Option<Register>,
    },
    Return {
        value: Expression,
    },
    Unknown {
        opcode: u8,
        destination: Register,
        source: Register,
        offset: i16,
        immediate: i64,
    },
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct DefinitionUse {
    pub resource: ValueLocation,
    pub definitions: Vec<InstructionAddress>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct LowInstruction {
    pub address: InstructionAddress,
    pub opcode: u8,
    pub assembly: String,
    pub reads: Vec<ValueLocation>,
    pub writes: Vec<ValueLocation>,
    pub raw_operation: LowOperation,
    pub operation: LowOperation,
    pub uses: Vec<DefinitionUse>,
}

impl LowInstruction {
    /// Inclusive start, exclusive end. A legacy lddw occupies two instruction slots.
    pub fn range(&self) -> AddressRange {
        let slots = if self.opcode == ebpf::LD_DW_IMM { 2 } else { 1 };
        AddressRange {
            start: self.address.vm_address,
            end: self
                .address
                .vm_address
                .saturating_add(slots * ebpf::INSN_SIZE as u64),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct PhiSource {
    /// None is the initial function input when an entry block has a back edge.
    pub block: Option<usize>,
    pub value: Expression,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct PhiNode {
    pub location: ValueLocation,
    pub sources: Vec<PhiSource>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct LowBasicBlock {
    pub start_pc: usize,
    pub label: String,
    pub predecessors: Vec<usize>,
    pub successors: Vec<usize>,
    pub immediate_dominator: Option<usize>,
    pub phis: Vec<PhiNode>,
    pub instructions: Vec<LowInstruction>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct LowFunction {
    pub start_pc: usize,
    pub end_pc: usize,
    pub name: String,
    pub is_entrypoint: bool,
    pub blocks: Vec<LowBasicBlock>,
}

impl LowFunction {
    pub(super) fn block(&self, pc: usize) -> Option<&LowBasicBlock> {
        self.blocks
            .binary_search_by_key(&pc, |b| b.start_pc)
            .ok()
            .map(|i| &self.blocks[i])
    }

    /// Find the block containing a slot, including the second slot of an lddw.
    pub(super) fn block_containing(&self, pc: usize) -> Option<&LowBasicBlock> {
        if pc >= self.end_pc {
            return None;
        }
        let end = self.blocks.partition_point(|b| b.start_pc <= pc);
        self.blocks[..end].last()
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct RodataRegion {
    pub vm_address: u64,
    pub length: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct LowProgram {
    pub schema_version: u32,
    pub sbpf_version: String,
    pub text_vm_address: u64,
    pub entrypoint_pc: usize,
    pub rodata: RodataRegion,
    pub functions: Vec<LowFunction>,
}

impl LowProgram {
    pub(super) fn function(&self, pc: usize) -> Option<&LowFunction> {
        self.functions
            .binary_search_by_key(&pc, |f| f.start_pc)
            .ok()
            .map(|i| &self.functions[i])
    }
}

pub fn build_low_ir<C: ContextObject>(
    executable: &Executable<C>,
    analysis: &Analysis,
) -> LowProgram {
    let sbpf_version = executable.get_sbpf_version();
    let (text_vm_address, text) = executable.get_text_bytes();
    let ro_region = executable.get_ro_region();
    let image = crate::reverse::utils::Disassembly::new(executable, analysis);
    let function_starts: Vec<usize> = analysis.functions.keys().copied().collect();
    let last_pc = text.len() / ebpf::INSN_SIZE;

    let functions = function_starts
        .iter()
        .enumerate()
        .map(|(index, start_pc)| {
            let end_pc = function_starts.get(index + 1).copied().unwrap_or(last_pc);
            let name = analysis
                .functions
                .get(start_pc)
                .map(|(_, name)| name.clone())
                .filter(|name| !name.is_empty())
                .unwrap_or_else(|| {
                    if *start_pc == analysis.entrypoint {
                        "entrypoint".to_string()
                    } else {
                        format!("function_{start_pc}")
                    }
                });

            let blocks = analysis
                .cfg_nodes
                .range(*start_pc..end_pc)
                .map(|(block_start, node)| LowBasicBlock {
                    start_pc: *block_start,
                    label: node.label.clone(),
                    predecessors: node
                        .sources
                        .iter()
                        .copied()
                        .filter(|source| (*start_pc..end_pc).contains(source))
                        .collect(),
                    successors: node
                        .destinations
                        .iter()
                        .copied()
                        .filter(|destination| (*start_pc..end_pc).contains(destination))
                        .collect(),
                    immediate_dominator: (*block_start != node.dominator_parent
                        && (*start_pc..end_pc).contains(&node.dominator_parent))
                    .then_some(node.dominator_parent),
                    phis: Vec::new(),
                    instructions: analysis.instructions[node.instructions.clone()]
                        .iter()
                        .map(|instruction| {
                            lift_instruction(
                                instruction,
                                image.instruction(analysis, instruction),
                                text_vm_address,
                                sbpf_version,
                                &image.functions,
                            )
                        })
                        .collect(),
                })
                .collect();

            LowFunction {
                start_pc: *start_pc,
                end_pc,
                name,
                is_entrypoint: *start_pc == analysis.entrypoint,
                blocks,
            }
        })
        .collect();

    LowProgram {
        schema_version: LOW_IR_SCHEMA_VERSION,
        sbpf_version: format!("{:?}", sbpf_version),
        text_vm_address,
        entrypoint_pc: analysis.entrypoint,
        rodata: RodataRegion {
            vm_address: ro_region.vm_addr,
            length: ro_region.len,
        },
        functions,
    }
}

fn lift_instruction(
    instruction: &Insn,
    assembly: String,
    text_vm_address: u64,
    version: SBPFVersion,
    functions: &BTreeMap<u32, (usize, String)>,
) -> LowInstruction {
    let address = InstructionAddress {
        pc: instruction.ptr,
        vm_address: text_vm_address
            .saturating_add((instruction.ptr as u64).saturating_mul(ebpf::INSN_SIZE as u64)),
    };
    let operation = decode_operation(instruction, version, functions);
    let (reads, writes) = operation_resources(&operation);

    LowInstruction {
        address,
        opcode: instruction.opc,
        assembly,
        reads,
        writes,
        raw_operation: operation.clone(),
        operation,
        uses: Vec::new(),
    }
}

pub(crate) fn decode_operation(
    instruction: &Insn,
    version: SBPFVersion,
    functions: &BTreeMap<u32, (usize, String)>,
) -> LowOperation {
    if instruction.opc == ebpf::LD_DW_IMM && !version.disable_lddw() {
        let value = instruction.imm as u64;
        return LowOperation::Assign {
            destination: Register(instruction.dst),
            value: Expression::constant(value, None, 64),
        };
    }

    if let Some(width) = load_width(instruction.opc, version) {
        return LowOperation::Load {
            destination: Register(instruction.dst),
            address: memory_address(instruction.src, instruction.off),
            width,
        };
    }
    if let Some((width, immediate)) = store_width(instruction.opc, version) {
        return LowOperation::Store {
            address: memory_address(instruction.dst, instruction.off),
            value: if immediate {
                Expression::constant(
                    instruction.imm as u64,
                    Some(instruction.imm),
                    width.bytes() * 8,
                )
            } else {
                Expression::register(instruction.src)
            },
            width,
        };
    }

    if instruction.opc == ebpf::MOV64_IMM {
        return assign_immediate(instruction, 64);
    }
    if instruction.opc == ebpf::MOV64_REG {
        return assign_register(instruction, 64, false);
    }
    if instruction.opc == ebpf::MOV32_IMM {
        return assign_immediate(instruction, 32);
    }
    if instruction.opc == ebpf::MOV32_REG {
        return assign_register(
            instruction,
            32,
            version.explicit_sign_extension_of_results(),
        );
    }
    if instruction.opc == ebpf::HOR64_IMM && version.enable_pqr() {
        return LowOperation::Assign {
            destination: Register(instruction.dst),
            value: Expression::Binary {
                operator: BinaryOperator::HighOr,
                left: Box::new(Expression::register(instruction.dst)),
                right: Box::new(Expression::constant(
                    instruction.imm as u32 as u64,
                    Some(instruction.imm),
                    32,
                )),
                width: 64,
            },
        };
    }

    if let Some((operator, width, register_source)) = arithmetic(instruction.opc, version) {
        let destination = Expression::register(instruction.dst);
        let source = if register_source {
            Expression::register(instruction.src)
        } else if matches!(
            instruction.opc,
            ebpf::UHMUL64_IMM | ebpf::UDIV64_IMM | ebpf::UREM64_IMM
        ) && version.enable_pqr()
        {
            Expression::constant(instruction.imm as u32 as u64, None, width)
        } else {
            Expression::constant(instruction.imm as u64, Some(instruction.imm), width)
        };
        let (left, right) = if operator == BinaryOperator::Subtract
            && !register_source
            && version.swap_sub_reg_imm_operands()
        {
            (source, destination)
        } else {
            (destination, source)
        };
        return LowOperation::Assign {
            destination: Register(instruction.dst),
            value: Expression::Binary {
                operator,
                left: Box::new(left),
                right: Box::new(right),
                width,
            },
        };
    }

    if matches!(instruction.opc, ebpf::NEG32 | ebpf::NEG64) && !version.disable_neg() {
        let width = if instruction.opc == ebpf::NEG32 {
            32
        } else {
            64
        };
        return LowOperation::Assign {
            destination: Register(instruction.dst),
            value: Expression::Unary {
                operator: UnaryOperator::Negate,
                value: Box::new(Expression::register(instruction.dst)),
                width,
            },
        };
    }
    if (instruction.opc == ebpf::LE && !version.disable_le() || instruction.opc == ebpf::BE)
        && matches!(instruction.imm, 16 | 32 | 64)
    {
        return LowOperation::Assign {
            destination: Register(instruction.dst),
            value: Expression::Unary {
                operator: if instruction.opc == ebpf::BE {
                    UnaryOperator::ByteSwap
                } else {
                    UnaryOperator::LittleEndian
                },
                value: Box::new(Expression::register(instruction.dst)),
                width: instruction.imm as u8,
            },
        };
    }

    if instruction.opc == ebpf::JA {
        return LowOperation::Jump {
            target: branch_target(instruction),
        };
    }
    if let Some((operator, width, register_source)) = comparison(instruction.opc, version) {
        return LowOperation::Branch {
            condition: Condition {
                operator,
                left: Expression::register(instruction.dst),
                right: if register_source {
                    Expression::register(instruction.src)
                } else {
                    Expression::constant(instruction.imm as u64, Some(instruction.imm), width)
                },
                width,
            },
            taken: branch_target(instruction),
            fallthrough: instruction.ptr.saturating_add(1),
        };
    }

    if instruction.opc == ebpf::CALL_IMM {
        let key = version.calculate_call_imm_target_pc(instruction.ptr, instruction.imm);
        let is_syscall = if version.static_syscalls() {
            instruction.src == 0
        } else {
            !functions.contains_key(&key)
        };
        if is_syscall {
            let hash = instruction.imm as u32;
            let name = resolve_syscall_name(hash).unwrap_or("unknown_syscall");
            return LowOperation::Syscall {
                name: name.to_string(),
                hash,
                arguments: (1..=syscall_arity(name).unwrap_or(5))
                    .map(Expression::register)
                    .collect(),
                result: (!is_terminal(name)).then_some(Register(0)),
            };
        }
        return LowOperation::Call {
            target: functions
                .get(&key)
                .map(|(pc, name)| CallTarget::Function {
                    pc: *pc,
                    name: name.clone(),
                })
                .unwrap_or(CallTarget::Unknown { key }),
            target_value: None,
            arguments: (1..=5).map(Expression::register).collect(),
            result: Register(0),
        };
    }
    if instruction.opc == ebpf::CALL_REG {
        let register = if version.callx_uses_src_reg() {
            instruction.src
        } else if version.callx_uses_dst_reg() {
            instruction.dst
        } else {
            instruction.imm as u8
        };
        return LowOperation::Call {
            target: CallTarget::Indirect {
                register: Register(register),
            },
            target_value: Some(Box::new(Expression::register(register))),
            arguments: (1..=5).map(Expression::register).collect(),
            result: Register(0),
        };
    }
    if instruction.opc == ebpf::EXIT {
        return LowOperation::Return {
            value: Expression::register(0),
        };
    }

    LowOperation::Unknown {
        opcode: instruction.opc,
        destination: Register(instruction.dst),
        source: Register(instruction.src),
        offset: instruction.off,
        immediate: instruction.imm,
    }
}

fn assign_immediate(instruction: &Insn, width: u8) -> LowOperation {
    LowOperation::Assign {
        destination: Register(instruction.dst),
        value: if width == 32 {
            Expression::constant(instruction.imm as u32 as u64, None, width)
        } else {
            Expression::constant(instruction.imm as u64, Some(instruction.imm), width)
        },
    }
}

fn assign_register(instruction: &Insn, width: u8, signed: bool) -> LowOperation {
    let value = Expression::register(instruction.src);
    LowOperation::Assign {
        destination: Register(instruction.dst),
        value: if width == 32 {
            Expression::Cast {
                value: Box::new(value),
                width,
                signed,
            }
        } else {
            value
        },
    }
}

fn memory_address(register: u8, offset: i16) -> Expression {
    Expression::Address {
        base: Box::new(Expression::register(register)),
        offset: offset as i64,
    }
}

fn branch_target(instruction: &Insn) -> usize {
    (instruction.ptr as isize + instruction.off as isize + 1) as usize
}

fn load_width(opcode: u8, version: SBPFVersion) -> Option<MemoryWidth> {
    if version.move_memory_instruction_classes() {
        match opcode {
            ebpf::LD_1B_REG => Some(MemoryWidth::U8),
            ebpf::LD_2B_REG => Some(MemoryWidth::U16),
            ebpf::LD_4B_REG => Some(MemoryWidth::U32),
            ebpf::LD_8B_REG => Some(MemoryWidth::U64),
            _ => None,
        }
    } else {
        match opcode {
            ebpf::LD_B_REG => Some(MemoryWidth::U8),
            ebpf::LD_H_REG => Some(MemoryWidth::U16),
            ebpf::LD_W_REG => Some(MemoryWidth::U32),
            ebpf::LD_DW_REG => Some(MemoryWidth::U64),
            _ => None,
        }
    }
}

fn store_width(opcode: u8, version: SBPFVersion) -> Option<(MemoryWidth, bool)> {
    if version.move_memory_instruction_classes() {
        match opcode {
            ebpf::ST_1B_IMM => Some((MemoryWidth::U8, true)),
            ebpf::ST_2B_IMM => Some((MemoryWidth::U16, true)),
            ebpf::ST_4B_IMM => Some((MemoryWidth::U32, true)),
            ebpf::ST_8B_IMM => Some((MemoryWidth::U64, true)),
            ebpf::ST_1B_REG => Some((MemoryWidth::U8, false)),
            ebpf::ST_2B_REG => Some((MemoryWidth::U16, false)),
            ebpf::ST_4B_REG => Some((MemoryWidth::U32, false)),
            ebpf::ST_8B_REG => Some((MemoryWidth::U64, false)),
            _ => None,
        }
    } else {
        match opcode {
            ebpf::ST_B_IMM => Some((MemoryWidth::U8, true)),
            ebpf::ST_H_IMM => Some((MemoryWidth::U16, true)),
            ebpf::ST_W_IMM => Some((MemoryWidth::U32, true)),
            ebpf::ST_DW_IMM => Some((MemoryWidth::U64, true)),
            ebpf::ST_B_REG => Some((MemoryWidth::U8, false)),
            ebpf::ST_H_REG => Some((MemoryWidth::U16, false)),
            ebpf::ST_W_REG => Some((MemoryWidth::U32, false)),
            ebpf::ST_DW_REG => Some((MemoryWidth::U64, false)),
            _ => None,
        }
    }
}

fn arithmetic(opcode: u8, version: SBPFVersion) -> Option<(BinaryOperator, u8, bool)> {
    let common = match opcode {
        ebpf::ADD32_IMM => Some((BinaryOperator::Add, 32, false)),
        ebpf::ADD32_REG => Some((BinaryOperator::Add, 32, true)),
        ebpf::SUB32_IMM => Some((BinaryOperator::Subtract, 32, false)),
        ebpf::SUB32_REG => Some((BinaryOperator::Subtract, 32, true)),
        ebpf::OR32_IMM => Some((BinaryOperator::BitOr, 32, false)),
        ebpf::OR32_REG => Some((BinaryOperator::BitOr, 32, true)),
        ebpf::AND32_IMM => Some((BinaryOperator::BitAnd, 32, false)),
        ebpf::AND32_REG => Some((BinaryOperator::BitAnd, 32, true)),
        ebpf::XOR32_IMM => Some((BinaryOperator::BitXor, 32, false)),
        ebpf::XOR32_REG => Some((BinaryOperator::BitXor, 32, true)),
        ebpf::LSH32_IMM => Some((BinaryOperator::ShiftLeft, 32, false)),
        ebpf::LSH32_REG => Some((BinaryOperator::ShiftLeft, 32, true)),
        ebpf::RSH32_IMM => Some((BinaryOperator::ShiftRight, 32, false)),
        ebpf::RSH32_REG => Some((BinaryOperator::ShiftRight, 32, true)),
        ebpf::ARSH32_IMM => Some((BinaryOperator::ArithmeticShiftRight, 32, false)),
        ebpf::ARSH32_REG => Some((BinaryOperator::ArithmeticShiftRight, 32, true)),
        ebpf::ADD64_IMM => Some((BinaryOperator::Add, 64, false)),
        ebpf::ADD64_REG => Some((BinaryOperator::Add, 64, true)),
        ebpf::SUB64_IMM => Some((BinaryOperator::Subtract, 64, false)),
        ebpf::SUB64_REG => Some((BinaryOperator::Subtract, 64, true)),
        ebpf::OR64_IMM => Some((BinaryOperator::BitOr, 64, false)),
        ebpf::OR64_REG => Some((BinaryOperator::BitOr, 64, true)),
        ebpf::AND64_IMM => Some((BinaryOperator::BitAnd, 64, false)),
        ebpf::AND64_REG => Some((BinaryOperator::BitAnd, 64, true)),
        ebpf::XOR64_IMM => Some((BinaryOperator::BitXor, 64, false)),
        ebpf::XOR64_REG => Some((BinaryOperator::BitXor, 64, true)),
        ebpf::LSH64_IMM => Some((BinaryOperator::ShiftLeft, 64, false)),
        ebpf::LSH64_REG => Some((BinaryOperator::ShiftLeft, 64, true)),
        ebpf::RSH64_IMM => Some((BinaryOperator::ShiftRight, 64, false)),
        ebpf::RSH64_REG => Some((BinaryOperator::ShiftRight, 64, true)),
        ebpf::ARSH64_IMM => Some((BinaryOperator::ArithmeticShiftRight, 64, false)),
        ebpf::ARSH64_REG => Some((BinaryOperator::ArithmeticShiftRight, 64, true)),
        _ => None,
    };
    if common.is_some() {
        return common;
    }

    if version.enable_pqr() {
        match opcode {
            ebpf::LMUL32_IMM => Some((BinaryOperator::Multiply, 32, false)),
            ebpf::LMUL32_REG => Some((BinaryOperator::Multiply, 32, true)),
            ebpf::LMUL64_IMM => Some((BinaryOperator::Multiply, 64, false)),
            ebpf::LMUL64_REG => Some((BinaryOperator::Multiply, 64, true)),
            ebpf::UHMUL64_IMM => Some((BinaryOperator::UnsignedMultiplyHigh, 64, false)),
            ebpf::UHMUL64_REG => Some((BinaryOperator::UnsignedMultiplyHigh, 64, true)),
            ebpf::SHMUL64_IMM => Some((BinaryOperator::SignedMultiplyHigh, 64, false)),
            ebpf::SHMUL64_REG => Some((BinaryOperator::SignedMultiplyHigh, 64, true)),
            ebpf::UDIV32_IMM => Some((BinaryOperator::Divide, 32, false)),
            ebpf::UDIV32_REG => Some((BinaryOperator::Divide, 32, true)),
            ebpf::UDIV64_IMM => Some((BinaryOperator::Divide, 64, false)),
            ebpf::UDIV64_REG => Some((BinaryOperator::Divide, 64, true)),
            ebpf::SDIV32_IMM => Some((BinaryOperator::SignedDivide, 32, false)),
            ebpf::SDIV32_REG => Some((BinaryOperator::SignedDivide, 32, true)),
            ebpf::SDIV64_IMM => Some((BinaryOperator::SignedDivide, 64, false)),
            ebpf::SDIV64_REG => Some((BinaryOperator::SignedDivide, 64, true)),
            ebpf::UREM32_IMM => Some((BinaryOperator::Modulo, 32, false)),
            ebpf::UREM32_REG => Some((BinaryOperator::Modulo, 32, true)),
            ebpf::UREM64_IMM => Some((BinaryOperator::Modulo, 64, false)),
            ebpf::UREM64_REG => Some((BinaryOperator::Modulo, 64, true)),
            ebpf::SREM32_IMM => Some((BinaryOperator::SignedModulo, 32, false)),
            ebpf::SREM32_REG => Some((BinaryOperator::SignedModulo, 32, true)),
            ebpf::SREM64_IMM => Some((BinaryOperator::SignedModulo, 64, false)),
            ebpf::SREM64_REG => Some((BinaryOperator::SignedModulo, 64, true)),
            _ => None,
        }
    } else {
        match opcode {
            ebpf::MUL32_IMM => Some((BinaryOperator::Multiply, 32, false)),
            ebpf::MUL32_REG => Some((BinaryOperator::Multiply, 32, true)),
            ebpf::DIV32_IMM => Some((BinaryOperator::Divide, 32, false)),
            ebpf::DIV32_REG => Some((BinaryOperator::Divide, 32, true)),
            ebpf::MOD32_IMM => Some((BinaryOperator::Modulo, 32, false)),
            ebpf::MOD32_REG => Some((BinaryOperator::Modulo, 32, true)),
            ebpf::MUL64_IMM => Some((BinaryOperator::Multiply, 64, false)),
            ebpf::MUL64_REG => Some((BinaryOperator::Multiply, 64, true)),
            ebpf::DIV64_IMM => Some((BinaryOperator::Divide, 64, false)),
            ebpf::DIV64_REG => Some((BinaryOperator::Divide, 64, true)),
            ebpf::MOD64_IMM => Some((BinaryOperator::Modulo, 64, false)),
            ebpf::MOD64_REG => Some((BinaryOperator::Modulo, 64, true)),
            _ => None,
        }
    }
}

fn comparison(opcode: u8, version: SBPFVersion) -> Option<(ComparisonOperator, u8, bool)> {
    let compare64 = match opcode {
        ebpf::JEQ64_IMM => Some((ComparisonOperator::Equal, 64, false)),
        ebpf::JEQ64_REG => Some((ComparisonOperator::Equal, 64, true)),
        ebpf::JNE64_IMM => Some((ComparisonOperator::NotEqual, 64, false)),
        ebpf::JNE64_REG => Some((ComparisonOperator::NotEqual, 64, true)),
        ebpf::JGT64_IMM => Some((ComparisonOperator::GreaterThan, 64, false)),
        ebpf::JGT64_REG => Some((ComparisonOperator::GreaterThan, 64, true)),
        ebpf::JGE64_IMM => Some((ComparisonOperator::GreaterOrEqual, 64, false)),
        ebpf::JGE64_REG => Some((ComparisonOperator::GreaterOrEqual, 64, true)),
        ebpf::JLT64_IMM => Some((ComparisonOperator::LessThan, 64, false)),
        ebpf::JLT64_REG => Some((ComparisonOperator::LessThan, 64, true)),
        ebpf::JLE64_IMM => Some((ComparisonOperator::LessOrEqual, 64, false)),
        ebpf::JLE64_REG => Some((ComparisonOperator::LessOrEqual, 64, true)),
        ebpf::JSGT64_IMM => Some((ComparisonOperator::SignedGreaterThan, 64, false)),
        ebpf::JSGT64_REG => Some((ComparisonOperator::SignedGreaterThan, 64, true)),
        ebpf::JSGE64_IMM => Some((ComparisonOperator::SignedGreaterOrEqual, 64, false)),
        ebpf::JSGE64_REG => Some((ComparisonOperator::SignedGreaterOrEqual, 64, true)),
        ebpf::JSLT64_IMM => Some((ComparisonOperator::SignedLessThan, 64, false)),
        ebpf::JSLT64_REG => Some((ComparisonOperator::SignedLessThan, 64, true)),
        ebpf::JSLE64_IMM => Some((ComparisonOperator::SignedLessOrEqual, 64, false)),
        ebpf::JSLE64_REG => Some((ComparisonOperator::SignedLessOrEqual, 64, true)),
        ebpf::JSET64_IMM => Some((ComparisonOperator::BitSet, 64, false)),
        ebpf::JSET64_REG => Some((ComparisonOperator::BitSet, 64, true)),
        _ => None,
    };
    if compare64.is_some() {
        return compare64;
    }
    if !version.enable_jmp32() {
        return None;
    }
    match opcode {
        ebpf::JEQ32_IMM => Some((ComparisonOperator::Equal, 32, false)),
        ebpf::JEQ32_REG => Some((ComparisonOperator::Equal, 32, true)),
        ebpf::JNE32_IMM => Some((ComparisonOperator::NotEqual, 32, false)),
        ebpf::JNE32_REG => Some((ComparisonOperator::NotEqual, 32, true)),
        ebpf::JGT32_IMM => Some((ComparisonOperator::GreaterThan, 32, false)),
        ebpf::JGT32_REG => Some((ComparisonOperator::GreaterThan, 32, true)),
        ebpf::JGE32_IMM => Some((ComparisonOperator::GreaterOrEqual, 32, false)),
        ebpf::JGE32_REG => Some((ComparisonOperator::GreaterOrEqual, 32, true)),
        ebpf::JLT32_IMM => Some((ComparisonOperator::LessThan, 32, false)),
        ebpf::JLT32_REG => Some((ComparisonOperator::LessThan, 32, true)),
        ebpf::JLE32_IMM => Some((ComparisonOperator::LessOrEqual, 32, false)),
        ebpf::JLE32_REG => Some((ComparisonOperator::LessOrEqual, 32, true)),
        ebpf::JSGT32_IMM => Some((ComparisonOperator::SignedGreaterThan, 32, false)),
        ebpf::JSGT32_REG => Some((ComparisonOperator::SignedGreaterThan, 32, true)),
        ebpf::JSGE32_IMM => Some((ComparisonOperator::SignedGreaterOrEqual, 32, false)),
        ebpf::JSGE32_REG => Some((ComparisonOperator::SignedGreaterOrEqual, 32, true)),
        ebpf::JSLT32_IMM => Some((ComparisonOperator::SignedLessThan, 32, false)),
        ebpf::JSLT32_REG => Some((ComparisonOperator::SignedLessThan, 32, true)),
        ebpf::JSLE32_IMM => Some((ComparisonOperator::SignedLessOrEqual, 32, false)),
        ebpf::JSLE32_REG => Some((ComparisonOperator::SignedLessOrEqual, 32, true)),
        ebpf::JSET32_IMM => Some((ComparisonOperator::BitSet, 32, false)),
        ebpf::JSET32_REG => Some((ComparisonOperator::BitSet, 32, true)),
        _ => None,
    }
}

fn operation_resources(operation: &LowOperation) -> (Vec<ValueLocation>, Vec<ValueLocation>) {
    let mut reads = Vec::new();
    let mut writes = Vec::new();
    match operation {
        LowOperation::Assign { destination, value } => {
            collect_registers(value, &mut reads);
            writes.push(ValueLocation::Register {
                register: *destination,
            });
        }
        LowOperation::Load {
            destination,
            address,
            ..
        } => {
            collect_registers(address, &mut reads);
            reads.push(ValueLocation::Memory);
            writes.push(ValueLocation::Register {
                register: *destination,
            });
        }
        LowOperation::Store { address, value, .. } => {
            collect_registers(address, &mut reads);
            collect_registers(value, &mut reads);
            writes.push(ValueLocation::Memory);
        }
        LowOperation::Branch { condition, .. } => {
            collect_registers(&condition.left, &mut reads);
            collect_registers(&condition.right, &mut reads);
        }
        LowOperation::Call {
            target, arguments, ..
        } => {
            if let CallTarget::Indirect { register } = target {
                reads.push(ValueLocation::Register {
                    register: *register,
                });
            }
            for argument in arguments {
                collect_registers(argument, &mut reads);
            }
            for register in 0..=5 {
                writes.push(ValueLocation::Register {
                    register: Register(register),
                });
            }
            reads.push(ValueLocation::Memory);
            writes.push(ValueLocation::Memory);
        }
        LowOperation::Syscall {
            arguments, result, ..
        } => {
            for argument in arguments {
                collect_registers(argument, &mut reads);
            }
            reads.push(ValueLocation::Memory);
            if result.is_some() {
                for register in 0..=5 {
                    writes.push(ValueLocation::Register {
                        register: Register(register),
                    });
                }
                writes.push(ValueLocation::Memory);
            }
        }
        LowOperation::Return { value } => {
            collect_registers(value, &mut reads);
            reads.push(ValueLocation::Memory);
        }
        LowOperation::Jump { .. } => {}
        LowOperation::Unknown {
            destination,
            source,
            ..
        } => {
            reads.push(ValueLocation::Register { register: *source });
            writes.push(ValueLocation::Register {
                register: *destination,
            });
        }
    }
    reads.sort();
    reads.dedup();
    writes.sort();
    writes.dedup();
    (reads, writes)
}

fn collect_registers(expression: &Expression, resources: &mut Vec<ValueLocation>) {
    match expression {
        Expression::Register { register } => {
            resources.push(ValueLocation::Register {
                register: *register,
            });
        }
        Expression::Address { base, .. }
        | Expression::Unary { value: base, .. }
        | Expression::Cast { value: base, .. }
        | Expression::Load { address: base, .. } => collect_registers(base, resources),
        Expression::Binary { left, right, .. } => {
            collect_registers(left, resources);
            collect_registers(right, resources);
        }
        Expression::Unknown { .. }
        | Expression::Constant { .. }
        | Expression::StackAddress { .. }
        | Expression::RodataReference { .. }
        | Expression::CallResult { .. }
        | Expression::Definition { .. }
        | Expression::Phi { .. } => {}
    }
}
