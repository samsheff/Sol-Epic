//! Cross-check raw operands against the decoded sBPF instruction fields.
//! Reconstruct the memory instruction class independently from the IR lifter.

use super::{ebpf, Analysis, CallTarget, Expression, LowOperation};
use crate::reverse::{
    decompiler::low_ir::{ComparisonOperator, MemoryWidth},
    syscalls::{is_terminal, resolve_syscall_name, syscall_arity},
};

fn memory(
    source: &ebpf::Insn,
    version: &str,
    width: MemoryWidth,
    address: &Expression,
    store: Option<&Expression>,
) -> bool {
    use MemoryWidth::*;
    let base_register = if store.is_some() {
        source.dst
    } else {
        source.src
    };
    if !matches!(address, Expression::Address { base, offset }
        if **base == Expression::register(base_register) && *offset == i64::from(source.off))
    {
        return false;
    }
    let register = matches!(store, None | Some(Expression::Register { .. }));
    if let Some(value) = store {
        let expected = if register {
            Expression::register(source.src)
        } else {
            Expression::constant(source.imm as u64, Some(source.imm), 8 * width.bytes())
        };
        if *value != expected {
            return false;
        }
    }
    let opcode = if version == "V2" {
        let class = if store.is_some() {
            ebpf::BPF_ALU64_STORE
        } else {
            ebpf::BPF_ALU32_LOAD
        };
        let size = match width {
            U8 => ebpf::BPF_1B,
            U16 => ebpf::BPF_2B,
            U32 => ebpf::BPF_4B,
            U64 => ebpf::BPF_8B,
        };
        class | size | if register { ebpf::BPF_X } else { ebpf::BPF_K }
    } else {
        let class = if store.is_none() {
            ebpf::BPF_LDX
        } else if register {
            ebpf::BPF_STX
        } else {
            ebpf::BPF_ST
        };
        let size = match width {
            U8 => ebpf::BPF_B,
            U16 => ebpf::BPF_H,
            U32 => ebpf::BPF_W,
            U64 => ebpf::BPF_DW,
        };
        class | size | ebpf::BPF_MEM
    };
    opcode == source.opc
}

fn argument_registers(args: &[Expression], arity: u8) -> bool {
    args.len() == usize::from(arity)
        && args
            .iter()
            .zip(1..=arity)
            .all(|(arg, n)| *arg == Expression::register(n))
}

// Handler selection depends on both the branch predicate and the call
// target. Check their encodings even if both IR layers agree on a mistake.
pub(super) fn matches_encoding(
    analysis: &Analysis,
    source: &ebpf::Insn,
    raw: &LowOperation,
    version: &str,
) -> bool {
    use ComparisonOperator::*;
    let relative = matches!(version, "V3" | "V4");
    match raw {
        LowOperation::Load {
            destination,
            address,
            width,
        } => destination.0 == source.dst && memory(source, version, *width, address, None),
        LowOperation::Store {
            address,
            width,
            value,
        } => memory(source, version, *width, address, Some(value)),
        LowOperation::Assign { destination, value } => {
            if destination.0 != source.dst {
                return false;
            }
            match source.opc {
                ebpf::LD_DW_IMM => *value == Expression::constant(source.imm as u64, None, 64),
                ebpf::MOV64_IMM => {
                    *value == Expression::constant(source.imm as u64, Some(source.imm), 64)
                }
                ebpf::MOV32_IMM => {
                    *value == Expression::constant(source.imm as u32 as u64, None, 32)
                }
                ebpf::MOV64_REG => *value == Expression::register(source.src),
                ebpf::MOV32_REG => {
                    matches!(value, Expression::Cast { value: input, width: 32, signed }
                    if **input == Expression::register(source.src) && *signed == (version == "V2"))
                }
                _ => matches!(value, Expression::Binary { .. } | Expression::Unary { .. }),
            }
        }
        LowOperation::Return { value } => {
            source.opc == ebpf::EXIT && *value == Expression::register(0)
        }
        LowOperation::Jump { .. } => source.opc == ebpf::JA,
        LowOperation::Branch { condition, .. } => {
            let predicate = match condition.operator {
                Equal => ebpf::BPF_JEQ,
                NotEqual => ebpf::BPF_JNE,
                GreaterThan => ebpf::BPF_JGT,
                GreaterOrEqual => ebpf::BPF_JGE,
                LessThan => ebpf::BPF_JLT,
                LessOrEqual => ebpf::BPF_JLE,
                SignedGreaterThan => ebpf::BPF_JSGT,
                SignedGreaterOrEqual => ebpf::BPF_JSGE,
                SignedLessThan => ebpf::BPF_JSLT,
                SignedLessOrEqual => ebpf::BPF_JSLE,
                BitSet => ebpf::BPF_JSET,
            };
            let class = match condition.width {
                32 if relative => ebpf::BPF_JMP32,
                64 => ebpf::BPF_JMP64,
                _ => return false,
            };
            let register = source.opc & ebpf::BPF_X;
            source.opc == class | predicate | register
                && condition.left == Expression::register(source.dst)
                && condition.right
                    == if register == 0 {
                        Expression::constant(source.imm as u64, Some(source.imm), condition.width)
                    } else {
                        Expression::register(source.src)
                    }
        }
        LowOperation::Call {
            target,
            target_value,
            arguments,
            result,
        } => {
            if result.0 != 0 || !argument_registers(arguments, 5) {
                return false;
            }
            if let CallTarget::Indirect { register } = target {
                let encoded = match version {
                    "V2" => source.src,
                    "V3" | "V4" => source.dst,
                    _ => source.imm as u8,
                };
                return source.opc == ebpf::CALL_REG
                    && register.0 == encoded
                    && target_value.as_deref() == Some(&Expression::register(encoded));
            }
            if source.opc != ebpf::CALL_IMM
                || target_value.is_some()
                || (relative && source.src != 1)
            {
                return false;
            }
            let destination = (source.ptr + 1).checked_add_signed(source.imm as isize);
            match target {
                CallTarget::Function { pc, name } => {
                    analysis.functions.get(pc).is_some_and(|(key, label)| {
                        name == label
                            && if relative {
                                destination == Some(*pc)
                            } else {
                                *key == source.imm as u32
                            }
                    })
                }
                // Only static calls have an explicit internal-call bit
                // even when their relative destination cannot be resolved.
                CallTarget::Unknown { key } => {
                    relative
                        && *key == (source.ptr + 1).wrapping_add_signed(source.imm as isize) as u32
                        && !analysis.functions.contains_key(&(*key as usize))
                }
                CallTarget::Indirect { .. } => unreachable!(),
            }
        }
        LowOperation::Syscall {
            name,
            hash,
            arguments,
            result,
        } => {
            source.opc == ebpf::CALL_IMM
                && (!relative || source.src == 0)
                && name == resolve_syscall_name(*hash).unwrap_or("unknown_syscall")
                && result.map(|reg| reg.0) == (!is_terminal(name)).then_some(0)
                && argument_registers(arguments, syscall_arity(name).unwrap_or(5))
        }
        LowOperation::Unknown { .. } => true, // Checked field by field in preserves_operation.
    }
}

// Check the encoded operand fields independently of the two IR layers.
// SIMD-0174 reverses immediate subtraction, and some V2 immediates are unsigned.
pub(super) fn arithmetic_operands_match(
    source: &ebpf::Insn,
    operands: &[Expression],
    version: &str,
) -> bool {
    let dst = Expression::register(source.dst);
    let (target, input) = match operands {
        [value] => return *value == dst,
        [left, right]
            if version == "V2" && matches!(source.opc, ebpf::SUB32_IMM | ebpf::SUB64_IMM) =>
        {
            (right, left)
        }
        [left, right] => (left, right),
        _ => return false,
    };
    if target != &dst {
        return false;
    }
    if source.opc & ebpf::BPF_X != 0 {
        return *input == Expression::register(source.src);
    }
    let expected = match source.opc {
        ebpf::HOR64_IMM | ebpf::UHMUL64_IMM | ebpf::UDIV64_IMM | ebpf::UREM64_IMM
            if version == "V2" =>
        {
            source.imm as u32 as u64
        }
        _ => source.imm as u64,
    };
    matches!(input, Expression::Constant { value, .. } if *value == expected)
}
