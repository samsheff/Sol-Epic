//! Cross-check the decoded instruction stream before publishing any IR.
//! An unsupported opcode is valid if it survives explicitly as Unknown.

use super::{
    low_ir::{CallTarget, Expression, LowOperation, LowProgram},
    semantic::{AnnotationKind, ArithmeticOperator, SemanticOperation, SemanticProgram},
    summary::{CallSite, FunctionEffects, Invocation, OperationCounts},
};
use anyhow::{ensure, Context, Result};
use solana_sbpf::{ebpf, static_analysis::Analysis};
use std::collections::{BTreeMap, BTreeSet};

pub(super) fn validate_coverage(
    analysis: &Analysis,
    low: &LowProgram,
    semantic: &SemanticProgram,
) -> Result<()> {
    let mut decoded = analysis.instructions.iter();
    let mut next_pc = 0;
    let mut total = OperationCounts::default();
    ensure!(
        low.text_vm_address == semantic.text_vm_address
            && low.entrypoint_pc == analysis.entrypoint
            && low.entrypoint_pc == semantic.entrypoint_pc
            && low.sbpf_version == semantic.sbpf_version,
        "program addresses changed during lifting"
    );
    ensure!(
        low.functions.len() == semantic.functions.len(),
        "function count changed during lifting"
    );
    for (function, lifted) in low.functions.iter().zip(&semantic.functions) {
        ensure!(
            function.start_pc == lifted.start_pc
                && function.name == lifted.name
                && function.is_entrypoint == lifted.is_entrypoint
                && function.blocks.len() == lifted.blocks.len(),
            "function or block mismatch at pc {}",
            function.start_pc
        );
        let mut count = OperationCounts::default();
        let mut calls = Vec::new();
        let mut unresolved = Vec::new();
        let mut invokes = lifted.effects.invocations.iter();
        let mut requests = lifted.effects.wrapped_requests.iter();
        let mut handlers = lifted.instruction_handlers.iter();
        for (block, output) in function.blocks.iter().zip(&lifted.blocks) {
            ensure!(
                block.start_pc == output.start_pc
                    && block.instructions.len() == output.statements.len()
                    && block.successors == output.successors
                    && block.predecessors == output.predecessors,
                "CFG or statement count mismatch at block {}",
                block.start_pc
            );
            for (instruction, statement) in block.instructions.iter().zip(&output.statements) {
                let source = decoded.next().context("IR extends beyond disassembly")?;
                let pc = source.ptr;
                let start = low.text_vm_address + (pc * ebpf::INSN_SIZE) as u64;
                let hash = match &instruction.raw_operation {
                    LowOperation::Syscall { hash, .. } => Some(*hash),
                    _ => None,
                };
                let length = if source.opc == ebpf::LD_DW_IMM { 16 } else { 8 };
                ensure!(
                    pc == next_pc
                        && instruction.address.pc == pc
                        && statement.pc == pc
                        && statement.assembly == instruction.assembly
                        && statement.syscall_hash == hash
                        && hash.is_none_or(|value| value == source.imm as u32)
                        && instruction.opcode == source.opc
                        && statement.opcode == source.opc
                        && statement.block == block.start_pc
                        && instruction.range().start == start
                        && instruction.range().end == start + length
                        && statement.evidence == [instruction.range()],
                    "instruction or evidence mismatch at pc {pc}"
                );
                ensure!(
                    preserves_operation(source, &instruction.raw_operation, &statement.operation),
                    "semantic operation mismatch at pc {pc} ({})",
                    instruction.assembly
                );
                next_pc += (length as usize) / ebpf::INSN_SIZE;
                // Count independently from the assembly mnemonics, so that a
                // decode bug in both IR layers cannot silently zero the index.
                let mnemonic = instruction
                    .assembly
                    .split_whitespace()
                    .next()
                    .context("empty disassembly")?;
                if let SemanticOperation::Arithmetic {
                    operator,
                    width,
                    destination,
                    operands,
                    ..
                } = &statement.operation
                {
                    ensure!(
                        mnemonic == operator.mnemonic(*width, &low.sbpf_version)
                            && destination.0 == source.dst
                            && arithmetic_operands_match(source, operands, &low.sbpf_version),
                        "arithmetic opcode or operand mismatch at pc {pc}"
                    );
                }
                if let SemanticOperation::Invoke {
                    name,
                    signed,
                    decoded,
                    ..
                } = &statement.operation
                {
                    let site = invokes.next().context("unindexed CPI")?;
                    ensure!(
                        site.pc == pc
                            && site.context_function_pc == function.start_pc
                            && site.syscall == *name
                            && site.signed == *signed
                            && site.call_path.is_empty()
                            && site.confidence
                                == decoded
                                    .as_ref()
                                    .map_or(statement.confidence, |ix| ix.confidence)
                            && site.action.as_ref()
                                == decoded.as_ref().and_then(|d| d.action.as_ref())
                            && site.program_id.as_ref()
                                == decoded.as_ref().and_then(|d| d.program_id.as_ref()),
                        "CPI index mismatch at pc {pc}"
                    );
                }
                if matches!(statement.operation, SemanticOperation::Terminate { .. }) {
                    ensure!(
                        block.successors.is_empty()
                            && block
                                .instructions
                                .last()
                                .is_some_and(|i| i.address.pc == pc),
                        "non-returning syscall has a fallthrough at pc {pc}"
                    );
                }
                for annotation in &statement.annotations {
                    ensure!(
                        annotation.block == block.start_pc
                            && annotation.evidence.first() == Some(&instruction.range())
                            && annotation.evidence.iter().all(|r| r.start < r.end)
                            && (0.0..=1.0).contains(&annotation.confidence),
                        "annotation evidence mismatch at pc {pc}"
                    );
                    if let AnnotationKind::CpiRequest { request } = &annotation.operation {
                        ensure!(
                            requests.next() == Some(request.as_ref())
                                && request.context_function_pc == function.start_pc
                                && request.confidence == annotation.confidence
                                && request.call_path.first().is_some_and(|call| call.pc == pc),
                            "CPI request index mismatch at pc {pc}"
                        );
                    }
                    if let AnnotationKind::InstructionDispatch {
                        discriminator,
                        discriminator_length,
                        target_pc,
                        target_name,
                    } = &annotation.operation
                    {
                        let handler = handlers.next().context("unindexed instruction handler")?;
                        ensure!(
                            handler.discriminator == *discriminator
                                && handler.discriminator_length == *discriminator_length
                                && handler.target_pc == *target_pc
                                && handler.target_name == *target_name
                                && handler.evidence == annotation.evidence
                                && handler.confidence == annotation.confidence,
                            "handler index mismatch at pc {pc}"
                        );
                    }
                }
                count.instructions += 1;
                *count.by_mnemonic.entry(mnemonic.into()).or_default() += 1;
                match mnemonic {
                    "lddw" | "mov32" | "mov64" => count.assignments += 1,
                    "call" | "callx" => {
                        count.calls += 1;
                        if let LowOperation::Call {
                            target: CallTarget::Function { pc: target_pc, .. },
                            ..
                        } = instruction.raw_operation
                        {
                            calls.push(CallSite { pc, target_pc });
                        } else {
                            count.unresolved_calls += 1;
                            unresolved.push(pc);
                        }
                    }
                    "exit" => count.returns += 1,
                    "ja" => count.jumps += 1,
                    "syscall" => {
                        count.syscalls += 1;
                        let hash = hash.context("syscall missing hash")?;
                        let name = crate::reverse::syscalls::resolve_syscall_name(hash);
                        count.unknown_syscalls += usize::from(name.is_none());
                        count.cpi_calls += usize::from(matches!(
                            name,
                            Some("sol_invoke_signed_c" | "sol_invoke_signed_rust")
                        ));
                        let key = name
                            .map(str::to_string)
                            .unwrap_or_else(|| format!("unknown_{hash:#010x}"));
                        *count.by_syscall.entry(key).or_default() += 1;
                    }
                    "unknown" => count.unknown += 1,
                    m if m.starts_with("ldx") => count.loads += 1,
                    m if m.starts_with("st") => count.stores += 1,
                    m if m.starts_with('j') => count.branches += 1,
                    _ if matches!(instruction.raw_operation, LowOperation::Unknown { .. }) => {
                        count.unknown += 1
                    }
                    _ => count.arithmetic += 1,
                }
            }
        }
        let effects = &lifted.effects;
        ensure!(
            effects.invocations.len() == count.cpi_calls
                && invokes.next().is_none()
                && requests.next().is_none()
                && handlers.next().is_none()
                && unresolved == effects.unresolved_call_pcs
                && calls == effects.direct_calls,
            "incorrect call or CPI index at pc {}",
            function.start_pc
        );
        for site in effects.invocations.iter().chain(&effects.wrapped_requests) {
            match &site.action {
                Some(super::cpi::CpiAction::TokenTransfer { .. }) => count.token_transfers += 1,
                Some(super::cpi::CpiAction::SystemTransfer { .. }) => count.system_transfers += 1,
                None => {}
            }
        }
        ensure!(
            count.instructions == lifted.total_low_operations
                && count.unknown == lifted.unknown_operations
                && count == effects.counts,
            "incorrect operation counts at pc {}",
            function.start_pc
        );
        total.add(&count);
    }
    ensure!(
        total == semantic.counts && total.unknown == semantic.unknown_operations,
        "program counts disagree with function counts"
    );
    ensure!(
        decoded.next().is_none()
            && next_pc == analysis.super_root
            && semantic.total_low_operations == analysis.instructions.len(),
        "IR does not cover all {} decoded instructions",
        analysis.instructions.len()
    );
    validate_handlers(semantic)
}

// Revisit the resolved call edges independently of the summarizer. A dropped
// helper or duplicated recursive edge must not silently change a handler's
// arithmetic or transfer counts while whole-program totals still agree.
fn validate_handlers(program: &SemanticProgram) -> Result<()> {
    let functions = program
        .functions
        .iter()
        .map(|f| (f.start_pc, &f.effects))
        .collect::<BTreeMap<_, _>>();
    for (&pc, function) in &functions {
        for request in &function.wrapped_requests {
            validate_path(&functions, pc, request, true)?;
        }
    }
    for handler in program
        .functions
        .iter()
        .flat_map(|f| &f.instruction_handlers)
    {
        let root = handler.target_pc;
        let effects = handler
            .effects
            .as_ref()
            .context("handler has no effect summary")?;
        let mut seen = BTreeSet::new();
        let mut stack = vec![root];
        let mut counts = OperationCounts::default();
        let mut requests = 0;
        while let Some(pc) = stack.pop() {
            if !seen.insert(pc) {
                continue;
            }
            let function = functions
                .get(&pc)
                .with_context(|| format!("missing call target at pc {pc}"))?;
            stack.extend(function.direct_calls.iter().map(|c| c.target_pc));
            counts.add(&function.counts);
            requests += function.wrapped_requests.len();
        }
        ensure!(
            effects.direct == functions[&root].counts
                && effects.reachable == counts
                && effects.reachable_function_count == seen.len()
                && effects
                    .reachable_function_pcs
                    .iter()
                    .copied()
                    .eq(seen.into_iter())
                && effects.invocations.len() == counts.cpi_calls
                && effects.wrapped_requests.len() == requests,
            "incorrect effect summary for handler at pc {root}"
        );
        for (sites, wrapped) in [
            (&effects.invocations, false),
            (&effects.wrapped_requests, true),
        ] {
            let mut origins = BTreeSet::new();
            for site in sites {
                let origin = validate_path(&functions, root, site, wrapped)?;
                ensure!(
                    origins.insert(origin),
                    "duplicate CPI at pc {origin} for handler at pc {root}"
                );
            }
        }
    }
    Ok(())
}

// The handler's copy must preserve the request from the originating function,
// including the caller-specific action and signer information. Only the prefix
// of its path, from the handler to that function, can differ.
fn validate_path(
    functions: &BTreeMap<usize, &FunctionEffects>,
    root: usize,
    site: &Invocation,
    wrapped: bool,
) -> Result<usize> {
    let mut current = root;
    let mut origin = None;
    for index in 0..=site.call_path.len() {
        let function = functions
            .get(&current)
            .with_context(|| format!("missing CPI path target at pc {current}"))?;
        if current == site.context_function_pc {
            let sites = if wrapped {
                &function.wrapped_requests
            } else {
                &function.invocations
            };
            if let Some(original) = sites
                .iter()
                .find(|i| i.pc == site.pc && i.call_path == site.call_path[index..])
            {
                ensure!(
                    original.action == site.action
                        && original.signed == site.signed
                        && original.program_id == site.program_id
                        && original.syscall == site.syscall
                        && original.confidence == site.confidence,
                    "incorrect CPI metadata at pc {}",
                    site.pc
                );
                origin = Some(original.call_path.first().map_or(site.pc, |c| c.pc));
            }
        }
        let Some(edge) = site.call_path.get(index) else {
            ensure!(
                function
                    .invocations
                    .iter()
                    .any(|i| i.pc == site.pc && i.syscall == site.syscall),
                "missing invocation at pc {}",
                site.pc
            );
            break;
        };
        ensure!(
            function.direct_calls.contains(edge),
            "invalid CPI path through pc {}",
            edge.pc
        );
        current = edge.target_pc;
    }
    origin.with_context(|| format!("missing CPI origin for pc {}", site.pc))
}

// Check the encoded operand fields independently of the two IR layers.
// SIMD-0174 reverses immediate subtraction, and some V2 immediates are unsigned.
fn arithmetic_operands_match(source: &ebpf::Insn, operands: &[Expression], version: &str) -> bool {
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

fn preserves_operation(
    source: &ebpf::Insn,
    raw: &LowOperation,
    lifted: &SemanticOperation,
) -> bool {
    use LowOperation as L;
    use SemanticOperation as S;
    match (raw, lifted) {
        (
            L::Assign { destination, value },
            S::Arithmetic {
                destination: dst,
                operator,
                width,
                operands,
                ..
            },
        ) if destination == dst => match value {
            Expression::Binary {
                operator: op,
                left,
                right,
                width: bits,
            } => {
                *operator == ArithmeticOperator::Binary(*op)
                    && width == bits
                    && matches!(operands.as_slice(), [a, b] if a == left.as_ref() && b == right.as_ref())
            }
            Expression::Unary {
                operator: op,
                value,
                width: bits,
            } => {
                *operator == ArithmeticOperator::Unary(*op)
                    && width == bits
                    && matches!(operands.as_slice(), [a] if a == value.as_ref())
            }
            _ => false,
        },
        (
            L::Assign { destination, value },
            S::Assign {
                destination: dst, ..
            },
        ) => {
            destination == dst
                && !matches!(value, Expression::Binary { .. } | Expression::Unary { .. })
        }
        (
            L::Load {
                destination, width, ..
            },
            S::Load {
                destination: dst,
                width: size,
                ..
            },
        ) => destination == dst && width == size,
        (L::Store { width, .. }, S::Store { width: size, .. }) => width == size,
        (
            L::Branch {
                condition,
                taken,
                fallthrough,
            },
            S::Branch {
                condition: cond,
                taken: yes,
                fallthrough: no,
            },
        ) => {
            condition.width == cond.width
                && condition.operator == cond.operator
                && taken == yes
                && fallthrough == no
                && *fallthrough == source.ptr + 1
                && *taken == fallthrough.wrapping_add_signed(source.off as isize)
        }
        (L::Jump { target }, S::Jump { target: pc }) => {
            target == pc && *target == (source.ptr + 1).wrapping_add_signed(source.off as isize)
        }
        (
            L::Call {
                target, arguments, ..
            },
            S::Call {
                target: to,
                target_value,
                arguments: args,
            },
        ) => {
            target == to
                && arguments.len() == args.len()
                && target_value.is_some() == matches!(target, CallTarget::Indirect { .. })
        }
        (
            L::Syscall {
                name,
                arguments,
                result,
                ..
            },
            op,
        ) if crate::reverse::syscalls::is_terminal(name) => {
            result.is_none()
                && matches!(op, S::Terminate { name: actual, arguments: args }
                if actual == name && args.len() == arguments.len())
        }
        (
            L::Syscall {
                name,
                arguments,
                result: Some(_),
                ..
            },
            op,
        ) => match op {
            S::SetReturnData { .. } => name == "sol_set_return_data" && arguments.len() == 2,
            S::GetReturnData { .. } => name == "sol_get_return_data" && arguments.len() == 3,
            S::Invoke { name: actual, .. } => name == actual && arguments.len() == 5,
            S::Log {
                name: actual,
                arguments: args,
                ..
            }
            | S::MemoryOperation {
                name: actual,
                arguments: args,
            }
            | S::Syscall {
                name: actual,
                arguments: args,
            } => name == actual && args.len() == arguments.len(),
            S::Hash {
                algorithm,
                arguments: args,
            } => {
                name.strip_prefix("sol_") == Some(algorithm.as_str())
                    && args.len() == arguments.len()
            }
            S::DeriveProgramAddress {
                find_bump,
                bump_destination,
                ..
            } => {
                *find_bump == (name == "sol_try_find_program_address")
                    && *find_bump == bump_destination.is_some()
            }
            S::ReadSysvar {
                arguments: args, ..
            } => name.starts_with("sol_get_") && args.len() == arguments.len(),
            _ => false,
        },
        (L::Return { .. }, S::Return { .. }) => true,
        (
            L::Unknown {
                opcode,
                destination,
                source: src,
                offset,
                immediate,
            },
            S::Unknown {
                opcode: actual,
                destination: dst,
                source: reg,
                offset: off,
                immediate: imm,
            },
        ) => {
            (*opcode, destination.0, src.0, *offset, *immediate)
                == (source.opc, source.dst, source.src, source.off, source.imm)
                && (opcode, destination, src, offset, immediate) == (actual, dst, reg, off, imm)
        }
        _ => false,
    }
}
