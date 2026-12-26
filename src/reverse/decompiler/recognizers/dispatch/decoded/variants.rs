//! Link wire checks to a second switch on a decoded enum, including when
//! both stages were inlined. Keep the original checks if a complete,
//! one-to-one mapping to implementation blocks cannot be established.

use super::super::{
    find_instruction, switch::byte_domain, BinaryOperator, ComparisonOperator, ProgramInputLayout,
    SemanticExpression,
};
use super::{
    expression_constant, instruction_log, recognition, AddressRange, AnnotationKind, Arm,
    DispatchBasis, Expression, HandlerTarget, Handoff, LowBasicBlock, LowFunction, LowInstruction,
    LowOperation, MemoryWidth, Recognition, RecognizerContext,
};
use crate::reverse::decompiler::trace::checked_result;
use std::collections::BTreeSet;

struct Wire<'a> {
    branch: &'a LowInstruction,
    matched: usize,
    discriminator: Vec<u8>,
    variant: u64,
    evidence: Vec<AddressRange>,
}

type Routes = Vec<(Recognition, Recognition)>;

pub(super) fn merged(
    context: &RecognizerContext,
    function: &LowFunction,
    cases: &[Recognition],
) -> Option<Routes> {
    if cases.is_empty() {
        return None;
    }
    let layout = context.input_layouts.get(&function.start_pc)?;
    let mut candidates = function.blocks.iter().filter_map(|join| {
        let subject @ Expression::Phi { block, .. } = switch_subject(join)? else {
            return None;
        };
        if *block != join.start_pc {
            return None;
        }
        let wires = resolved_cases(function, layout, cases, join, subject, 64)?;
        dispatch(context, function, function, join, wires, &[])
    });
    let routes = candidates.next()?;
    candidates.next().is_none().then_some(routes)
}

pub(super) fn checked(handoff: &Handoff, cases: &[Recognition]) -> Option<Routes> {
    let Handoff {
        context,
        decoder,
        caller,
        ..
    } = *handoff;
    let layout = context.input_layouts.get(&decoder.start_pc)?;
    let result = checked_result(decoder, caller, handoff.call)?;
    let join = decoder.block_containing(result.store.address.pc)?;
    let mut wires = if cases.is_empty() {
        // Unit variants can use the input byte itself after a bounds check.
        if result.width != MemoryWidth::U8 {
            return None;
        }
        let value = match result.value {
            Expression::Cast {
                value, width: 8, ..
            } => value.as_ref(),
            e => e,
        };
        let Expression::Load {
            width: MemoryWidth::U8,
            address,
            ..
        } = value
        else {
            return None;
        };
        if layout.role(address) != Some(SemanticExpression::InstructionDataPointer) {
            return None;
        }
        let mut evidence = Vec::new();
        let domain = byte_domain(decoder, value, join, &mut evidence)?;
        if !(2..256).contains(&domain.values.len()) {
            return None;
        }
        evidence.retain(|range| *range != domain.guard.range());
        domain
            .values
            .into_iter()
            .map(|tag| Wire {
                branch: domain.guard,
                matched: domain.matched,
                discriminator: vec![tag],
                variant: u64::from(tag),
                evidence: evidence.clone(),
            })
            .collect()
    } else {
        resolved_cases(
            decoder,
            layout,
            cases,
            join,
            result.value,
            result.width.bytes() * 8,
        )?
    };
    for wire in &mut wires {
        wire.evidence.push(result.store.range());
    }
    dispatch(
        context,
        decoder,
        caller,
        result.switch,
        wires,
        &result.evidence,
    )
}

// Restrict the selected wire edge to the paths reaching the successful
// decode join. Never skip a call, externally visible store or payload ALU
// operation while moving a handler past the parsing code.
fn resolved_cases<'a>(
    function: &'a LowFunction,
    layout: &ProgramInputLayout,
    cases: &[Recognition],
    join: &LowBasicBlock,
    subject: &'a Expression,
    bits: u8,
) -> Option<Vec<Wire<'a>>> {
    let mut covered = BTreeSet::new();
    let mut wires = Vec::new();
    for case in cases {
        let AnnotationKind::InstructionDispatch {
            match_block,
            discriminator,
            target_kind: HandlerTarget::InlineBlock,
            ..
        } = &case.statement.operation
        else {
            return None;
        };
        let mut arm = Arm::new(function, case.statement.block, *match_block);
        if !arm.blocks.contains(&join.start_pc) {
            return None;
        }
        let mut prefix = BTreeSet::new();
        let mut pending = vec![join.start_pc];
        while let Some(pc) = pending.pop() {
            if !prefix.insert(pc) {
                continue;
            }
            let block = function.block(pc)?;
            if pc != join.start_pc && !block.instructions.iter().all(|i| parsing(i, layout)) {
                return None;
            }
            for &pred in &block.predecessors {
                if arm.blocks.contains(&pred) || (pc == arm.start && pred == arm.from) {
                    if pc == join.start_pc {
                        covered.insert(pred);
                    }
                    if pred != arm.from {
                        pending.push(pred);
                    }
                }
            }
        }
        arm.blocks = prefix;
        let branch = find_instruction(function, case.pc)?.1;
        let value = arm.resolve(subject, bits)?;
        let variant = expression_constant(value)
            .or_else(|| checked_value(branch, *match_block, value, bits))?
            & (u64::MAX >> (64 - bits));
        wires.push(Wire {
            branch,
            matched: *match_block,
            discriminator: discriminator.clone(),
            variant,
            evidence: case.statement.evidence[1..].to_vec(),
        });
    }
    (covered.len() == join.predecessors.len()).then_some(wires)
}

// A successful equality can make the input register itself a known
// constant, so LLVM need not materialize the enum tag a second time.
fn checked_value(
    branch: &LowInstruction,
    matched: usize,
    value: &Expression,
    bits: u8,
) -> Option<u64> {
    let LowOperation::Branch {
        condition,
        taken,
        fallthrough,
    } = &branch.operation
    else {
        return None;
    };
    let equality = match condition.operator {
        ComparisonOperator::Equal => *taken,
        ComparisonOperator::NotEqual => *fallthrough,
        _ => return None,
    };
    if condition.width < bits || equality != matched {
        return None;
    }
    if &condition.left == value {
        expression_constant(&condition.right)
    } else if &condition.right == value {
        expression_constant(&condition.left)
    } else {
        None
    }
}

fn parsing(i: &LowInstruction, layout: &ProgramInputLayout) -> bool {
    match &i.raw_operation {
        LowOperation::Assign {
            value: Expression::Binary { .. } | Expression::Unary { .. },
            ..
        } => {
            matches!(&i.operation, LowOperation::Assign {
                value: Expression::Binary { operator: BinaryOperator::Add | BinaryOperator::Subtract, left, right, .. }, ..
            } if expression_constant(right).is_some()
                && matches!(layout.role(left), Some(SemanticExpression::InstructionDataLength | SemanticExpression::InstructionDataPointer)))
        }
        LowOperation::Assign { .. }
        | LowOperation::Load { .. }
        | LowOperation::Branch { .. }
        | LowOperation::Jump { .. } => true,
        _ => false,
    }
}

// Stop before any arm-specific work, even if a subsequent branch happens
// to compare the variant again.
fn switch_subject(block: &LowBasicBlock) -> Option<&Expression> {
    let (last, setup) = block.instructions.split_last()?;
    let LowOperation::Branch {
        condition,
        taken,
        fallthrough,
    } = &last.operation
    else {
        return None;
    };
    if taken == fallthrough
        || !setup.iter().all(|i| {
            matches!(
                i.raw_operation,
                LowOperation::Assign {
                    value: Expression::Register { .. }
                        | Expression::Constant { .. }
                        | Expression::Cast { .. },
                    ..
                }
            )
        })
    {
        return None;
    }
    condition.subject()
}

fn dispatch(
    context: &RecognizerContext,
    decoder: &LowFunction,
    function: &LowFunction,
    root: &LowBasicBlock,
    wires: Vec<Wire<'_>>,
    handoff: &[AddressRange],
) -> Option<Routes> {
    let subject = switch_subject(root)?;
    let mut tags = BTreeSet::new();
    let mut destinations = BTreeSet::new();
    let mut routes = Vec::new();
    for wire in wires {
        let mut block = root;
        let mut steps = Vec::new();
        let mut seen = BTreeSet::new();
        let (branch, target) = loop {
            if !seen.insert(block.start_pc) {
                return None;
            }
            let branch = block.instructions.last()?;
            let LowOperation::Branch {
                condition,
                taken,
                fallthrough,
            } = &branch.operation
            else {
                return None;
            };
            let yes = condition.test_subject(subject, wire.variant)?;
            let next = function.block(if yes { *taken } else { *fallthrough })?;
            if next.predecessors != [block.start_pc] {
                return None;
            }
            if switch_subject(next) != Some(subject) {
                break (branch, next);
            }
            steps.push(branch.range());
            block = next;
        };
        if !destinations.insert(target.start_pc) || !tags.insert(wire.discriminator.clone()) {
            return None;
        }
        let (name, confidence) = if let Some((name, log)) = instruction_log(context, target) {
            steps.push(log);
            (name, 0.85)
        } else {
            (format!("block_{}", target.start_pc), 0.75)
        };
        let mut decode = recognition(
            decoder.block_containing(wire.branch.address.pc)?.start_pc,
            wire.branch.range(),
            wire.branch.address.pc,
            AnnotationKind::InstructionDecode {
                discriminator: wire.discriminator.clone(),
                match_block: wire.matched,
                variant: Some(wire.variant),
                dispatch_branch_pc: branch.address.pc,
            },
            confidence,
            "instruction_decoder",
        );
        decode.statement.evidence.extend(wire.evidence);
        let mut handler = recognition(
            block.start_pc,
            branch.range(),
            branch.address.pc,
            AnnotationKind::InstructionDispatch {
                match_block: target.start_pc,
                target_kind: HandlerTarget::InlineBlock,
                basis: if handoff.is_empty() {
                    DispatchBasis::MergedVariant
                } else {
                    DispatchBasis::CheckedVariant
                },
                discriminator_length: wire.discriminator.len() as u8,
                discriminator: wire.discriminator,
                target_pc: target.start_pc,
                target_name: name,
            },
            confidence,
            "enum_dispatch",
        );
        handler
            .statement
            .evidence
            .extend_from_slice(&decode.statement.evidence);
        handler.statement.evidence.extend_from_slice(handoff);
        handler.statement.evidence.extend(steps);
        routes.push((decode, handler));
    }
    Some(routes)
}
