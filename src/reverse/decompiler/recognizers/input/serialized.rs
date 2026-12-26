//! Locate a serialized instruction slice using the zero-account path. Its
//! length word must resolve to input + 8, followed by the data at input + 16.

use super::{
    base_offset, expression_constant, instructions, length_rejection, EntryArguments, Expression,
    LowFunction, LowOperation, MemoryWidth, ProgramInputLayout, Register, SemanticExpression,
};
use crate::reverse::decompiler::{
    low_ir::{ComparisonOperator, LowBasicBlock, PhiNode},
    trace::{dominates, input_unchanged},
};

pub(super) fn runtime_input(entry: &LowFunction, inputs: &EntryArguments) -> ProgramInputLayout {
    let mut layout = account_free_input(entry, inputs).unwrap_or_default();
    for i in instructions(entry) {
        let LowOperation::Load {
            address,
            width: MemoryWidth::U64,
            ..
        } = &i.operation
        else {
            continue;
        };
        let (base, offset) = base_offset(address);
        if inputs.origin(base) == Some(2) && offset == -8 {
            // Pinocchio can use the runtime data register. Require the
            // accompanying length read before assigning a role to r2.
            for (&register, &origin) in &inputs.0 {
                if origin == Register(2) {
                    layout
                        .arguments
                        .insert(register, SemanticExpression::InstructionDataPointer);
                }
            }
        } else if cursor_join(entry, base, offset, i.address.pc, inputs) {
            layout.serialized_length = Some((base.clone(), offset));
        } else {
            continue;
        }
        layout
            .roles
            .insert(i.address.pc, SemanticExpression::InstructionDataLength);
    }
    for join in entry.blocks.iter().filter(|b| b.predecessors.len() == 2) {
        for phi in &join.phis {
            let key = (join.start_pc, phi.location.clone());
            if let Some(role) = checked_merge(entry, join, phi, inputs, &layout) {
                layout.joins.insert(key, role);
            } else if layout.serialized_length.is_none() {
                if let Some(length) = split_length(entry, join, phi, inputs) {
                    layout.serialized_length = Some(length);
                    layout
                        .joins
                        .insert(key, SemanticExpression::InstructionDataLength);
                }
            }
        }
    }
    layout
}

// A program accepting no accounts can read [count, length, data...] directly.
// With accounts, input + 16 can instead point into the first account. Only
// bind a function-wide cursor if the other edge returns without using it.
fn account_free_input(entry: &LowFunction, inputs: &EntryArguments) -> Option<ProgramInputLayout> {
    let first = entry.blocks.first()?;
    let (bound, zero) = account_test(first, inputs)?;
    if expression_constant(bound) != Some(0) {
        return None;
    }
    let returns = |pc| {
        let (exit, setup) = entry.block(pc)?.instructions.split_last()?;
        (matches!(exit.operation, LowOperation::Return { .. })
            && setup.iter().all(|i| {
                matches!(
                    i.operation,
                    LowOperation::Assign {
                        value: Expression::Constant { .. },
                        ..
                    }
                )
            }))
        .then_some(())
    };
    returns(*first.successors.iter().find(|&&pc| pc != zero)?)?;
    if !first.predecessors.is_empty() {
        return None;
    }
    let (_, rest) = first.instructions.split_last()?;
    let mut count = None;
    for i in rest {
        match &i.operation {
            LowOperation::Load {
                address,
                width: MemoryWidth::U64,
                ..
            } if count.is_none() && inputs.origin(address) == Some(1) => count = Some(i.address.pc),
            LowOperation::Assign {
                value:
                    Expression::Constant { .. }
                    | Expression::StackAddress { .. }
                    | Expression::Register { .. },
                ..
            } => {}
            _ => return None,
        }
    }
    let accepted = entry.block(zero)?;
    let guard = accepted.instructions.last()?;
    let LowOperation::Branch { condition, .. } = &guard.operation else {
        return None;
    };
    let Expression::Load {
        pc,
        address,
        width: MemoryWidth::U64,
    } = condition.subject()?
    else {
        return None;
    };
    let (origin, offset) = base_offset(address);
    if accepted.predecessors != [first.start_pc]
        || entry.block_containing(*pc)?.start_pc != zero
        || inputs.origin(origin) != Some(1)
        || offset != 8
        || !input_unchanged(entry, guard.address.pc, None)
    {
        return None;
    }
    let mut layout = ProgramInputLayout::default();
    layout
        .roles
        .insert(count?, SemanticExpression::AccountCount);
    layout
        .roles
        .insert(*pc, SemanticExpression::InstructionDataLength);
    returns(length_rejection(guard, &layout, 1)?)?;
    layout.serialized_length = Some((origin.clone(), offset));
    Some(layout)
}

// Some builds check the very same input pointer twice. A zero placeholder
// from the null path cannot reach this join if the second check requires
// non-null. Do not discard a zero or conflicting value on a feasible edge.
fn checked_merge(
    entry: &LowFunction,
    join: &LowBasicBlock,
    phi: &PhiNode,
    inputs: &EntryArguments,
    layout: &ProgramInputLayout,
) -> Option<SemanticExpression> {
    let [a, b] = phi.sources.as_slice() else {
        return None;
    };
    let (zero, other) = if expression_constant(&a.value) == Some(0) {
        (a, b)
    } else if expression_constant(&b.value) == Some(0) {
        (b, a)
    } else {
        return None;
    };
    let role = layout.data_role(&other.value)?;
    let bridge = entry.block(zero.block?)?;
    let [parent] = bridge.predecessors.as_slice() else {
        return None;
    };
    let null_edge = |b: &LowBasicBlock| {
        let (left, right, equal) = equality(b)?;
        (inputs.origin(left) == Some(1) && expression_constant(right) == Some(0)).then_some(equal)
    };
    (null_edge(entry.block(*parent)?)? == bridge.start_pc && null_edge(bridge)? != join.start_pc)
        .then_some(role)
}

// At higher optimization levels the zero-account and nonempty paths may
// each read the length before joining. Pair each read with the cursor from
// that same incoming block. A different offset or a mismatched phi fails.
fn split_length(
    entry: &LowFunction,
    join: &LowBasicBlock,
    length: &PhiNode,
    inputs: &EntryArguments,
) -> Option<(Expression, i64)> {
    let [a, b] = length.sources.as_slice() else {
        return None;
    };
    fn read(v: &Expression) -> Option<(&Expression, i64)> {
        match v {
            Expression::Load {
                address,
                width: MemoryWidth::U64,
                ..
            } => Some(base_offset(address)),
            _ => None,
        }
    }
    let (left, offset) = read(&a.value)?;
    let (right, other) = read(&b.value)?;
    if offset != other || left == right {
        return None;
    }
    let cursor = join.phis.iter().find(|p| {
        p.sources.len() == 2
            && p.sources.iter().all(|s| {
                (s.block == a.block && &s.value == left)
                    || (s.block == b.block && &s.value == right)
            })
    })?;
    let base = Expression::Phi {
        block: join.start_pc,
        location: cursor.location.clone(),
    };
    cursor_join(entry, &base, offset, join.start_pc, inputs).then_some((base, offset))
}

// Return the equality edge and the value compared to the input or account count.
fn equality(block: &LowBasicBlock) -> Option<(&Expression, &Expression, usize)> {
    let LowOperation::Branch {
        condition,
        taken,
        fallthrough,
    } = &block.instructions.last()?.operation
    else {
        return None;
    };
    if condition.width != 64 || taken == fallthrough {
        return None;
    }
    let equal = match condition.operator {
        ComparisonOperator::Equal => *taken,
        ComparisonOperator::NotEqual => *fallthrough,
        _ => return None,
    };
    Some((&condition.left, &condition.right, equal))
}

fn account_test<'a>(
    block: &'a LowBasicBlock,
    inputs: &EntryArguments,
) -> Option<(&'a Expression, usize)> {
    let (left, right, equal) = equality(block)?;
    let count = |v: &Expression| {
        matches!(v, Expression::Load { address, width: MemoryWidth::U64, .. }
        if inputs.origin(address) == Some(1))
    };
    if count(left) {
        Some((right, equal))
    } else if count(right) {
        Some((left, equal))
    } else {
        None
    }
}

fn zero_accounts(entry: &LowFunction, source: usize, join: usize, inputs: &EntryArguments) -> bool {
    let Some(block) = entry.block(source) else {
        return false;
    };
    let check = |guard: &LowBasicBlock, dest| {
        account_test(guard, inputs)
            .is_some_and(|(v, equal)| equal == dest && expression_constant(v) == Some(0))
    };
    if check(block, join) {
        return true;
    }
    // LLVM can put the bounded account count assignment or a second
    // length check in its own block before the cursor join.
    let [pred] = block.predecessors.as_slice() else {
        return false;
    };
    entry.block(*pred).is_some_and(|b| check(b, source))
}

fn cursor_join(
    entry: &LowFunction,
    cursor: &Expression,
    offset: i64,
    read_pc: usize,
    inputs: &EntryArguments,
) -> bool {
    let Expression::Phi { block, location } = cursor else {
        return false;
    };
    let Some(join) = entry.block(*block) else {
        return false;
    };
    let Some(phi) = join.phis.iter().find(|p| p.location == *location) else {
        return false;
    };
    phi.sources.iter().any(|s| {
        let (base, start) = base_offset(&s.value);
        if inputs.origin(base) != Some(1) || start.checked_add(offset) != Some(8) {
            return false;
        }
        let Some(from) = s.block else {
            return false;
        };
        zero_accounts(entry, from, *block, inputs)
            || counted_loop(entry, join, from, read_pc, inputs)
    })
}

// Size-optimized code can compare a loop counter directly to the account
// count. The read must occur on the exit path, never in the account loop.
fn counted_loop(
    entry: &LowFunction,
    header: &LowBasicBlock,
    from: usize,
    read: usize,
    inputs: &EntryArguments,
) -> bool {
    let Some((counter, exit)) = account_test(header, inputs) else {
        return false;
    };
    let Expression::Phi { block, location } = counter else {
        return false;
    };
    if *block != header.start_pc || !dominates(entry, exit, read) {
        return false;
    }
    let Some(phi) = header.phis.iter().find(|p| p.location == *location) else {
        return false;
    };
    phi.sources.len() == 2
        && phi.sources.iter().all(|s| {
            if s.block == Some(from) {
                expression_constant(&s.value) == Some(0)
            } else {
                base_offset(&s.value) == (counter, 1)
            }
        })
}
