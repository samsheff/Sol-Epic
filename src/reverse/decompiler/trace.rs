//! Shared, conservative queries on normalized control flow and stack spills.

mod checked;
pub(super) use checked::checked_result;

use super::low_ir::{Expression, LowFunction, LowInstruction, LowOperation, MemoryWidth};
use std::collections::BTreeSet;

pub(super) fn instructions(function: &LowFunction) -> impl Iterator<Item = &LowInstruction> {
    function.blocks.iter().flat_map(|block| &block.instructions)
}

pub(super) fn stack(expr: &Expression) -> Option<i64> {
    match expr {
        Expression::StackAddress { offset } => Some(*offset),
        _ => None,
    }
}

/// Walk only a unique predecessor chain. A join, loop or unknown write
/// cannot supply a trustworthy instruction from one arbitrarily chosen path.
pub(super) fn preceding(function: &LowFunction, pc: usize) -> Vec<&LowInstruction> {
    let mut trace = Vec::new();
    let mut seen = BTreeSet::new();
    let Some(mut block) = function.block_containing(pc) else {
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
        let Some(previous) = function.block(*pred) else {
            break;
        };
        block = previous;
        end = block.instructions.len();
    }
    trace.reverse();
    trace
}

pub(super) fn last_store<'a>(
    trace: &[&'a LowInstruction],
    slot: i64,
    size: u8,
) -> Option<(&'a LowInstruction, &'a Expression)> {
    for &i in trace.iter().rev() {
        if matches!(
            i.operation,
            LowOperation::Call { .. } | LowOperation::Syscall { .. } | LowOperation::Unknown { .. }
        ) {
            return None;
        }
        if let LowOperation::Store { address, .. } = &i.operation {
            stack(address)?;
        }
        if let LowOperation::Store {
            address: Expression::StackAddress { offset },
            value,
            width,
        } = &i.operation
        {
            if *offset < slot.checked_add(i64::from(size))?
                && offset.checked_add(i64::from(width.bytes()))? > slot
            {
                return (*offset == slot && width.bytes() == size).then_some((i, value));
            }
        }
    }
    None
}

// Passing the original register is not enough if the wrapper has written
// through it (or handed it off to an opaque helper) on the way to the call.
pub(super) fn forwards_unchanged(function: &LowFunction, site: usize) -> bool {
    input_unchanged(function, site, None)
}

/// In a manually bumped frame a callee can write its incoming arguments
/// through r10 too. Check partial and conditional writes on every path.
pub(super) fn input_unchanged(function: &LowFunction, site: usize, slot: Option<i64>) -> bool {
    let Some(start) = function.block_containing(site) else {
        return false;
    };
    let mut pending = vec![(start, site)];
    let mut seen = BTreeSet::new();
    while let Some((block, limit)) = pending.pop() {
        if !seen.insert((block.start_pc, limit)) {
            continue;
        }
        for insn in block
            .instructions
            .iter()
            .take_while(|i| i.address.pc < limit)
        {
            match &insn.operation {
                LowOperation::Store {
                    address: Expression::StackAddress { offset },
                    width,
                    ..
                } if slot.is_none_or(|slot| {
                    *offset >= slot.saturating_add(8)
                        || offset.saturating_add(i64::from(width.bytes())) <= slot
                }) => {}
                LowOperation::Syscall { name, .. } if name.starts_with("sol_log_") => {}
                LowOperation::Store { .. }
                | LowOperation::Call { .. }
                | LowOperation::Unknown { .. }
                | LowOperation::Syscall { .. } => return false,
                _ => {}
            }
        }
        for pred in &block.predecessors {
            let Some(previous) = function.block(*pred) else {
                return false;
            };
            pending.push((previous, usize::MAX));
        }
    }
    true
}

pub(super) fn dominates(function: &LowFunction, source: usize, dest: usize) -> bool {
    let mut pc = dest;
    while let Some(block) = function.block_containing(pc) {
        if block.start_pc <= source && source <= pc {
            return true;
        }
        let Some(parent) = block.immediate_dominator else {
            break;
        };
        let Some(last) = function.block(parent).and_then(|b| b.instructions.last()) else {
            break;
        };
        pc = last.address.pc;
    }
    false
}

/// Accept a single, full-width reaching definition. Competing writes or
/// partial reuse of this spill make it unsuitable for inferring the original value.
pub(super) fn unique_spill<'a>(
    builder: &'a LowFunction,
    read: &Expression,
) -> Option<(&'a LowInstruction, &'a Expression)> {
    unique_spill_in(builder, read, instructions(builder))
}

pub(super) fn unique_spill_in<'a>(
    function: &LowFunction,
    read: &Expression,
    scope: impl Iterator<Item = &'a LowInstruction>,
) -> Option<(&'a LowInstruction, &'a Expression)> {
    let Expression::Load {
        pc,
        address,
        width: MemoryWidth::U64,
    } = read
    else {
        return None;
    };
    let slot = stack(address)?;
    let mut stores = scope.filter_map(|i| {
        let LowOperation::Store {
            address,
            width,
            value,
        } = &i.operation
        else {
            return None;
        };
        let offset = stack(address)?;
        (offset < slot.checked_add(8)? && offset.checked_add(i64::from(width.bytes()))? > slot)
            .then_some((i, offset, width, value))
    });
    let (store, offset, width, value) = stores.next()?;
    if stores.next().is_some()
        || offset != slot
        || *width != MemoryWidth::U64
        || !dominates(function, store.address.pc, *pc)
    {
        return None;
    }
    Some((store, value))
}
