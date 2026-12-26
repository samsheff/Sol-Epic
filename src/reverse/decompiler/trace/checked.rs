//! Recognize a returned aggregate with a status word followed by an enum.
//! Derive the accepted edge from the actual status stored on each return
//! path. Neither the success code nor the enum numbering is part of the ABI.

use super::{instructions, stack, Expression, LowFunction, LowInstruction, LowOperation};
use crate::reverse::decompiler::low_ir::{
    cast_integer, AddressRange, BinaryOperator, CallTarget, LowBasicBlock, MemoryWidth,
};
use std::collections::BTreeSet;

pub(in crate::reverse::decompiler) struct CheckedResult<'a> {
    pub store: &'a LowInstruction,
    pub value: &'a Expression,
    pub width: MemoryWidth,
    pub switch: &'a LowBasicBlock,
    pub evidence: [AddressRange; 5],
}

pub(in crate::reverse::decompiler) fn checked_result<'a>(
    decoder: &'a LowFunction,
    caller: &'a LowFunction,
    call: &LowInstruction,
) -> Option<CheckedResult<'a>> {
    let LowOperation::Call {
        target: CallTarget::Function { pc, .. },
        arguments,
        ..
    } = &call.operation
    else {
        return None;
    };
    let slot = stack(arguments.first()?)?;
    let before = caller.block_containing(call.address.pc)?;
    let [next] = before.successors.as_slice() else {
        return None;
    };
    let after = caller.block(*next)?;
    let (gate, reads) = after.instructions.split_last()?;
    let LowOperation::Branch {
        condition,
        taken,
        fallthrough,
    } = &gate.operation
    else {
        return None;
    };
    let Expression::Load {
        pc: status,
        width,
        address,
    } = condition.subject()?
    else {
        return None;
    };
    if *pc != decoder.start_pc
        || before.instructions.last()? != call
        || after.predecessors != [before.start_pc]
        || stack(address) != Some(slot)
        || taken == fallthrough
        || !reads.iter().all(|i| {
            matches!(
                i.operation,
                LowOperation::Assign { .. } | LowOperation::Load { .. }
            )
        })
    {
        return None;
    }
    let status_read = reads.iter().find(|i| i.address.pc == *status)?;
    let offset = i64::from(width.bytes());
    let mut fields = instructions(decoder).filter_map(|i| {
        let LowOperation::Store {
            address: Expression::Address { base, offset: at },
            width,
            value,
        } = &i.operation
        else {
            return None;
        };
        (base.as_ref() == &Expression::register(1) && *at == offset).then_some((i, *width, value))
    });
    let (store, size, value) = fields.next()?;
    if fields.next().is_some() {
        return None;
    }
    let (write, selected) = status_edge(decoder, store, *width, |word| {
        condition.test_load(*status, word)
    })?;
    let switch = caller.block(if selected { *taken } else { *fallthrough })?;
    let LowOperation::Branch { condition, .. } = &switch.instructions.last()?.operation else {
        return None;
    };
    let Expression::Load {
        pc: tag,
        address,
        width: read_size,
    } = condition.subject()?
    else {
        return None;
    };
    let read = reads.iter().find(|i| i.address.pc == *tag)?;
    if switch.predecessors != [after.start_pc]
        || *read_size != size
        || stack(address)? != slot.checked_add(offset)?
    {
        return None;
    }
    Some(CheckedResult {
        store,
        value,
        width: size,
        switch,
        evidence: [
            write.range(),
            call.range(),
            status_read.range(),
            gate.range(),
            read.range(),
        ],
    })
}

// Follow an unmodified payload to its common return and resolve the status
// phi backwards. V2 can share the upper half of a constant (hor64) between
// success and error predecessors. All other paths must select the other edge.
fn status_edge<'a>(
    function: &'a LowFunction,
    store: &LowInstruction,
    width: MemoryWidth,
    test: impl Fn(u64) -> Option<bool>,
) -> Option<(&'a LowInstruction, bool)> {
    let mut current = function.block_containing(store.address.pc)?;
    let mut seen = BTreeSet::new();
    let mut path = Vec::new();
    let mut skip = current
        .instructions
        .partition_point(|i| i.address.pc <= store.address.pc);
    let (write, mut flag) = loop {
        if !seen.insert(current.start_pc) {
            return None;
        }
        let tail = &current.instructions[skip..];
        if let [write, exit] = tail {
            if let LowOperation::Store {
                address,
                width: size,
                value,
            } = &write.operation
            {
                if *address != Expression::register(1)
                    || *size != width
                    || !matches!(exit.operation, LowOperation::Return { .. })
                {
                    return None;
                }
                break (write, value);
            }
        }
        let [next] = current.successors.as_slice() else {
            return None;
        };
        if !tail.iter().all(|i| {
            matches!(
                i.operation,
                LowOperation::Assign { .. } | LowOperation::Jump { .. }
            )
        }) {
            return None;
        }
        let child = function.block(*next)?;
        if child.predecessors.len() > 1 {
            path.push((current.start_pc, child));
        }
        current = child;
        skip = 0;
    };

    let mut high = 0;
    let mut failure = None;
    for (from, join) in path.into_iter().rev() {
        let Expression::Phi { block, location } = flag else {
            return None;
        };
        if *block != join.start_pc {
            return None;
        }
        let phi = join.phis.iter().find(|p| p.location == *location)?;
        if phi.sources.len() != join.predecessors.len() {
            return None;
        }
        let mut selected = None;
        for source in &phi.sources {
            if source.block? == from {
                selected = Some(&source.value);
                continue;
            }
            let Expression::Constant { value, .. } = source.value else {
                return None;
            };
            let edge = test(cast_integer(value | high, width.bytes() * 8, false))?;
            if *failure.get_or_insert(edge) != edge {
                return None;
            }
        }
        flag = selected?;
        if let Expression::Binary {
            operator: BinaryOperator::HighOr,
            left,
            right,
            width: 64,
        } = flag
        {
            let Expression::Constant { value, .. } = right.as_ref() else {
                return None;
            };
            high |= *value << 32;
            flag = left;
        }
    }
    let Expression::Constant { value, .. } = flag else {
        return None;
    };
    let selected = test(cast_integer(*value | high, width.bytes() * 8, false))?;
    (failure? != selected).then_some((write, selected))
}
