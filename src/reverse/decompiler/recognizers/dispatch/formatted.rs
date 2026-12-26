//! A Rust program may format a bounded instruction enum before matching it.
//! The formatter's name and length tables identify its variants. Keep this
//! inference local to the dispatcher. Opaque formatting calls still invalidate
//! the general data-flow analysis's stack values.

use super::{
    camel_to_snake, expression_constant, rodata_address, switch::byte_domain, AddressRange,
    BinaryOperator, CallTarget, Check, Expression, LowFunction, LowInstruction, LowOperation,
    MemoryWidth, Origin, ProgramInputLayout, RecognizerContext, SemanticExpression,
};
use crate::reverse::decompiler::trace::{last_store, preceding, stack};
use std::collections::BTreeSet;

pub(super) fn cases<'a>(
    context: &RecognizerContext,
    function: &'a LowFunction,
    layout: &ProgramInputLayout,
) -> Vec<Check<'a>> {
    let mut found = Vec::new();
    for pair in function
        .blocks
        .iter()
        .flat_map(|b| b.instructions.windows(2))
    {
        let [log, read] = pair else { continue };
        let LowOperation::Syscall {
            name, arguments, ..
        } = &log.operation
        else {
            continue;
        };
        if name != "sol_log_" {
            continue;
        }
        if let Some(cases) = recover(context, function, layout, read, log, arguments) {
            found.extend(cases);
        }
    }
    found
}

fn recover<'a>(
    context: &RecognizerContext,
    function: &'a LowFunction,
    layout: &ProgramInputLayout,
    read: &'a LowInstruction,
    log: &LowInstruction,
    arguments: &[Expression],
) -> Option<Vec<Check<'a>>> {
    let LowOperation::Load {
        address,
        width: MemoryWidth::U8,
        ..
    } = &read.operation
    else {
        return None;
    };
    let slot = stack(address)?;
    let trace = preceding(function, log.address.pc);
    let (index, call) = trace.iter().enumerate().rev().find(|(_, i)| {
        !matches!(
            i.operation,
            LowOperation::Load { .. } | LowOperation::Assign { .. }
        )
    })?;
    let LowOperation::Call {
        target: CallTarget::Function { .. },
        arguments: args,
        ..
    } = &call.operation
    else {
        return None;
    };
    let output = stack(args.first()?)?;
    let params = stack(args.get(1)?)?;
    // The logged string must be this call's returned Rust String.
    for (arg, offset) in arguments.iter().zip([8, 16]) {
        let Expression::Load {
            pc,
            address,
            width: MemoryWidth::U64,
        } = arg
        else {
            return None;
        };
        if stack(address)? != output.checked_add(offset)?
            || !trace[index + 1..].iter().any(|i| i.address.pc == *pc)
        {
            return None;
        }
    }
    if arguments.len() != 2 || (output..output.checked_add(24)?).contains(&slot) {
        return None;
    }
    let setup = &trace[..index];
    let (store, value) = last_store(setup, slot, 1)?;
    let (list, ptr) = last_store(setup, params.checked_add(16)?, 8)?;
    let (count, len) = last_store(setup, params.checked_add(24)?, 8)?;
    let (arg, tag) = last_store(setup, stack(ptr)?, 8)?;
    let (callback, address) = last_store(setup, stack(ptr)?.checked_add(8)?, 8)?;
    if stack(tag)? != slot || expression_constant(len)? != 1 {
        return None;
    }
    let offset = rodata_address(address)?.checked_sub(context.program.text_vm_address)?;
    if offset % 8 != 0 {
        return None;
    }
    let formatter = context
        .program
        .function(usize::try_from(offset / 8).ok()?)?;
    let mut evidence = vec![
        read.range(),
        log.range(),
        call.range(),
        store.range(),
        list.range(),
        count.range(),
        arg.range(),
        callback.range(),
    ];
    let size = bounded_tag(function, layout, value, store.address.pc, &mut evidence)?;
    let names = formatter_names(context, formatter, size, &mut evidence)?;
    let mut edges = BTreeSet::new();
    let mut cases = Vec::new();
    for (byte, (name, ranges)) in names.into_iter().enumerate() {
        let mut proof = evidence.clone();
        proof.extend(ranges);
        let mut block = function.block_containing(read.address.pc)?;
        let mut visited = BTreeSet::new();
        let (branch, matched, other) = loop {
            if !visited.insert(block.start_pc) {
                return None;
            }
            let i = block.instructions.last()?;
            let LowOperation::Branch {
                condition,
                taken,
                fallthrough,
            } = &i.operation
            else {
                return None;
            };
            let (yes, no) = if condition.test_load(read.address.pc, byte as u64)? {
                (*taken, *fallthrough)
            } else {
                (*fallthrough, *taken)
            };
            let next = function.block(yes)?;
            if yes == no {
                return None;
            }
            if !matches!(&next.instructions.last()?.operation, LowOperation::Branch { condition, .. }
                if condition.test_load(read.address.pc, 0).is_some())
            {
                break (i, yes, no);
            }
            proof.push(i.range());
            block = next;
        };
        // A default that still covers multiple variants is ambiguous.
        if !edges.insert((block.start_pc, matched)) {
            return None;
        }
        cases.push(Check {
            block: block.start_pc,
            branch,
            matched,
            other,
            origin: Origin::Formatted(read.address.pc),
            offset: 0,
            bytes: vec![byte as u8],
            evidence: proof,
            formatted_name: Some(name),
        });
    }
    Some(cases)
}

// Recover the finite range on the path from the wire byte to the saved enum.
// A length-zero path may provide variant zero instead of reading any data.
fn bounded_tag(
    function: &LowFunction,
    layout: &ProgramInputLayout,
    value: &Expression,
    store: usize,
    evidence: &mut Vec<AddressRange>,
) -> Option<usize> {
    let mut current = function.block_containing(store)?;
    let mut value = match value {
        Expression::Cast {
            width: 8, value, ..
        } => value.as_ref(),
        other => other,
    };
    if let Expression::Phi { block, location } = value {
        if *block != current.start_pc {
            return None;
        }
        let phi = current.phis.iter().find(|p| &p.location == location)?;
        let [a, b] = phi.sources.as_slice() else {
            return None;
        };
        let (empty, data) = if expression_constant(&a.value) == Some(0) {
            (a, b)
        } else {
            (b, a)
        };
        let empty_block = function.block(empty.block?)?;
        let [guard_pc] = empty_block.predecessors.as_slice() else {
            return None;
        };
        let guard = function.block(*guard_pc)?.instructions.last()?;
        let LowOperation::Branch {
            condition,
            taken,
            fallthrough,
        } = &guard.operation
        else {
            return None;
        };
        let empty_edge = match condition.operator {
            super::ComparisonOperator::Equal => taken,
            super::ComparisonOperator::NotEqual => fallthrough,
            _ => return None,
        };
        if expression_constant(&empty.value) != Some(0)
            || layout.role(&condition.left) != Some(SemanticExpression::InstructionDataLength)
            || expression_constant(&condition.right) != Some(0)
            || *empty_edge != empty_block.start_pc
            || taken == fallthrough
        {
            return None;
        }
        evidence.push(guard.range());
        current = function.block(data.block?)?;
        value = &data.value;
    }
    let Expression::Load {
        address,
        width: MemoryWidth::U8,
        ..
    } = value
    else {
        return None;
    };
    if layout.role(address) != Some(SemanticExpression::InstructionDataPointer) {
        return None;
    }
    let values = byte_domain(function, value, current, evidence)?.values;
    let size = values.len();
    ((2..256).contains(&size) && values.into_iter().eq(0..size as u8)).then_some(size)
}

// Rust's derived Debug implementation can pass (names[tag], lengths[tag])
// to a formatting helper. Verify the exact index, element size and bounds
// before treating bytes in either table as evidence of an instruction name.
fn table(value: &Expression) -> Option<(u64, usize)> {
    let Expression::Load {
        address,
        width: MemoryWidth::U64,
        ..
    } = value
    else {
        return None;
    };
    let address = match address.as_ref() {
        Expression::Address { base, offset: 0 } => base.as_ref(),
        other => other,
    };
    let Expression::Binary {
        operator: BinaryOperator::Add,
        left,
        right,
        width: 64,
    } = address
    else {
        return None;
    };
    let start = rodata_address(left)?;
    let Expression::Binary {
        operator: BinaryOperator::ShiftLeft,
        left,
        right,
        width: 64,
    } = right.as_ref()
    else {
        return None;
    };
    let Expression::Load {
        pc,
        address,
        width: MemoryWidth::U8,
    } = left.as_ref()
    else {
        return None;
    };
    (address.as_ref() == &Expression::register(1) && expression_constant(right) == Some(3))
        .then_some((start, *pc))
}

fn formatter_names(
    context: &RecognizerContext,
    formatter: &LowFunction,
    size: usize,
    evidence: &mut Vec<AddressRange>,
) -> Option<Vec<(String, [AddressRange; 3])>> {
    let code = &formatter.blocks.first()?.instructions;
    let LowOperation::Call { arguments, .. } = &code.last()?.operation else {
        return None;
    };
    let [destination, names, lengths, ..] = arguments.as_slice() else {
        return None;
    };
    let (names, index) = table(names)?;
    let (lengths, from) = table(lengths)?;
    if index != from || destination != &Expression::register(2) {
        return None;
    }
    evidence.extend(code.iter().map(LowInstruction::range));
    let entry = |start: u64, n: u64| {
        let start = start.checked_add(n * 8)?;
        let end = start.checked_add(8)?;
        let pos = usize::try_from(start.checked_sub(context.rodata_vm_address)?).ok()?;
        let bytes = context.rodata_bytes.get(pos..pos.checked_add(8)?)?;
        Some((
            u64::from_le_bytes(bytes.try_into().ok()?),
            AddressRange { start, end },
        ))
    };
    let mut distinct = BTreeSet::new();
    (0..size as u64)
        .map(|n| {
            let (start, ptr) = entry(names, n)?;
            let (length, len) = entry(lengths, n)?;
            let end = start.checked_add(length)?;
            let raw = context.read_string(start, Some(usize::try_from(length).ok()?))?;
            if !raw.as_bytes().first()?.is_ascii_alphabetic()
                || !raw.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                || !distinct.insert(raw.clone())
            {
                return None;
            }
            Some((
                camel_to_snake(&raw),
                [ptr, len, AddressRange { start, end }],
            ))
        })
        .collect()
}
