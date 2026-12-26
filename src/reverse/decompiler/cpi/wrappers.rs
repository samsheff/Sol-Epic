//! Recover CPI requests at the caller of a shared invoke helper. Never label
//! the helper itself as a transfer: another caller may invoke a different program.

mod accounts;

use super::{
    constant, decode_layout, preceding, CpiAction, Layout, TokenTransferKind, SYSTEM, TOKEN,
    TOKEN_2022,
};
use crate::reverse::decompiler::{
    low_ir::{
        AddressRange, BinaryOperator, CallTarget, ComparisonOperator, Expression, LowBasicBlock,
        LowFunction, LowInstruction, LowOperation, LowProgram, MemoryWidth,
    },
    recognizers::{Recognition, Recognizer, RecognizerContext},
    semantic::{semantic_expression, AnnotationKind, SemanticAnnotation},
    summary::{CallSite, Invocation},
};
use solana_sdk::pubkey::Pubkey;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone)]
struct Wrapper {
    argument: usize,
    layout: Layout,
    syscall: String,
    invoke_pc: usize,
    path: Vec<CallSite>,
    evidence: Vec<AddressRange>,
    signer_count: Option<Expression>,
}

pub(in crate::reverse::decompiler) struct CpiWrapperRecognizer {
    wrappers: BTreeMap<usize, Wrapper>,
    copies: BTreeSet<usize>,
}

fn instructions(function: &LowFunction) -> impl Iterator<Item = &LowInstruction> {
    function.blocks.iter().flat_map(|block| &block.instructions)
}

fn direct_call(i: &LowInstruction) -> Option<(usize, &[Expression])> {
    if let LowOperation::Call {
        target: CallTarget::Function { pc, .. },
        arguments,
        ..
    } = &i.operation
    {
        Some((*pc, arguments))
    } else {
        None
    }
}

fn argument(expr: &Expression) -> Option<usize> {
    match expr {
        Expression::Register { register } if (1..=5).contains(&register.0) => {
            Some(register.0 as usize - 1)
        }
        _ => None,
    }
}

fn stack(expr: &Expression) -> Option<i64> {
    match expr {
        Expression::StackAddress { offset } => Some(*offset),
        _ => None,
    }
}

fn at_offset(expr: &Expression, expected: i64) -> Option<&Expression> {
    match expr {
        Expression::Address { base, offset } if *offset == expected => Some(base),
        _ if expected == 0 => Some(expr),
        _ => None,
    }
}

fn load_from(expr: &Expression, offset: i64) -> Option<&Expression> {
    let Expression::Load {
        address,
        width: MemoryWidth::U64,
        ..
    } = expr
    else {
        return None;
    };
    at_offset(address, offset)
}

fn last_store<'a>(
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
fn forwards_unchanged(function: &LowFunction, site: usize) -> bool {
    let Some(index) = function
        .blocks
        .partition_point(|b| b.start_pc <= site)
        .checked_sub(1)
    else {
        return false;
    };
    let mut pending = vec![(index, site)];
    let mut seen = BTreeSet::new();
    while let Some((index, limit)) = pending.pop() {
        if !seen.insert((index, limit)) {
            continue;
        }
        let block = &function.blocks[index];
        for insn in block
            .instructions
            .iter()
            .take_while(|i| i.address.pc < limit)
        {
            match &insn.operation {
                LowOperation::Store {
                    address: Expression::StackAddress { .. },
                    ..
                } => {}
                LowOperation::Syscall { name, .. } if name.starts_with("sol_log_") => {}
                LowOperation::Store { .. }
                | LowOperation::Call { .. }
                | LowOperation::Unknown { .. }
                | LowOperation::Syscall { .. } => return false,
                _ => {}
            }
        }
        for pred in &block.predecessors {
            let Ok(index) = function.blocks.binary_search_by_key(pred, |b| b.start_pc) else {
                return false;
            };
            pending.push((index, usize::MAX));
        }
    }
    true
}

fn dominates(function: &LowFunction, source: usize, dest: usize) -> bool {
    let mut pc = dest;
    while let Some(index) = function
        .blocks
        .partition_point(|b| b.start_pc <= pc)
        .checked_sub(1)
    {
        let block = &function.blocks[index];
        if block.start_pc <= source && source <= pc {
            return true;
        }
        let Some(parent) = block.immediate_dominator else {
            break;
        };
        let Ok(index) = function
            .blocks
            .binary_search_by_key(&parent, |b| b.start_pc)
        else {
            break;
        };
        let Some(last) = function.blocks[index].instructions.last() else {
            break;
        };
        pc = last.address.pc;
    }
    false
}

fn is_copy(function: &LowFunction) -> bool {
    let mut found = false;
    for i in instructions(function) {
        match &i.operation {
            LowOperation::Syscall {
                name, arguments, ..
            } if !found
                && matches!(name.as_str(), "sol_memcpy_" | "sol_memmove_")
                && arguments.as_slice()
                    == [
                        Expression::register(1),
                        Expression::register(2),
                        Expression::register(3),
                    ] =>
            {
                found = true
            }
            LowOperation::Assign { .. } | LowOperation::Return { .. } => {}
            _ => return false,
        }
    }
    found
}

impl CpiWrapperRecognizer {
    pub(in crate::reverse::decompiler) fn new(program: &LowProgram) -> Self {
        let mut analysis = Self {
            copies: program
                .functions
                .iter()
                .filter(|f| is_copy(f))
                .map(|f| f.start_pc)
                .collect(),
            wrappers: BTreeMap::new(),
        };
        for function in &program.functions {
            let mut invokes = instructions(function).filter_map(|i| match &i.operation {
                LowOperation::Syscall {
                    name, arguments, ..
                } if matches!(
                    name.as_str(),
                    "sol_invoke_signed_c" | "sol_invoke_signed_rust"
                ) =>
                {
                    Some((i, name, arguments))
                }
                _ => None,
            });
            let Some((site, name, args)) = invokes.next() else {
                continue;
            };
            if invokes.next().is_some() {
                continue;
            }
            let Some(pointer) = args.first() else {
                continue;
            };
            let mut evidence = vec![site.range()];
            let (arg, layout) = if let Some(arg) = argument(pointer) {
                if !forwards_unchanged(function, site.address.pc) {
                    continue;
                }
                let layout = if name == "sol_invoke_signed_c" {
                    Layout::C
                } else {
                    Layout::Stable
                };
                (arg, layout)
            } else if name == "sol_invoke_signed_rust" {
                let Some(arg) = analysis.stable_conversion(function, site, pointer, &mut evidence)
                else {
                    continue;
                };
                (arg, Layout::RustVec)
            } else {
                continue;
            };
            analysis.wrappers.insert(
                function.start_pc,
                Wrapper {
                    argument: arg,
                    layout,
                    syscall: name.clone(),
                    invoke_pc: site.address.pc,
                    path: Vec::new(),
                    evidence,
                    signer_count: args.get(4).cloned(),
                },
            );
        }
        // Only propagate a unique forwarded instruction pointer. A function
        // building its own instruction is a caller, not another wrapper.
        for _ in 0..4 {
            let mut next = Vec::new();
            for function in &program.functions {
                if analysis.wrappers.contains_key(&function.start_pc) {
                    continue;
                }
                let mut calls = instructions(function).filter_map(|i| {
                    let (target, args) = direct_call(i)?;
                    Some((i, target, args, analysis.wrappers.get(&target)?))
                });
                let Some((site, target_pc, args, wrapper)) = calls.next() else {
                    continue;
                };
                if calls.next().is_some() {
                    continue;
                }
                let Some(arg) = args.get(wrapper.argument).and_then(argument) else {
                    continue;
                };
                if !forwards_unchanged(function, site.address.pc) {
                    continue;
                }
                let mut outer = wrapper.clone();
                outer.argument = arg;
                outer.path.insert(
                    0,
                    CallSite {
                        pc: site.address.pc,
                        target_pc,
                    },
                );
                outer.evidence.push(site.range());
                outer.signer_count = forwarded_count(wrapper, args);
                next.push((function.start_pc, outer));
            }
            if next.is_empty() {
                break;
            }
            analysis.wrappers.extend(next);
        }
        analysis
    }

    fn copy<'a>(&self, instruction: &'a LowInstruction) -> Option<&'a [Expression]> {
        match &instruction.operation {
            LowOperation::Syscall {
                name, arguments, ..
            } if matches!(name.as_str(), "sol_memcpy_" | "sol_memmove_") => Some(arguments),
            _ => {
                let (target, args) = direct_call(instruction)?;
                self.copies.contains(&target).then_some(args)
            }
        }
    }

    // Rust's invoke helper clones a Vec into the StableInstruction passed to
    // the syscall. Verify the data copy, length and all four program-ID words
    // have the same incoming Instruction as their source.
    fn stable_conversion(
        &self,
        function: &LowFunction,
        site: &LowInstruction,
        pointer: &Expression,
        evidence: &mut Vec<AddressRange>,
    ) -> Option<usize> {
        let trace = preceding(function, site.address.pc);
        let start = stack(pointer)?;
        let (length_store, length) = last_store(&trace, start.checked_add(40)?, 8)?;
        let base = load_from(length, 40)?;
        let arg = argument(base)?;
        let (pointer_store, buffer) = last_store(&trace, start.checked_add(24)?, 8)?;
        let copy = trace.iter().rev().find(|i| {
            self.copy(i).is_some_and(|args| matches!(args, [dst, src, len, ..] if dst == buffer && load_from(src, 32) == Some(base) && len == length))
        })?;
        evidence.extend([length_store.range(), pointer_store.range(), copy.range()]);
        for offset in [48, 56, 64, 72] {
            let (store, value) = last_store(&trace, start.checked_add(offset)?, 8)?;
            if load_from(value, offset) != Some(base) {
                return None;
            }
            evidence.push(store.range());
        }
        Some(arg)
    }
}

fn forwarded_count(wrapper: &Wrapper, args: &[Expression]) -> Option<Expression> {
    let count = wrapper.signer_count.as_ref()?;
    if constant(count).is_some() {
        Some(count.clone())
    } else {
        args.get(argument(count)?).cloned()
    }
}

impl Recognizer for CpiWrapperRecognizer {
    fn recognize(&self, context: &RecognizerContext, function: &LowFunction) -> Vec<Recognition> {
        let mut results = Vec::new();
        for block in &function.blocks {
            for site in &block.instructions {
                let Some((target_pc, args)) = direct_call(site) else {
                    continue;
                };
                let Some(wrapper) = self.wrappers.get(&target_pc) else {
                    continue;
                };
                let Some(pointer) = args.get(wrapper.argument) else {
                    continue;
                };
                if stack(pointer).is_none() && constant(pointer).is_none() {
                    continue;
                }
                let pc = site.address.pc;
                let mut evidence = vec![site.range()];
                let decoded = decode_layout(context, function, pc, wrapper.layout, pointer);
                let (program_id, action, confidence) =
                    if let Some(ix) = decoded.filter(|ix| ix.program_id.is_some()) {
                        evidence.extend(ix.evidence);
                        (ix.program_id, ix.action, ix.confidence)
                    } else if matches!(wrapper.layout, Layout::RustVec) {
                        let Some((program, action)) =
                            self.rust_builder(context, function, pc, pointer, &mut evidence)
                        else {
                            continue;
                        };
                        (Some(program), Some(action), 0.85)
                    } else {
                        continue;
                    };
                let mut call_path = vec![CallSite { pc, target_pc }];
                call_path.extend_from_slice(&wrapper.path);
                evidence.extend_from_slice(&wrapper.evidence);
                let request = Invocation {
                    context_function_pc: function.start_pc,
                    confidence,
                    pc: wrapper.invoke_pc,
                    syscall: wrapper.syscall.clone(),
                    signed: forwarded_count(wrapper, args)
                        .as_ref()
                        .and_then(constant)
                        .map(|n| n != 0),
                    program_id,
                    action,
                    call_path,
                };
                results.push(Recognition {
                    statement: SemanticAnnotation {
                        block: block.start_pc,
                        operation: AnnotationKind::CpiRequest {
                            request: Box::new(request),
                        },
                        confidence,
                        recognizer: "cpi_wrapper".into(),
                        evidence,
                    },
                    pc,
                });
            }
        }
        results
    }
}

fn get_function(program: &LowProgram, pc: usize) -> Option<&LowFunction> {
    let index = program
        .functions
        .binary_search_by_key(&pc, |f| f.start_pc)
        .ok()?;
    program.functions.get(index)
}

// A phi can join several independent reads of the same spill. Check
// every incoming definition, rejecting cycles without a concrete source.
fn all_sources<'a>(
    function: &'a LowFunction,
    value: &'a Expression,
    check: impl Fn(&Expression) -> bool,
) -> bool {
    let mut queue = vec![value];
    let mut seen = BTreeSet::new();
    let mut found = false;
    while let Some(value) = queue.pop() {
        if let Expression::Phi { block, location } = value {
            if !seen.insert((*block, location)) {
                continue;
            }
            let Ok(index) = function.blocks.binary_search_by_key(block, |b| b.start_pc) else {
                return false;
            };
            let Some(phi) = function.blocks[index]
                .phis
                .iter()
                .find(|phi| &phi.location == location)
            else {
                return false;
            };
            if phi.sources.is_empty() {
                return false;
            }
            queue.extend(phi.sources.iter().map(|s| &s.value));
        } else if check(value) {
            found = true;
        } else {
            return false;
        }
    }
    found
}

fn from_argument(function: &LowFunction, value: &Expression, index: usize) -> bool {
    all_sources(function, value, |source| {
        if argument(source) == Some(index) {
            return true;
        }
        let Expression::Load {
            pc,
            address,
            width: MemoryWidth::U64,
        } = source
        else {
            return false;
        };
        stack(address).is_some_and(|slot| spilled_argument(function, *pc, slot, index))
    })
}

// All reaching stores must agree at the point of the read. A different
// match arm can reuse this slot without changing the already loaded value.
fn spilled_argument(function: &LowFunction, pc: usize, slot: i64, index: usize) -> bool {
    let end = function.blocks.partition_point(|b| b.start_pc <= pc);
    let Some(start) = function.blocks[..end].last() else {
        return false;
    };
    let mut pending = vec![(start, pc)];
    let mut seen = BTreeSet::new();
    let mut found = false;
    while let Some((block, limit)) = pending.pop() {
        if !seen.insert((block.start_pc, limit)) {
            continue;
        }
        let store = block
            .instructions
            .iter()
            .rev()
            .filter(|i| i.address.pc < limit)
            .find_map(|i| {
                let LowOperation::Store {
                    address,
                    width,
                    value,
                } = &i.operation
                else {
                    return None;
                };
                let offset = stack(address)?;
                (offset < slot.saturating_add(8)
                    && offset.saturating_add(i64::from(width.bytes())) > slot)
                    .then_some((offset, *width, value))
            });
        if let Some((offset, width, source)) = store {
            if offset != slot || width != MemoryWidth::U64 || argument(source) != Some(index) {
                return false;
            }
            found = true;
        } else {
            if block.predecessors.is_empty() || block.start_pc == function.start_pc {
                return false;
            }
            for pred in &block.predecessors {
                let Ok(n) = function.blocks.binary_search_by_key(pred, |b| b.start_pc) else {
                    return false;
                };
                pending.push((&function.blocks[n], usize::MAX));
            }
        }
    }
    found
}

// Verify the returned Vec points at the packed bytes and has the correct
// length. At a shared return, select the phi input from this dispatch arm.
fn packed_vec(
    packer: &LowFunction,
    arm: &LowBasicBlock,
    buffer: &Expression,
    length: u64,
) -> Option<Vec<AddressRange>> {
    let output = match arm.successors.as_slice() {
        [] => arm,
        [next] => packer.blocks.iter().find(|b| b.start_pc == *next)?,
        _ => return None,
    };
    if !matches!(
        output.instructions.last()?.operation,
        LowOperation::Return { .. }
    ) {
        return None;
    }
    let field = |start: i64| {
        let mut fields = output.instructions.iter().filter_map(|i| {
            let LowOperation::Store {
                address,
                value,
                width,
            } = &i.operation
            else {
                return None;
            };
            let Expression::Address { base, offset } = address else {
                return None;
            };
            (argument(base) == Some(0)
                && *offset < start + 8
                && offset.saturating_add(i64::from(width.bytes())) > start)
                .then_some((i, *offset, *width, value))
        });
        let (store, offset, MemoryWidth::U64, value) = fields.next()? else {
            return None;
        };
        if offset != start || fields.next().is_some() {
            return None;
        }
        let value = match value {
            Expression::Phi { block, location } if *block == output.start_pc => {
                let phi = output.phis.iter().find(|phi| &phi.location == location)?;
                &phi.sources
                    .iter()
                    .find(|s| s.block == Some(arm.start_pc))?
                    .value
            }
            value => value,
        };
        Some((store.range(), value))
    };
    let (size, value) = field(16)?;
    if constant(value) != Some(length) {
        return None;
    }
    let (pointer, address) = field(8)?;
    let mut evidence = vec![size, pointer];
    if address != buffer {
        let (spill, value) = accounts::unique_spill(packer, address)?;
        if value != buffer {
            return None;
        }
        evidence.push(spill.range());
    }
    Some(evidence)
}

// Follow an SPL TokenInstruction::pack dispatch edge and check the actual
// serialized tag, amount offset, decimals (if checked), and packed length.
// Constants 3 and 12 in unrelated functions are not transfer evidence.
fn pack_evidence(packer: &LowFunction, tag: u64) -> Option<Vec<AddressRange>> {
    for branch in instructions(packer) {
        let LowOperation::Branch {
            condition,
            taken,
            fallthrough,
        } = &branch.operation
        else {
            continue;
        };
        let destination = match condition.operator {
            ComparisonOperator::Equal => *taken,
            ComparisonOperator::NotEqual => *fallthrough,
            _ => continue,
        };
        if !matches!(&condition.left, Expression::Load { address, width: MemoryWidth::U32, .. } if argument(address) == Some(1))
            || constant(&condition.right) != Some(tag)
        {
            continue;
        }
        let block = packer.blocks.iter().find(|b| b.start_pc == destination)?;
        let Some((tag_store, buffer)) =
            block.instructions.iter().find_map(|i| match &i.operation {
                LowOperation::Store {
                    address,
                    value,
                    width: MemoryWidth::U8,
                } if constant(value) == Some(tag) => Some((i, address)),
                _ => None,
            })
        else {
            continue;
        };
        let amount_store = block.instructions.iter().find(|i| matches!(&i.operation,
            LowOperation::Store { address, value, width: MemoryWidth::U64 }
                if at_offset(address, 1) == Some(buffer) && load_from(value, 8).and_then(argument) == Some(1)))?;
        let length = if tag == 3 { 9 } else { 10 };
        let mut evidence = vec![branch.range(), tag_store.range(), amount_store.range()];
        if tag == 12 {
            let decimals = block.instructions.iter().find(|i| {
                let LowOperation::Store {
                    address,
                    width: MemoryWidth::U8,
                    value,
                } = &i.operation
                else {
                    return false;
                };
                let Expression::Cast {
                    value,
                    width: 8,
                    signed: false,
                } = value
                else {
                    return false;
                };
                at_offset(address, 9) == Some(buffer)
                    && matches!(value.as_ref(),
                    Expression::Load { address, width: MemoryWidth::U8, .. }
                    if at_offset(address, 16).and_then(argument) == Some(1))
            })?;
            evidence.push(decimals.range());
        }
        // A second write may replace the tag or even just one amount byte.
        if block.instructions.iter().any(|i| match &i.operation {
            LowOperation::Store { address, .. } => {
                let base = match address {
                    Expression::Address { base, .. } => base.as_ref(),
                    _ => address,
                };
                base == buffer && !evidence.contains(&i.range())
            }
            LowOperation::Call { .. }
            | LowOperation::Syscall { .. }
            | LowOperation::Unknown { .. } => true,
            _ => false,
        }) {
            return None;
        }
        evidence.extend(packed_vec(packer, block, buffer, length)?);
        return Some(evidence);
    }
    None
}

// Map an amount or decimals from an instruction constructor back into its
// caller. sBPF Rust passes extra arguments in the caller's frame through r5.
fn caller_value(
    value: &Expression,
    args: &[Expression],
    before: &[&LowInstruction],
    evidence: &mut Vec<AddressRange>,
) -> Option<Expression> {
    match value {
        Expression::Constant { .. } => Some(value.clone()),
        Expression::Register { .. } => args.get(argument(value)?).cloned(),
        Expression::Load { address, width, .. } => {
            let Expression::Address { base, offset } = address.as_ref() else {
                return None;
            };
            let slot = stack(args.get(argument(base)?)?)?.checked_add(*offset)?;
            let (store, value) = last_store(before, slot, width.bytes())?;
            evidence.push(store.range());
            Some(value.clone())
        }
        Expression::Cast {
            value,
            width,
            signed,
        } => Some(Expression::Cast {
            value: Box::new(caller_value(value, args, before, evidence)?),
            width: *width,
            signed: *signed,
        }),
        _ => None,
    }
}

impl CpiWrapperRecognizer {
    // A typical SPL builder returns Result<Instruction> in a caller-provided
    // buffer. Follow copies of the data pointer, length, and inline program ID
    // together; the two Vec capacities need not be copied at the same time.
    fn rust_builder(
        &self,
        context: &RecognizerContext,
        caller: &LowFunction,
        pc: usize,
        pointer: &Expression,
        evidence: &mut Vec<AddressRange>,
    ) -> Option<(String, CpiAction)> {
        let mut start = stack(pointer)?;
        let trace = preceding(caller, pc);
        for (index, &i) in trace.iter().enumerate().rev() {
            let end = start.checked_add(80)?;
            let fields = start.checked_add(32)?;
            if let Some([dst, src, size, ..]) = self.copy(i) {
                let dst = stack(dst)?;
                let len = i64::try_from(constant(size)?).ok()?;
                if dst >= end || dst.checked_add(len)? <= fields {
                    continue;
                }
                if dst > fields || dst.checked_add(len)? < end {
                    return None;
                }
                start = stack(src)?.checked_add(start.checked_sub(dst)?)?;
                evidence.push(i.range());
                continue;
            }
            match &i.operation {
                LowOperation::Store { address, width, .. } => {
                    let offset = stack(address)?;
                    if offset < end && offset.checked_add(i64::from(width.bytes()))? > fields {
                        return None;
                    }
                }
                LowOperation::Call { .. } => {
                    let (target, args) = direct_call(i)?;
                    if stack(args.first()?) != Some(start) {
                        return None;
                    }
                    let builder = get_function(context.program, target)?;
                    evidence.push(i.range());
                    if let Some((program, range)) = program_id(context, args.get(1)?) {
                        if matches!(program.as_str(), TOKEN | TOKEN_2022) {
                            let action = self.packed_transfer(
                                context,
                                caller,
                                builder,
                                args,
                                &trace[..index],
                                evidence,
                            )?;
                            evidence.push(range);
                            return Some((program, action));
                        }
                    }
                    let action =
                        system_transfer(context, caller, builder, args, &trace[..index], evidence)?;
                    return Some((SYSTEM.to_string(), action));
                }
                LowOperation::Syscall { .. } | LowOperation::Unknown { .. } => return None,
                _ => {}
            }
        }
        None
    }

    fn packed_transfer(
        &self,
        context: &RecognizerContext,
        caller: &LowFunction,
        builder: &LowFunction,
        args: &[Expression],
        before: &[&LowInstruction],
        evidence: &mut Vec<AddressRange>,
    ) -> Option<CpiAction> {
        // Verify that the builder copies the same program argument and packed
        // Vec into the 80-byte Instruction returned via its first argument.
        let mut copies = instructions(builder).filter_map(|i| {
            let [dst, src, size, ..] = self.copy(i)? else {
                return None;
            };
            if constant(size) != Some(80) || !from_argument(builder, dst, 0) {
                return None;
            }
            Some((i, stack(src)?))
        });
        let (copy, header) = copies.next()?;
        if copies.next().is_some() {
            return None;
        }
        let out = preceding(builder, copy.address.pc);
        for off in [0, 8, 16, 24] {
            let (word, source) = last_store(&out, header.checked_add(48 + off)?, 8)?;
            if !from_argument(builder, load_from(source, off)?, 1) {
                return None;
            }
            evidence.push(word.range());
        }
        let (ptr_store, ptr) = last_store(&out, header.checked_add(32)?, 8)?;
        let (len_store, len) = last_store(&out, header.checked_add(40)?, 8)?;
        let vec = stack(load_from(ptr, 0)?)?.checked_sub(8)?;
        if stack(load_from(len, 0)?) != Some(vec.checked_add(16)?) {
            return None;
        }
        evidence.extend([copy.range(), ptr_store.range(), len_store.range()]);

        let mut producers = instructions(builder).filter_map(|i| {
            let (target, args) = direct_call(i)?;
            (stack(args.first()?) == Some(vec)).then_some((i, target, args))
        });
        let (i, target, pack_args) = producers.next()?;
        if producers.next().is_some() || !dominates(builder, i.address.pc, copy.address.pc) {
            return None;
        }
        let input = pack_args.get(1).and_then(stack)?;
        let setup = preceding(builder, i.address.pc);
        let (tag_store, tag) = last_store(&setup, input, 4)?;
        let tag @ (3 | 12) = constant(tag)? else {
            return None;
        };
        let packer = get_function(context.program, target)?;
        evidence.extend(pack_evidence(packer, tag)?);
        evidence.extend([i.range(), tag_store.range()]);
        let variant = if tag == 12 {
            TokenTransferKind::TransferChecked
        } else {
            TokenTransferKind::Transfer
        };
        let accounts = accounts::recover(
            builder,
            header,
            &out,
            variant.roles(),
            evidence,
            |expr, proof| {
                let key = caller_value(expr, args, before, proof)?;
                Some(semantic_expression(context, caller, &key))
            },
        )
        .unwrap_or_default();
        let mut lift = |offset, size| {
            let (store, source) = last_store(&setup, input.checked_add(offset)?, size)?;
            evidence.push(store.range());
            let value = caller_value(source, args, before, evidence)?;
            Some(semantic_expression(context, caller, &value))
        };
        Some(CpiAction::TokenTransfer {
            accounts,
            variant,
            amount: lift(8, 8),
            decimals: if tag == 12 { lift(16, 1) } else { None },
            fee: None,
        })
    }
}

fn program_id(context: &RecognizerContext, pointer: &Expression) -> Option<(String, AddressRange)> {
    let start = constant(pointer)?;
    let pos = start.checked_sub(context.rodata_vm_address)? as usize;
    let bytes = context.rodata_bytes.get(pos..pos.checked_add(32)?)?;
    let key = Pubkey::new_from_array(bytes.try_into().ok()?);
    Some((
        key.to_string(),
        AddressRange {
            start,
            end: start.checked_add(32)?,
        },
    ))
}

// The Rust SystemInstruction builder passes a bincode serializer the program
// ID, enum, and account-meta Vec. Only accept the niche encoding after seeing
// that serializer remove the high bit and write the wire discriminator.
fn system_transfer(
    context: &RecognizerContext,
    caller: &LowFunction,
    builder: &LowFunction,
    args: &[Expression],
    before: &[&LowInstruction],
    evidence: &mut Vec<AddressRange>,
) -> Option<CpiAction> {
    const NICHE: u64 = 1 << 63;
    for call in instructions(builder) {
        let Some((target, [dst, id, data, metas, ..])) = direct_call(call) else {
            continue;
        };
        if argument(dst) != Some(0) {
            continue;
        }
        let Some((program, range)) = program_id(context, id) else {
            continue;
        };
        if program != SYSTEM {
            continue;
        }
        let setup = preceding(builder, call.address.pc);
        let (count, count_value) = last_store(&setup, stack(metas)?.checked_add(16)?, 8)?;
        let data = stack(data)?;
        let (tag, tag_value) = last_store(&setup, data, 8)?;
        if constant(count_value) != Some(2) || constant(tag_value) != Some(NICHE | 2) {
            continue;
        }
        let (amount_store, amount) = last_store(&setup, data.checked_add(8)?, 8)?;
        let serializer = get_function(context.program, target)?;
        let untag = instructions(serializer).find(|i| matches!(&i.operation,
            LowOperation::Assign { value: Expression::Binary { operator: BinaryOperator::BitXor, left, right, .. }, .. }
            if load_from(left, 0).and_then(argument) == Some(2) && constant(right) == Some(NICHE)))?;
        let wire_tag = instructions(serializer).find(|i| matches!(&i.operation,
            LowOperation::Store { width: MemoryWidth::U32, value, .. } if constant(value) == Some(2)))?;
        let wire_amount = instructions(serializer).find(|i| matches!(&i.operation,
            LowOperation::Store { width: MemoryWidth::U64, value, .. }
                if i.address.pc > wire_tag.address.pc && i.address.pc - wire_tag.address.pc <= 16
                && all_sources(serializer, value, |source| load_from(source, 8).is_some_and(|base| from_argument(serializer, base, 2)))))?;
        evidence.extend([
            range,
            call.range(),
            count.range(),
            tag.range(),
            amount_store.range(),
            untag.range(),
            wire_tag.range(),
            wire_amount.range(),
        ]);
        let accounts = accounts::recover(
            builder,
            stack(metas)?,
            &setup,
            &[
                super::TransferRole::Source,
                super::TransferRole::Destination,
            ],
            evidence,
            |expr, proof| {
                let key = caller_value(expr, args, before, proof)?;
                Some(semantic_expression(context, caller, &key))
            },
        )
        .unwrap_or_default();
        return Some(CpiAction::SystemTransfer {
            accounts,
            lamports: caller_value(amount, args, before, evidence)
                .as_ref()
                .map(|e| semantic_expression(context, caller, e)),
        });
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reverse::decompiler::tests::lift;
    use solana_sbpf::program::SBPFVersion;

    #[test]
    fn transfer_requires_the_bytes_and_length_returned_on_the_matching_arm() {
        let source = "
            ldxw r6, [r2+0]
            jeq r6, 12, checked
            mov64 r8, 9
            ja done
            checked:
            ldxdw r4, [r2+8]
            ldxb r5, [r2+16]
            stb [r3+0], 12
            stxdw [r3+1], r4
            stxb [r3+9], r5
            mov64 r8, 10
            done:
            stxdw [r1+8], r3
            stxdw [r1+16], r8
            exit";
        for (from, to, valid) in [
            ("", "", true),
            ("mov64 r8, 10", "mov64 r9, 10\nmov64 r8, 8", false),
            ("[r1+8], r3", "[r1+8], r4", false),
            ("[r2+16]", "[r2+17]", false),
            ("mov64 r8, 10", "stb [r3+4], 0\nmov64 r8, 10", false),
            ("stxdw [r1+16], r8", "stxw [r1+16], r8", false),
        ] {
            let (low, _) = lift(&source.replace(from, to), SBPFVersion::V0);
            assert_eq!(
                pack_evidence(&low.functions[0], 12).is_some(),
                valid,
                "{to}"
            );
        }
    }
}
