//! Some programs unpack the wire instruction into a Rust enum before
//! dispatching. Never assume the enum's discriminants equal the wire tags.

mod interface;
mod variants;

use super::{
    base_offset, expression_constant, instruction_log, recognition, AddressRange, AnnotationKind,
    CallTarget, DispatchBasis, Expression, HandlerTarget, LowBasicBlock, LowFunction,
    LowInstruction, LowOperation, MemoryWidth, Recognition, RecognizerContext,
};
use crate::reverse::decompiler::trace::{stack, unique_spill, unique_spill_in};
use std::collections::{BTreeMap, BTreeSet};

pub(super) fn resolve(
    context: &RecognizerContext,
    matches: &mut BTreeMap<usize, Vec<Recognition>>,
) {
    let mut callers = BTreeMap::<_, Vec<_>>::new();
    for caller in &context.program.functions {
        for block in &caller.blocks {
            let Some(call) = block.instructions.last() else {
                continue;
            };
            let LowOperation::Call {
                target: CallTarget::Function { pc, .. },
                arguments,
                ..
            } = &call.operation
            else {
                continue;
            };
            if matches.contains_key(pc) || context.input_layouts.contains_key(pc) {
                callers
                    .entry(*pc)
                    .or_default()
                    .push((caller, block, call, arguments));
            }
        }
    }
    for decoder in &context.program.functions {
        let cases = matches
            .get(&decoder.start_pc)
            .map_or(&[][..], Vec::as_slice);
        if cases.len() == 1
            || !cases.iter().all(|c| {
                matches!(
                    c.statement.operation,
                    AnnotationKind::InstructionDispatch {
                        basis: DispatchBasis::InstructionData,
                        ..
                    }
                )
            })
        {
            continue;
        }
        if let Some(routes) = variants::merged(context, decoder, cases) {
            install(matches, decoder.start_pc, decoder.start_pc, routes);
            continue;
        }
        let Some([(caller, block, call, args)]) = callers.get(&decoder.start_pc).map(Vec::as_slice)
        else {
            continue;
        };
        if caller.start_pc == decoder.start_pc {
            continue;
        }
        let Some(slot) = args.first().and_then(stack) else {
            continue;
        };
        let Some((read, width)) = result_read(caller, block, slot) else {
            continue;
        };
        let handoff = Handoff {
            context,
            caller,
            decoder,
            call,
            read,
            width,
        };
        if let Some(routes) = variants::checked(&handoff, cases) {
            install(matches, decoder.start_pc, caller.start_pc, routes);
            continue;
        }
        if cases.is_empty() {
            continue;
        }
        let Some((dispatcher, routes)) = cases
            .iter()
            .map(|c| handoff.route(c))
            .collect::<Option<Vec<_>>>()
            .map(|routes| (caller.start_pc, routes))
            .or_else(|| interface::resolve(&handoff, cases, slot))
        else {
            continue;
        };
        let unique = routes
            .iter()
            .filter_map(|(_, dispatch)| match dispatch.statement.operation {
                AnnotationKind::InstructionDispatch { match_block, .. } => Some(match_block),
                _ => None,
            })
            .collect::<BTreeSet<_>>();
        if unique.len() < 2 {
            continue;
        }
        install(matches, decoder.start_pc, dispatcher, routes);
    }
}

fn install(
    matches: &mut BTreeMap<usize, Vec<Recognition>>,
    decoder: usize,
    dispatcher: usize,
    routes: Vec<(Recognition, Recognition)>,
) {
    let (decodes, handlers): (Vec<_>, Vec<_>) = routes.into_iter().unzip();
    matches.insert(decoder, decodes);
    let items = matches.entry(dispatcher).or_default();
    items.extend(handlers);
    items.sort_by_key(|item| item.pc);
}

fn result_read<'a>(
    caller: &'a LowFunction,
    block: &LowBasicBlock,
    slot: i64,
) -> Option<(&'a LowInstruction, MemoryWidth)> {
    let [next] = block.successors.as_slice() else {
        return None;
    };
    let result = caller.block(*next)?;
    if result.predecessors != [block.start_pc] {
        return None;
    }
    for i in &result.instructions {
        match &i.operation {
            LowOperation::Load { address, width, .. } if stack(address) == Some(slot) => {
                return Some((i, *width))
            }
            LowOperation::Load { .. } | LowOperation::Assign { .. } => {}
            _ => break,
        }
    }
    None
}

struct Handoff<'a> {
    context: &'a RecognizerContext<'a>,
    caller: &'a LowFunction,
    decoder: &'a LowFunction,
    call: &'a LowInstruction,
    read: &'a LowInstruction,
    width: MemoryWidth,
}

impl Handoff<'_> {
    fn route(&self, case: &Recognition) -> Option<(Recognition, Recognition)> {
        let AnnotationKind::InstructionDispatch {
            discriminator,
            match_block,
            ..
        } = &case.statement.operation
        else {
            return None;
        };
        let path = Arm::new(self.decoder, case.statement.block, *match_block);
        let mut found = None;
        for (store, result) in path.outputs(self.width) {
            let Some(variant) = result else { continue };
            let Some((branch, arm, name, evidence)) = self.select(variant) else {
                continue;
            };
            if found.is_some() {
                return None;
            }
            let mut decode = case.clone();
            decode.statement.recognizer = "instruction_decoder".into();
            decode.statement.operation = AnnotationKind::InstructionDecode {
                discriminator: discriminator.clone(),
                match_block: *match_block,
                variant: Some(variant),
                dispatch_branch_pc: branch.address.pc,
            };
            decode.statement.evidence.push(store);
            let mut dispatch = recognition(
                self.caller.block_containing(branch.address.pc)?.start_pc,
                branch.range(),
                branch.address.pc,
                AnnotationKind::InstructionDispatch {
                    match_block: arm,
                    target_kind: HandlerTarget::InlineBlock,
                    basis: DispatchBasis::DecodedVariant,
                    discriminator: discriminator.clone(),
                    discriminator_length: discriminator.len() as u8,
                    target_pc: arm,
                    target_name: name,
                },
                0.85,
                "decoded_dispatch",
            );
            dispatch
                .statement
                .evidence
                .extend_from_slice(&decode.statement.evidence);
            dispatch
                .statement
                .evidence
                .extend([self.call.range(), self.read.range()]);
            dispatch.statement.evidence.extend(evidence);
            found = Some((decode, dispatch));
        }
        found
    }

    // Only follow comparisons on the exact result read. A separate error
    // tag typically returns early without an "Instruction: ..." log.
    fn select(&self, variant: u64) -> Option<(&LowInstruction, usize, String, Vec<AddressRange>)> {
        let mut block = self.caller.block_containing(self.read.address.pc)?;
        let mut seen = BTreeSet::new();
        let mut route = Vec::new();
        loop {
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
            let yes = condition.test_load(self.read.address.pc, variant)?;
            block = self.caller.block(if yes { *taken } else { *fallthrough })?;
            if let Some((name, log)) = instruction_log(self.context, block) {
                route.push(log);
                return Some((branch, block.start_pc, name, route));
            }
            route.push(branch.range());
        }
    }
}

// Resolve phi sources only along paths starting at the matching edge. This
// lets multiple cases share a common output store without merging their tags.
struct Arm<'a> {
    function: &'a LowFunction,
    from: usize,
    start: usize,
    blocks: BTreeSet<usize>,
}

impl<'a> Arm<'a> {
    fn new(function: &'a LowFunction, from: usize, start: usize) -> Self {
        let mut blocks = BTreeSet::new();
        let mut pending = vec![start];
        while let Some(pc) = pending.pop() {
            if pc == from || !blocks.insert(pc) {
                continue;
            }
            if let Some(block) = function.block(pc) {
                pending.extend_from_slice(&block.successors);
            }
        }
        Self {
            function,
            from,
            start,
            blocks,
        }
    }

    fn instructions(&self) -> impl Iterator<Item = &'a LowInstruction> + '_ {
        self.blocks
            .iter()
            .filter_map(|&pc| self.function.block(pc))
            .flat_map(|b| &b.instructions)
    }

    fn outputs(&self, result_width: MemoryWidth) -> Vec<(AddressRange, Option<u64>)> {
        self.field(0, result_width)
    }

    fn field(&self, start: i64, result_width: MemoryWidth) -> Vec<(AddressRange, Option<u64>)> {
        let mut outputs = Vec::new();
        let bits = result_width.bytes() * 8;
        for i in self.instructions() {
            let LowOperation::Store {
                address,
                value,
                width,
            } = &i.operation
            else {
                continue;
            };
            let (base, offset) = base_offset(address);
            if offset != start
                || *width != result_width
                || self.resolve(base, 64) != Some(&Expression::register(1))
                || !self.returned_unchanged(i, start, *width)
            {
                continue;
            }
            let variant = self
                .resolve(value, bits)
                .and_then(expression_constant)
                .map(|v| v & (u64::MAX >> (64 - bits)));
            outputs.push((i.range(), variant));
        }
        outputs
    }

    // A decoder can write a temporary tag, or overwrite a successful result
    // with an error. Only trust a final store on a clear path to a return.
    fn returned_unchanged(&self, store: &LowInstruction, start: i64, width: MemoryWidth) -> bool {
        let Some(mut block) = self.function.block_containing(store.address.pc) else {
            return false;
        };
        let mut seen = BTreeSet::new();
        let mut skip = block
            .instructions
            .partition_point(|i| i.address.pc <= store.address.pc);
        while seen.insert(block.start_pc) {
            for i in &block.instructions[skip..] {
                match &i.operation {
                    LowOperation::Return { .. } => return true,
                    LowOperation::Store {
                        address: Expression::StackAddress { .. },
                        ..
                    } => {}
                    LowOperation::Store {
                        address,
                        width: size,
                        ..
                    } => {
                        let (base, offset) = base_offset(address);
                        if self.resolve(base, 64) != Some(&Expression::register(1))
                            || (offset < start.saturating_add(i64::from(width.bytes()))
                                && offset.saturating_add(i64::from(size.bytes())) > start)
                        {
                            return false;
                        }
                    }
                    LowOperation::Assign { .. }
                    | LowOperation::Load { .. }
                    | LowOperation::Jump { .. } => {}
                    _ => return false,
                }
            }
            let [next] = block.successors.as_slice() else {
                return false;
            };
            let Some(successor) = self.function.block(*next) else {
                return false;
            };
            block = successor;
            skip = 0;
        }
        false
    }

    fn resolve(&self, expression: &'a Expression, bits: u8) -> Option<&'a Expression> {
        let mut pending = vec![expression];
        let mut result = None;
        let mut phis = BTreeSet::new();
        let mut reads = BTreeSet::new();
        while let Some(value) = pending.pop() {
            match value {
                // A store can truncate the enum tag. A narrower cast of a
                // pointer or a wider returned value cannot be discarded.
                Expression::Cast { value, width, .. } if *width >= bits => pending.push(value),
                Expression::Phi { block, location } => {
                    if !phis.insert((*block, location)) {
                        continue;
                    }
                    let phi = self
                        .function
                        .block(*block)?
                        .phis
                        .iter()
                        .find(|p| p.location == *location)?;
                    let before = pending.len();
                    for source in &phi.sources {
                        let pc = source.block?;
                        if self.blocks.contains(&pc) || (*block == self.start && pc == self.from) {
                            pending.push(&source.value);
                        }
                    }
                    if pending.len() == before {
                        return None;
                    }
                }
                Expression::Load {
                    pc,
                    width: MemoryWidth::U64,
                    ..
                } => {
                    if !reads.insert(*pc) {
                        continue;
                    }
                    // Other arms may reuse this slot. Check all stores in the
                    // selected arm, including writes on just one incoming edge.
                    let (_, source) = unique_spill_in(self.function, value, self.instructions())
                        .or_else(|| unique_spill(self.function, value))?;
                    pending.push(source);
                }
                _ if result.is_some_and(|r| r != value) => return None,
                _ => result = Some(value),
            }
        }
        result
    }
}
