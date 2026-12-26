//! Track instruction data from Solana input deserialization to the dispatcher.

mod serialized;

use super::super::{
    low_ir::{
        AddressRange, BinaryOperator, CallTarget, ComparisonOperator, Expression, LowFunction,
        LowInstruction, LowOperation, LowProgram, MemoryWidth, Register, ValueLocation,
    },
    semantic::{AnnotationKind, SemanticExpression},
    trace::{input_unchanged, instructions, last_store, preceding, stack, unique_spill},
};
use super::{
    expression_constant, find_instruction, recognition, Recognition, Recognizer, RecognizerContext,
};
use std::collections::{BTreeMap, VecDeque};

#[derive(Default)]
pub struct ProgramInputLayout {
    call_pc: Option<usize>,
    evidence: Vec<AddressRange>,
    roles: BTreeMap<usize, SemanticExpression>,
    arguments: BTreeMap<Register, SemanticExpression>,
    split_tags: BTreeMap<Register, (MemoryWidth, Vec<AddressRange>)>,
    // In a serialized input the eight-byte length immediately precedes the data.
    serialized_length: Option<(Expression, i64)>,
    joins: BTreeMap<(usize, ValueLocation), SemanticExpression>,
}

#[derive(Clone, Copy)]
enum ParserLayout {
    ProgramIdFirst,
    AccountsFirst,
    Preallocated,
    SolParameters,
}

impl ParserLayout {
    fn role(self, offset: i64) -> Option<SemanticExpression> {
        use ParserLayout::*;
        use SemanticExpression::*;
        match (self, offset) {
            (ProgramIdFirst | Preallocated, 0) | (AccountsFirst, 24) | (SolParameters, 32) => {
                Some(ProgramId)
            }
            // C's SolAccountInfo has a different stride and field layout.
            // Do not apply Rust AccountInfo projections to SolParameters.ka.
            (ProgramIdFirst | AccountsFirst, 8) => Some(AccountsPointer),
            (ProgramIdFirst, 24) | (AccountsFirst, 16) | (Preallocated | SolParameters, 8) => {
                Some(AccountCount)
            }
            (Preallocated | SolParameters, 16) | (ProgramIdFirst | AccountsFirst, 32) => {
                Some(InstructionDataPointer)
            }
            (Preallocated | SolParameters, 24) | (ProgramIdFirst | AccountsFirst, 40) => {
                Some(InstructionDataLength)
            }
            _ => None,
        }
    }
}

// Both deserialize_into and sol_deserialize take a caller-provided account
// array. The data follows its length word and the program ID follows the data.
fn serialized_slice(id: &Expression, data: &Expression, length: &Expression) -> bool {
    let Expression::Load {
        address,
        width: MemoryWidth::U64,
        ..
    } = length
    else {
        return false;
    };
    let (cursor, delta) = base_offset(data);
    let (base, offset) = base_offset(address);
    base == cursor
        && offset.checked_add(8) == Some(delta)
        && matches!(id, Expression::Binary {
            operator: BinaryOperator::Add, left, right, width: 64
        } if left.as_ref() == data && right.as_ref() == length)
}

/// Determine the result layout from the parser's output stores. Rust
/// builds can put either the program ID or the 24-byte account Vec first.
fn parser_layout(
    parser: &LowFunction,
    args: &[Expression],
) -> Option<(ParserLayout, Vec<AddressRange>)> {
    let is_add = |e: &Expression| {
        matches!(
            e,
            Expression::Binary {
                operator: BinaryOperator::Add,
                width: 64,
                ..
            }
        )
    };
    let mut candidates = parser.blocks.iter().filter_map(|block| {
        if !matches!(
            block.instructions.last()?.operation,
            LowOperation::Return { .. }
        ) {
            return None;
        }
        let mut fields = BTreeMap::new();
        let mut output = None;
        for instruction in &block.instructions {
            let LowOperation::Store {
                address,
                value,
                width: MemoryWidth::U64,
            } = &instruction.operation
            else {
                continue;
            };
            let (base, offset) = match address {
                Expression::Address { base, offset } => (base.as_ref(), *offset),
                Expression::StackAddress { .. } => continue,
                _ => (address, 0),
            };
            if output.get_or_insert(base) != &base
                || fields
                    .insert(offset, (value, instruction.range()))
                    .is_some()
            {
                return None;
            }
        }
        let base = output?;
        // With the non-LTO allocator path the spill can be several blocks
        // into the parser. It must uniquely define this read on every path.
        if base != &Expression::register(1)
            && unique_spill(parser, base)?.1 != &Expression::register(1)
        {
            return None;
        }
        let layout = if fields.keys().copied().eq([0, 8, 16, 24])
            && matches!(
                args,
                [
                    _,
                    _,
                    Expression::StackAddress { .. },
                    Expression::Constant { value: 1.., .. },
                    ..
                ]
            )
            && serialized_slice(fields[&0].0, fields[&16].0, fields[&24].0)
        {
            ParserLayout::Preallocated
        } else if fields.keys().copied().eq([0, 8, 16, 24, 32, 40])
            && is_add(fields[&32].0)
            && matches!(
                fields[&40].0,
                Expression::Load {
                    width: MemoryWidth::U64,
                    ..
                }
            )
        {
            match (is_add(fields[&0].0), is_add(fields[&24].0)) {
                (true, false) => ParserLayout::ProgramIdFirst,
                (false, true) => ParserLayout::AccountsFirst,
                _ => return None,
            }
        } else {
            return None;
        };
        Some((layout, fields.values().map(|(_, range)| *range).collect()))
    });
    let candidate = candidates.next()?;
    candidates.next().is_none().then_some(candidate)
}

// An out-of-line C parser receives (input, SolParameters *, capacity).
// Require the copied count and a complete, consistent set of slice stores
// on each output path. LLVM can emit separate sets for zero/nonzero accounts.
fn sol_parameters(parser: &LowFunction) -> Option<(ParserLayout, Vec<AddressRange>)> {
    let mut count = None;
    let mut evidence = Vec::new();
    for block in &parser.blocks {
        let mut fields = BTreeMap::new();
        for i in &block.instructions {
            let LowOperation::Store {
                address,
                value,
                width,
            } = &i.operation
            else {
                continue;
            };
            let (base, offset) = base_offset(address);
            if base != &Expression::register(2) {
                continue;
            }
            if *width != MemoryWidth::U64 {
                return None;
            }
            match offset {
                8 if matches!(value, Expression::Load { address, width: MemoryWidth::U64, .. }
                    if address.as_ref() == &Expression::register(1)) =>
                {
                    count = Some(i.range())
                }
                8 if expression_constant(value).is_some() => {} // clamped account count
                16 | 24 | 32 if fields.insert(offset, value).is_none() => evidence.push(i.range()),
                _ => return None,
            }
        }
        if !fields.is_empty()
            && !serialized_slice(fields.get(&32)?, fields.get(&16)?, fields.get(&24)?)
        {
            return None;
        }
    }
    if evidence.is_empty() {
        return None;
    }
    evidence.insert(0, count?);
    Some((ParserLayout::SolParameters, evidence))
}

// Map body registers back to the runtime registers passed to entrypoint.
// Only cross an unambiguous forwarding call whose result is returned intact.
struct EntryArguments(BTreeMap<Register, Register>);

impl EntryArguments {
    fn origin(&self, value: &Expression) -> Option<u8> {
        let Expression::Register { register } = value else {
            return None;
        };
        Some(self.0.get(register)?.0)
    }
}

fn entry_body<'a>(
    program: &'a LowProgram,
    mut body: &'a LowFunction,
    callers: &BTreeMap<usize, usize>,
) -> (&'a LowFunction, EntryArguments) {
    let mut inputs = EntryArguments(BTreeMap::from([
        (Register(1), Register(1)),
        (Register(2), Register(2)),
    ]));
    while let [before, after] = body.blocks.as_slice() {
        let Some((call, setup)) = before.instructions.split_last() else {
            break;
        };
        let LowOperation::Call {
            target: CallTarget::Function { pc, .. },
            arguments,
            ..
        } = &call.operation
        else {
            break;
        };
        if callers.get(pc) != Some(&1)
            || before.successors != [after.start_pc]
            || !setup
                .iter()
                .all(|i| matches!(i.operation, LowOperation::Assign { .. }))
            || !matches!(after.instructions.as_slice(), [LowInstruction {
                operation: LowOperation::Return { value: Expression::CallResult { address } },
                ..
            }] if *address == call.address)
        {
            break;
        }
        let Some(callee) = program.function(*pc).filter(|f| !f.is_entrypoint) else {
            break;
        };
        let forwarded = arguments
            .iter()
            .enumerate()
            .filter_map(|(n, arg)| Some((Register(n as u8 + 1), Register(inputs.origin(arg)?))))
            .collect::<BTreeMap<_, _>>();
        if forwarded.is_empty() {
            break;
        }
        inputs = EntryArguments(forwarded);
        body = callee;
    }
    (body, inputs)
}

fn parsed_input(
    program: &LowProgram,
    entry: &LowFunction,
    inputs: &EntryArguments,
) -> Option<ProgramInputLayout> {
    let instructions = || entry.blocks.iter().flat_map(|block| &block.instructions);
    for call in instructions() {
        let LowOperation::Call {
            target: CallTarget::Function { pc, .. },
            arguments,
            ..
        } = &call.operation
        else {
            continue;
        };
        let Some(parser) = program.function(*pc) else {
            continue;
        };
        let (base, candidate) = match arguments.as_slice() {
            [Expression::StackAddress { offset }, input, ..] if inputs.origin(input) == Some(1) => {
                (*offset, parser_layout(parser, arguments))
            }
            [input, Expression::StackAddress { offset }, ..] if inputs.origin(input) == Some(1) => {
                (*offset, sol_parameters(parser))
            }
            _ => continue,
        };
        let Some((result, evidence)) = candidate else {
            continue;
        };
        let mut layout = ProgramInputLayout {
            call_pc: Some(call.address.pc),
            evidence,
            ..Default::default()
        };
        for load in instructions() {
            let LowOperation::Load {
                address: Expression::StackAddress { offset },
                width: MemoryWidth::U64,
                ..
            } = &load.operation
            else {
                continue;
            };
            let Some(role) = offset.checked_sub(base).and_then(|n| result.role(n)) else {
                continue;
            };
            // Associate the role with this particular read, never every later
            // use of the same stack offset (e.g. a Result returned by dispatch).
            let valid = preceding(entry, load.address.pc)
                .into_iter()
                .rev()
                .find(|i| match &i.operation {
                    LowOperation::Store {
                        address: Expression::StackAddress { offset: start },
                        width,
                        ..
                    } => {
                        *start < offset.saturating_add(8)
                            && start.saturating_add(i64::from(width.bytes())) > *offset
                    }
                    LowOperation::Call { .. }
                    | LowOperation::Syscall { .. }
                    | LowOperation::Store { .. }
                    | LowOperation::Unknown { .. } => true,
                    _ => false,
                });
            if valid.is_some_and(|i| i.address.pc == call.address.pc) {
                layout.roles.insert(load.address.pc, role);
            }
        }
        if !layout.roles.is_empty() {
            return Some(layout);
        }
    }
    None
}

pub(super) struct ProgramInputRecognizer;

impl Recognizer for ProgramInputRecognizer {
    fn recognize(&self, context: &RecognizerContext, function: &LowFunction) -> Vec<Recognition> {
        let Some(layout) = context.input_layouts.get(&function.start_pc) else {
            return Vec::new();
        };
        let Some((block, instruction)) =
            layout.call_pc.and_then(|pc| find_instruction(function, pc))
        else {
            return Vec::new();
        };
        let mut recognized = recognition(
            block,
            instruction.range(),
            instruction.address.pc,
            AnnotationKind::ParseProgramInput,
            0.98,
            "program_input",
        );
        recognized
            .statement
            .evidence
            .extend_from_slice(&layout.evidence);
        vec![recognized]
    }
}

// Loads use Address while pointer arguments to calls use the original ALU expression.
pub(super) fn base_offset(expression: &Expression) -> (&Expression, i64) {
    match expression {
        Expression::Address { base, offset } => (base, *offset),
        Expression::Binary {
            operator: BinaryOperator::Add,
            left,
            right,
            width: 64,
        } => match expression_constant(right) {
            Some(offset) => (left, offset as i64),
            None => (expression, 0),
        },
        _ => (expression, 0),
    }
}

impl ProgramInputLayout {
    pub(in crate::reverse::decompiler) fn role(
        &self,
        value: &Expression,
    ) -> Option<SemanticExpression> {
        match value {
            Expression::Load { pc, .. } => self.roles.get(pc).cloned(),
            Expression::Register { register } => {
                self.arguments.get(register).cloned().or_else(|| {
                    self.split_tags.get(register).map(|(width, _)| {
                        SemanticExpression::InstructionData {
                            offset: 0,
                            width: *width,
                        }
                    })
                })
            }
            Expression::Phi { block, location } => {
                self.joins.get(&(*block, location.clone())).cloned()
            }
            _ => {
                let (base, offset) = base_offset(value);
                let (cursor, length_offset) = self.serialized_length.as_ref()?;
                let relative = offset.checked_sub(*length_offset)?.checked_sub(8)?;
                if relative < 0 || cursor != base {
                    return None;
                }
                Some(if relative == 0 {
                    SemanticExpression::InstructionDataPointer
                } else {
                    SemanticExpression::Address {
                        base: Box::new(SemanticExpression::InstructionDataPointer),
                        offset: relative,
                    }
                })
            }
        }
    }

    fn data_role(&self, value: &Expression) -> Option<SemanticExpression> {
        self.role(value).filter(|role| {
            matches!(
                role,
                SemanticExpression::InstructionDataPointer
                    | SemanticExpression::InstructionDataLength
            )
        })
    }

    pub(super) fn split_tag(
        &self,
        value: &Expression,
    ) -> Option<(Register, MemoryWidth, &[AddressRange])> {
        let Expression::Register { register } = value else {
            return None;
        };
        let (width, evidence) = self.split_tags.get(register)?;
        Some((*register, *width, evidence))
    }

    fn has_data(&self) -> bool {
        !self.split_tags.is_empty()
            || self.serialized_length.is_some()
            || self
                .arguments
                .values()
                .chain(self.roles.values())
                .any(|r| *r == SemanticExpression::InstructionDataPointer)
    }
}

pub(super) fn length_rejection(
    guard: &LowInstruction,
    layout: &ProgramInputLayout,
    width: u64,
) -> Option<usize> {
    let LowOperation::Branch {
        condition,
        taken,
        fallthrough,
    } = &guard.operation
    else {
        return None;
    };
    if condition.operator == ComparisonOperator::BitSet {
        return None;
    }
    let length = Some(SemanticExpression::InstructionDataLength);
    let (bound, reversed) = if layout.role(&condition.left) == length {
        (expression_constant(&condition.right)?, false)
    } else if layout.role(&condition.right) == length {
        (expression_constant(&condition.left)?, true)
    } else {
        return None;
    };
    // LLVM can reverse the operands or require an exact payload size.
    // All truncated prefixes must reject. For a comparison against n,
    // testing width, n and n+1 covers the possible acceptance boundaries.
    let edge = |size| {
        let yes = if reversed {
            condition.compare(bound, size)
        } else {
            condition.compare(size, bound)
        };
        if yes {
            *taken
        } else {
            *fallthrough
        }
    };
    let rejected = edge(0);
    let rejects = |size| edge(size) == rejected;
    ((0..width).all(rejects)
        && [width, bound, bound.saturating_add(1)]
            .into_iter()
            .any(|size| size >= width && !rejects(size)))
    .then_some(rejected)
}

// A split instruction consists of a checked prefix value and a slice of
// the remaining bytes. Keep proof of both the original load and its call.
fn split_tag(
    caller: &LowFunction,
    layout: &ProgramInputLayout,
    site: usize,
    arg: &Expression,
    args: &[Expression],
) -> Option<(MemoryWidth, Vec<AddressRange>)> {
    let Expression::Load { pc, address, width } = arg else {
        return None;
    };
    if layout.role(address) != Some(SemanticExpression::InstructionDataPointer) {
        return None;
    }
    let n = i64::from(width.bytes());
    if !args.windows(2).any(|pair| {
        let (data, start) = base_offset(&pair[0]);
        let (len, delta) = base_offset(&pair[1]);
        data == address.as_ref()
            && start == n
            && delta == -n
            && layout.role(len) == Some(SemanticExpression::InstructionDataLength)
    }) {
        return None;
    }
    let block = caller.block_containing(*pc)?;
    let [pred] = block.predecessors.as_slice() else {
        return None;
    };
    let guard = caller.block(*pred)?.instructions.last()?;
    if length_rejection(guard, layout, n as u64)? == block.start_pc {
        return None;
    }
    let (from, load) = find_instruction(caller, *pc)?;
    let (to, call) = find_instruction(caller, site)?;
    (from == to).then(|| (*width, vec![load.range(), guard.range(), call.range()]))
}

// SIMD-0166 leaves r10 unchanged across calls. Find the caller's current
// frame pointer, or the original one if the trace starts at function entry.
fn caller_frame(caller: &LowFunction, trace: &[&LowInstruction]) -> Option<i64> {
    for i in trace.iter().rev() {
        if let LowOperation::Assign {
            destination: Register(10),
            value,
        } = &i.operation
        {
            return stack(value);
        }
    }
    (trace.first()?.address.pc == caller.start_pc).then_some(0)
}

fn passed_input(
    caller: &LowFunction,
    layout: &ProgramInputLayout,
    site: usize,
    args: &[Expression],
    callee: &LowFunction,
    manual_frame: bool,
) -> ProgramInputLayout {
    let mut result = ProgramInputLayout::default();
    for (idx, arg) in args.iter().enumerate() {
        if let Some(role) = layout.data_role(arg) {
            result.arguments.insert(Register(idx as u8 + 1), role);
        } else if let Some(prefix) = split_tag(caller, layout, site, arg, args) {
            result.split_tags.insert(Register(idx as u8 + 1), prefix);
        }
    }
    // Rust sBPF uses an extra pointer to caller stack slots when the
    // parameters don't fit in r1..r5. Match both the store and the read.
    let mut trace = None;
    for load in instructions(callee) {
        let LowOperation::Load {
            address,
            width: MemoryWidth::U64,
            ..
        } = &load.operation
        else {
            continue;
        };
        let (base, offset) = base_offset(address);
        let slot = match base {
            Expression::Register { register } => register
                .0
                .checked_sub(1)
                .and_then(|n| args.get(n as usize))
                .and_then(stack)
                .and_then(|base| base.checked_add(offset)),
            Expression::StackAddress { offset } if manual_frame => {
                let prior = trace.get_or_insert_with(|| preceding(caller, site));
                caller_frame(caller, prior).and_then(|frame| frame.checked_add(*offset))
            }
            _ => None,
        };
        let Some(slot) = slot else {
            continue;
        };
        let prior = trace.get_or_insert_with(|| preceding(caller, site));
        let Some((_, value)) = last_store(prior, slot, 8) else {
            continue;
        };
        if let Some(role) = layout.data_role(value) {
            if input_unchanged(callee, load.address.pc, stack(address)) {
                result.roles.insert(load.address.pc, role);
            }
        }
    }
    result
}

pub fn program_input_layouts(program: &LowProgram) -> BTreeMap<usize, ProgramInputLayout> {
    let mut layouts = BTreeMap::new();
    let Some(entry) = program.functions.iter().find(|f| f.is_entrypoint) else {
        return layouts;
    };
    // Never infer the meaning of a shared helper's arguments from just one
    // caller. At each join retain only roles agreed on by all direct calls.
    let mut remaining = BTreeMap::<usize, usize>::new();
    for i in program.functions.iter().flat_map(instructions) {
        if let LowOperation::Call {
            target: CallTarget::Function { pc, .. },
            ..
        } = &i.operation
        {
            *remaining.entry(*pc).or_default() += 1;
        }
    }
    let (body, inputs) = entry_body(program, entry, &remaining);
    let mut root = parsed_input(program, body, &inputs)
        .unwrap_or_else(|| serialized::runtime_input(body, &inputs));
    for (register, origin) in inputs.0 {
        if origin == Register(1) {
            root.arguments
                .insert(register, SemanticExpression::ProgramInput);
        }
    }
    let trace = root.has_data();
    layouts.insert(body.start_pc, root);
    if !trace {
        return layouts;
    }

    let mut queue = VecDeque::from([body]);
    let mut pending = BTreeMap::<usize, ProgramInputLayout>::new();
    while let Some(caller) = queue.pop_front() {
        for i in instructions(caller) {
            let LowOperation::Call {
                target: CallTarget::Function { pc, .. },
                arguments,
                ..
            } = &i.operation
            else {
                continue;
            };
            let Some(callee) = program.function(*pc) else {
                continue;
            };
            if callee.is_entrypoint {
                continue;
            }
            let passed = passed_input(
                caller,
                &layouts[&caller.start_pc],
                i.address.pc,
                arguments,
                callee,
                matches!(program.sbpf_version.as_str(), "V1" | "V2"),
            );
            let input = pending
                .entry(*pc)
                .and_modify(|shared| {
                    shared
                        .arguments
                        .retain(|k, v| passed.arguments.get(k) == Some(v));
                    shared.roles.retain(|k, v| passed.roles.get(k) == Some(v));
                    shared.split_tags.retain(|k, (width, evidence)| {
                        let Some((other, proof)) = passed.split_tags.get(k) else {
                            return false;
                        };
                        evidence.extend_from_slice(proof);
                        width == other
                    });
                })
                .or_insert(passed);
            let calls = remaining.get_mut(pc).unwrap();
            *calls -= 1;
            if *calls == 0 && input.has_data() {
                layouts.insert(*pc, pending.remove(pc).unwrap());
                queue.push_back(callee);
            }
        }
    }
    layouts
}
