//! Identify a wire discriminator and the code reached on a match. The
//! comparison, the branch, and the eventual call are separate evidence.

mod decoded;
mod formatted;
mod switch;

use super::{
    anchor_instruction_names, camel_to_snake, expression_constant, find_instruction,
    input::{base_offset, length_rejection},
    recognition, rodata_address, ProgramInputLayout, Recognition, Recognizer, RecognizerContext,
};
use crate::reverse::decompiler::{
    cpi::CpiWrapperRecognizer,
    low_ir::{
        AddressRange, BinaryOperator, CallTarget, ComparisonOperator, Condition, Expression,
        LowBasicBlock, LowFunction, LowInstruction, LowOperation, MemoryWidth, Register,
    },
    semantic::{AnnotationKind, DispatchBasis, HandlerTarget, SemanticExpression},
    trace::dominates,
};
use std::collections::{BTreeMap, BTreeSet};

pub(super) struct InstructionDispatcherRecognizer {
    by_function: BTreeMap<usize, Vec<Recognition>>,
}

struct Matcher {
    names: BTreeMap<u64, String>,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq, Ord, PartialOrd)]
enum Origin {
    InstructionData,
    SplitTag(Register),
    PointerRead(usize),
    Argument(Register),
    Formatted(usize),
}

#[derive(Clone)]
struct Check<'a> {
    block: usize,
    branch: &'a LowInstruction,
    matched: usize,
    other: usize,
    origin: Origin,
    offset: i64,
    bytes: Vec<u8>,
    evidence: Vec<AddressRange>,
    formatted_name: Option<String>,
}

fn comparison(condition: &Condition) -> Option<(&Expression, u64, u8)> {
    let (mut value, mut expected) = match (&condition.left, &condition.right) {
        (expr, Expression::Constant { value, .. }) | (Expression::Constant { value, .. }, expr) => {
            (expr, *value)
        }
        _ => return None,
    };
    let mut bits = condition.width;
    if bits == 32 {
        expected &= u64::from(u32::MAX);
    }
    // A lowered equality can be a zero test on the difference or XOR.
    if let Expression::Binary {
        operator,
        left,
        right,
        width,
    } = value
    {
        if expected == 0 && matches!(operator, BinaryOperator::BitXor | BinaryOperator::Subtract) {
            (value, expected) = match (left.as_ref(), right.as_ref()) {
                (v, Expression::Constant { value, .. })
                | (Expression::Constant { value, .. }, v) => (v, *value),
                _ => return None,
            };
            bits = bits.min(*width);
            if bits == 32 {
                expected &= u64::from(u32::MAX);
            }
        }
    }
    loop {
        match value {
            Expression::Cast {
                width,
                signed,
                value: inner,
            } => {
                // In v2 mov32 can sign-extend a wire u32 before a 64-bit
                // comparison. Only strip an extension the constant shares.
                if *width < bits {
                    let mask = u64::MAX >> (64 - width);
                    let high = (u64::MAX >> (64 - bits)) & !mask;
                    let negative = *signed && (expected & (1 << (width - 1))) != 0;
                    if expected & high != if negative { high } else { 0 } {
                        return None;
                    }
                    expected &= mask;
                    bits = *width;
                }
                value = inner;
            }
            Expression::Binary {
                operator: BinaryOperator::BitAnd,
                left,
                right,
                ..
            } => {
                bits = bits.min(match expression_constant(right)? {
                    0xff => 8,
                    0xffff => 16,
                    0xffff_ffff => 32,
                    _ => return None,
                });
                value = left;
            }
            _ => break,
        }
    }
    Some((value, expected, bits))
}

fn check<'a>(
    function: &'a LowFunction,
    block: &'a LowBasicBlock,
    layout: Option<&ProgramInputLayout>,
) -> Option<Check<'a>> {
    let branch = block.instructions.last()?;
    let LowOperation::Branch {
        condition,
        taken,
        fallthrough,
    } = &branch.operation
    else {
        return None;
    };
    let (matched, other) = match condition.operator {
        ComparisonOperator::Equal => (*taken, *fallthrough),
        ComparisonOperator::NotEqual => (*fallthrough, *taken),
        _ => return None,
    };
    if matched == other || matched == block.start_pc || function.block(matched).is_none() {
        return None;
    }
    let (subject, expected, bits) = comparison(condition)?;
    let bytes = expected.to_le_bytes();
    if let Some((register, width, evidence)) = layout.and_then(|l| l.split_tag(subject)) {
        let size = usize::from(width.bytes());
        if bits < width.bytes() * 8 || bytes[size..].iter().any(|b| *b != 0) {
            return None;
        }
        return Some(Check {
            block: block.start_pc,
            branch,
            matched,
            other,
            origin: Origin::SplitTag(register),
            offset: 0,
            bytes: bytes[..size].to_vec(),
            evidence: evidence.to_vec(),
            formatted_name: None,
        });
    }
    let Expression::Load { pc, address, width } = subject else {
        return None;
    };
    let size = usize::from(width.bytes().min(bits / 8));
    if size == 0 || bytes[size..].iter().any(|b| *b != 0) {
        return None;
    }

    let (base, offset) = base_offset(address);
    let (origin, offset) = match layout.and_then(|l| l.role(address)) {
        Some(SemanticExpression::InstructionDataPointer) => (Origin::InstructionData, 0),
        Some(SemanticExpression::Address { base, offset })
            if *base == SemanticExpression::InstructionDataPointer =>
        {
            (Origin::InstructionData, offset)
        }
        _ => {
            let origin = match layout.and_then(|l| l.role(base)) {
                Some(SemanticExpression::InstructionDataPointer) => Origin::InstructionData,
                Some(_) => return None,
                None => match base {
                    Expression::Load {
                        pc,
                        width: MemoryWidth::U64,
                        ..
                    } => Origin::PointerRead(*pc),
                    Expression::Register { register } if (1..=5).contains(&register.0) => {
                        Origin::Argument(*register)
                    }
                    _ => return None,
                },
            };
            (origin, offset)
        }
    };
    let read = find_instruction(function, *pc)?.1;
    Some(Check {
        block: block.start_pc,
        branch,
        matched,
        other,
        origin,
        offset,
        bytes: bytes[..size].to_vec(),
        evidence: vec![read.range()],
        formatted_name: None,
    })
}

// LLVM sometimes materializes a bool for a multi-word starts_with test.
// Both failed comparisons must reach the same false value, and the true
// value must come from the last successful comparison.
fn boolean_join<'a>(function: &'a LowFunction, part: &mut Check<'a>) -> Option<()> {
    let join = function.block(part.matched)?;
    let branch = join.instructions.last()?;
    let LowOperation::Branch {
        condition,
        taken,
        fallthrough,
    } = &branch.operation
    else {
        return None;
    };
    let (Expression::Phi { block, location }, expected, _) = comparison(condition)? else {
        return None;
    };
    if *block != join.start_pc
        || !matches!(
            condition.operator,
            ComparisonOperator::Equal | ComparisonOperator::NotEqual
        )
    {
        return None;
    }
    let phi = join.phis.iter().find(|p| p.location == *location)?;
    let source = |pc| {
        phi.sources
            .iter()
            .find(|s| s.block == Some(pc))
            .and_then(|s| expression_constant(&s.value))
    };
    let success = source(part.block)?;
    let failure = source(part.other)?;
    if phi.sources.len() != 2
        || success == failure
        || ![success, failure].contains(&expected)
        || function.block(part.other)?.successors != [join.start_pc]
    {
        return None;
    }
    let on_success = (condition.operator == ComparisonOperator::Equal) == (expected == success);
    part.evidence.push(part.branch.range());
    part.block = join.start_pc;
    part.branch = branch;
    (part.matched, part.other) = if on_success {
        (*taken, *fallthrough)
    } else {
        (*fallthrough, *taken)
    };
    Some(())
}

fn combined_check<'a>(
    function: &'a LowFunction,
    block: &'a LowBasicBlock,
    layout: Option<&ProgramInputLayout>,
) -> Option<Check<'a>> {
    let mut case = check(function, block, layout)?;
    if case.offset != 0 {
        return None;
    }
    let mut prefix = None;
    while case.bytes.len() < 8 {
        let next = function.block(case.matched)?;
        let Some(mut part) = check(function, next, layout) else {
            break;
        };
        if part.origin != case.origin
            || part.offset != case.bytes.len() as i64
            || part.bytes.len() + case.bytes.len() > 8
            || next.predecessors != [case.block]
        {
            break;
        }
        // With a switch on byte zero, a mismatch tries another prefix.
        // Bytes 1..7 then all reject to the same error path. Require the
        // whole eight-byte discriminator before overriding the first check.
        if part.other != case.other {
            if case.bytes.len() != 1
                || !function
                    .block(case.other)
                    .and_then(|b| check(function, b, layout))
                    .is_some_and(|s| s.origin == case.origin && s.offset == 0)
            {
                break;
            }
            prefix = Some(case.clone());
        }
        part.evidence.push(case.branch.range());
        part.evidence.extend(case.evidence);
        case.bytes.extend(part.bytes);
        part.bytes = case.bytes;
        case = part;
        if boolean_join(function, &mut case).is_some() {
            break;
        }
    }
    if case.bytes.len() != 8 {
        if let Some(first) = prefix {
            return Some(first);
        }
    }
    Some(case)
}

fn framework(bytes: &[u8]) -> Option<&'static str> {
    match u64::from_le_bytes(bytes.try_into().ok()?) {
        0x0a69_e9a7_78bc_f440 => Some("anchor_idl"),
        0x1d9a_cb51_2ea5_45e4 => Some("anchor_event_cpi"),
        _ => None,
    }
}

impl InstructionDispatcherRecognizer {
    pub(super) fn new(context: &RecognizerContext, wrappers: &CpiWrapperRecognizer) -> Self {
        let matcher = Matcher {
            names: anchor_instruction_names(context),
        };
        let mut by_function = BTreeMap::new();
        for function in &context.program.functions {
            let cases = matcher.detect(context, function, wrappers);
            if !cases.is_empty() {
                by_function.insert(function.start_pc, cases);
            }
        }
        decoded::resolve(context, &mut by_function);
        Self { by_function }
    }
}

impl Recognizer for InstructionDispatcherRecognizer {
    fn recognize(&self, _: &RecognizerContext, function: &LowFunction) -> Vec<Recognition> {
        self.by_function
            .get(&function.start_pc)
            .cloned()
            .unwrap_or_default()
    }
}

impl Matcher {
    fn verified_name(&self, bytes: &[u8]) -> Option<&String> {
        self.names.get(&u64::from_le_bytes(bytes.try_into().ok()?))
    }
}

// Several length guards may reach the same tag check. Record which incoming
// edges represent the same match, including jump-only trampolines.
fn match_edges(function: &LowFunction, cases: &[Check<'_>]) -> BTreeMap<(usize, usize), Vec<u8>> {
    let mut edges = BTreeMap::new();
    for case in cases {
        let (mut from, mut to) = (case.block, case.matched);
        while edges.insert((from, to), case.bytes.clone()).is_none() {
            let Some(block) = function.block(to) else {
                break;
            };
            let [instruction] = block.instructions.as_slice() else {
                break;
            };
            let LowOperation::Jump { target } = instruction.operation else {
                break;
            };
            (from, to) = (to, target);
        }
    }
    edges
}

// Setup for a forwarded instruction slice is the *pointer* advanced by
// the tag width, or its *length* reduced by it. An unrelated add of the
// same constant is still work performed by the inline handler.
fn forwarding_alu(
    instruction: &LowInstruction,
    next: Option<&LowInstruction>,
    case: &Check<'_>,
    layout: Option<&ProgramInputLayout>,
    after_call: bool,
) -> bool {
    let LowOperation::Assign { destination, value } = &instruction.operation else {
        return false;
    };
    match value {
        Expression::StackAddress { .. } => true,
        Expression::Binary {
            operator,
            left,
            right,
            width: 64,
        } if !after_call => {
            let Some(n) = expression_constant(right) else {
                return false;
            };
            let delta = match operator {
                BinaryOperator::Add => n as i64,
                BinaryOperator::Subtract => (n as i64).wrapping_neg(),
                _ => return false,
            };
            let width = case.bytes.len() as i64;
            match layout.and_then(|l| l.role(left)) {
                Some(SemanticExpression::InstructionDataPointer) => delta == width,
                Some(SemanticExpression::InstructionDataLength) => delta == -width,
                _ => false,
            }
        }
        // LLVM can zero-extend the return value with a pair of shifts.
        // A shift by itself can change the result and belongs to the arm.
        Expression::Binary {
            operator: BinaryOperator::ShiftLeft,
            left,
            right,
            width: 64,
        } if after_call
            && matches!(left.as_ref(), Expression::CallResult { .. })
            && expression_constant(right) == Some(32) =>
        {
            matches!(next.map(|i| &i.operation), Some(LowOperation::Assign {
                destination: dst,
                value: Expression::Cast { value, width: 32, signed: false }
            }) if dst == destination && value == left)
        }
        Expression::Cast {
            value, width: 32, ..
        } if after_call => matches!(value.as_ref(), Expression::CallResult { .. }),
        _ => false,
    }
}

// Only label a separate implementation when the arm has one unambiguous
// direct call. A shared error converter or epilogue may be the first call
// after an inlined arm. Keep that code in the dispatcher instead.
fn target<'a>(
    function: &'a LowFunction,
    case: &Check<'_>,
    edges: &BTreeMap<(usize, usize), Vec<u8>>,
    layout: Option<&ProgramInputLayout>,
    wrappers: &CpiWrapperRecognizer,
) -> Option<(usize, &'a str, AddressRange)> {
    let mut pending = vec![case.matched];
    let mut visited = BTreeSet::new();
    let mut call = None;
    let mut call_block = None;
    while let Some(pc) = pending.pop() {
        if !visited.insert(pc) {
            continue;
        }
        let block = function.block(pc)?;
        if block.predecessors.len() > 1
            && !call_block.is_some_and(|from| dominates(function, from, pc))
            && !block
                .predecessors
                .iter()
                .all(|&pred| edges.get(&(pred, pc)) == Some(&case.bytes))
        {
            continue;
        }
        for (index, instruction) in block.instructions.iter().enumerate() {
            match &instruction.operation {
                // A prepared CPI belongs to this arm. Starting in the
                // shared invoke helper would lose the request at this call.
                LowOperation::Call {
                    target: CallTarget::Function { pc, name },
                    ..
                } if call.is_none() && !wrappers.is_wrapper(*pc) => {
                    call = Some((*pc, name.as_str(), instruction.range()));
                    call_block = Some(block.start_pc);
                }
                LowOperation::Call { .. }
                | LowOperation::Syscall { .. }
                | LowOperation::Unknown { .. } => return None,
                LowOperation::Store {
                    address: Expression::StackAddress { .. },
                    ..
                } => {}
                LowOperation::Store { .. } => return None,
                LowOperation::Assign { .. }
                    if matches!(
                        instruction.raw_operation,
                        LowOperation::Assign {
                            value: Expression::Binary { .. } | Expression::Unary { .. },
                            ..
                        }
                    ) && !forwarding_alu(
                        instruction,
                        block.instructions.get(index + 1),
                        case,
                        layout,
                        call.is_some(),
                    ) =>
                {
                    return None;
                }
                _ => {}
            }
        }
        // A call behind a second condition is only one possible action.
        // After a call, also inspect both sides of a result check for work
        // unique to this arm, up to the first shared continuation.
        if block.successors.len() > 1 && call.is_none() {
            return None;
        }
        pending.extend_from_slice(&block.successors);
    }
    call
}

// Custom Anchor discriminators don't hash the instruction's name. A log
// at the start of this particular arm is useful weaker naming evidence.
fn instruction_log(
    context: &RecognizerContext,
    block: &LowBasicBlock,
) -> Option<(String, AddressRange)> {
    named_log(context, block, "Instruction: ")
}

fn named_log(
    context: &RecognizerContext,
    block: &LowBasicBlock,
    prefix: &str,
) -> Option<(String, AddressRange)> {
    let i = block.instructions.iter().find(|i| {
        matches!(
            i.operation,
            LowOperation::Call { .. } | LowOperation::Syscall { .. }
        )
    })?;
    let LowOperation::Syscall {
        name, arguments, ..
    } = &i.operation
    else {
        return None;
    };
    if name != "sol_log_" {
        return None;
    }
    let address = rodata_address(arguments.first()?)?;
    let length = usize::try_from(expression_constant(arguments.get(1)?)?).ok()?;
    let message = context.read_string(address, Some(length))?;
    let name = message.strip_prefix(prefix)?;
    if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        return None;
    }
    Some((camel_to_snake(name), i.range()))
}

// A lone inline equality could be field validation. Require the same
// rejection edge as the instruction-data length check before accepting it.
fn length_guard(
    function: &LowFunction,
    case: &Check<'_>,
    layout: &ProgramInputLayout,
) -> Option<AddressRange> {
    let parent = function.block(case.block)?.immediate_dominator?;
    let guard = function.block(parent)?.instructions.last()?;
    (length_rejection(guard, layout, case.bytes.len() as u64)? == case.other).then(|| guard.range())
}

#[derive(Clone, Copy)]
struct Group {
    anchor: bool,
    tags: usize,
}

impl Matcher {
    fn detect(
        &self,
        context: &RecognizerContext,
        function: &LowFunction,
        wrappers: &CpiWrapperRecognizer,
    ) -> Vec<Recognition> {
        let layout = context.input_layouts.get(&function.start_pc);
        let mut groups: BTreeMap<Origin, Vec<Check<'_>>> = BTreeMap::new();
        for block in &function.blocks {
            if let Some(case) = combined_check(function, block, layout) {
                groups.entry(case.origin).or_default().push(case);
            }
            if let Some(layout) = layout {
                for case in switch::implicit_cases(function, block, layout) {
                    groups.entry(case.origin).or_default().push(case);
                }
            }
        }
        if let Some(layout) = layout {
            for case in formatted::cases(context, function, layout) {
                groups.entry(case.origin).or_default().push(case);
            }
        }

        let mut found = Vec::new();
        for (origin, cases) in groups {
            let group = Group {
                anchor: cases.iter().any(|c| {
                    framework(&c.bytes).is_some() || self.verified_name(&c.bytes).is_some()
                }),
                tags: cases
                    .iter()
                    .map(|c| &c.bytes)
                    .collect::<BTreeSet<_>>()
                    .len(),
            };
            let edges = match_edges(function, &cases);
            let targets = cases
                .iter()
                .map(|c| target(function, c, &edges, layout, wrappers))
                .collect::<Vec<_>>();
            // Without input provenance, keep the conservative stripped
            // dispatcher heuristic limited to distinct wide tags and callees.
            if !group.anchor
                && !matches!(
                    origin,
                    Origin::InstructionData | Origin::SplitTag(_) | Origin::Formatted(_)
                )
            {
                let wide = cases
                    .iter()
                    .zip(&targets)
                    .filter(|(c, _)| c.bytes.len() == 8 && c.bytes[4..].iter().any(|b| *b != 0))
                    .filter_map(|(_, t)| t.map(|v| v.0))
                    .collect::<BTreeSet<_>>();
                if !matches!(origin, Origin::PointerRead(_)) || group.tags < 2 || wide.len() < 2 {
                    continue;
                }
            }

            let mut distinct: BTreeMap<(Vec<u8>, usize), Recognition> = BTreeMap::new();
            for (case, target) in cases.into_iter().zip(targets) {
                let Some(item) = self.classify(context, function, case, target, group) else {
                    continue;
                };
                let key = match &item.statement.operation {
                    AnnotationKind::InstructionDispatch {
                        discriminator,
                        target_pc,
                        ..
                    } => (discriminator.clone(), *target_pc),
                    AnnotationKind::FrameworkDispatch {
                        discriminator,
                        match_block,
                        ..
                    } => (discriminator.clone(), *match_block),
                    _ => continue,
                };
                // Multiple length guards can share the same implementation.
                distinct
                    .entry(key)
                    .and_modify(|prior| {
                        for range in &item.statement.evidence {
                            if !prior.statement.evidence.contains(range) {
                                prior.statement.evidence.push(*range);
                            }
                        }
                    })
                    .or_insert(item);
            }
            found.extend(distinct.into_values());
        }
        found.sort_by_key(|item| item.pc);
        found
    }

    fn classify(
        &self,
        context: &RecognizerContext,
        function: &LowFunction,
        mut case: Check<'_>,
        target: Option<(usize, &str, AddressRange)>,
        group: Group,
    ) -> Option<Recognition> {
        let (operation, confidence, recognizer) = if let Some(name) = framework(&case.bytes) {
            (
                AnnotationKind::FrameworkDispatch {
                    discriminator: case.bytes,
                    name: name.into(),
                    match_block: case.matched,
                },
                0.99,
                "anchor_framework",
            )
        } else {
            let (target_kind, target_pc, fallback, block) = if let Some((pc, name, range)) = target
            {
                case.evidence.push(range);
                let callee = context.program.function(pc).and_then(|f| f.blocks.first());
                (HandlerTarget::Function, pc, name.to_string(), callee)
            } else {
                (
                    HandlerTarget::InlineBlock,
                    case.matched,
                    format!("block_{}", case.matched),
                    function.block(case.matched),
                )
            };
            let (target_name, basis, confidence) = if let Some(name) =
                self.verified_name(&case.bytes)
            {
                (name.clone(), DispatchBasis::AnchorHash, 0.99)
            } else if let Some(name) = case.formatted_name.take() {
                (name, DispatchBasis::FormattedEnum, 0.75)
            } else if let Some((name, log)) = block.and_then(|b| instruction_log(context, b)) {
                case.evidence.push(log);
                (name, DispatchBasis::InstructionLog, 0.90)
            } else if group.anchor {
                (fallback, DispatchBasis::AnchorSibling, 0.80)
            } else if matches!(case.origin, Origin::InstructionData | Origin::SplitTag(_)) {
                if case.origin == Origin::InstructionData && group.tags == 1 && target.is_none() {
                    let layout = context.input_layouts.get(&function.start_pc)?;
                    case.evidence.push(length_guard(function, &case, layout)?);
                }
                (
                    fallback,
                    DispatchBasis::InstructionData,
                    if group.tags == 1 { 0.70 } else { 0.85 },
                )
            } else {
                if case.bytes.len() != 8 || target.is_none() {
                    return None;
                }
                (fallback, DispatchBasis::ComparisonChain, 0.65)
            };
            (
                AnnotationKind::InstructionDispatch {
                    match_block: case.matched,
                    target_kind,
                    basis,
                    discriminator_length: case.bytes.len() as u8,
                    discriminator: case.bytes,
                    target_pc,
                    target_name,
                },
                confidence,
                "instruction_dispatcher",
            )
        };
        let mut item = recognition(
            case.block,
            case.branch.range(),
            case.branch.address.pc,
            operation,
            confidence,
            recognizer,
        );
        item.statement.evidence.extend(case.evidence);
        Some(item)
    }
}
