use super::low_ir::{
    AddressRange, BinaryOperator, CallTarget, ComparisonOperator, Expression, LowFunction,
    LowOperation, LowProgram, MemoryWidth,
};
use super::semantic::{
    semantic_expression, AccountConstraint, AccountField, AccountReference, AnnotationKind,
    SemanticAnnotation, SemanticExpression, SemanticOperation,
};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

pub struct ProgramInputLayout {
    call_pc: usize,
    evidence: Vec<AddressRange>,
    pub roles: BTreeMap<usize, SemanticExpression>,
}

pub struct RecognizerContext<'a> {
    pub program: &'a LowProgram,
    pub rodata_bytes: &'a [u8],
    pub rodata_vm_address: u64,
    pub input_layouts: &'a BTreeMap<usize, ProgramInputLayout>,
}

impl RecognizerContext<'_> {
    pub fn read_string(&self, address: u64, length: Option<usize>) -> Option<String> {
        let start = address.checked_sub(self.rodata_vm_address)? as usize;
        if start >= self.rodata_bytes.len() {
            return None;
        }
        let available = &self.rodata_bytes[start..];
        let length = length.unwrap_or_else(|| {
            available
                .iter()
                .take(256)
                .position(|byte| *byte == 0)
                .unwrap_or(available.len().min(256))
        });
        // A truncated log string is not evidence for the requested byte range.
        let bytes = available.get(..length)?;
        if bytes.is_empty()
            || bytes
                .iter()
                .any(|byte| !byte.is_ascii_graphic() && !byte.is_ascii_whitespace())
        {
            return None;
        }
        std::str::from_utf8(bytes).ok().map(str::to_string)
    }
}

#[derive(Clone)]
pub struct Recognition {
    pub statement: SemanticAnnotation,
    pub pc: usize,
}

pub trait Recognizer {
    fn recognize(&self, context: &RecognizerContext, function: &LowFunction) -> Vec<Recognition>;
}

pub fn default_recognizers(context: &RecognizerContext) -> Vec<Box<dyn Recognizer>> {
    let converters = error_converters(context.program);
    vec![
        Box::new(ProgramInputRecognizer),
        Box::new(super::cpi::CpiWrapperRecognizer::new(context.program)),
        Box::new(InstructionDispatcherRecognizer {
            names: anchor_instruction_names(context),
        }),
        Box::new(AccountConstraintRecognizer {
            converters: converters.clone(),
        }),
        Box::new(AnchorErrorRecognizer { converters }),
    ]
}

/// Older Rust builds return (program_id, accounts, instruction_data).
/// Other builds put the 24-byte Vec first. Require the parser's output
/// stores and the computed program-ID pointer before choosing a layout.
fn parser_layout(parser: &LowFunction) -> Option<(i64, Vec<AddressRange>)> {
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
        if base != &Expression::register(1) {
            let Expression::Load {
                address,
                width: MemoryWidth::U64,
                ..
            } = base
            else {
                return None;
            };
            if !matches!(address.as_ref(), Expression::StackAddress { .. })
                || !parser.blocks.first()?.instructions.iter().any(|i| {
                    matches!(&i.operation,
                    LowOperation::Store { address: spill, value, width: MemoryWidth::U64 }
                    if spill == address.as_ref() && value == &Expression::register(1))
                })
            {
                return None;
            }
        }
        if fields.keys().copied().ne([0, 8, 16, 24, 32, 40])
            || !is_add(fields[&32].0)
            || !matches!(
                fields[&40].0,
                Expression::Load {
                    width: MemoryWidth::U64,
                    ..
                }
            )
        {
            return None;
        }
        let program_id = match (is_add(fields[&0].0), is_add(fields[&24].0)) {
            (true, false) => 0,
            (false, true) => 24,
            _ => return None,
        };
        Some((
            program_id,
            fields.values().map(|(_, range)| *range).collect(),
        ))
    });
    let candidate = candidates.next()?;
    candidates.next().is_none().then_some(candidate)
}

pub fn program_input_layouts(program: &LowProgram) -> BTreeMap<usize, ProgramInputLayout> {
    let mut result = BTreeMap::new();
    let Some(entry) = program.functions.iter().find(|f| f.is_entrypoint) else {
        return result;
    };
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
        let [Expression::StackAddress { offset: base }, input, ..] = arguments.as_slice() else {
            continue;
        };
        if input != &Expression::register(1) {
            continue;
        }
        let Some(parser) = program.functions.iter().find(|f| f.start_pc == *pc) else {
            continue;
        };
        let Some((program_id, evidence)) = parser_layout(parser) else {
            continue;
        };
        let mut layout = ProgramInputLayout {
            call_pc: call.address.pc,
            evidence,
            roles: BTreeMap::new(),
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
            let role = match offset.checked_sub(*base) {
                Some(n) if n == program_id => SemanticExpression::ProgramId,
                Some(8) => SemanticExpression::AccountsPointer,
                Some(16) if program_id == 24 => SemanticExpression::AccountCount,
                Some(24) if program_id == 0 => SemanticExpression::AccountCount,
                Some(32) => SemanticExpression::InstructionDataPointer,
                Some(40) => SemanticExpression::InstructionDataLength,
                _ => continue,
            };
            // Associate the role with this particular read, never every later
            // use of the same stack offset (e.g. a Result returned by dispatch).
            let valid = super::cpi::preceding(entry, load.address.pc)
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
            if valid.is_some_and(|i| i.address.pc == layout.call_pc) {
                layout.roles.insert(load.address.pc, role);
            }
        }
        if !layout.roles.is_empty() {
            result.insert(entry.start_pc, layout);
            break;
        }
    }
    result
}

struct ProgramInputRecognizer;

impl Recognizer for ProgramInputRecognizer {
    fn recognize(&self, context: &RecognizerContext, function: &LowFunction) -> Vec<Recognition> {
        let Some(layout) = context.input_layouts.get(&function.start_pc) else {
            return Vec::new();
        };
        let Some((block, instruction)) = find_instruction(function, layout.call_pc) else {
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

struct InstructionDispatcherRecognizer {
    names: BTreeMap<u64, String>,
}

impl Recognizer for InstructionDispatcherRecognizer {
    fn recognize(&self, context: &RecognizerContext, function: &LowFunction) -> Vec<Recognition> {
        // Group checks by the data-pointer load. A verified Anchor name
        // supports sibling branches even when their logs were stripped.
        // Unrelated comparisons in this function do not qualify.
        #[derive(Default)]
        struct Group {
            supported: bool,
            discriminators: BTreeSet<u64>,
            targets: BTreeSet<usize>,
            matches: Vec<Recognition>,
        }

        let mut groups: BTreeMap<usize, Group> = BTreeMap::new();
        for block in &function.blocks {
            for instruction in &block.instructions {
                let LowOperation::Branch {
                    condition,
                    taken,
                    fallthrough,
                } = &instruction.operation
                else {
                    continue;
                };
                let Some((origin, value)) = discriminator_comparison(condition) else {
                    continue;
                };
                if condition.width != 64 || value == 0 || taken == fallthrough {
                    continue;
                }
                let match_block = match condition.operator {
                    ComparisonOperator::Equal => *taken,
                    ComparisonOperator::NotEqual => *fallthrough,
                    _ => continue,
                };
                let group = groups.entry(origin).or_default();
                group.supported |=
                    context
                        .input_layouts
                        .get(&function.start_pc)
                        .is_some_and(|layout| {
                            matches!(
                                layout.roles.get(&origin),
                                Some(SemanticExpression::InstructionDataPointer)
                            )
                        });
                // anchor_lang::{idl::IDL_IX_TAG, event::EVENT_IX_TAG_LE}.
                // Keep the matching branch even if the framework arm has no
                // call. Its first call need not be an application handler.
                let reserved = match value {
                    0x0a69_e9a7_78bc_f440 => Some("anchor_idl"),
                    0x1d9a_cb51_2ea5_45e4 => Some("anchor_event_cpi"),
                    _ => None,
                };
                if let Some(name) = reserved {
                    group.supported = true;
                    group.matches.push(recognition(
                        block.start_pc,
                        instruction.range(),
                        instruction.address.pc,
                        AnnotationKind::FrameworkDispatch {
                            discriminator: value.to_le_bytes().to_vec(),
                            name: name.into(),
                            match_block,
                        },
                        0.99,
                        "anchor_framework",
                    ));
                    continue;
                }
                let Some((target_pc, fallback, call)) =
                    resolve_dispatch_target(function, match_block)
                else {
                    continue;
                };
                let name = self.names.get(&value);
                let mut item = recognition(
                    block.start_pc,
                    instruction.range(),
                    instruction.address.pc,
                    AnnotationKind::InstructionDispatch {
                        discriminator: value.to_le_bytes().to_vec(),
                        discriminator_length: 8,
                        target_pc,
                        target_name: name.cloned().unwrap_or(fallback),
                    },
                    if name.is_some() { 0.99 } else { 0.65 },
                    "instruction_dispatcher",
                );
                item.statement.evidence.push(call);
                group.supported |= name.is_some();
                group.discriminators.insert(value);
                group.targets.insert(target_pc);
                group.matches.push(item);
            }
        }
        let mut matches = groups
            .into_values()
            .filter(|group| {
                group.supported || (group.discriminators.len() >= 2 && group.targets.len() >= 2)
            })
            .flat_map(|group| group.matches)
            .collect::<Vec<_>>();
        matches.sort_by_key(|item| item.pc);
        matches
    }
}

fn discriminator_comparison(condition: &super::low_ir::Condition) -> Option<(usize, u64)> {
    // The first eight bytes must be read through a loaded pointer, which
    // excludes adjacent word comparisons on the program ID argument.
    let (address, value) = match (&condition.left, &condition.right) {
        (
            Expression::Load {
                address,
                width: MemoryWidth::U64,
                ..
            },
            Expression::Constant { value, .. },
        )
        | (
            Expression::Constant { value, .. },
            Expression::Load {
                address,
                width: MemoryWidth::U64,
                ..
            },
        ) => (address, *value),
        _ => return None,
    };
    let Expression::Load {
        pc,
        width: MemoryWidth::U64,
        ..
    } = address.as_ref()
    else {
        return None;
    };
    Some((*pc, value))
}

fn resolve_dispatch_target(
    function: &LowFunction,
    mut pc: usize,
) -> Option<(usize, String, AddressRange)> {
    for _ in 0..=4 {
        let index = function
            .blocks
            .binary_search_by_key(&pc, |b| b.start_pc)
            .ok()?;
        let block = &function.blocks[index];
        for instruction in &block.instructions {
            if let LowOperation::Call { target, .. } = &instruction.operation {
                let CallTarget::Function { pc, name } = target else {
                    return None;
                };
                return Some((*pc, name.clone(), instruction.range()));
            }
        }
        let [next] = block.successors.as_slice() else {
            break;
        };
        pc = *next;
    }
    None
}

fn anchor_instruction_names(context: &RecognizerContext) -> BTreeMap<u64, String> {
    const PREFIX: &[u8] = b"Instruction: ";
    let mut names = BTreeMap::new();
    for instruction in context
        .program
        .functions
        .iter()
        .flat_map(|function| &function.blocks)
        .flat_map(|block| &block.instructions)
    {
        let LowOperation::Syscall {
            name, arguments, ..
        } = &instruction.operation
        else {
            continue;
        };
        if name != "sol_log_" {
            continue;
        }
        let Some(address) = arguments.first().and_then(rodata_address) else {
            continue;
        };
        let length = arguments
            .get(1)
            .and_then(expression_constant)
            .map(|value| value as usize);
        if let Some(name) = context
            .read_string(address, length)
            .and_then(|message| message.strip_prefix("Instruction: ").map(str::to_string))
        {
            insert_anchor_name(&mut names, &name);
        }
    }

    let rodata = context.rodata_bytes;
    let mut offset = 0;
    while let Some(found) = rodata
        .get(offset..)
        .unwrap_or_default()
        .windows(PREFIX.len())
        .position(|window| window == PREFIX)
    {
        let start = offset + found + PREFIX.len();
        let non_name = rodata[start..]
            .iter()
            .position(|byte| !byte.is_ascii_alphanumeric())
            .map(|length| start + length)
            .unwrap_or(rodata.len());
        let next_instruction = rodata[start..]
            .windows(PREFIX.len())
            .position(|window| window == PREFIX)
            .map(|length| start + length)
            .unwrap_or(rodata.len());
        let end = non_name.min(next_instruction);
        if let Ok(anchor_name) = std::str::from_utf8(&rodata[start..end]) {
            if !anchor_name.is_empty() {
                insert_anchor_name(&mut names, anchor_name);
            }
        }
        offset = end.max(start);
    }
    names
}

fn insert_anchor_name(names: &mut BTreeMap<u64, String>, anchor_name: &str) {
    let name = camel_to_snake(anchor_name);
    let compact_digits = name
        .chars()
        .enumerate()
        .filter_map(|(index, character)| {
            if character == '_'
                && name[index + 1..]
                    .chars()
                    .next()
                    .is_some_and(|next| next.is_ascii_digit())
            {
                None
            } else {
                Some(character)
            }
        })
        .collect::<String>();
    for candidate in [name, compact_digits] {
        let digest = Sha256::digest(format!("global:{candidate}").as_bytes());
        names.insert(
            u64::from_le_bytes(digest[..8].try_into().expect("SHA-256 prefix")),
            candidate,
        );
    }
}

fn camel_to_snake(name: &str) -> String {
    let mut result = String::with_capacity(name.len());
    let mut previous = None;
    for character in name.chars() {
        let boundary = previous.is_some()
            && ((character.is_ascii_uppercase()
                && previous.is_some_and(|value: char| value.is_ascii_lowercase()))
                || (character.is_ascii_digit()
                    && previous.is_some_and(|value: char| !value.is_ascii_digit())));
        if boundary {
            result.push('_');
        }
        result.push(character.to_ascii_lowercase());
        previous = Some(character);
    }
    result
}

struct AccountConstraintRecognizer {
    converters: BTreeSet<usize>,
}

struct AccountCheck {
    recognition: Recognition,
    // A key or owner points to 32 bytes. Track the load of that pointer and
    // the word offset, so four checks of the same word never form a Pubkey.
    word: Option<(usize, i64)>,
    success: usize,
}

impl Recognizer for AccountConstraintRecognizer {
    fn recognize(&self, context: &RecognizerContext, function: &LowFunction) -> Vec<Recognition> {
        let mut checks = Vec::new();
        for block in &function.blocks {
            for instruction in &block.instructions {
                let LowOperation::Branch {
                    condition,
                    taken,
                    fallthrough,
                } = &instruction.operation
                else {
                    continue;
                };
                let equal = match condition.operator {
                    ComparisonOperator::Equal => *taken,
                    ComparisonOperator::NotEqual => *fallthrough,
                    _ => continue,
                };
                let unequal = if equal == *taken {
                    *fallthrough
                } else {
                    *taken
                };
                if equal == unequal {
                    continue;
                }
                for (value, expected) in [
                    (&condition.left, &condition.right),
                    (&condition.right, &condition.left),
                ] {
                    let Some((account, field, word)) = account_access(context, function, value)
                    else {
                        continue;
                    };
                    let (failure, success) = if word.is_some() {
                        if condition.width != 64 {
                            continue;
                        }
                        (unequal, equal)
                    } else {
                        (equal, unequal)
                    };
                    let Some((error, error_range)) =
                        direct_error(function, failure, &self.converters)
                    else {
                        continue;
                    };
                    let expected = semantic_expression(context, function, expected);
                    let Some(constraint) = constraint_for_error(error, field, &expected) else {
                        continue;
                    };
                    let mut recognized = recognition(
                        block.start_pc,
                        instruction.range(),
                        instruction.address.pc,
                        AnnotationKind::RequireAccount {
                            account,
                            constraint,
                            expected: word.is_some().then_some(expected),
                            error: Some(error),
                        },
                        if word.is_some() { 0.88 } else { 0.96 },
                        "account_constraint",
                    );
                    recognized.statement.evidence.push(error_range);
                    checks.push(AccountCheck {
                        recognition: recognized,
                        word,
                        success,
                    });
                    break;
                }
            }
        }
        coalesce_pubkey_constraints(checks)
    }
}

fn coalesce_pubkey_constraints(checks: Vec<AccountCheck>) -> Vec<Recognition> {
    let mut result = Vec::new();
    for (index, check) in checks.iter().enumerate() {
        let Some((pointer_pc, offset)) = check.word else {
            result.push(check.recognition.clone());
            continue;
        };
        if offset != 0 {
            continue;
        }
        let Some(group) = checks.get(index..index + 4) else {
            continue;
        };
        let mut first = check.recognition.clone();
        let AnnotationKind::RequireAccount {
            account,
            constraint,
            expected,
            error,
        } = &mut first.statement.operation
        else {
            continue;
        };
        let mut words = Vec::new();
        let mut block = first.statement.block;
        for (n, part) in group.iter().enumerate() {
            let item = &part.recognition.statement;
            if item.block != block || part.word != Some((pointer_pc, n as i64 * 8)) {
                break;
            }
            let AnnotationKind::RequireAccount {
                account: a,
                constraint: c,
                expected: Some(word),
                error: e,
            } = &item.operation
            else {
                break;
            };
            if a != account || c != constraint || e != error {
                break;
            }
            words.push(word.clone());
            block = part.success;
        }
        // The individual branches remain visible if the comparison is partial.
        if words.len() == 4 {
            *expected = Some(SemanticExpression::FixedBytes {
                byte_length: 32,
                words,
            });
            first.statement.evidence = group
                .iter()
                .flat_map(|c| c.recognition.statement.evidence.iter().copied())
                .collect();
            result.push(first);
        }
    }
    result
}

fn expression_is_zero(value: &SemanticExpression) -> bool {
    matches!(value, SemanticExpression::Constant { value: 0, .. })
}

fn constraint_for_error(
    error: u64,
    field: AccountField,
    expected: &SemanticExpression,
) -> Option<AccountConstraint> {
    match (error, field) {
        (2002 | 3010, AccountField::IsSigner) if expression_is_zero(expected) => {
            Some(AccountConstraint::Signer)
        }
        (2000 | 3006, AccountField::IsWritable) if expression_is_zero(expected) => {
            Some(AccountConstraint::Writable)
        }
        (2007 | 3009, AccountField::Executable) if expression_is_zero(expected) => {
            Some(AccountConstraint::Executable)
        }
        (2004 | 3007 | 3011, AccountField::Owner) => Some(AccountConstraint::Owner),
        (2012 | 3008, AccountField::Key) => Some(AccountConstraint::Address),
        _ => None,
    }
}

type AccountAccess = (AccountReference, AccountField, Option<(usize, i64)>);

fn account_access(
    context: &RecognizerContext,
    function: &LowFunction,
    value: &Expression,
) -> Option<AccountAccess> {
    let Expression::Load { address, width, .. } = value else {
        return None;
    };
    fn split(value: &Expression) -> (&Expression, i64) {
        match value {
            Expression::Address { base, offset } => (base.as_ref(), *offset),
            _ => (value, 0),
        }
    }
    let (field, word) = match width {
        MemoryWidth::U8 => (value, None),
        MemoryWidth::U64 => {
            let (pointer, offset) = split(address);
            let Expression::Load {
                pc,
                width: MemoryWidth::U64,
                ..
            } = pointer
            else {
                return None;
            };
            if !matches!(offset, 0 | 8 | 16 | 24) {
                return None;
            }
            (pointer, Some((*pc, offset)))
        }
        _ => return None,
    };
    if let SemanticExpression::AccountField { account, field } =
        semantic_expression(context, function, field)
    {
        return Some((account, field, word));
    }
    let Expression::Load { address, .. } = field else {
        return None;
    };
    let (base, offset) = split(address);
    let base = match base {
        Expression::Load {
            address,
            width: MemoryWidth::U64,
            ..
        } => address.as_ref(),
        _ => base,
    };
    let Expression::Register { register } = base else {
        return None;
    };
    if !(1..=5).contains(&register.0) {
        return None;
    }
    let field = match (word.is_some(), offset) {
        (true, 0) => AccountField::Key,
        (true, 24) => AccountField::Owner,
        (false, 40) => AccountField::IsSigner,
        (false, 41) => AccountField::IsWritable,
        (false, 42) => AccountField::Executable,
        _ => return None,
    };
    Some((
        AccountReference::FunctionArgument {
            function_pc: function.start_pc,
            register: *register,
        },
        field,
        word,
    ))
}

fn direct_error(
    function: &LowFunction,
    mut block_pc: usize,
    converters: &BTreeSet<usize>,
) -> Option<(u64, AddressRange)> {
    for _ in 0..=4 {
        let index = function
            .blocks
            .binary_search_by_key(&block_pc, |b| b.start_pc)
            .ok()?;
        let block = &function.blocks[index];
        for instruction in &block.instructions {
            match &instruction.operation {
                LowOperation::Return {
                    value: Expression::Constant { value, .. },
                } if *value != 0 => {
                    return Some((*value, instruction.range()));
                }
                LowOperation::Call {
                    target: CallTarget::Function { pc, .. },
                    arguments,
                    ..
                } if converters.contains(pc) => {
                    let (code, _) = anchor_error(arguments)?;
                    return Some((code, instruction.range()));
                }
                LowOperation::Call { .. } | LowOperation::Unknown { .. } => return None,
                _ => {}
            }
        }
        let [next] = block.successors.as_slice() else {
            break;
        };
        block_pc = *next;
    }
    None
}

pub(super) fn lift_syscall(
    context: &RecognizerContext,
    function: &LowFunction,
    pc: usize,
    name: &str,
    low_arguments: &[Expression],
    arguments: Vec<SemanticExpression>,
) -> SemanticOperation {
    match name {
        name if crate::reverse::syscalls::is_terminal(name) => SemanticOperation::Terminate {
            name: name.into(),
            arguments,
        },
        "sol_log_" => {
            let length = low_arguments
                .get(1)
                .and_then(expression_constant)
                .map(|v| v as usize);
            let message = low_arguments
                .first()
                .and_then(rodata_address)
                .and_then(|address| context.read_string(address, Some(length?)));
            SemanticOperation::Log {
                name: name.into(),
                message,
                arguments,
            }
        }
        "sol_log_64_" | "sol_log_pubkey" | "sol_log_data" | "sol_log_compute_units_" => {
            SemanticOperation::Log {
                name: name.into(),
                message: None,
                arguments,
            }
        }
        "sol_memcpy_" | "sol_memmove_" | "sol_memset_" | "sol_memcmp_" => {
            SemanticOperation::MemoryOperation {
                name: name.to_string(),
                arguments,
            }
        }
        "sol_sha256" | "sol_sha512" | "sol_keccak256" | "sol_blake3" | "sol_poseidon" => {
            SemanticOperation::Hash {
                algorithm: name.trim_start_matches("sol_").to_string(),
                arguments,
            }
        }
        "sol_invoke_signed_c" | "sol_invoke_signed_rust" => {
            let signed = low_arguments
                .get(4)
                .and_then(expression_constant)
                .map(|count| count != 0);
            SemanticOperation::Invoke {
                name: name.into(),
                signed,
                instruction: argument_or_unknown(&arguments, 0),
                accounts: argument_or_unknown(&arguments, 1),
                account_count: argument_or_unknown(&arguments, 2),
                signer_seeds: (signed != Some(false)).then(|| argument_or_unknown(&arguments, 3)),
                signer_seed_count: argument_or_unknown(&arguments, 4),
                decoded: low_arguments.first().and_then(|ptr| {
                    super::cpi::decode_instruction(context, function, pc, name, ptr)
                }),
            }
        }
        "sol_create_program_address" | "sol_try_find_program_address" => {
            SemanticOperation::DeriveProgramAddress {
                find_bump: name == "sol_try_find_program_address",
                seeds: argument_or_unknown(&arguments, 0),
                seed_count: argument_or_unknown(&arguments, 1),
                program_id: argument_or_unknown(&arguments, 2),
                destination: argument_or_unknown(&arguments, 3),
                bump_destination: (name == "sol_try_find_program_address")
                    .then(|| argument_or_unknown(&arguments, 4)),
            }
        }
        "sol_set_return_data" => SemanticOperation::SetReturnData {
            data: argument_or_unknown(&arguments, 0),
            length: argument_or_unknown(&arguments, 1),
        },
        "sol_get_return_data" => SemanticOperation::GetReturnData {
            destination: argument_or_unknown(&arguments, 0),
            capacity: argument_or_unknown(&arguments, 1),
            program_id_destination: argument_or_unknown(&arguments, 2),
        },
        "sol_get_sysvar" => SemanticOperation::ReadSysvar {
            name: "sysvar".into(),
            destination: argument_or_unknown(&arguments, 1),
            arguments,
        },
        name if name.starts_with("sol_get_")
            && (name.ends_with("_sysvar") || name == "sol_get_last_restart_slot") =>
        {
            SemanticOperation::ReadSysvar {
                name: name
                    .trim_start_matches("sol_get_")
                    .trim_end_matches("_sysvar")
                    .to_string(),
                destination: argument_or_unknown(&arguments, 0),
                arguments,
            }
        }
        _ => SemanticOperation::Syscall {
            name: name.to_string(),
            arguments,
        },
    }
}

fn argument_or_unknown(arguments: &[SemanticExpression], index: usize) -> SemanticExpression {
    arguments
        .get(index)
        .cloned()
        .unwrap_or_else(|| SemanticExpression::Unknown {
            reason: format!("missing syscall argument {index}"),
        })
}

fn expression_constant(expression: &Expression) -> Option<u64> {
    match expression {
        Expression::Constant { value, .. } => Some(*value),
        _ => None,
    }
}

fn rodata_address(expression: &Expression) -> Option<u64> {
    match expression {
        Expression::RodataReference { address } | Expression::Constant { value: address, .. } => {
            Some(*address)
        }
        _ => None,
    }
}

// A helper receiving a stack result and a number is common Rust code.
// Require multiple distinct built-in Anchor codes at the same callee.
fn error_converters(program: &LowProgram) -> BTreeSet<usize> {
    let mut codes: BTreeMap<usize, BTreeSet<u64>> = BTreeMap::new();
    for i in program
        .functions
        .iter()
        .flat_map(|f| &f.blocks)
        .flat_map(|b| &b.instructions)
    {
        if let LowOperation::Call {
            target: CallTarget::Function { pc, .. },
            arguments,
            ..
        } = &i.operation
        {
            if let Some((code @ 100..=5999, _)) = anchor_error(arguments) {
                codes.entry(*pc).or_default().insert(code);
            }
        }
    }
    codes
        .into_iter()
        .filter_map(|(pc, set)| (set.len() >= 2).then_some(pc))
        .collect()
}

struct AnchorErrorRecognizer {
    converters: BTreeSet<usize>,
}

impl Recognizer for AnchorErrorRecognizer {
    fn recognize(&self, context: &RecognizerContext, function: &LowFunction) -> Vec<Recognition> {
        let mut results = Vec::new();
        for block in &function.blocks {
            for instruction in &block.instructions {
                let candidate = match &instruction.operation {
                    LowOperation::Call {
                        target: CallTarget::Function { pc, .. },
                        arguments,
                        ..
                    } if self.converters.contains(pc) => {
                        let Some((code, name)) = anchor_error(arguments) else {
                            continue;
                        };
                        recognition(
                            block.start_pc,
                            instruction.range(),
                            instruction.address.pc,
                            AnnotationKind::AnchorError {
                                code,
                                name: name.into(),
                                source: None,
                            },
                            if code >= 6000 { 0.55 } else { 0.8 },
                            "anchor_error",
                        )
                    }
                    LowOperation::Store {
                        address: Expression::StackAddress { offset },
                        value:
                            Expression::Constant {
                                value: code @ 6000..=9999,
                                ..
                            },
                        width: MemoryWidth::U32,
                    } if !self.converters.is_empty() => {
                        let Some((source, evidence)) = custom_error_source(context, block, *offset)
                        else {
                            continue;
                        };
                        let mut item = recognition(
                            block.start_pc,
                            instruction.range(),
                            instruction.address.pc,
                            AnnotationKind::AnchorError {
                                code: *code,
                                name: "Custom".into(),
                                source: Some(source),
                            },
                            0.8,
                            "anchor_error_candidate",
                        );
                        item.statement.evidence.extend(evidence);
                        item
                    }
                    _ => continue,
                };
                results.push(candidate);
            }
        }
        results
    }
}

// The observed AnchorError layout contains a Rust source location (file
// pointer, file length, line) before the error number. Leave other compiler
// layouts as ordinary stores instead of guessing from a number in isolation.
fn custom_error_source(
    context: &RecognizerContext,
    block: &super::low_ir::LowBasicBlock,
    offset: i64,
) -> Option<(super::semantic::SourceLocation, Vec<AddressRange>)> {
    let field = |delta: i64, width: MemoryWidth| {
        let target = offset.checked_sub(delta)?;
        let mut values = block.instructions.iter().filter_map(|i| {
            let LowOperation::Store {
                address: Expression::StackAddress { offset },
                width: size,
                value,
            } = &i.operation
            else {
                return None;
            };
            (*offset == target && *size == width)
                .then_some((expression_constant(value)?, i.range()))
        });
        let value = values.next()?;
        values.next().is_none().then_some(value)
    };
    let (start, pointer) = field(144, MemoryWidth::U64)?;
    let (length, size) = field(136, MemoryWidth::U64)?;
    let (line, line_store) = field(128, MemoryWidth::U32)?;
    if line == 0 || length > 4096 {
        return None;
    }
    let file = context.read_string(start, Some(length as usize))?;
    if !file.ends_with(".rs") {
        return None;
    }
    let range = AddressRange {
        start,
        end: start.checked_add(length)?,
    };
    Some((
        super::semantic::SourceLocation { file, line },
        vec![pointer, size, line_store, range],
    ))
}

fn anchor_error(arguments: &[Expression]) -> Option<(u64, &'static str)> {
    if !matches!(arguments.first(), Some(Expression::StackAddress { .. })) {
        return None;
    }
    let code = expression_constant(arguments.get(1)?)?;
    let name = match code {
        100 => "InstructionMissing",
        101 => "InstructionFallbackNotFound",
        102 => "InstructionDidNotDeserialize",
        1500 => "EventInstructionStub",
        2000 => "ConstraintMut",
        2001 => "ConstraintHasOne",
        2002 => "ConstraintSigner",
        2003 => "ConstraintRaw",
        2004 => "ConstraintOwner",
        2005 => "ConstraintRentExempt",
        2006 => "ConstraintSeeds",
        2007 => "ConstraintExecutable",
        2008 => "ConstraintState",
        2009 => "ConstraintAssociated",
        2010 => "ConstraintAssociatedInit",
        2011 => "ConstraintClose",
        2012 => "ConstraintAddress",
        2013 => "ConstraintZero",
        2014 => "ConstraintTokenMint",
        2015 => "ConstraintTokenOwner",
        2016 => "ConstraintMintMintAuthority",
        2017 => "ConstraintMintFreezeAuthority",
        2018 => "ConstraintMintDecimals",
        2023 => "ConstraintTokenTokenProgram",
        3000 => "AccountDiscriminatorAlreadySet",
        3001 => "AccountDiscriminatorNotFound",
        3002 => "AccountDiscriminatorMismatch",
        3003 => "AccountDidNotDeserialize",
        3004 => "AccountDidNotSerialize",
        3005 => "AccountNotEnoughKeys",
        3006 => "AccountNotMutable",
        3007 => "AccountOwnedByWrongProgram",
        3008 => "InvalidProgramId",
        3009 => "ProgramNotExecutable",
        3010 => "AccountNotSigner",
        3011 => "AccountNotSystemOwned",
        3012 => "AccountNotInitialized",
        3013 => "AccountNotProgramData",
        3014 => "AccountNotAssociatedTokenAccount",
        3015 => "AccountSysvarMismatch",
        3016 => "AccountReallocExceedsLimit",
        3017 => "AccountDuplicateReallocs",
        4100 => "DeclaredProgramIdMismatch",
        6000..10_000 => "Custom",
        _ => return None,
    };
    Some((code, name))
}

fn recognition(
    block: usize,
    evidence: AddressRange,
    pc: usize,
    operation: AnnotationKind,
    confidence: f32,
    recognizer: &str,
) -> Recognition {
    Recognition {
        statement: SemanticAnnotation {
            block,
            operation,
            confidence,
            recognizer: recognizer.to_string(),
            evidence: vec![evidence],
        },
        pc,
    }
}

fn find_instruction(
    function: &LowFunction,
    pc: usize,
) -> Option<(usize, &super::low_ir::LowInstruction)> {
    function.blocks.iter().find_map(|block| {
        block
            .instructions
            .iter()
            .find(|instruction| instruction.address.pc == pc)
            .map(|instruction| (block.start_pc, instruction))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_bounded_rodata_strings() {
        let program = LowProgram {
            schema_version: 1,
            sbpf_version: "V0".to_string(),
            text_vm_address: 0,
            entrypoint_pc: 0,
            rodata: super::super::low_ir::RodataRegion {
                vm_address: 0x1000,
                length: 6,
            },
            functions: Vec::new(),
        };
        let layouts = BTreeMap::new();
        let context = RecognizerContext {
            program: &program,
            rodata_bytes: b"hello\0",
            rodata_vm_address: 0x1000,
            input_layouts: &layouts,
        };
        assert_eq!(
            context.read_string(0x1000, Some(5)).as_deref(),
            Some("hello")
        );
    }

    #[test]
    fn resolves_anchor_instruction_names() {
        let rodata = b"prefix Instruction: InitializeInstruction: UpdateBad1\0 suffix";
        let program = LowProgram {
            schema_version: 1,
            sbpf_version: "V0".to_string(),
            text_vm_address: 0,
            entrypoint_pc: 0,
            rodata: super::super::low_ir::RodataRegion {
                vm_address: 0x1000,
                length: rodata.len() as u64,
            },
            functions: Vec::new(),
        };
        let layouts = BTreeMap::new();
        let context = RecognizerContext {
            program: &program,
            rodata_bytes: rodata,
            rodata_vm_address: 0x1000,
            input_layouts: &layouts,
        };
        let names = anchor_instruction_names(&context);
        let digest = Sha256::digest(b"global:update_bad_1");
        let discriminator = u64::from_le_bytes(digest[..8].try_into().unwrap());
        assert_eq!(
            names.get(&discriminator).map(String::as_str),
            Some("update_bad_1")
        );
    }

    #[test]
    fn rejects_sentinel_values_as_custom_anchor_errors() {
        let stack = Expression::StackAddress { offset: -8 };
        assert_eq!(
            anchor_error(&[stack.clone(), Expression::constant(6000, Some(6000), 64)]),
            Some((6000, "Custom"))
        );
        assert_eq!(
            anchor_error(&[stack, Expression::constant(u64::MAX, Some(-1), 64),]),
            None
        );
    }
}
