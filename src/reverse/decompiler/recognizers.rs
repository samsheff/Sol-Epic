use super::low_ir::{
    AddressRange, ComparisonOperator, Expression, LowFunction, LowOperation, LowProgram,
};
use super::semantic::{
    semantic_condition, semantic_expression, AccountConstraint, AccountField, AccountReference,
    SemanticExpression, SemanticOperation, SemanticStatement,
};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProgramInputLayout {
    pub call_pc: usize,
    pub stack_base: i64,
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
        let length = length
            .unwrap_or_else(|| {
                available
                    .iter()
                    .position(|byte| *byte == 0)
                    .unwrap_or(available.len().min(256))
            })
            .min(available.len());
        let bytes = &available[..length];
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
    pub statement: SemanticStatement,
    pub consumed_pcs: Vec<usize>,
}

pub trait Recognizer {
    fn recognize(&self, context: &RecognizerContext, function: &LowFunction) -> Vec<Recognition>;
}

pub fn default_recognizers() -> Vec<Box<dyn Recognizer>> {
    vec![
        Box::new(ProgramInputRecognizer),
        Box::new(InstructionDispatcherRecognizer),
        Box::new(AccountConstraintRecognizer),
        Box::new(SolanaSyscallRecognizer),
        Box::new(AnchorErrorRecognizer),
    ]
}

pub fn program_input_layouts(program: &LowProgram) -> BTreeMap<usize, ProgramInputLayout> {
    program
        .functions
        .iter()
        .filter(|function| function.is_entrypoint)
        .filter_map(|function| {
            function
                .blocks
                .iter()
                .flat_map(|block| &block.instructions)
                .find_map(|instruction| match &instruction.operation {
                    LowOperation::Call { arguments, .. }
                        if matches!(arguments.first(), Some(Expression::StackAddress { .. }))
                            && matches!(
                                arguments.get(1),
                                Some(Expression::Register { register }) if register.0 == 1
                            ) =>
                    {
                        let Expression::StackAddress { offset } = arguments[0] else {
                            unreachable!()
                        };
                        Some(ProgramInputLayout {
                            call_pc: instruction.address.pc,
                            stack_base: offset,
                        })
                    }
                    _ => None,
                })
                .map(|layout| (function.start_pc, layout))
        })
        .collect()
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
        vec![recognition(
            block,
            instruction.address.range(),
            instruction.address.pc,
            SemanticOperation::ParseProgramInput,
            0.98,
            "program_input",
        )]
    }
}

struct InstructionDispatcherRecognizer;

impl Recognizer for InstructionDispatcherRecognizer {
    fn recognize(&self, context: &RecognizerContext, function: &LowFunction) -> Vec<Recognition> {
        let instruction_names = anchor_instruction_names(context);
        let mut results = Vec::new();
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
                let Some((data_width, value)) = discriminator_comparison(condition) else {
                    continue;
                };
                if data_width != super::low_ir::MemoryWidth::U64 || value == 0 {
                    continue;
                }
                let match_block = match condition.operator {
                    ComparisonOperator::Equal => *taken,
                    ComparisonOperator::NotEqual => *fallthrough,
                    _ => continue,
                };
                let Some((target_pc, function_name)) =
                    resolve_dispatch_target(function, match_block)
                else {
                    continue;
                };
                let length = data_width.bytes();
                let discriminator = value.to_le_bytes()[..length as usize].to_vec();
                let target_name = instruction_names
                    .get(&value)
                    .cloned()
                    .unwrap_or(function_name);
                results.push(recognition(
                    block.start_pc,
                    instruction.address.range(),
                    instruction.address.pc,
                    SemanticOperation::InstructionDispatch {
                        discriminator,
                        discriminator_length: length,
                        target_pc,
                        target_name,
                    },
                    if instruction_names.contains_key(&value) {
                        0.99
                    } else {
                        0.94
                    },
                    "instruction_dispatcher",
                ));
            }
        }
        let named_results = results
            .iter()
            .filter(|recognition| {
                matches!(
                    &recognition.statement.operation,
                    SemanticOperation::InstructionDispatch { discriminator, .. }
                        if discriminator.len() == 8
                            && instruction_names.contains_key(&u64::from_le_bytes(
                                discriminator.as_slice().try_into().expect("8-byte discriminator")
                            ))
                )
            })
            .cloned()
            .collect::<Vec<_>>();
        if !named_results.is_empty() {
            named_results
        } else {
            let discriminators = results
                .iter()
                .filter_map(|recognition| match &recognition.statement.operation {
                    SemanticOperation::InstructionDispatch { discriminator, .. } => {
                        Some(discriminator.clone())
                    }
                    _ => None,
                })
                .collect::<BTreeSet<_>>();
            let targets = results
                .iter()
                .filter_map(|recognition| match recognition.statement.operation {
                    SemanticOperation::InstructionDispatch { target_pc, .. } => Some(target_pc),
                    _ => None,
                })
                .collect::<BTreeSet<_>>();
            if discriminators.len() >= 2 && targets.len() >= 2 {
                results
            } else {
                Vec::new()
            }
        }
    }
}

fn discriminator_comparison(
    condition: &super::low_ir::Condition,
) -> Option<(super::low_ir::MemoryWidth, u64)> {
    fn load_width(expression: &Expression) -> Option<super::low_ir::MemoryWidth> {
        match expression {
            // Anchor spills the instruction-data pointer, then loads the first eight bytes
            // through it. Requiring two loads excludes the adjacent program-id checks.
            Expression::Load { address, width }
                if matches!(address.as_ref(), Expression::Load { .. }) =>
            {
                Some(*width)
            }
            _ => None,
        }
    }

    match (&condition.left, &condition.right) {
        (loaded, Expression::Constant { value, .. }) => Some((load_width(loaded)?, *value)),
        (Expression::Constant { value, .. }, loaded) => Some((load_width(loaded)?, *value)),
        _ => None,
    }
}

fn resolve_dispatch_target(function: &LowFunction, start: usize) -> Option<(usize, String)> {
    let mut pending = VecDeque::from([(start, 0)]);
    let mut visited = BTreeSet::new();
    while let Some((block_pc, depth)) = pending.pop_front() {
        if depth > 4 || !visited.insert(block_pc) {
            continue;
        }
        let block = function
            .blocks
            .iter()
            .find(|block| block.start_pc == block_pc)?;
        if let Some((pc, name)) = block.instructions.iter().find_map(|instruction| {
            if let LowOperation::Call {
                target: super::low_ir::CallTarget::Function { pc, name },
                ..
            } = &instruction.operation
            {
                Some((*pc, name.clone()))
            } else {
                None
            }
        }) {
            return Some((pc, name));
        }
        if block.successors.len() == 1 {
            pending.push_back((block.successors[0], depth + 1));
        }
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
    while let Some(found) = rodata[offset..]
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
        offset = end.max(start + 1);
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

struct AccountConstraintRecognizer;

impl Recognizer for AccountConstraintRecognizer {
    fn recognize(&self, context: &RecognizerContext, function: &LowFunction) -> Vec<Recognition> {
        let mut results = Vec::new();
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
                let condition = semantic_condition(context, function, condition);
                let Some((account, field, expected)) = account_comparison(&condition)
                    .or_else(|| low_account_comparison(context, function, &instruction.operation))
                else {
                    continue;
                };
                let true_when_nonzero = match condition.operator {
                    ComparisonOperator::Equal => false,
                    ComparisonOperator::NotEqual => true,
                    _ => continue,
                };
                let (error, valid_when_nonzero) =
                    if let Some(error) = direct_error(function, *taken, 0) {
                        (error, !true_when_nonzero)
                    } else if let Some(error) = direct_error(function, *fallthrough, 0) {
                        (error, true_when_nonzero)
                    } else {
                        continue;
                    };

                let Some(constraint) = constraint_for_error(error, field, &expected) else {
                    continue;
                };
                let bool_constraint = matches!(
                    constraint,
                    AccountConstraint::Signer
                        | AccountConstraint::Writable
                        | AccountConstraint::Executable
                );
                if bool_constraint && !valid_when_nonzero {
                    continue;
                }
                results.push(recognition(
                    block.start_pc,
                    instruction.address.range(),
                    instruction.address.pc,
                    SemanticOperation::RequireAccount {
                        account,
                        constraint,
                        expected: (!bool_constraint).then_some(expected),
                        error: Some(error),
                    },
                    if bool_constraint { 0.96 } else { 0.88 },
                    "account_constraint",
                ));
            }
        }
        coalesce_pubkey_constraints(results)
    }
}

fn coalesce_pubkey_constraints(results: Vec<Recognition>) -> Vec<Recognition> {
    let mut coalesced = Vec::with_capacity(results.len());
    let mut index = 0;
    while index < results.len() {
        let group = results.get(index..index + 4);
        let parts = group.and_then(|group| {
            let first = account_requirement(&group[0])?;
            if !matches!(
                first.1,
                AccountConstraint::Owner | AccountConstraint::Address
            ) {
                return None;
            }
            let mut words = Vec::with_capacity(4);
            let mut previous_address = None;
            for recognition in group {
                let (account, constraint, expected, error) = account_requirement(recognition)?;
                if account != first.0 || constraint != first.1 || error != first.3 {
                    return None;
                }
                let address = recognition.statement.evidence.first()?.start;
                if previous_address.is_some_and(|previous| address.saturating_sub(previous) > 64) {
                    return None;
                }
                previous_address = Some(address);
                words.push(expected.clone());
            }
            Some(words)
        });
        if let (Some(group), Some(words)) = (group, parts) {
            let mut recognition = group[0].clone();
            let SemanticOperation::RequireAccount { expected, .. } =
                &mut recognition.statement.operation
            else {
                unreachable!("account requirement group")
            };
            *expected = Some(SemanticExpression::FixedBytes {
                byte_length: 32,
                words,
            });
            recognition.statement.confidence = group
                .iter()
                .map(|item| item.statement.confidence)
                .fold(f32::INFINITY, f32::min);
            recognition.statement.evidence = group
                .iter()
                .flat_map(|item| item.statement.evidence.iter().cloned())
                .collect();
            recognition.consumed_pcs = group
                .iter()
                .flat_map(|item| item.consumed_pcs.iter().copied())
                .collect();
            coalesced.push(recognition);
            index += 4;
        } else {
            coalesced.push(results[index].clone());
            index += 1;
        }
    }
    coalesced
}

fn account_requirement(
    recognition: &Recognition,
) -> Option<(
    AccountReference,
    AccountConstraint,
    &SemanticExpression,
    Option<u64>,
)> {
    let SemanticOperation::RequireAccount {
        account,
        constraint,
        expected: Some(expected),
        error,
    } = &recognition.statement.operation
    else {
        return None;
    };
    Some((*account, *constraint, expected, *error))
}

fn constraint_for_error(
    error: u64,
    field: AccountField,
    expected: &SemanticExpression,
) -> Option<AccountConstraint> {
    match (error, field) {
        (2002 | 3010, AccountField::IsSigner) if expected_is_zero(expected) => {
            Some(AccountConstraint::Signer)
        }
        (2000 | 3006, AccountField::IsWritable) if expected_is_zero(expected) => {
            Some(AccountConstraint::Writable)
        }
        (2007 | 3009, AccountField::Executable) if expected_is_zero(expected) => {
            Some(AccountConstraint::Executable)
        }
        (2004 | 3007 | 3011, AccountField::Owner) => Some(AccountConstraint::Owner),
        (2012 | 3008, AccountField::Key) => Some(AccountConstraint::Address),
        _ => None,
    }
}

fn low_account_comparison(
    context: &RecognizerContext,
    function: &LowFunction,
    operation: &LowOperation,
) -> Option<(AccountReference, AccountField, SemanticExpression)> {
    let LowOperation::Branch { condition, .. } = operation else {
        return None;
    };
    let extract = |expression: &Expression| match expression {
        Expression::Load { address, .. } => account_field_pointer(address),
        _ => None,
    };
    if let Some((account, field)) = extract(&condition.left) {
        return Some((
            account,
            field,
            semantic_expression(context, function, &condition.right),
        ));
    }
    let (account, field) = extract(&condition.right)?;
    Some((
        account,
        field,
        semantic_expression(context, function, &condition.left),
    ))
}

fn account_field_pointer(expression: &Expression) -> Option<(AccountReference, AccountField)> {
    match expression {
        Expression::Address { base, offset } => {
            let field = match *offset {
                0 => Some(AccountField::Key),
                24 => Some(AccountField::Owner),
                40 => Some(AccountField::IsSigner),
                41 => Some(AccountField::IsWritable),
                42 => Some(AccountField::Executable),
                _ => None,
            };
            if let (Some(field), Some((register, load_depth))) =
                (field, expression_register(base, 0))
            {
                if load_depth <= 1 {
                    return Some((AccountReference::FunctionArgument { register }, field));
                }
            }
            account_field_pointer(base)
        }
        Expression::Load { address, .. } => {
            if let Expression::Register { register } = address.as_ref() {
                return Some((
                    AccountReference::FunctionArgument {
                        register: *register,
                    },
                    AccountField::Key,
                ));
            }
            account_field_pointer(address)
        }
        _ => None,
    }
}

fn expression_register(
    expression: &Expression,
    load_depth: usize,
) -> Option<(super::low_ir::Register, usize)> {
    match expression {
        Expression::Register { register } => Some((*register, load_depth)),
        Expression::Address { base, .. }
        | Expression::Cast { value: base, .. }
        | Expression::Unary { value: base, .. } => expression_register(base, load_depth),
        Expression::Load { address, .. } => expression_register(address, load_depth + 1),
        _ => None,
    }
}

fn account_comparison(
    condition: &super::semantic::SemanticCondition,
) -> Option<(AccountReference, AccountField, SemanticExpression)> {
    match (&condition.left, &condition.right) {
        (SemanticExpression::AccountField { account, field }, expected) => {
            Some((*account, *field, expected.clone()))
        }
        (expected, SemanticExpression::AccountField { account, field }) => {
            Some((*account, *field, expected.clone()))
        }
        _ => None,
    }
}

fn expected_is_zero(expression: &SemanticExpression) -> bool {
    matches!(expression, SemanticExpression::Constant { value: 0, .. })
}

fn direct_error(function: &LowFunction, block_pc: usize, depth: usize) -> Option<u64> {
    if depth > 4 {
        return None;
    }
    let block = function
        .blocks
        .iter()
        .find(|block| block.start_pc == block_pc)?;
    for instruction in &block.instructions {
        match &instruction.operation {
            LowOperation::Return {
                value: Expression::Constant { value, .. },
            } if *value != 0 => return Some(*value),
            LowOperation::Jump { target } => {
                if let Some(error) = direct_error(function, *target, depth + 1) {
                    return Some(error);
                }
            }
            LowOperation::Call { arguments, .. } => {
                if let Some(error) = arguments.iter().find_map(|argument| match argument {
                    Expression::Constant { value, .. } if (3000..5000).contains(value) => {
                        Some(*value)
                    }
                    _ => None,
                }) {
                    return Some(error);
                }
            }
            _ => {}
        }
    }
    if block.successors.len() == 1 {
        return direct_error(function, block.successors[0], depth + 1);
    }
    None
}

struct SolanaSyscallRecognizer;

impl Recognizer for SolanaSyscallRecognizer {
    fn recognize(&self, context: &RecognizerContext, function: &LowFunction) -> Vec<Recognition> {
        let mut results = Vec::new();
        for block in &function.blocks {
            for instruction in &block.instructions {
                let LowOperation::Syscall {
                    name, arguments, ..
                } = &instruction.operation
                else {
                    continue;
                };
                let semantic_arguments: Vec<_> = arguments
                    .iter()
                    .map(|argument| semantic_expression(context, function, argument))
                    .collect();
                let operation = lift_syscall(context, name, arguments, semantic_arguments);
                results.push(recognition(
                    block.start_pc,
                    instruction.address.range(),
                    instruction.address.pc,
                    operation,
                    0.99,
                    "solana_syscall",
                ));
            }
        }
        results
    }
}

fn lift_syscall(
    context: &RecognizerContext,
    name: &str,
    low_arguments: &[Expression],
    arguments: Vec<SemanticExpression>,
) -> SemanticOperation {
    match name {
        "sol_log_" => {
            let length = low_arguments
                .get(1)
                .and_then(expression_constant)
                .map(|v| v as usize);
            let message = low_arguments
                .first()
                .and_then(rodata_address)
                .and_then(|address| context.read_string(address, length));
            SemanticOperation::Log { message, arguments }
        }
        "sol_log_64_" | "sol_log_pubkey" | "sol_log_data" | "sol_log_compute_units_" => {
            SemanticOperation::Log {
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
        "sol_sha256" | "sol_keccak256" | "sol_blake3" | "sol_poseidon" => SemanticOperation::Hash {
            algorithm: name.trim_start_matches("sol_").to_string(),
            arguments,
        },
        "sol_invoke_signed_c" | "sol_invoke_signed_rust" => {
            let signed = low_arguments
                .get(4)
                .and_then(expression_constant)
                .map(|count| count != 0)
                .unwrap_or(true);
            SemanticOperation::Invoke {
                signed,
                instruction: argument_or_unknown(&arguments, 0),
                accounts: argument_or_unknown(&arguments, 1),
                account_count: argument_or_unknown(&arguments, 2),
                signer_seeds: signed.then(|| argument_or_unknown(&arguments, 3)),
            }
        }
        "sol_create_program_address" | "sol_try_find_program_address" => {
            SemanticOperation::DeriveProgramAddress {
                find_bump: name == "sol_try_find_program_address",
                seeds: argument_or_unknown(&arguments, 0),
                seed_count: argument_or_unknown(&arguments, 1),
                program_id: argument_or_unknown(&arguments, 2),
            }
        }
        name if name.starts_with("sol_get_") && name.ends_with("_sysvar") => {
            SemanticOperation::ReadSysvar {
                name: name
                    .trim_start_matches("sol_get_")
                    .trim_end_matches("_sysvar")
                    .to_string(),
                destination: argument_or_unknown(&arguments, 0),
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
        Expression::RodataReference { address } => Some(*address),
        _ => None,
    }
}

struct AnchorErrorRecognizer;

impl Recognizer for AnchorErrorRecognizer {
    fn recognize(&self, context: &RecognizerContext, function: &LowFunction) -> Vec<Recognition> {
        let mut results = Vec::new();
        for block in &function.blocks {
            for instruction in &block.instructions {
                if let LowOperation::Store {
                    address: Expression::StackAddress { .. },
                    value: Expression::Constant { value: code, .. },
                    width: super::low_ir::MemoryWidth::U32,
                } = &instruction.operation
                {
                    if (6000..10_000).contains(code) {
                        results.push(recognition(
                            block.start_pc,
                            instruction.address.range(),
                            instruction.address.pc,
                            SemanticOperation::AnchorError {
                                code: *code,
                                name: "Custom".to_string(),
                            },
                            0.95,
                            "anchor_error",
                        ));
                        continue;
                    }
                }
                if let LowOperation::Call { arguments, .. } = &instruction.operation {
                    if let Some((code, name)) = anchor_error(arguments) {
                        results.push(recognition(
                            block.start_pc,
                            instruction.address.range(),
                            instruction.address.pc,
                            SemanticOperation::AnchorError {
                                code,
                                name: name.to_string(),
                            },
                            if code >= 6000 { 0.9 } else { 0.98 },
                            "anchor_error",
                        ));
                        continue;
                    }
                }
                let LowOperation::Return {
                    value: Expression::Constant { value, .. },
                } = &instruction.operation
                else {
                    continue;
                };
                if *value == 0 {
                    continue;
                }
                results.push(recognition(
                    block.start_pc,
                    instruction.address.range(),
                    instruction.address.pc,
                    SemanticOperation::Return {
                        value: semantic_expression(
                            context,
                            function,
                            &Expression::constant(*value, None, 64),
                        ),
                    },
                    if *value >= 6000 { 0.75 } else { 0.6 },
                    "anchor_error",
                ));
            }
        }
        results
    }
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
    operation: SemanticOperation,
    confidence: f32,
    recognizer: &str,
) -> Recognition {
    Recognition {
        statement: SemanticStatement {
            block,
            operation,
            confidence,
            recognizer: recognizer.to_string(),
            evidence: vec![evidence],
        },
        consumed_pcs: vec![pc],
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
    fn coalesces_complete_pubkey_comparisons() {
        let requirements = (0..4)
            .map(|word| {
                recognition(
                    word,
                    AddressRange {
                        start: word as u64 * 32,
                        end: word as u64 * 32 + 8,
                    },
                    word,
                    SemanticOperation::RequireAccount {
                        account: AccountReference::FunctionArgument {
                            register: super::super::low_ir::Register(2),
                        },
                        constraint: AccountConstraint::Owner,
                        expected: Some(SemanticExpression::Constant {
                            value: word as u64,
                            signed_value: Some(word as i64),
                        }),
                        error: Some(3007),
                    },
                    0.88,
                    "account_constraint",
                )
            })
            .collect();

        let coalesced = coalesce_pubkey_constraints(requirements);
        assert_eq!(coalesced.len(), 1);
        let SemanticOperation::RequireAccount {
            expected: Some(SemanticExpression::FixedBytes { byte_length, words }),
            ..
        } = &coalesced[0].statement.operation
        else {
            panic!("expected a coalesced fixed-byte account requirement")
        };
        assert_eq!((*byte_length, words.len()), (32, 4));
        assert_eq!(coalesced[0].statement.evidence.len(), 4);
        assert_eq!(coalesced[0].consumed_pcs.len(), 4);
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
