use super::low_ir::{
    AddressRange, CallTarget, ComparisonOperator, Expression, LowFunction, LowOperation,
    LowProgram, MemoryWidth, Register,
};
use super::recognizers::{
    default_recognizers, program_input_layouts, Recognition, RecognizerContext,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const SEMANTIC_IR_SCHEMA_VERSION: u32 = 1;
pub const ACCOUNT_INFO_SIZE: i64 = 48;

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AccountReference {
    Input { index: usize },
    FunctionArgument { register: Register },
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountField {
    Key,
    Lamports,
    Data,
    Owner,
    RentEpoch,
    IsSigner,
    IsWritable,
    Executable,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SemanticExpression {
    Unknown {
        reason: String,
    },
    Constant {
        value: u64,
        signed_value: Option<i64>,
    },
    Register {
        register: Register,
    },
    Stack {
        offset: i64,
    },
    Rodata {
        address: u64,
        string: Option<String>,
    },
    ProgramInput,
    ProgramId,
    AccountsPointer,
    AccountCount,
    InstructionDataPointer,
    InstructionDataLength,
    InstructionData {
        offset: i64,
        width: MemoryWidth,
    },
    AccountField {
        account: AccountReference,
        field: AccountField,
    },
    FixedBytes {
        byte_length: usize,
        words: Vec<SemanticExpression>,
    },
    Address {
        base: Box<SemanticExpression>,
        offset: i64,
    },
    Binary {
        operator: super::low_ir::BinaryOperator,
        left: Box<SemanticExpression>,
        right: Box<SemanticExpression>,
        width: u8,
    },
    Unary {
        operator: super::low_ir::UnaryOperator,
        value: Box<SemanticExpression>,
        width: u8,
    },
    Cast {
        value: Box<SemanticExpression>,
        width: u8,
        signed: bool,
    },
    Load {
        address: Box<SemanticExpression>,
        width: MemoryWidth,
    },
    CallResult {
        vm_address: u64,
    },
    Phi {
        block: usize,
        register: Option<Register>,
    },
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct SemanticCondition {
    pub operator: ComparisonOperator,
    pub left: SemanticExpression,
    pub right: SemanticExpression,
    pub width: u8,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountConstraint {
    Signer,
    Writable,
    Executable,
    Owner,
    Address,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SemanticOperation {
    ParseProgramInput,
    InstructionDispatch {
        discriminator: Vec<u8>,
        discriminator_length: u8,
        target_pc: usize,
        target_name: String,
    },
    RequireAccount {
        account: AccountReference,
        constraint: AccountConstraint,
        expected: Option<SemanticExpression>,
        error: Option<u64>,
    },
    Log {
        message: Option<String>,
        arguments: Vec<SemanticExpression>,
    },
    MemoryOperation {
        name: String,
        arguments: Vec<SemanticExpression>,
    },
    Hash {
        algorithm: String,
        arguments: Vec<SemanticExpression>,
    },
    Invoke {
        signed: bool,
        instruction: SemanticExpression,
        accounts: SemanticExpression,
        account_count: SemanticExpression,
        signer_seeds: Option<SemanticExpression>,
    },
    DeriveProgramAddress {
        find_bump: bool,
        seeds: SemanticExpression,
        seed_count: SemanticExpression,
        program_id: SemanticExpression,
    },
    AnchorError {
        code: u64,
        name: String,
    },
    ReadSysvar {
        name: String,
        destination: SemanticExpression,
    },
    Syscall {
        name: String,
        arguments: Vec<SemanticExpression>,
    },
    Branch {
        condition: SemanticCondition,
        taken: usize,
        fallthrough: usize,
    },
    Jump {
        target: usize,
    },
    Call {
        target: CallTarget,
        arguments: Vec<SemanticExpression>,
    },
    Store {
        address: SemanticExpression,
        value: SemanticExpression,
        width: MemoryWidth,
    },
    Return {
        value: SemanticExpression,
    },
    Unknown {
        opcode: u8,
        destination: Register,
        source: Register,
        offset: i16,
        immediate: i64,
    },
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct SemanticStatement {
    pub block: usize,
    pub operation: SemanticOperation,
    pub confidence: f32,
    pub recognizer: String,
    pub evidence: Vec<AddressRange>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct SemanticBlock {
    pub start_pc: usize,
    pub predecessors: Vec<usize>,
    pub successors: Vec<usize>,
    pub statements: Vec<SemanticStatement>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct SemanticFunction {
    pub start_pc: usize,
    pub name: String,
    pub is_entrypoint: bool,
    pub instruction_handlers: Vec<InstructionHandler>,
    pub blocks: Vec<SemanticBlock>,
    pub total_low_operations: usize,
    pub unknown_operations: usize,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct InstructionHandler {
    pub discriminator: Vec<u8>,
    pub discriminator_length: u8,
    pub target_pc: usize,
    pub target_name: String,
    pub confidence: f32,
    pub evidence: Vec<AddressRange>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct SemanticAccount {
    pub account: AccountReference,
    pub observed_fields: Vec<AccountField>,
    pub constraints: Vec<AccountConstraint>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AccessKind {
    Read,
    Write,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct InferredField {
    pub name: String,
    pub offset: i64,
    pub width: u8,
    pub probable_type: String,
    pub accesses: Vec<AccessKind>,
    pub confidence: f32,
    pub evidence: Vec<AddressRange>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct InferredStructure {
    pub name: String,
    pub probable_account_data: bool,
    pub confidence: f32,
    pub fields: Vec<InferredField>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct SemanticProgram {
    pub schema_version: u32,
    pub sbpf_version: String,
    pub entrypoint_pc: usize,
    pub functions: Vec<SemanticFunction>,
    pub accounts: Vec<SemanticAccount>,
    pub inferred_structures: Vec<InferredStructure>,
    pub total_low_operations: usize,
    pub unknown_operations: usize,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct FunctionSummary {
    pub start_pc: usize,
    pub name: String,
    pub is_entrypoint: bool,
    pub block_count: usize,
    pub semantic_statement_count: usize,
    pub instruction_handlers: Vec<InstructionHandler>,
    pub total_low_operations: usize,
    pub unknown_operations: usize,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct FunctionIndex {
    pub schema_version: u32,
    pub functions: Vec<FunctionSummary>,
}

impl SemanticProgram {
    pub fn function_index(&self) -> FunctionIndex {
        FunctionIndex {
            schema_version: self.schema_version,
            functions: self
                .functions
                .iter()
                .map(|function| FunctionSummary {
                    start_pc: function.start_pc,
                    name: function.name.clone(),
                    is_entrypoint: function.is_entrypoint,
                    block_count: function.blocks.len(),
                    semantic_statement_count: function
                        .blocks
                        .iter()
                        .map(|block| block.statements.len())
                        .sum(),
                    instruction_handlers: function.instruction_handlers.clone(),
                    total_low_operations: function.total_low_operations,
                    unknown_operations: function.unknown_operations,
                })
                .collect(),
        }
    }
}

pub fn build_semantic_ir(
    program: &LowProgram,
    rodata_bytes: &[u8],
    rodata_vm_address: u64,
) -> SemanticProgram {
    let layouts = program_input_layouts(program);
    let context = RecognizerContext {
        program,
        rodata_bytes,
        rodata_vm_address,
        input_layouts: &layouts,
    };
    let recognizers = default_recognizers();
    let mut functions = Vec::new();

    for function in &program.functions {
        let mut matches = Vec::new();
        for recognizer in &recognizers {
            matches.extend(recognizer.recognize(&context, function));
        }
        functions.push(build_semantic_function(&context, function, matches));
    }

    let accounts = collect_accounts(&functions);
    let inferred_structures = infer_structures(program);
    let total_low_operations = functions
        .iter()
        .map(|function| function.total_low_operations)
        .sum();
    let unknown_operations = functions
        .iter()
        .map(|function| function.unknown_operations)
        .sum();

    SemanticProgram {
        schema_version: SEMANTIC_IR_SCHEMA_VERSION,
        sbpf_version: program.sbpf_version.clone(),
        entrypoint_pc: program.entrypoint_pc,
        functions,
        accounts,
        inferred_structures,
        total_low_operations,
        unknown_operations,
    }
}

fn build_semantic_function(
    context: &RecognizerContext,
    function: &LowFunction,
    matches: Vec<Recognition>,
) -> SemanticFunction {
    let mut selected: BTreeMap<usize, Recognition> = BTreeMap::new();
    for recognition in matches {
        for pc in &recognition.consumed_pcs {
            let replace = selected
                .get(pc)
                .map(|existing| recognition.statement.confidence > existing.statement.confidence)
                .unwrap_or(true);
            if replace {
                selected.insert(*pc, recognition.clone());
            }
        }
    }

    let mut emitted_recognitions = BTreeSet::new();
    let mut instruction_handlers = Vec::new();
    let mut blocks = Vec::new();
    let mut total_low_operations = 0;
    let mut unknown_operations = 0;

    for block in &function.blocks {
        let mut statements = Vec::new();
        for instruction in &block.instructions {
            total_low_operations += 1;
            if matches!(instruction.operation, LowOperation::Unknown { .. }) {
                unknown_operations += 1;
            }
            if let Some(recognition) = selected.get(&instruction.address.pc) {
                let key = recognition
                    .consumed_pcs
                    .iter()
                    .copied()
                    .min()
                    .unwrap_or(instruction.address.pc);
                if emitted_recognitions.insert((key, recognition.statement.recognizer.clone())) {
                    if let SemanticOperation::InstructionDispatch {
                        discriminator,
                        discriminator_length,
                        target_pc,
                        target_name,
                    } = &recognition.statement.operation
                    {
                        instruction_handlers.push(InstructionHandler {
                            discriminator: discriminator.clone(),
                            discriminator_length: *discriminator_length,
                            target_pc: *target_pc,
                            target_name: target_name.clone(),
                            confidence: recognition.statement.confidence,
                            evidence: recognition.statement.evidence.clone(),
                        });
                    }
                    statements.push(recognition.statement.clone());
                }
                continue;
            }
            if let Some(statement) =
                fallback_statement(context, function, block.start_pc, instruction)
            {
                statements.push(statement);
            }
        }
        blocks.push(SemanticBlock {
            start_pc: block.start_pc,
            predecessors: block.predecessors.clone(),
            successors: block.successors.clone(),
            statements,
        });
    }

    SemanticFunction {
        start_pc: function.start_pc,
        name: function.name.clone(),
        is_entrypoint: function.is_entrypoint,
        instruction_handlers,
        blocks,
        total_low_operations,
        unknown_operations,
    }
}

fn fallback_statement(
    context: &RecognizerContext,
    function: &LowFunction,
    block: usize,
    instruction: &super::low_ir::LowInstruction,
) -> Option<SemanticStatement> {
    let operation = match &instruction.operation {
        LowOperation::Branch {
            condition,
            taken,
            fallthrough,
        } => SemanticOperation::Branch {
            condition: semantic_condition(context, function, condition),
            taken: *taken,
            fallthrough: *fallthrough,
        },
        LowOperation::Jump { target } => SemanticOperation::Jump { target: *target },
        LowOperation::Call {
            target, arguments, ..
        } => SemanticOperation::Call {
            target: target.clone(),
            arguments: arguments
                .iter()
                .map(|expression| semantic_expression(context, function, expression))
                .collect(),
        },
        LowOperation::Store {
            address,
            value,
            width,
        } if !matches!(address, Expression::StackAddress { .. }) => SemanticOperation::Store {
            address: semantic_expression(context, function, address),
            value: semantic_expression(context, function, value),
            width: *width,
        },
        LowOperation::Return { value } => SemanticOperation::Return {
            value: semantic_expression(context, function, value),
        },
        LowOperation::Unknown {
            opcode,
            destination,
            source,
            offset,
            immediate,
        } => SemanticOperation::Unknown {
            opcode: *opcode,
            destination: *destination,
            source: *source,
            offset: *offset,
            immediate: *immediate,
        },
        LowOperation::Assign { .. }
        | LowOperation::Load { .. }
        | LowOperation::Store { .. }
        | LowOperation::Syscall { .. } => return None,
    };
    Some(SemanticStatement {
        block,
        operation,
        confidence: 1.0,
        recognizer: "low_ir_fallback".to_string(),
        evidence: vec![instruction.address.range()],
    })
}

pub fn semantic_condition(
    context: &RecognizerContext,
    function: &LowFunction,
    condition: &super::low_ir::Condition,
) -> SemanticCondition {
    SemanticCondition {
        operator: condition.operator,
        left: semantic_expression(context, function, &condition.left),
        right: semantic_expression(context, function, &condition.right),
        width: condition.width,
    }
}

pub fn semantic_expression(
    context: &RecognizerContext,
    function: &LowFunction,
    expression: &Expression,
) -> SemanticExpression {
    let layout = context.input_layouts.get(&function.start_pc);
    match expression {
        Expression::Unknown { reason } => SemanticExpression::Unknown {
            reason: reason.clone(),
        },
        Expression::Register { register } => {
            if function.is_entrypoint && register.0 == 1 {
                SemanticExpression::ProgramInput
            } else {
                SemanticExpression::Register {
                    register: *register,
                }
            }
        }
        Expression::Constant {
            value,
            signed_value,
            ..
        } => SemanticExpression::Constant {
            value: *value,
            signed_value: *signed_value,
        },
        Expression::StackAddress { offset } => SemanticExpression::Stack { offset: *offset },
        Expression::RodataReference { address } => SemanticExpression::Rodata {
            address: *address,
            string: context.read_string(*address, None),
        },
        Expression::Address { base, offset } => {
            let base = semantic_expression(context, function, base);
            semantic_address(base, *offset)
        }
        Expression::Binary {
            operator,
            left,
            right,
            width,
        } => SemanticExpression::Binary {
            operator: *operator,
            left: Box::new(semantic_expression(context, function, left)),
            right: Box::new(semantic_expression(context, function, right)),
            width: *width,
        },
        Expression::Unary {
            operator,
            value,
            width,
        } => SemanticExpression::Unary {
            operator: *operator,
            value: Box::new(semantic_expression(context, function, value)),
            width: *width,
        },
        Expression::Cast {
            value,
            width,
            signed,
        } => SemanticExpression::Cast {
            value: Box::new(semantic_expression(context, function, value)),
            width: *width,
            signed: *signed,
        },
        Expression::Load { address, width } => {
            if let (Some(layout), Expression::StackAddress { offset }) = (layout, address.as_ref())
            {
                if let Some(role) = stack_role(layout.stack_base, *offset) {
                    return role;
                }
            }
            let address = semantic_expression(context, function, address);
            match address {
                SemanticExpression::InstructionDataPointer => SemanticExpression::InstructionData {
                    offset: 0,
                    width: *width,
                },
                SemanticExpression::Address { base, offset }
                    if matches!(base.as_ref(), SemanticExpression::InstructionDataPointer) =>
                {
                    SemanticExpression::InstructionData {
                        offset,
                        width: *width,
                    }
                }
                SemanticExpression::Address { base, offset }
                    if matches!(base.as_ref(), SemanticExpression::AccountsPointer) =>
                {
                    account_field_expression(offset).unwrap_or(SemanticExpression::Load {
                        address: Box::new(SemanticExpression::Address { base, offset }),
                        width: *width,
                    })
                }
                _ => SemanticExpression::Load {
                    address: Box::new(address),
                    width: *width,
                },
            }
        }
        Expression::CallResult { address } => SemanticExpression::CallResult {
            vm_address: address.vm_address,
        },
        Expression::Phi { block, location } => SemanticExpression::Phi {
            block: *block,
            register: match location {
                super::low_ir::ValueLocation::Register { register } => Some(*register),
                _ => None,
            },
        },
    }
}

fn semantic_address(base: SemanticExpression, offset: i64) -> SemanticExpression {
    match base {
        SemanticExpression::InstructionDataPointer if offset == 0 => {
            SemanticExpression::InstructionDataPointer
        }
        SemanticExpression::AccountsPointer if offset == 0 => SemanticExpression::AccountsPointer,
        SemanticExpression::Address {
            base,
            offset: inner,
        } => SemanticExpression::Address {
            base,
            offset: inner.saturating_add(offset),
        },
        _ => SemanticExpression::Address {
            base: Box::new(base),
            offset,
        },
    }
}

fn stack_role(stack_base: i64, offset: i64) -> Option<SemanticExpression> {
    match offset.saturating_sub(stack_base) {
        0 => Some(SemanticExpression::ProgramId),
        8 => Some(SemanticExpression::AccountsPointer),
        24 => Some(SemanticExpression::AccountCount),
        32 => Some(SemanticExpression::InstructionDataPointer),
        40 => Some(SemanticExpression::InstructionDataLength),
        _ => None,
    }
}

fn account_field_expression(offset: i64) -> Option<SemanticExpression> {
    if offset < 0 {
        return None;
    }
    let account = AccountReference::Input {
        index: (offset / ACCOUNT_INFO_SIZE) as usize,
    };
    let field = match offset % ACCOUNT_INFO_SIZE {
        0 => AccountField::Key,
        8 => AccountField::Lamports,
        16 => AccountField::Data,
        24 => AccountField::Owner,
        32 => AccountField::RentEpoch,
        40 => AccountField::IsSigner,
        41 => AccountField::IsWritable,
        42 => AccountField::Executable,
        _ => return None,
    };
    Some(SemanticExpression::AccountField { account, field })
}

fn collect_accounts(functions: &[SemanticFunction]) -> Vec<SemanticAccount> {
    let mut accounts: BTreeMap<AccountReference, SemanticAccount> = BTreeMap::new();
    for function in functions {
        for block in &function.blocks {
            for statement in &block.statements {
                collect_statement_accounts(statement, &mut accounts);
            }
        }
    }
    accounts.into_values().collect()
}

fn collect_statement_accounts(
    statement: &SemanticStatement,
    accounts: &mut BTreeMap<AccountReference, SemanticAccount>,
) {
    if let SemanticOperation::RequireAccount {
        account,
        constraint,
        ..
    } = &statement.operation
    {
        let item = accounts.entry(*account).or_insert_with(|| SemanticAccount {
            account: *account,
            observed_fields: Vec::new(),
            constraints: Vec::new(),
        });
        if !item.constraints.contains(constraint) {
            item.constraints.push(*constraint);
        }
    }
    visit_operation_expressions(&statement.operation, &mut |expression| {
        if let SemanticExpression::AccountField { account, field } = expression {
            let item = accounts.entry(*account).or_insert_with(|| SemanticAccount {
                account: *account,
                observed_fields: Vec::new(),
                constraints: Vec::new(),
            });
            if !item.observed_fields.contains(field) {
                item.observed_fields.push(*field);
            }
        }
    });
}

fn visit_operation_expressions(
    operation: &SemanticOperation,
    visitor: &mut impl FnMut(&SemanticExpression),
) {
    let mut visit = |expression: &SemanticExpression| visit_expression(expression, visitor);
    match operation {
        SemanticOperation::RequireAccount { expected, .. } => {
            if let Some(expected) = expected {
                visit(expected);
            }
        }
        SemanticOperation::Log { arguments, .. }
        | SemanticOperation::MemoryOperation { arguments, .. }
        | SemanticOperation::Hash { arguments, .. }
        | SemanticOperation::Syscall { arguments, .. }
        | SemanticOperation::Call { arguments, .. } => {
            for argument in arguments {
                visit(argument);
            }
        }
        SemanticOperation::Invoke {
            instruction,
            accounts,
            account_count,
            signer_seeds,
            ..
        } => {
            visit(instruction);
            visit(accounts);
            visit(account_count);
            if let Some(seeds) = signer_seeds {
                visit(seeds);
            }
        }
        SemanticOperation::DeriveProgramAddress {
            seeds,
            seed_count,
            program_id,
            ..
        } => {
            visit(seeds);
            visit(seed_count);
            visit(program_id);
        }
        SemanticOperation::ReadSysvar { destination, .. } => visit(destination),
        SemanticOperation::Branch { condition, .. } => {
            visit(&condition.left);
            visit(&condition.right);
        }
        SemanticOperation::Store { address, value, .. } => {
            visit(address);
            visit(value);
        }
        SemanticOperation::Return { value } => visit(value),
        SemanticOperation::ParseProgramInput
        | SemanticOperation::InstructionDispatch { .. }
        | SemanticOperation::AnchorError { .. }
        | SemanticOperation::Jump { .. }
        | SemanticOperation::Unknown { .. } => {}
    }
}

fn visit_expression(
    expression: &SemanticExpression,
    visitor: &mut impl FnMut(&SemanticExpression),
) {
    visitor(expression);
    match expression {
        SemanticExpression::Address { base, .. }
        | SemanticExpression::Unary { value: base, .. }
        | SemanticExpression::Cast { value: base, .. }
        | SemanticExpression::Load { address: base, .. } => visit_expression(base, visitor),
        SemanticExpression::Binary { left, right, .. } => {
            visit_expression(left, visitor);
            visit_expression(right, visitor);
        }
        SemanticExpression::FixedBytes { words, .. } => {
            for word in words {
                visit_expression(word, visitor);
            }
        }
        _ => {}
    }
}

fn infer_structures(program: &LowProgram) -> Vec<InferredStructure> {
    #[derive(Clone)]
    struct Access {
        function_start: usize,
        base: Expression,
        offset: i64,
        width: MemoryWidth,
        kind: AccessKind,
        evidence: AddressRange,
    }

    let mut accesses = Vec::new();
    for function in &program.functions {
        for block in &function.blocks {
            for instruction in &block.instructions {
                match &instruction.operation {
                    LowOperation::Load { address, width, .. } => {
                        if let Some((base, offset)) = split_address(address) {
                            accesses.push(Access {
                                function_start: function.start_pc,
                                base,
                                offset,
                                width: *width,
                                kind: AccessKind::Read,
                                evidence: instruction.address.range(),
                            });
                        }
                    }
                    LowOperation::Store { address, width, .. } => {
                        if let Some((base, offset)) = split_address(address) {
                            accesses.push(Access {
                                function_start: function.start_pc,
                                base,
                                offset,
                                width: *width,
                                kind: AccessKind::Write,
                                evidence: instruction.address.range(),
                            });
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    let mut groups: Vec<(usize, Expression, Vec<Access>)> = Vec::new();
    for access in accesses {
        if matches!(
            access.base,
            Expression::Constant { .. }
                | Expression::StackAddress { .. }
                | Expression::RodataReference { .. }
        ) || access.offset.unsigned_abs() > 4096
        {
            continue;
        }
        if let Some((_, _, group)) = groups.iter_mut().find(|(function_start, base, _)| {
            *function_start == access.function_start && *base == access.base
        }) {
            group.push(access);
        } else {
            groups.push((access.function_start, access.base.clone(), vec![access]));
        }
    }

    let mut groups = groups
        .into_iter()
        .filter_map(|(function_start, base, group)| {
            let distinct_offsets: BTreeSet<i64> =
                group.iter().map(|access| access.offset).collect();
            if distinct_offsets.len() < 2 {
                return None;
            }
            Some((function_start, base, group))
        })
        .collect::<Vec<_>>();
    groups.sort_by_key(|(_, base, group)| {
        let offsets = group
            .iter()
            .map(|access| access.offset)
            .collect::<BTreeSet<_>>();
        !probable_account_data(base, &offsets)
    });

    groups
        .into_iter()
        .take(64)
        .enumerate()
        .map(|(index, (_, base, group))| {
            let offsets = group
                .iter()
                .map(|access| access.offset)
                .collect::<BTreeSet<_>>();
            let probable_account_data = probable_account_data(&base, &offsets);
            let mut fields: BTreeMap<(i64, u8), InferredField> = BTreeMap::new();
            for access in group {
                let width = access.width.bytes();
                let field_index = fields.len();
                let field = fields
                    .entry((access.offset, width))
                    .or_insert_with(|| InferredField {
                        name: format!("field_{field_index}"),
                        offset: access.offset,
                        width,
                        probable_type: match access.width {
                            MemoryWidth::U8 => "u8_or_bool",
                            MemoryWidth::U16 => "u16",
                            MemoryWidth::U32 => "u32",
                            MemoryWidth::U64 => "u64_or_pointer",
                        }
                        .to_string(),
                        accesses: Vec::new(),
                        confidence: if probable_account_data { 0.65 } else { 0.35 },
                        evidence: Vec::new(),
                    });
                if !field.accesses.contains(&access.kind) {
                    field.accesses.push(access.kind);
                }
                field.evidence.push(access.evidence);
            }
            let mut fields = fields.into_values().collect::<Vec<_>>();
            for (field_index, field) in fields.iter_mut().enumerate() {
                field.name = format!("field_{field_index}");
            }
            InferredStructure {
                name: if probable_account_data {
                    format!("AccountType_{index}")
                } else {
                    format!("MemoryType_{index}")
                },
                probable_account_data,
                confidence: if probable_account_data { 0.65 } else { 0.35 },
                fields,
            }
        })
        .collect()
}

fn split_address(expression: &Expression) -> Option<(Expression, i64)> {
    match expression {
        Expression::Address { base, offset } => Some((base.as_ref().clone(), *offset)),
        Expression::StackAddress { .. } | Expression::RodataReference { .. } => None,
        _ => Some((expression.clone(), 0)),
    }
}

fn expression_mentions_account_data(expression: &Expression) -> bool {
    match expression {
        Expression::Unknown { reason } => reason.contains("account data"),
        Expression::Load { address, .. } => {
            matches!(address.as_ref(), Expression::Address { offset: 16, .. })
                || expression_mentions_account_data(address)
        }
        Expression::Address { base, .. }
        | Expression::Unary { value: base, .. }
        | Expression::Cast { value: base, .. } => expression_mentions_account_data(base),
        Expression::Binary { left, right, .. } => {
            expression_mentions_account_data(left) || expression_mentions_account_data(right)
        }
        _ => false,
    }
}

fn probable_account_data(base: &Expression, offsets: &BTreeSet<i64>) -> bool {
    let account_info_layout = [0, 8, 16, 24, 40, 41, 42]
        .iter()
        .all(|offset| offsets.contains(offset));
    expression_mentions_account_data(base)
        && offsets.iter().any(|offset| *offset >= ACCOUNT_INFO_SIZE)
        && !account_info_layout
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_dereferenced_account_data_field() {
        let account_data = Expression::Load {
            address: Box::new(Expression::Address {
                base: Box::new(Expression::Register {
                    register: Register(2),
                }),
                offset: 16,
            }),
            width: MemoryWidth::U64,
        };
        assert!(expression_mentions_account_data(&account_data));
        assert!(probable_account_data(
            &account_data,
            &BTreeSet::from([0, 48])
        ));
        assert!(!probable_account_data(
            &account_data,
            &BTreeSet::from([0, 8, 16, 24, 40, 41, 42])
        ));
        assert!(!expression_mentions_account_data(&Expression::Address {
            base: Box::new(Expression::Register {
                register: Register(2),
            }),
            offset: 16,
        }));
    }
}
