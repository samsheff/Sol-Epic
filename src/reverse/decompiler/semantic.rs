use super::low_ir::{
    AddressRange, BinaryOperator, CallTarget, ComparisonOperator, Expression, LowFunction,
    LowInstruction, LowOperation, LowProgram, MemoryWidth, Register, UnaryOperator, ValueLocation,
};
use super::recognizers::{default_recognizers, lift_syscall, Recognition, RecognizerContext};
use super::summary::{summarize, FunctionEffects, HandlerEffects, OperationCounts};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const SEMANTIC_IR_SCHEMA_VERSION: u32 = 2;
pub const ACCOUNT_INFO_SIZE: i64 = 48;

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AccountReference {
    Input {
        index: usize,
    },
    FunctionArgument {
        function_pc: usize,
        register: Register,
    },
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
        /// Reference the original read, even if memory has changed since.
        pc: usize,
        address: Box<SemanticExpression>,
        width: MemoryWidth,
    },
    Definition {
        pc: usize,
        register: Register,
    },
    CallResult {
        pc: usize,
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

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HandlerTarget {
    #[default]
    Function,
    InlineBlock,
}

/// Why a comparison was interpreted as dispatch. Only AnchorHash verifies
/// a source-level instruction name against the observed discriminator.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DispatchBasis {
    AnchorHash,
    InstructionLog,
    DecodedVariant,
    MergedVariant,
    CheckedVariant,
    FormattedEnum,
    SplInterface,
    AnchorSibling,
    InstructionData,
    #[default]
    ComparisonChain,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AnnotationKind {
    CpiRequest {
        request: Box<super::summary::Invocation>,
    },
    ParseProgramInput,
    /// Anchor reserves these dispatch cases. Their match arms may be
    /// inlined, disabled, or call a generic error constructor.
    FrameworkDispatch {
        discriminator: Vec<u8>,
        name: String,
        match_block: usize,
    },
    /// A wire tag decoded into an enum before a second dispatch.
    InstructionDecode {
        discriminator: Vec<u8>,
        match_block: usize,
        /// A concrete enum word, if the implementation uses one.
        variant: Option<u64>,
        dispatch_branch_pc: usize,
    },
    InstructionDispatch {
        #[serde(default)]
        match_block: usize,
        #[serde(default)]
        target_kind: HandlerTarget,
        #[serde(default)]
        basis: DispatchBasis,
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
    AnchorError {
        code: u64,
        name: String,
        source: Option<SourceLocation>,
    },
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct SourceLocation {
    pub file: String,
    pub line: u64,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(untagged)]
pub enum ArithmeticOperator {
    Binary(BinaryOperator),
    Unary(UnaryOperator),
}

impl ArithmeticOperator {
    pub(super) fn name(self) -> &'static str {
        use ArithmeticOperator::*;
        match self {
            Binary(BinaryOperator::Add) => "add",
            Binary(BinaryOperator::Subtract) => "sub",
            Binary(BinaryOperator::Multiply) => "mul",
            Binary(BinaryOperator::UnsignedMultiplyHigh) => "uhmul",
            Binary(BinaryOperator::SignedMultiplyHigh) => "shmul",
            Binary(BinaryOperator::Divide) => "div",
            Binary(BinaryOperator::SignedDivide) => "sdiv",
            Binary(BinaryOperator::Modulo) => "mod",
            Binary(BinaryOperator::SignedModulo) => "srem",
            Binary(BinaryOperator::BitAnd) => "and",
            Binary(BinaryOperator::BitOr) => "or",
            Binary(BinaryOperator::HighOr) => "hor",
            Binary(BinaryOperator::BitXor) => "xor",
            Binary(BinaryOperator::ShiftLeft) => "lsh",
            Binary(BinaryOperator::ShiftRight) => "rsh",
            Binary(BinaryOperator::ArithmeticShiftRight) => "arsh",
            Unary(UnaryOperator::Negate) => "neg",
            Unary(UnaryOperator::ByteSwap) => "be",
            Unary(UnaryOperator::LittleEndian) => "le",
        }
    }

    pub(super) fn mnemonic(self, width: u8, version: &str) -> String {
        let prefix = match (version, self) {
            ("V2", Self::Binary(BinaryOperator::Multiply)) => "lmul",
            ("V2", Self::Binary(BinaryOperator::Divide)) => "udiv",
            ("V2", Self::Binary(BinaryOperator::Modulo)) => "urem",
            _ => self.name(),
        };
        format!("{prefix}{width}")
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SemanticOperation {
    /// The operands come from the decoded instruction, even if propagation
    /// folded the result, replaced it by an address or simplified a cast.
    Arithmetic {
        destination: Register,
        operator: ArithmeticOperator,
        width: u8,
        operands: Vec<Expression>,
        result: SemanticExpression,
    },
    Assign {
        destination: Register,
        value: SemanticExpression,
    },
    Load {
        destination: Register,
        address: SemanticExpression,
        width: MemoryWidth,
        value: SemanticExpression,
    },
    Log {
        name: String,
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
        name: String,
        signed: Option<bool>,
        instruction: SemanticExpression,
        accounts: SemanticExpression,
        account_count: SemanticExpression,
        signer_seeds: Option<SemanticExpression>,
        signer_seed_count: SemanticExpression,
        decoded: Option<Box<super::cpi::CpiInstruction>>,
    },
    DeriveProgramAddress {
        find_bump: bool,
        seeds: SemanticExpression,
        seed_count: SemanticExpression,
        program_id: SemanticExpression,
        destination: SemanticExpression,
        bump_destination: Option<SemanticExpression>,
    },
    ReadSysvar {
        name: String,
        destination: SemanticExpression,
        arguments: Vec<SemanticExpression>,
    },
    SetReturnData {
        data: SemanticExpression,
        length: SemanticExpression,
    },
    GetReturnData {
        destination: SemanticExpression,
        capacity: SemanticExpression,
        program_id_destination: SemanticExpression,
    },
    Syscall {
        name: String,
        arguments: Vec<SemanticExpression>,
    },
    Terminate {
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
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target_value: Option<Box<SemanticExpression>>,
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
pub struct SemanticAnnotation {
    pub block: usize,
    pub operation: AnnotationKind,
    pub confidence: f32,
    pub recognizer: String,
    pub evidence: Vec<AddressRange>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct SemanticStatement {
    pub block: usize,
    pub pc: usize,
    pub opcode: u8,
    pub assembly: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub syscall_hash: Option<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub annotations: Vec<SemanticAnnotation>,
    pub operation: SemanticOperation,
    pub confidence: f32,
    pub recognizer: String,
    pub evidence: Vec<AddressRange>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct SemanticPhiSource {
    pub block: Option<usize>,
    pub value: SemanticExpression,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct SemanticPhi {
    pub register: Register,
    pub sources: Vec<SemanticPhiSource>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct SemanticBlock {
    pub start_pc: usize,
    pub predecessors: Vec<usize>,
    pub successors: Vec<usize>,
    pub phis: Vec<SemanticPhi>,
    pub statements: Vec<SemanticStatement>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct SemanticFunction {
    pub start_pc: usize,
    pub name: String,
    pub is_entrypoint: bool,
    pub instruction_handlers: Vec<InstructionHandler>,
    /// Branch PCs in the program-wide index which this function implements.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub handler_branch_pcs: Vec<usize>,
    pub effects: FunctionEffects,
    pub blocks: Vec<SemanticBlock>,
    pub total_low_operations: usize,
    pub unknown_operations: usize,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct InstructionHandler {
    #[serde(default)]
    pub dispatcher_pc: usize,
    #[serde(default)]
    pub branch_pc: usize,
    #[serde(default)]
    pub match_block: usize,
    #[serde(default)]
    pub target_kind: HandlerTarget,
    #[serde(default)]
    pub basis: DispatchBasis,
    pub effects: Option<HandlerEffects>,
    pub discriminator: Vec<u8>,
    pub discriminator_length: u8,
    pub target_pc: usize,
    pub target_name: String,
    pub confidence: f32,
    pub evidence: Vec<AddressRange>,
}

impl InstructionHandler {
    pub(super) fn implementation_pc(&self) -> usize {
        match self.target_kind {
            HandlerTarget::Function => self.target_pc,
            HandlerTarget::InlineBlock => self.dispatcher_pc,
        }
    }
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
    pub function_pc: usize,
    pub base: Expression,
    pub probable_account_data: bool,
    pub confidence: f32,
    pub fields: Vec<InferredField>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct SemanticProgram {
    pub counts: OperationCounts,
    pub text_vm_address: u64,
    pub schema_version: u32,
    pub sbpf_version: String,
    pub entrypoint_pc: usize,
    #[serde(default)]
    pub instruction_handlers: Vec<InstructionHandler>,
    /// A starting point when there is no identified discriminator.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entrypoint_effects: Option<HandlerEffects>,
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
    /// Branch PCs in the program-wide index which this function implements.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub handler_branch_pcs: Vec<usize>,
    pub effects: FunctionEffects,
    pub total_low_operations: usize,
    pub unknown_operations: usize,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct FunctionIndex {
    pub counts: OperationCounts,
    pub sbpf_version: String,
    pub entrypoint_pc: usize,
    #[serde(default)]
    pub instruction_handlers: Vec<InstructionHandler>,
    /// A starting point when there is no identified discriminator.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entrypoint_effects: Option<HandlerEffects>,
    pub text_vm_address: u64,
    pub schema_version: u32,
    pub functions: Vec<FunctionSummary>,
}

impl SemanticProgram {
    pub fn function_index(&self) -> FunctionIndex {
        FunctionIndex {
            counts: self.counts.clone(),
            sbpf_version: self.sbpf_version.clone(),
            entrypoint_pc: self.entrypoint_pc,
            instruction_handlers: self.instruction_handlers.clone(),
            entrypoint_effects: self.entrypoint_effects.clone(),
            text_vm_address: self.text_vm_address,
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
                    handler_branch_pcs: function.handler_branch_pcs.clone(),
                    effects: function.effects.clone(),
                    total_low_operations: function.total_low_operations,
                    unknown_operations: function.unknown_operations,
                })
                .collect(),
        }
    }
}

#[cfg(test)]
pub fn build_semantic_ir(
    program: &LowProgram,
    rodata_bytes: &[u8],
    rodata_vm_address: u64,
) -> SemanticProgram {
    build_from_context(&RecognizerContext {
        program,
        rodata_bytes,
        rodata_vm_address,
        input_layouts: &super::recognizers::program_input_layouts(program),
    })
}

pub(super) fn build_from_context(context: &RecognizerContext) -> SemanticProgram {
    let program = context.program;
    let recognizers = default_recognizers(context);
    let mut functions = Vec::new();

    for function in &program.functions {
        let mut matches = Vec::new();
        for recognizer in &recognizers {
            matches.extend(recognizer.recognize(context, function));
        }
        functions.push(build_semantic_function(context, function, matches));
    }

    let (counts, entrypoint_effects) = summarize(&mut functions);
    let instruction_handlers = functions
        .iter()
        .flat_map(|f| &f.instruction_handlers)
        .cloned()
        .collect();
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
        counts,
        text_vm_address: program.text_vm_address,
        schema_version: SEMANTIC_IR_SCHEMA_VERSION,
        sbpf_version: program.sbpf_version.clone(),
        entrypoint_pc: program.entrypoint_pc,
        instruction_handlers,
        entrypoint_effects,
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
    // Inferences annotate the first piece of evidence. They must never consume
    // a branch, call, store, or any of the other instructions they explain.
    let mut annotations: BTreeMap<usize, Vec<SemanticAnnotation>> = BTreeMap::new();
    let mut instruction_handlers = Vec::new();
    for recognition in matches {
        let annotation = recognition.statement;
        let pc = recognition.pc;
        if let AnnotationKind::InstructionDispatch {
            match_block,
            target_kind,
            basis,
            discriminator,
            discriminator_length,
            target_pc,
            target_name,
        } = &annotation.operation
        {
            instruction_handlers.push(InstructionHandler {
                dispatcher_pc: function.start_pc,
                branch_pc: pc,
                match_block: *match_block,
                target_kind: *target_kind,
                basis: *basis,
                effects: None,
                discriminator: discriminator.clone(),
                discriminator_length: *discriminator_length,
                target_pc: *target_pc,
                target_name: target_name.clone(),
                confidence: annotation.confidence,
                evidence: annotation.evidence.clone(),
            });
        }
        annotations.entry(pc).or_default().push(annotation);
    }

    let mut blocks = Vec::new();
    let mut total_low_operations = 0;
    let mut unknown_operations = 0;
    for block in &function.blocks {
        let mut statements = Vec::with_capacity(block.instructions.len());
        for instruction in &block.instructions {
            let pc = instruction.address.pc;
            let operation = lift_operation(context, function, instruction);
            total_low_operations += 1;
            unknown_operations +=
                usize::from(matches!(operation, SemanticOperation::Unknown { .. }));
            let syscall_hash = match instruction.raw_operation {
                LowOperation::Syscall { hash, .. } => Some(hash),
                _ => None,
            };
            statements.push(SemanticStatement {
                block: block.start_pc,
                pc,
                opcode: instruction.opcode,
                assembly: instruction.assembly.clone(),
                syscall_hash,
                annotations: annotations.remove(&pc).unwrap_or_default(),
                operation,
                confidence: 1.0,
                recognizer: if syscall_hash.is_some() {
                    "solana_syscall"
                } else {
                    "low_ir"
                }
                .into(),
                evidence: vec![instruction.range()],
            });
        }
        let phis = block
            .phis
            .iter()
            .filter_map(|phi| {
                let ValueLocation::Register { register } = phi.location else {
                    return None;
                };
                Some(SemanticPhi {
                    register,
                    sources: phi
                        .sources
                        .iter()
                        .map(|source| SemanticPhiSource {
                            block: source.block,
                            value: semantic_expression(context, function, &source.value),
                        })
                        .collect(),
                })
            })
            .collect();
        blocks.push(SemanticBlock {
            start_pc: block.start_pc,
            predecessors: block.predecessors.clone(),
            successors: block.successors.clone(),
            phis,
            statements,
        });
    }

    SemanticFunction {
        start_pc: function.start_pc,
        name: function.name.clone(),
        is_entrypoint: function.is_entrypoint,
        instruction_handlers,
        handler_branch_pcs: Vec::new(),
        effects: FunctionEffects::from_blocks(function.start_pc, &blocks),
        blocks,
        total_low_operations,
        unknown_operations,
    }
}

fn lift_operation(
    context: &RecognizerContext,
    function: &LowFunction,
    instruction: &LowInstruction,
) -> SemanticOperation {
    let lift = |expr: &Expression| semantic_expression(context, function, expr);
    match &instruction.operation {
        LowOperation::Assign { destination, value } => {
            let result = lift(value);
            match &instruction.raw_operation {
                LowOperation::Assign {
                    value:
                        Expression::Binary {
                            operator,
                            width,
                            left,
                            right,
                        },
                    ..
                } => SemanticOperation::Arithmetic {
                    destination: *destination,
                    operator: ArithmeticOperator::Binary(*operator),
                    width: *width,
                    operands: vec![*left.clone(), *right.clone()],
                    result,
                },
                LowOperation::Assign {
                    value:
                        Expression::Unary {
                            operator,
                            width,
                            value,
                        },
                    ..
                } => SemanticOperation::Arithmetic {
                    destination: *destination,
                    operator: ArithmeticOperator::Unary(*operator),
                    width: *width,
                    operands: vec![*value.clone()],
                    result,
                },
                // A forwarded stack reload still performed a read.
                LowOperation::Load { width, address, .. } => {
                    let address = instruction
                        .uses
                        .iter()
                        .find_map(|usage| match usage.resource {
                            ValueLocation::Stack { offset } => {
                                Some(SemanticExpression::Stack { offset })
                            }
                            _ => None,
                        })
                        .unwrap_or_else(|| lift(address));
                    SemanticOperation::Load {
                        destination: *destination,
                        address,
                        width: *width,
                        value: result,
                    }
                }
                _ => SemanticOperation::Assign {
                    destination: *destination,
                    value: result,
                },
            }
        }
        LowOperation::Load {
            destination,
            address,
            width,
        } => SemanticOperation::Load {
            destination: *destination,
            address: lift(address),
            width: *width,
            value: lift(&Expression::Load {
                pc: instruction.address.pc,
                address: Box::new(address.clone()),
                width: *width,
            }),
        },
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
            target,
            target_value,
            arguments,
            ..
        } => SemanticOperation::Call {
            target: target.clone(),
            target_value: target_value.as_deref().map(lift).map(Box::new),
            arguments: arguments.iter().map(lift).collect(),
        },
        LowOperation::Syscall {
            name, arguments, ..
        } => lift_syscall(
            context,
            function,
            instruction.address.pc,
            name,
            arguments,
            arguments.iter().map(lift).collect(),
        ),
        LowOperation::Store {
            address,
            value,
            width,
        } => SemanticOperation::Store {
            address: lift(address),
            value: lift(value),
            width: *width,
        },
        LowOperation::Return { value } => SemanticOperation::Return { value: lift(value) },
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
    }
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
    if let Some(role) = context
        .input_layouts
        .get(&function.start_pc)
        .and_then(|l| l.role(expression))
    {
        return role;
    }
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
        // A printable byte in an integer or key is not evidence of a string.
        // Only decode text where the consumer supplies a length (e.g. sol_log_).
        Expression::RodataReference { address } => SemanticExpression::Rodata { address: *address },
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
        Expression::Load { pc, address, width } => {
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
                SemanticExpression::AccountsPointer if *width == MemoryWidth::U64 => {
                    account_field_expression(0, *width).unwrap()
                }
                SemanticExpression::Address { base, offset }
                    if matches!(base.as_ref(), SemanticExpression::AccountsPointer) =>
                {
                    account_field_expression(offset, *width).unwrap_or(SemanticExpression::Load {
                        pc: *pc,
                        address: Box::new(SemanticExpression::Address { base, offset }),
                        width: *width,
                    })
                }
                _ => SemanticExpression::Load {
                    pc: *pc,
                    address: Box::new(address),
                    width: *width,
                },
            }
        }
        Expression::Definition { address, register } => SemanticExpression::Definition {
            pc: address.pc,
            register: *register,
        },
        Expression::CallResult { address } => SemanticExpression::CallResult {
            pc: address.pc,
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

fn account_field_expression(offset: i64, width: MemoryWidth) -> Option<SemanticExpression> {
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
    let expected_width = match field {
        AccountField::IsSigner | AccountField::IsWritable | AccountField::Executable => {
            MemoryWidth::U8
        }
        _ => MemoryWidth::U64,
    };
    (width == expected_width).then_some(SemanticExpression::AccountField { account, field })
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
    for annotation in &statement.annotations {
        let AnnotationKind::RequireAccount {
            account,
            constraint,
            ..
        } = &annotation.operation
        else {
            continue;
        };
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
        SemanticOperation::Arithmetic { result, .. } => visit(result),
        SemanticOperation::Assign { value, .. } => visit(value),
        SemanticOperation::Load { address, value, .. } => {
            visit(address);
            visit(value);
        }
        SemanticOperation::SetReturnData { data, length } => {
            visit(data);
            visit(length);
        }
        SemanticOperation::GetReturnData {
            destination,
            capacity,
            program_id_destination,
        } => {
            visit(destination);
            visit(capacity);
            visit(program_id_destination);
        }
        SemanticOperation::Log { arguments, .. }
        | SemanticOperation::MemoryOperation { arguments, .. }
        | SemanticOperation::Hash { arguments, .. }
        | SemanticOperation::ReadSysvar { arguments, .. }
        | SemanticOperation::Terminate { arguments, .. }
        | SemanticOperation::Syscall { arguments, .. } => {
            for argument in arguments {
                visit(argument);
            }
        }
        SemanticOperation::Call {
            target_value,
            arguments,
            ..
        } => {
            if let Some(target) = target_value {
                visit(target);
            }
            for argument in arguments {
                visit(argument);
            }
        }
        SemanticOperation::Invoke {
            instruction,
            accounts,
            account_count,
            signer_seeds,
            signer_seed_count,
            ..
        } => {
            visit(instruction);
            visit(accounts);
            visit(account_count);
            visit(signer_seed_count);
            if let Some(seeds) = signer_seeds {
                visit(seeds);
            }
        }
        SemanticOperation::DeriveProgramAddress {
            seeds,
            seed_count,
            program_id,
            destination,
            bump_destination,
            ..
        } => {
            visit(seeds);
            visit(seed_count);
            visit(program_id);
            visit(destination);
            if let Some(bump) = bump_destination {
                visit(bump);
            }
        }
        SemanticOperation::Branch { condition, .. } => {
            visit(&condition.left);
            visit(&condition.right);
        }
        SemanticOperation::Store { address, value, .. } => {
            visit(address);
            visit(value);
        }
        SemanticOperation::Return { value } => visit(value),
        SemanticOperation::Jump { .. } | SemanticOperation::Unknown { .. } => {}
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
                                evidence: instruction.range(),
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
                                evidence: instruction.range(),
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
        .map(|(index, (function_pc, base, group))| {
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
                function_pc,
                base,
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
            pc: 1,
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
