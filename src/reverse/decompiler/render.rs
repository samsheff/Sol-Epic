use super::low_ir::{BinaryOperator, CallTarget, ComparisonOperator, UnaryOperator};
use super::semantic::{
    AccountConstraint, AccountField, SemanticExpression, SemanticOperation, SemanticProgram,
    SemanticStatement,
};
use std::fmt::Write;

pub fn render_pseudocode(program: &SemanticProgram) -> String {
    let mut output = String::new();
    let unknown_percent = if program.total_low_operations == 0 {
        0.0
    } else {
        program.unknown_operations as f64 * 100.0 / program.total_low_operations as f64
    };
    writeln!(
        output,
        "# Sol-Azy semantic decompilation ({})",
        program.sbpf_version
    )
    .unwrap();
    writeln!(
        output,
        "# unknown low operations: {}/{} ({unknown_percent:.2}%)\n",
        program.unknown_operations, program.total_low_operations
    )
    .unwrap();

    if !program.accounts.is_empty() {
        writeln!(output, "accounts:").unwrap();
        for account in &program.accounts {
            writeln!(output, "    {}:", account_name(account.account)).unwrap();
            for constraint in &account.constraints {
                writeln!(output, "        {} = True", constraint_name(*constraint)).unwrap();
            }
            if !account.observed_fields.is_empty() {
                let fields = account
                    .observed_fields
                    .iter()
                    .map(|field| account_field_name(*field))
                    .collect::<Vec<_>>()
                    .join(", ");
                writeln!(output, "        observed = [{fields}]").unwrap();
            }
        }
        writeln!(output).unwrap();
    }

    let displayed_structures = program
        .inferred_structures
        .iter()
        .filter(|structure| structure.probable_account_data || structure.confidence >= 0.6)
        .collect::<Vec<_>>();
    if !displayed_structures.is_empty() {
        writeln!(output, "inferred_structures:").unwrap();
        for structure in displayed_structures {
            writeln!(
                output,
                "    {}:  # confidence {:.2}",
                structure.name, structure.confidence
            )
            .unwrap();
            for field in &structure.fields {
                writeln!(
                    output,
                    "        {} {} {}  # confidence {:.2}",
                    format_offset(field.offset),
                    field.probable_type,
                    field.name,
                    field.confidence
                )
                .unwrap();
            }
        }
        writeln!(output).unwrap();
    }

    let handler_targets = program
        .functions
        .iter()
        .flat_map(|function| &function.instruction_handlers)
        .map(|handler| handler.target_pc)
        .collect::<std::collections::BTreeSet<_>>();
    let mut functions = program
        .functions
        .iter()
        .filter(|function| {
            function.is_entrypoint
                || handler_targets.contains(&function.start_pc)
                || function
                    .blocks
                    .iter()
                    .flat_map(|block| &block.statements)
                    .any(|statement| {
                        matches!(
                            statement.recognizer.as_str(),
                            "program_input" | "instruction_dispatcher" | "account_constraint"
                        ) || matches!(
                            &statement.operation,
                            SemanticOperation::Invoke { .. }
                                | SemanticOperation::DeriveProgramAddress { .. }
                                | SemanticOperation::ReadSysvar { .. }
                                | SemanticOperation::Hash { .. }
                        )
                    })
        })
        .collect::<Vec<_>>();
    let omitted_functions = program.functions.len().saturating_sub(functions.len());
    if omitted_functions > 0 {
        writeln!(
            output,
            "# {omitted_functions} support-only functions omitted; see functions.json and semantic_ir.json\n"
        )
        .unwrap();
    }
    functions.sort_by_key(|function| (!function.is_entrypoint, function.start_pc));
    for function in functions {
        let semantic_only = !function.is_entrypoint
            && !handler_targets.contains(&function.start_pc)
            && !function
                .blocks
                .iter()
                .flat_map(|block| &block.statements)
                .any(|statement| statement.recognizer == "instruction_dispatcher");
        if function.is_entrypoint && function.name == "entrypoint" {
            writeln!(output, "entrypoint:").unwrap();
        } else {
            let keyword = if function.is_entrypoint {
                "entrypoint"
            } else {
                "function"
            };
            writeln!(output, "{keyword} {}:", function.name).unwrap();
        }
        if function
            .blocks
            .iter()
            .all(|block| block.statements.is_empty())
        {
            writeln!(output, "    pass\n").unwrap();
            continue;
        }
        let show_blocks = function.blocks.len() > 1;
        for block in &function.blocks {
            let statements = block
                .statements
                .iter()
                .filter(|statement| !semantic_only || statement.recognizer != "low_ir_fallback")
                .collect::<Vec<_>>();
            if statements.is_empty() {
                continue;
            }
            if show_blocks {
                writeln!(output, "    block_{}:", block.start_pc).unwrap();
            }
            let indent = if show_blocks { "        " } else { "    " };
            for statement in statements {
                render_statement(&mut output, indent, statement);
            }
        }
        writeln!(output).unwrap();
    }
    output
}

fn render_statement(output: &mut String, indent: &str, statement: &SemanticStatement) {
    match &statement.operation {
        SemanticOperation::ParseProgramInput => {
            writeln!(
                output,
                "{indent}program_id, accounts, instruction_data = parse_program_input(program_input)"
            )
            .unwrap();
        }
        SemanticOperation::InstructionDispatch {
            discriminator,
            discriminator_length,
            target_name,
            ..
        } => {
            writeln!(
                output,
                "{indent}instruction discriminator 0x{} (length={}) -> {}",
                hex_bytes(discriminator),
                discriminator_length,
                target_name
            )
            .unwrap();
        }
        SemanticOperation::RequireAccount {
            account,
            constraint,
            expected,
            error,
        } => {
            let requirement = match constraint {
                AccountConstraint::Signer => format!("{}.is_signer", account_name(*account)),
                AccountConstraint::Writable => format!("{}.is_writable", account_name(*account)),
                AccountConstraint::Executable => {
                    format!("{}.executable", account_name(*account))
                }
                AccountConstraint::Owner => format!(
                    "{}.owner == {}",
                    account_name(*account),
                    expected
                        .as_ref()
                        .map(render_expression)
                        .unwrap_or_else(|| "unknown".to_string())
                ),
                AccountConstraint::Address => format!(
                    "{}.key == {}",
                    account_name(*account),
                    expected
                        .as_ref()
                        .map(render_expression)
                        .unwrap_or_else(|| "unknown".to_string())
                ),
            };
            if let Some(error) = error {
                writeln!(output, "{indent}require {requirement} else Error({error})").unwrap();
            } else {
                writeln!(output, "{indent}require {requirement}").unwrap();
            }
        }
        SemanticOperation::Log { message, arguments } => {
            if let Some(message) = message {
                writeln!(output, "{indent}log({message:?})").unwrap();
            } else {
                writeln!(output, "{indent}log({})", render_expressions(arguments)).unwrap();
            }
        }
        SemanticOperation::MemoryOperation { name, arguments } => {
            writeln!(
                output,
                "{indent}{}({})",
                name.trim_start_matches("sol_"),
                render_expressions(arguments)
            )
            .unwrap();
        }
        SemanticOperation::Hash {
            algorithm,
            arguments,
        } => {
            writeln!(
                output,
                "{indent}hash_{algorithm}({})",
                render_expressions(arguments)
            )
            .unwrap();
        }
        SemanticOperation::Invoke {
            signed,
            instruction,
            accounts,
            account_count,
            signer_seeds,
        } => {
            let name = if *signed { "invoke_signed" } else { "invoke" };
            writeln!(output, "{indent}{name}(").unwrap();
            writeln!(
                output,
                "{indent}    instruction={},",
                render_expression(instruction)
            )
            .unwrap();
            writeln!(
                output,
                "{indent}    accounts={},",
                render_expression(accounts)
            )
            .unwrap();
            writeln!(
                output,
                "{indent}    account_count={},",
                render_expression(account_count)
            )
            .unwrap();
            if let Some(seeds) = signer_seeds {
                writeln!(
                    output,
                    "{indent}    signer_seeds={},",
                    render_expression(seeds)
                )
                .unwrap();
            }
            writeln!(output, "{indent})").unwrap();
        }
        SemanticOperation::DeriveProgramAddress {
            find_bump,
            seeds,
            seed_count,
            program_id,
        } => {
            let name = if *find_bump { "find_pda" } else { "derive_pda" };
            writeln!(
                output,
                "{indent}{name}(seeds={}, seed_count={}, program_id={})",
                render_expression(seeds),
                render_expression(seed_count),
                render_expression(program_id)
            )
            .unwrap();
        }
        SemanticOperation::ReadSysvar { name, destination } => {
            writeln!(
                output,
                "{indent}{} = sysvar.{}",
                render_expression(destination),
                name
            )
            .unwrap();
        }
        SemanticOperation::AnchorError { code, name } => {
            writeln!(output, "{indent}raise AnchorError::{name}({code})").unwrap();
        }
        SemanticOperation::Syscall { name, arguments } => {
            writeln!(
                output,
                "{indent}syscall {}({})",
                name,
                render_expressions(arguments)
            )
            .unwrap();
        }
        SemanticOperation::Branch {
            condition,
            taken,
            fallthrough,
        } => {
            writeln!(
                output,
                "{indent}if {}: goto block_{} else block_{}",
                render_condition(condition),
                taken,
                fallthrough
            )
            .unwrap();
        }
        SemanticOperation::Jump { target } => {
            writeln!(output, "{indent}goto block_{target}").unwrap();
        }
        SemanticOperation::Call { target, arguments } => {
            writeln!(
                output,
                "{indent}unknown_call {}({})",
                render_call_target(target),
                render_expressions(arguments)
            )
            .unwrap();
        }
        SemanticOperation::Store {
            address,
            value,
            width,
        } => {
            writeln!(
                output,
                "{indent}store{}({}, {})",
                width.bytes() * 8,
                render_expression(address),
                render_expression(value)
            )
            .unwrap();
        }
        SemanticOperation::Return { value } => {
            if is_constant(value, 0) {
                writeln!(output, "{indent}return SUCCESS").unwrap();
            } else if let SemanticExpression::Constant { value, .. } = value {
                writeln!(output, "{indent}return Error({value})").unwrap();
            } else {
                writeln!(output, "{indent}return {}", render_expression(value)).unwrap();
            }
        }
        SemanticOperation::Unknown {
            opcode,
            destination,
            source,
            offset,
            immediate,
        } => {
            writeln!(
                output,
                "{indent}unknown_operation(opcode={opcode:#x}, dst=r{}, src=r{}, off={}, imm={})",
                destination.0, source.0, offset, immediate
            )
            .unwrap();
        }
    }
    if let (Some(first), Some(last)) = (statement.evidence.first(), statement.evidence.last()) {
        writeln!(
            output,
            "{indent}# evidence: {:#x}..{:#x}; confidence: {:.2}; {}",
            first.start, last.end, statement.confidence, statement.recognizer
        )
        .unwrap();
    }
}

fn render_condition(condition: &super::semantic::SemanticCondition) -> String {
    let operator = match condition.operator {
        ComparisonOperator::Equal => "==",
        ComparisonOperator::NotEqual => "!=",
        ComparisonOperator::GreaterThan => ">",
        ComparisonOperator::GreaterOrEqual => ">=",
        ComparisonOperator::LessThan => "<",
        ComparisonOperator::LessOrEqual => "<=",
        ComparisonOperator::SignedGreaterThan => "> signed",
        ComparisonOperator::SignedGreaterOrEqual => ">= signed",
        ComparisonOperator::SignedLessThan => "< signed",
        ComparisonOperator::SignedLessOrEqual => "<= signed",
        ComparisonOperator::BitSet => "bitset",
    };
    format!(
        "{} {} {}",
        render_expression(&condition.left),
        operator,
        render_expression(&condition.right)
    )
}

pub fn render_expression(expression: &SemanticExpression) -> String {
    match expression {
        SemanticExpression::Unknown { reason } => format!("unknown<{reason}>"),
        SemanticExpression::Constant {
            value,
            signed_value,
        } => signed_value
            .filter(|signed| *signed < 0)
            .map(|signed| signed.to_string())
            .unwrap_or_else(|| value.to_string()),
        SemanticExpression::Register { register } => format!("r{}", register.0),
        SemanticExpression::Stack { offset } => format!("stack[{}]", format_offset(*offset)),
        SemanticExpression::Rodata {
            address,
            string: Some(string),
        } => format!("{string:?}@{address:#x}"),
        SemanticExpression::Rodata {
            address,
            string: None,
        } => format!("rodata[{address:#x}]"),
        SemanticExpression::ProgramInput => "program_input".to_string(),
        SemanticExpression::ProgramId => "program_id".to_string(),
        SemanticExpression::AccountsPointer => "accounts".to_string(),
        SemanticExpression::AccountCount => "accounts.length".to_string(),
        SemanticExpression::InstructionDataPointer => "instruction_data".to_string(),
        SemanticExpression::InstructionDataLength => "instruction_data.length".to_string(),
        SemanticExpression::InstructionData { offset, width } => {
            format!("load{}(instruction_data[{offset:#x}])", width.bytes() * 8)
        }
        SemanticExpression::AccountField { account, field } => {
            format!("{}.{}", account_name(*account), account_field_name(*field))
        }
        SemanticExpression::FixedBytes { byte_length, words } => {
            let bytes = words
                .iter()
                .map(|word| match word {
                    SemanticExpression::Constant { value, .. } => Some(value.to_le_bytes()),
                    _ => None,
                })
                .collect::<Option<Vec<_>>>()
                .map(|words| words.into_iter().flatten().collect::<Vec<_>>());
            if let Some(bytes) = bytes.filter(|bytes| bytes.len() == *byte_length) {
                format!("0x{}", hex::encode(bytes))
            } else {
                format!(
                    "bytes{}({})",
                    byte_length,
                    words
                        .iter()
                        .map(render_expression)
                        .collect::<Vec<_>>()
                        .join(", ")
                )
            }
        }
        SemanticExpression::Address { base, offset } => {
            if *offset == 0 {
                render_expression(base)
            } else {
                format!("({} {})", render_expression(base), format_offset(*offset))
            }
        }
        SemanticExpression::Binary {
            operator,
            left,
            right,
            ..
        } => format!(
            "({} {} {})",
            render_expression(left),
            binary_operator(*operator),
            render_expression(right)
        ),
        SemanticExpression::Unary {
            operator, value, ..
        } => match operator {
            UnaryOperator::Negate => format!("-{}", render_expression(value)),
            UnaryOperator::ByteSwap => format!("byteswap({})", render_expression(value)),
        },
        SemanticExpression::Cast {
            value,
            width,
            signed,
        } => format!(
            "{}{}({})",
            if *signed { "i" } else { "u" },
            width,
            render_expression(value)
        ),
        SemanticExpression::Load { address, width } => {
            format!("load{}({})", width.bytes() * 8, render_expression(address))
        }
        SemanticExpression::CallResult { vm_address } => {
            format!("call_result_{vm_address:x}")
        }
        SemanticExpression::Phi { block, register } => register
            .map(|register| format!("phi_block_{block}_r{}", register.0))
            .unwrap_or_else(|| format!("phi_block_{block}")),
    }
}

fn render_expressions(expressions: &[SemanticExpression]) -> String {
    expressions
        .iter()
        .map(render_expression)
        .collect::<Vec<_>>()
        .join(", ")
}

fn render_call_target(target: &CallTarget) -> String {
    match target {
        CallTarget::Function { name, .. } => name.clone(),
        CallTarget::Unknown { key } => format!("function_{key}"),
        CallTarget::Indirect { register } => format!("r{}", register.0),
    }
}

fn binary_operator(operator: BinaryOperator) -> &'static str {
    match operator {
        BinaryOperator::Add => "+",
        BinaryOperator::Subtract => "-",
        BinaryOperator::Multiply => "*",
        BinaryOperator::Divide => "/",
        BinaryOperator::Modulo => "%",
        BinaryOperator::BitAnd => "&",
        BinaryOperator::BitOr => "|",
        BinaryOperator::BitXor => "^",
        BinaryOperator::ShiftLeft => "<<",
        BinaryOperator::ShiftRight => ">>",
        BinaryOperator::ArithmeticShiftRight => ">> signed",
    }
}

fn account_field_name(field: AccountField) -> &'static str {
    match field {
        AccountField::Key => "key",
        AccountField::Lamports => "lamports",
        AccountField::Data => "data",
        AccountField::Owner => "owner",
        AccountField::RentEpoch => "rent_epoch",
        AccountField::IsSigner => "is_signer",
        AccountField::IsWritable => "is_writable",
        AccountField::Executable => "executable",
    }
}

fn account_name(account: super::semantic::AccountReference) -> String {
    match account {
        super::semantic::AccountReference::Input { index } => format!("account_{index}"),
        super::semantic::AccountReference::FunctionArgument { register } => {
            format!("account_arg_r{}", register.0)
        }
    }
}

fn constraint_name(constraint: AccountConstraint) -> &'static str {
    match constraint {
        AccountConstraint::Signer => "signer",
        AccountConstraint::Writable => "writable",
        AccountConstraint::Executable => "executable",
        AccountConstraint::Owner => "owner_checked",
        AccountConstraint::Address => "address_checked",
    }
}

fn is_constant(expression: &SemanticExpression, expected: u64) -> bool {
    matches!(expression, SemanticExpression::Constant { value, .. } if *value == expected)
}

fn hex_bytes(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn format_offset(offset: i64) -> String {
    if offset < 0 {
        format!("-{:#x}", offset.unsigned_abs())
    } else {
        format!("+{offset:#x}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_semantic_account_fields() {
        assert_eq!(
            render_expression(&SemanticExpression::AccountField {
                account: super::super::semantic::AccountReference::Input { index: 2 },
                field: AccountField::IsSigner,
            }),
            "account_2.is_signer"
        );
    }
}
