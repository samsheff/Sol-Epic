use super::cpi::{CpiAction, CpiInstruction, TokenTransferKind};
use super::low_ir::{CallTarget, ComparisonOperator, Expression};
use super::semantic::{
    AccountConstraint, AccountField, AnnotationKind, ArithmeticOperator, DispatchBasis,
    HandlerTarget, SemanticAnnotation, SemanticExpression, SemanticOperation, SemanticProgram,
    SemanticStatement,
};
use super::summary::{HandlerEffects, Invocation, OperationCounts};
use std::{collections::BTreeMap, fmt::Write};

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

    let counts = &program.counts;
    writeln!(
        output,
        "# [pc] is an instruction slot, VM address = {:#x} + pc * 8",
        program.text_vm_address
    )
    .unwrap();
    writeln!(
        output,
        "# entry_rN is a function input. read_PC refers to the value read at that slot."
    )
    .unwrap();
    writeln!(
        output,
        "# call_result_PC is r0 after the call at that slot."
    )
    .unwrap();
    writeln!(
        output,
        "# Static totals include pointer arithmetic and shared helpers."
    )
    .unwrap();
    writeln!(output, "# {}", render_counts(counts)).unwrap();
    writeln!(
        output,
        "# Unknown syscalls = {}. Transfer requests can fail or be skipped at runtime.",
        counts.unknown_syscalls
    )
    .unwrap();

    let mut handler_names: BTreeMap<usize, Vec<&str>> = BTreeMap::new();
    let mut inline_names: BTreeMap<usize, Vec<&str>> = BTreeMap::new();
    if let Some(effects) = &program.entrypoint_effects {
        writeln!(
            output,
            "\n# No instruction discriminator identified. Start at entrypoint pc {}.",
            program.entrypoint_pc
        )
        .unwrap();
        writeln!(
            output,
            "# Reachable from entrypoint: {}",
            render_counts(&effects.reachable)
        )
        .unwrap();
        render_invocations(&mut output, effects);
    }
    for (index, handler) in program.instruction_handlers.iter().enumerate() {
        if index == 0 {
            writeln!(
                output,
                "\n# Reachable counts include the handler and each resolved helper once."
            )
            .unwrap();
            writeln!(output, "handlers:").unwrap();
        }
        let (names, kind) = match handler.target_kind {
            HandlerTarget::Function => (&mut handler_names, "function"),
            HandlerTarget::InlineBlock => (&mut inline_names, "inline block"),
        };
        names
            .entry(handler.target_pc)
            .or_default()
            .push(&handler.target_name);
        let basis = match handler.basis {
            DispatchBasis::AnchorHash => "verified Anchor hash",
            DispatchBasis::InstructionLog => "instruction log",
            DispatchBasis::DecodedVariant => "decoded variant and log",
            DispatchBasis::MergedVariant => "merged enum variant",
            DispatchBasis::CheckedVariant => "checked decoder result",
            DispatchBasis::SplInterface => "SPL interface and log",
            DispatchBasis::FormattedEnum => "enum formatter table",
            DispatchBasis::AnchorSibling => "Anchor sibling",
            DispatchBasis::InstructionData => "instruction data",
            DispatchBasis::ComparisonChain => "comparison chain",
        };
        writeln!(
            output,
            "    {} (0x{}) -> {kind} pc {}  # dispatcher {}, branch {}, match block {}, {basis}, confidence {:.2}",
            handler.target_name,
            hex_bytes(&handler.discriminator),
            handler.target_pc, handler.dispatcher_pc, handler.branch_pc, handler.match_block, handler.confidence
        )
        .unwrap();
        if let Some(effects) = &handler.effects {
            writeln!(output, "        direct: {}", render_counts(&effects.direct)).unwrap();
            writeln!(
                output,
                "        reachable: {} function{}, {}",
                effects.reachable_function_count,
                plural(effects.reachable_function_count),
                render_counts(&effects.reachable)
            )
            .unwrap();
            render_invocations(&mut output, effects);
        }
    }
    writeln!(output).unwrap();

    if !program.accounts.is_empty() {
        writeln!(output, "accounts:").unwrap();
        for account in &program.accounts {
            writeln!(output, "    {}:", account_name(account.account)).unwrap();
            if !account.constraints.is_empty() {
                let names = account
                    .constraints
                    .iter()
                    .map(|c| constraint_name(*c))
                    .collect::<Vec<_>>()
                    .join(", ");
                writeln!(output, "        inferred_checks = [{names}]").unwrap();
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

    let mut functions = program.functions.iter().collect::<Vec<_>>();
    functions.sort_by_key(|function| {
        (
            !function.is_entrypoint,
            function.handler_branch_pcs.is_empty(),
            function.start_pc,
        )
    });
    for function in functions {
        let title = if function.is_entrypoint {
            "entrypoint".into()
        } else {
            format!("function {}", function.name)
        };
        let names = handler_names
            .get(&function.start_pc)
            .map(|names| format!(" ({})", names.join(", ")))
            .unwrap_or_default();
        writeln!(output, "{title}:  # pc {}{names}", function.start_pc).unwrap();
        for block in &function.blocks {
            let names = inline_names
                .get(&block.start_pc)
                .map(|names| format!("  # inline handler ({})", names.join(", ")))
                .unwrap_or_default();
            writeln!(output, "    block_{}:{names}", block.start_pc).unwrap();
            for phi in &block.phis {
                let sources = phi
                    .sources
                    .iter()
                    .map(|source| {
                        let origin = source
                            .block
                            .map(|pc| format!("block_{pc}"))
                            .unwrap_or_else(|| "entry".into());
                        format!("{origin}: {}", render_expression(&source.value))
                    })
                    .collect::<Vec<_>>()
                    .join(", ");
                writeln!(
                    output,
                    "        phi_block_{}_r{} = phi({sources})",
                    block.start_pc, phi.register.0
                )
                .unwrap();
            }
            for statement in &block.statements {
                for annotation in &statement.annotations {
                    render_annotation(&mut output, annotation);
                }
                render_statement(&mut output, statement, &program.sbpf_version);
            }
        }
        writeln!(output).unwrap();
    }
    output
}

fn plural(n: usize) -> &'static str {
    if n == 1 {
        ""
    } else {
        "s"
    }
}

fn render_counts(counts: &OperationCounts) -> String {
    let adds = counts.by_mnemonic.get("add64").copied().unwrap_or_default();
    format!("{} instruction{}, {} ALU ({adds} add64), {} call{} ({} unresolved), {} CPI site{}, transfer requests (token={}, system={})",
        counts.instructions, plural(counts.instructions), counts.arithmetic, counts.calls, plural(counts.calls),
        counts.unresolved_calls, counts.cpi_calls, plural(counts.cpi_calls), counts.token_transfers, counts.system_transfers)
}

fn render_invocations(output: &mut String, effects: &HandlerEffects) {
    for site in &effects.invocations {
        writeln!(output, "        CPI site [{}] {}", site.pc, site.syscall).unwrap();
        let requests = effects
            .wrapped_requests
            .iter()
            .filter(|r| r.pc == site.pc)
            .collect::<Vec<_>>();
        if !requests.iter().any(|r| r.call_path == site.call_path) || site.action.is_some() {
            render_invocation_path(output, site);
        }
        for request in requests {
            render_invocation_path(output, request);
        }
    }
}

fn render_invocation_path(output: &mut String, site: &Invocation) {
    let mut path = site
        .call_path
        .iter()
        .map(|call| call.pc.to_string())
        .collect::<Vec<_>>();
    path.push(site.pc.to_string());
    let program = site.program_id.as_deref().unwrap_or("?");
    let signers = match site.signed {
        Some(true) => "yes",
        Some(false) => "no",
        None => "?",
    };
    writeln!(
        output,
        "            path {}  program={program} signer_seeds={signers}",
        path.join(" -> ")
    )
    .unwrap();
    if let Some(action) = render_action(site.action.as_ref()) {
        writeln!(
            output,
            "                {action}  # values in function at pc {}, confidence {:.2}",
            site.context_function_pc, site.confidence
        )
        .unwrap();
    }
}

fn render_annotation(output: &mut String, annotation: &SemanticAnnotation) {
    let indent = format!("        # inferred ({:.2}) ", annotation.confidence);
    match &annotation.operation {
        AnnotationKind::CpiRequest { request } => {
            let action = render_action(request.action.as_ref()).unwrap_or_default();
            writeln!(
                output,
                "{indent}CPI via pc {} program={} {action}",
                request.pc,
                request.program_id.as_deref().unwrap_or("?")
            )
            .unwrap();
        }
        AnnotationKind::ParseProgramInput => {
            writeln!(
                output,
                "{indent}program_id, accounts, instruction_data = parse_program_input(program_input)"
            )
            .unwrap();
        }
        AnnotationKind::FrameworkDispatch {
            discriminator,
            name,
            match_block,
        } => {
            writeln!(
                output,
                "{indent}framework discriminator 0x{} -> {name} (block_{match_block})",
                hex_bytes(discriminator)
            )
            .unwrap();
        }
        AnnotationKind::InstructionDecode {
            discriminator,
            variant,
            match_block,
            dispatch_branch_pc,
        } => {
            let variant = variant
                .map(|v| format!(" as variant {v}"))
                .unwrap_or_default();
            writeln!(output, "{indent}decode 0x{} in block_{match_block}{variant}, dispatched at pc {dispatch_branch_pc}",
                hex_bytes(discriminator)).unwrap();
        }
        AnnotationKind::InstructionDispatch {
            discriminator,
            discriminator_length,
            target_name,
            target_pc,
            ..
        } => {
            writeln!(
                output,
                "{indent}instruction discriminator 0x{} (length={}) -> {} (pc {target_pc})",
                hex_bytes(discriminator),
                discriminator_length,
                target_name
            )
            .unwrap();
        }
        AnnotationKind::RequireAccount {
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
        AnnotationKind::AnchorError { code, name, source } => {
            let location = source
                .as_ref()
                .map(|s| format!(" at {:?}:{}", s.file, s.line))
                .unwrap_or_default();
            writeln!(
                output,
                "{indent}possible AnchorError::{name}({code}){location}"
            )
            .unwrap();
        }
    }
}

pub(super) fn render_statement(output: &mut String, statement: &SemanticStatement, version: &str) {
    let indent = format!("        [{:>5}] ", statement.pc);
    let result = format!("call_result_{}", statement.pc);
    match &statement.operation {
        SemanticOperation::Arithmetic {
            destination,
            operator,
            width,
            operands,
            result,
        } => {
            let args = operands
                .iter()
                .map(|operand| match operand {
                    Expression::Register { register } => format!("r{}", register.0),
                    Expression::Constant {
                        value,
                        signed_value,
                        ..
                    } => signed_value
                        .map(|n| n.to_string())
                        .unwrap_or_else(|| value.to_string()),
                    _ => "?".into(),
                })
                .collect::<Vec<_>>()
                .join(", ");
            let op = operator.mnemonic(*width, version);
            write!(output, "{indent}r{} = {op}({args})", destination.0).unwrap();
            if !matches!(
                result,
                SemanticExpression::Binary { .. } | SemanticExpression::Unary { .. }
            ) {
                write!(output, "  # {}", render_expression(result)).unwrap();
            }
            writeln!(output).unwrap();
        }
        SemanticOperation::Assign { destination, value } => {
            writeln!(
                output,
                "{indent}r{} = {}",
                destination.0,
                render_expression(value)
            )
            .unwrap();
        }
        SemanticOperation::Load {
            destination,
            address,
            width,
            value,
        } => {
            write!(
                output,
                "{indent}r{} = load{}({})",
                destination.0,
                width.bytes() * 8,
                render_expression(address)
            )
            .unwrap();
            if !matches!(value, SemanticExpression::Load { pc, .. } if *pc == statement.pc) {
                write!(output, "  # {}", render_expression(value)).unwrap();
            }
            writeln!(output).unwrap();
        }
        SemanticOperation::Log {
            name,
            message,
            arguments,
        } => {
            if let Some(message) = message {
                writeln!(output, "{indent}{result} = log({message:?})").unwrap();
            } else {
                writeln!(
                    output,
                    "{indent}{result} = {name}({})",
                    render_expressions(arguments)
                )
                .unwrap();
            }
        }
        SemanticOperation::MemoryOperation { name, arguments } => {
            writeln!(
                output,
                "{indent}{result} = {name}({})",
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
                "{indent}{result} = hash_{algorithm}({})",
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
            signer_seed_count,
            name,
            decoded,
        } => {
            let invocation = match signed {
                Some(true) => "invoke_signed",
                Some(false) => "invoke",
                None => "invoke_unknown_signers",
            };
            write!(
                output,
                "{indent}{result} = {invocation}(instruction={}, accounts={}, account_count={}",
                render_expression(instruction),
                render_expression(accounts),
                render_expression(account_count)
            )
            .unwrap();
            if let Some(seeds) = signer_seeds {
                write!(
                    output,
                    ", signer_seeds={}, signer_seed_count={}",
                    render_expression(seeds),
                    render_expression(signer_seed_count)
                )
                .unwrap();
            }
            writeln!(output, ")  # {name}").unwrap();
            if let Some(decoded) = decoded {
                writeln!(output, "                # {}", render_cpi(decoded)).unwrap();
            }
        }
        SemanticOperation::DeriveProgramAddress {
            find_bump,
            seeds,
            seed_count,
            program_id,
            destination,
            bump_destination,
        } => {
            let name = if *find_bump { "find_pda" } else { "derive_pda" };
            write!(
                output,
                "{indent}{result} = {name}(seeds={}, seed_count={}, program_id={}, out={}",
                render_expression(seeds),
                render_expression(seed_count),
                render_expression(program_id),
                render_expression(destination)
            )
            .unwrap();
            if let Some(bump) = bump_destination {
                write!(output, ", bump_out={}", render_expression(bump)).unwrap();
            }
            writeln!(output, ")").unwrap();
        }
        SemanticOperation::ReadSysvar {
            name, arguments, ..
        } => {
            writeln!(
                output,
                "{indent}{result} = read_{name}({})",
                render_expressions(arguments)
            )
            .unwrap();
        }
        SemanticOperation::SetReturnData { data, length } => {
            writeln!(
                output,
                "{indent}{result} = set_return_data(data={}, length={})",
                render_expression(data),
                render_expression(length)
            )
            .unwrap();
        }
        SemanticOperation::GetReturnData {
            destination,
            capacity,
            program_id_destination,
        } => {
            writeln!(
                output,
                "{indent}{result} = get_return_data(out={}, capacity={}, program_id_out={})",
                render_expression(destination),
                render_expression(capacity),
                render_expression(program_id_destination)
            )
            .unwrap();
        }
        SemanticOperation::Terminate { name, arguments } => {
            writeln!(
                output,
                "{indent}{name}({})  # terminates execution",
                render_expressions(arguments)
            )
            .unwrap();
        }
        SemanticOperation::Syscall { name, arguments } => {
            let hash = statement
                .syscall_hash
                .filter(|_| name == "unknown_syscall")
                .map(|hash| format!(" [{hash:#010x}]"))
                .unwrap_or_default();
            writeln!(
                output,
                "{indent}{result} = syscall {name}{hash}({})",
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
        SemanticOperation::Call {
            target,
            target_value,
            arguments,
        } => {
            let call = match target {
                CallTarget::Function { .. } => "call",
                CallTarget::Unknown { .. } => "unknown_call",
                CallTarget::Indirect { .. } => "call_indirect",
            };
            write!(
                output,
                "{indent}{result} = {call} {}({})",
                render_call_target(target),
                render_expressions(arguments)
            )
            .unwrap();
            if let Some(value) = target_value {
                write!(output, "  # target = {}", render_expression(value)).unwrap();
            }
            writeln!(output).unwrap();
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
            writeln!(output, "{indent}return {}", render_expression(value)).unwrap();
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
}

fn render_cpi(decoded: &CpiInstruction) -> String {
    let display = |expr: &Option<SemanticExpression>| {
        expr.as_ref()
            .map(render_expression)
            .unwrap_or_else(|| "?".into())
    };
    let id = decoded.program_id.as_deref().unwrap_or("?");
    let description = render_action(decoded.action.as_ref()).unwrap_or_else(|| {
        format!(
            "data={}, length={}",
            display(&decoded.data),
            display(&decoded.data_length)
        )
    });
    format!(
        "inferred ({:.2}) CPI program={id} {description}",
        decoded.confidence
    )
}

fn render_action(action: Option<&CpiAction>) -> Option<String> {
    let display = |expr: &Option<SemanticExpression>| {
        expr.as_ref()
            .map(render_expression)
            .unwrap_or_else(|| "?".into())
    };
    let action = action?;
    let mut description = action_call(action, display);
    for account in action.accounts() {
        let key = account
            .pubkey
            .clone()
            .unwrap_or_else(|| display(&account.pubkey_pointer));
        let flag = |value: Option<bool>| value.map(|v| v.to_string()).unwrap_or_else(|| "?".into());
        write!(
            description,
            " {:?}={key} (signer={}, writable={})",
            account.role,
            flag(account.is_signer),
            flag(account.is_writable)
        )
        .unwrap();
    }
    Some(description)
}

pub(super) fn action_call(
    action: &CpiAction,
    display: impl Fn(&Option<SemanticExpression>) -> String,
) -> String {
    match action {
        CpiAction::TokenTransfer {
            variant,
            amount,
            decimals,
            fee,
            ..
        } => {
            let amount = display(amount);
            match variant {
                TokenTransferKind::Transfer => format!("token.transfer(amount={amount})"),
                TokenTransferKind::TransferChecked => format!(
                    "token.transfer_checked(amount={amount}, decimals={})",
                    display(decimals)
                ),
                TokenTransferKind::TransferCheckedWithFee => format!(
                    "token.transfer_checked_with_fee(amount={amount}, decimals={}, fee={})",
                    display(decimals),
                    display(fee)
                ),
            }
        }
        CpiAction::SystemTransfer { lamports, .. } => {
            format!("system.transfer(lamports={})", display(lamports))
        }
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
    let side = |expr| {
        let rendered = render_expression(expr);
        if condition.width == 32 {
            format!("u32({rendered})")
        } else {
            rendered
        }
    };
    format!(
        "{} {} {}",
        side(&condition.left),
        operator,
        side(&condition.right)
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
        SemanticExpression::Register { register } => format!("entry_r{}", register.0),
        SemanticExpression::Stack { offset } => format!("stack[{}]", format_offset(*offset)),
        SemanticExpression::Rodata { address } => format!("rodata[{address:#x}]"),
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
            width,
        } => format!(
            "{}{width}({}, {})",
            ArithmeticOperator::Binary(*operator).name(),
            render_expression(left),
            render_expression(right)
        ),
        SemanticExpression::Unary {
            operator,
            value,
            width,
        } => format!(
            "{}{width}({})",
            ArithmeticOperator::Unary(*operator).name(),
            render_expression(value)
        ),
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
        SemanticExpression::Load { pc, .. } => format!("read_{pc}"),
        SemanticExpression::Definition { pc, register } => format!("r{}_at_pc_{pc}", register.0),
        SemanticExpression::CallResult { pc, .. } => format!("call_result_{pc}"),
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
        CallTarget::Function { name, pc } if name == &format!("function_{pc}") => name.clone(),
        CallTarget::Function { name, pc } => format!("{name}@{pc}"),
        CallTarget::Unknown { key } => format!("function_{key}"),
        CallTarget::Indirect { register } => format!("r{}", register.0),
    }
}

pub(super) fn account_field_name(field: AccountField) -> &'static str {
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
        super::semantic::AccountReference::FunctionArgument {
            function_pc,
            register,
        } => {
            format!("account_arg_r{}_in_{}", register.0, function_pc)
        }
    }
}

pub(super) fn constraint_name(constraint: AccountConstraint) -> &'static str {
    match constraint {
        AccountConstraint::Signer => "signer",
        AccountConstraint::Writable => "writable",
        AccountConstraint::Executable => "executable",
        AccountConstraint::Owner => "owner_checked",
        AccountConstraint::Address => "address_checked",
    }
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
