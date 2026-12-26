//! Cross-check decoder and processor annotations in both directions. Two
//! different wire tags can be selected by opposite edges of the same branch.

use super::*;
use crate::reverse::decompiler::{
    low_ir::{AddressRange, LowFunction, LowInstruction},
    semantic::{DispatchBasis, InstructionHandler, SemanticAnnotation},
    trace::{checked_result, stack},
};

pub(super) fn validate_links(low: &LowProgram, program: &SemanticProgram) -> Result<()> {
    let mut pending = BTreeMap::new();
    for handler in &program.instruction_handlers {
        if matches!(
            handler.basis,
            DispatchBasis::DecodedVariant
                | DispatchBasis::SplInterface
                | DispatchBasis::CheckedVariant
                | DispatchBasis::MergedVariant
        ) {
            ensure!(
                pending
                    .insert((handler.branch_pc, &handler.discriminator), handler)
                    .is_none(),
                "duplicate decoded handler at pc {}",
                handler.branch_pc
            );
        }
    }
    for function in &program.functions {
        for block in &function.blocks {
            for statement in &block.statements {
                for annotation in &statement.annotations {
                    let AnnotationKind::InstructionDecode {
                        discriminator,
                        match_block,
                        variant,
                        dispatch_branch_pc,
                    } = &annotation.operation
                    else {
                        continue;
                    };
                    let handler = pending
                        .remove(&(*dispatch_branch_pc, discriminator))
                        .with_context(|| {
                            format!("missing dispatch for decoded tag at pc {}", statement.pc)
                        })?;
                    ensure!(
                        block.successors.contains(match_block)
                            && matches!(statement.operation, SemanticOperation::Branch { .. })
                            && handler.target_kind == HandlerTarget::InlineBlock,
                        "invalid decoder edge at pc {}",
                        statement.pc
                    );
                    validate_route(low, function.start_pc, annotation, *variant, handler)
                        .with_context(|| format!("invalid decode route at pc {}", statement.pc))?;
                }
            }
        }
    }
    ensure!(
        pending.is_empty(),
        "handler without a matching instruction decoder"
    );
    Ok(())
}

// Check the selected successor against the actual wire bytes where the
// comparison reads instruction data directly. An enum switch or a boolean
// join may test a different value. Those require their own provenance.
pub(super) fn validate_target(
    dispatcher: &LowFunction,
    branch: &LowInstruction,
    operation: &SemanticOperation,
    handler: &InstructionHandler,
) -> Result<()> {
    if handler.target_kind == HandlerTarget::Function {
        ensure!(
            calls_implementation(dispatcher, handler),
            "no matching dispatch call from block {} to pc {}",
            handler.match_block,
            handler.target_pc
        );
    }
    let LowOperation::Branch {
        condition,
        taken,
        fallthrough,
    } = &branch.operation
    else {
        anyhow::bail!("missing dispatch comparison")
    };
    let SemanticOperation::Branch {
        condition: lifted, ..
    } = operation
    else {
        anyhow::bail!("missing semantic dispatch comparison")
    };
    let input = match (&lifted.left, &lifted.right) {
        (v, SemanticExpression::Constant { .. }) | (SemanticExpression::Constant { .. }, v) => v,
        _ => return Ok(()),
    };
    let (read, bits) = match input {
        SemanticExpression::Cast { value, width, .. } => {
            (value.as_ref(), condition.width.min(*width))
        }
        _ => (input, condition.width),
    };
    let SemanticExpression::InstructionData { offset, width } = read else {
        return Ok(());
    };
    let size = usize::from(width.bytes().min(bits / 8));
    let bytes = handler
        .discriminator
        .get(usize::try_from(*offset)?..)
        .filter(|b| b.len() == size)
        .context("wrong discriminator width")?;
    let mut little_endian = [0; 8];
    little_endian[..size].copy_from_slice(bytes);
    let value = u64::from_le_bytes(little_endian);
    let subject = condition.subject().context("missing wire operand")?;
    let yes = condition
        .test_subject(subject, value)
        .context("invalid wire operand")?;
    ensure!(
        handler.match_block == if yes { *taken } else { *fallthrough },
        "discriminator selects another edge at pc {}",
        handler.branch_pc
    );
    Ok(())
}

// Follow the equality edge through any argument setup and trampolines.
// A call in a sibling arm, or behind another condition, cannot establish
// that this tag forwards to a separate implementation.
fn calls_implementation(dispatcher: &LowFunction, handler: &InstructionHandler) -> bool {
    let mut pc = handler.match_block;
    let mut seen = BTreeSet::new();
    while seen.insert(pc) {
        let Some(block) = dispatcher.block(pc) else {
            break;
        };
        for i in &block.instructions {
            match &i.raw_operation {
                LowOperation::Call {
                    target: CallTarget::Function { pc, .. },
                    ..
                } => {
                    return *pc == handler.target_pc && handler.evidence.contains(&i.range());
                }
                LowOperation::Call { .. } | LowOperation::Syscall { .. } => return false,
                _ => {}
            }
        }
        let [next] = block.successors.as_slice() else {
            break;
        };
        pc = *next;
    }
    false
}

fn locate(low: &LowProgram, range: AddressRange) -> Result<(&LowFunction, &LowInstruction)> {
    let bytes = range
        .start
        .checked_sub(low.text_vm_address)
        .context("evidence outside text")?;
    let pc = usize::try_from(bytes / ebpf::INSN_SIZE as u64)?;
    let end = low.functions.partition_point(|f| f.start_pc <= pc);
    let function = low.functions[..end]
        .last()
        .context("missing evidence owner")?;
    let block = function
        .block_containing(pc)
        .context("missing evidence block")?;
    let instruction = block
        .instructions
        .binary_search_by_key(&pc, |i| i.address.pc)
        .ok()
        .map(|i| &block.instructions[i])
        .context("missing evidence instruction")?;
    ensure!(
        instruction.range() == range,
        "inexact decode evidence at pc {pc}"
    );
    Ok((function, instruction))
}

fn validate_route(
    low: &LowProgram,
    decoder: usize,
    decode: &SemanticAnnotation,
    variant: Option<u64>,
    handler: &InstructionHandler,
) -> Result<()> {
    let route = handler
        .evidence
        .get(1..)
        .and_then(|proof| proof.strip_prefix(decode.evidence.as_slice()))
        .context("missing decoder evidence on handler")?;
    if matches!(
        handler.basis,
        DispatchBasis::CheckedVariant | DispatchBasis::MergedVariant
    ) {
        return validate_enum(
            low,
            decoder,
            decode,
            variant.context("missing enum variant")?,
            handler,
            route,
        );
    }
    let (owner, store) = locate(
        low,
        *decode.evidence.last().context("missing output store")?,
    )?;
    let LowOperation::Store { width, .. } = &store.operation else {
        anyhow::bail!("expected output store")
    };
    let [call, read, steps @ .., log] = route else {
        anyhow::bail!("incomplete decoder handoff")
    };
    let (caller, call) = locate(low, *call)?;
    let (reader, read) = locate(low, *read)?;
    let (dispatcher, log) = locate(low, *log)?;
    let LowOperation::Call {
        target: CallTarget::Function { pc, .. },
        arguments,
        ..
    } = &call.operation
    else {
        anyhow::bail!("missing decoder call");
    };
    let LowOperation::Load {
        address,
        width: size,
        ..
    } = &read.operation
    else {
        anyhow::bail!("missing result read")
    };
    let slot = stack(address).context("decoder result must come from a stack slot")?;
    ensure!(
        owner.start_pc == decoder
            && *pc == decoder
            && width == size
            && arguments.first().and_then(stack) == Some(slot)
            && reader.start_pc == caller.start_pc
            && dispatcher.start_pc == handler.dispatcher_pc
            && dispatcher
                .block_containing(log.address.pc)
                .is_some_and(|b| b.start_pc == handler.match_block)
            && matches!(&log.operation, LowOperation::Syscall { name, .. } if name == "sol_log_"),
        "unrelated decoder output, call, or processor log"
    );
    let block = caller
        .block_containing(read.address.pc)
        .context("missing return block")?;
    ensure!(caller.block_containing(call.address.pc).is_some_and(|b| b.successors == [block.start_pc]
        && block.predecessors == [b.start_pc]), "decoder result not read on its return edge");
    match (handler.basis, variant) {
        (DispatchBasis::DecodedVariant, Some(value)) => {
            ensure!(
                caller.start_pc == dispatcher.start_pc
                    && value <= u64::MAX >> (64 - 8 * width.bytes()),
                "wrong dispatcher or variant width"
            );
            replay(
                caller,
                block.start_pc,
                value,
                steps,
                handler,
                Some(read.address.pc),
            )?;
        }
        (DispatchBasis::SplInterface, None) => {
            let [gate, processor, tag] = steps else {
                anyhow::bail!("missing interface handoff")
            };
            let (gate_owner, gate) = locate(low, *gate)?;
            let (sender, processor) = locate(low, *processor)?;
            let (receiver, tag) = locate(low, *tag)?;
            let LowOperation::Load {
                address: Expression::Register { register },
                ..
            } = tag.operation
            else {
                anyhow::bail!("missing interface tag read");
            };
            let LowOperation::Call {
                target: CallTarget::Function { pc, .. },
                arguments,
                ..
            } = &processor.operation
            else {
                anyhow::bail!("missing interface processor call");
            };
            let arg = register
                .0
                .checked_sub(1)
                .and_then(|n| arguments.get(usize::from(n)))
                .and_then(stack);
            ensure!(
                handler.discriminator.len() == 8
                    && *pc == dispatcher.start_pc
                    && receiver.start_pc == *pc
                    && sender.start_pc == caller.start_pc
                    && gate_owner.start_pc == caller.start_pc
                    && block.instructions.last() == Some(gate)
                    && matches!(&gate.operation, LowOperation::Branch { condition, .. }
                    if condition.test_load(read.address.pc, 0).is_some())
                    && caller
                        .block_containing(processor.address.pc)
                        .is_some_and(|b| block.successors.contains(&b.start_pc))
                    && matches!(arg.and_then(|n| n.checked_sub(slot)), Some(0 | 1)),
                "disconnected interface processor"
            );
        }
        _ => anyhow::bail!("inconsistent evidence for decoded handler"),
    }
    Ok(())
}

// The two-stage enum recognizer permits unnamed implementations. A name
// requires a log in the exact destination selected by the comparisons.
fn validate_enum(
    low: &LowProgram,
    decoder_pc: usize,
    decode: &SemanticAnnotation,
    value: u64,
    handler: &InstructionHandler,
    route: &[AddressRange],
) -> Result<()> {
    let decoder = low.function(decoder_pc).context("missing decoder")?;
    let dispatcher = low
        .function(handler.dispatcher_pc)
        .context("missing processor")?;
    let (start, read, mut steps) = if handler.basis == DispatchBasis::CheckedVariant {
        let [_, call, _, _, tag, steps @ ..] = route else {
            anyhow::bail!("incomplete checked return")
        };
        let (owner, call) = locate(low, *call)?;
        let result =
            checked_result(decoder, dispatcher, call).context("unchecked decoder output")?;
        ensure!(
            owner.start_pc == dispatcher.start_pc
                && decode.evidence.last() == Some(&result.store.range())
                && result.evidence == route[..5]
                && value <= u64::MAX >> (64 - 8 * result.width.bytes()),
            "incorrect decoder return evidence"
        );
        (
            Some(result.switch.start_pc),
            Some(locate(low, *tag)?.1.address.pc),
            steps,
        )
    } else {
        ensure!(
            decoder_pc == handler.dispatcher_pc,
            "unrelated inline decoder"
        );
        (None, None, route)
    };
    let mut named = false;
    if let Some((last, rest)) = steps.split_last() {
        let (owner, i) = locate(low, *last)?;
        if matches!(&i.operation, LowOperation::Syscall {name, ..} if name == "sol_log_") {
            ensure!(
                owner.start_pc == dispatcher.start_pc
                    && owner
                        .block_containing(i.address.pc)
                        .is_some_and(|b| b.start_pc == handler.match_block),
                "unrelated enum name"
            );
            named = true;
            steps = rest;
        }
    }
    ensure!(
        named || handler.target_name == format!("block_{}", handler.target_pc),
        "enum name has no log"
    );
    let first = steps
        .first()
        .or(handler.evidence.first())
        .context("missing switch")?;
    let root = dispatcher
        .block_containing(locate(low, *first)?.1.address.pc)
        .context("missing switch root")?;
    ensure!(
        start.is_none_or(|pc| root.start_pc == pc),
        "incorrect result switch"
    );
    replay(dispatcher, root.start_pc, value, steps, handler, read)
}

fn replay(
    dispatcher: &LowFunction,
    start: usize,
    value: u64,
    steps: &[AddressRange],
    handler: &InstructionHandler,
    read: Option<usize>,
) -> Result<()> {
    let mut current = dispatcher.block(start).context("missing switch block")?;
    let mut subject = None;
    for edge in steps.iter().chain(handler.evidence.first()) {
        let branch = current.instructions.last().context("missing enum branch")?;
        let LowOperation::Branch {
            condition,
            taken,
            fallthrough,
        } = &branch.operation
        else {
            anyhow::bail!("expected enum comparison");
        };
        ensure!(branch.range() == *edge, "incorrect enum path");
        let tested = condition.subject().context("missing enum operand")?;
        let expected = match tested {
            Expression::Load { pc, .. } => read == Some(*pc),
            Expression::Phi { block, .. } => read.is_none() && *block == start,
            _ => false,
        };
        ensure!(
            expected && *subject.get_or_insert(tested) == tested,
            "unrelated enum comparison"
        );
        let yes = condition
            .test_subject(tested, value)
            .context("invalid enum operand")?;
        current = dispatcher
            .block(if yes { *taken } else { *fallthrough })
            .context("missing enum destination")?;
    }
    ensure!(
        current.start_pc == handler.match_block,
        "variant selects a different handler"
    );
    Ok(())
}
