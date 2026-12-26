//! SPL Token-2022 can unpack a standard interface instruction, check the
//! Result, then pass the payload to another function for dispatch. Rust may
//! encode the variant in a payload field. Match the public wire discriminators
//! and the processor's own logs rather than imposing an enum numbering.

use super::{
    recognition, stack, Arm, CallTarget, DispatchBasis, Expression, HandlerTarget, Handoff,
    LowFunction, LowInstruction, LowOperation, Recognition,
};
use crate::reverse::decompiler::{
    low_ir::{BinaryOperator, MemoryWidth, Register},
    recognizers::dispatch::named_log,
    semantic::AnnotationKind,
};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

struct Interface {
    namespace: &'static str,
    log_prefix: &'static str,
    // Hash inputs are specified by the SPL interface crates. Several
    // intentionally differ from the names used in the processor's logs.
    tags: &'static [(&'static str, &'static str)],
}

const INTERFACES: &[Interface] = &[
    Interface {
        namespace: "spl_token_metadata_interface",
        log_prefix: "TokenMetadataInstruction: ",
        tags: &[
            ("initialize_account", "initialize"),
            ("updating_field", "update_field"),
            ("remove_key_ix", "remove_key"),
            ("update_the_authority", "update_authority"),
            ("emitter", "emit"),
        ],
    },
    Interface {
        namespace: "spl_token_group_interface",
        log_prefix: "TokenGroupInstruction: ",
        tags: &[
            ("initialize_token_group", "initialize_group"),
            ("update_group_max_size", "update_group_max_size"),
            ("update_authority", "update_group_authority"),
            ("initialize_member", "initialize_member"),
        ],
    },
];

struct Processor<'a> {
    function: &'a LowFunction,
    call: &'a LowInstruction,
    read: &'a LowInstruction,
    offset: i64,
    width: MemoryWidth,
}

fn processor<'a>(handoff: &'a Handoff<'_>, start: usize, slot: i64) -> Option<Processor<'a>> {
    let block = handoff.caller.block(start)?;
    let (call, setup) = block.instructions.split_last()?;
    if !setup.iter().all(|i| {
        matches!(
            i.operation,
            LowOperation::Assign { .. } | LowOperation::Load { .. }
        )
    }) {
        return None;
    }
    let LowOperation::Call {
        target: CallTarget::Function { pc, .. },
        arguments,
        ..
    } = &call.operation
    else {
        return None;
    };
    let function = handoff.context.program.function(*pc)?;
    let (branch, body) = function.blocks.first()?.instructions.split_last()?;
    let LowOperation::Branch { condition, .. } = &branch.operation else {
        return None;
    };
    for i in body {
        match &i.operation {
            LowOperation::Assign { .. } => {}
            LowOperation::Load {
                address:
                    Expression::Register {
                        register: Register(r),
                    },
                width,
                ..
            } if condition.test_load(i.address.pc, 0).is_some() => {
                let argument = stack(arguments.get(usize::from(r.checked_sub(1)?))?)?;
                // Either a niche-encoded result, or a byte flag followed by the enum.
                let offset = argument.checked_sub(slot)?;
                if (offset == 0 && *width == handoff.width)
                    || (offset == 1
                        && (*width, handoff.width) == (MemoryWidth::U8, MemoryWidth::U8))
                {
                    return Some(Processor {
                        function,
                        call,
                        read: i,
                        offset,
                        width: *width,
                    });
                }
                return None;
            }
            _ => return None,
        }
    }
    None
}

impl<'a> Processor<'a> {
    // The compiler can rebase a niche discriminant with a wrapping add and
    // merge the result with zero at a join. Only evaluate the selected phi
    // source and this read. Unrelated comparisons cannot confirm a route.
    fn reaches(&self, variant: u64, target: usize) -> Option<()> {
        let mut block = self.function.blocks.first()?;
        let mut incoming = BTreeMap::new();
        while block.start_pc != target {
            let LowOperation::Branch {
                condition,
                taken,
                fallthrough,
            } = &block.instructions.last()?.operation
            else {
                return None;
            };
            let operand = |mut e: &'a Expression| {
                let mut delta = 0u64;
                // Cyclic phis or unbounded expressions are not evidence.
                for _ in 0..=incoming.len() + 1 {
                    match e {
                        Expression::Constant { value, .. } => {
                            return Some(value.wrapping_add(delta))
                        }
                        Expression::Load { pc, .. } if *pc == self.read.address.pc => {
                            return Some(variant.wrapping_add(delta))
                        }
                        Expression::Binary {
                            operator: BinaryOperator::Add,
                            left,
                            right,
                            width: 64,
                        } => {
                            let Expression::Constant { value, .. } = right.as_ref() else {
                                return None;
                            };
                            delta = delta.wrapping_add(*value);
                            e = left;
                        }
                        Expression::Phi { block, location } => {
                            let from = incoming.get(block)?;
                            let phi = self
                                .function
                                .block(*block)?
                                .phis
                                .iter()
                                .find(|p| p.location == *location)?;
                            e = &phi.sources.iter().find(|s| s.block == Some(*from))?.value;
                        }
                        _ => return None,
                    }
                }
                None
            };
            let next = if condition.compare(operand(&condition.left)?, operand(&condition.right)?) {
                *taken
            } else {
                *fallthrough
            };
            if incoming.insert(next, block.start_pc).is_some() {
                return None;
            }
            block = self.function.block(next)?;
        }
        Some(())
    }
}

impl Interface {
    fn names(&self, cases: &[Recognition]) -> Option<Vec<&'static str>> {
        if cases.len() != self.tags.len() {
            return None;
        }
        let mut names = self
            .tags
            .iter()
            .map(|(seed, name)| {
                let hash = Sha256::digest(format!("{}:{seed}", self.namespace));
                (hash[..8].to_vec(), *name)
            })
            .collect::<BTreeMap<_, _>>();
        cases
            .iter()
            .map(|case| match &case.statement.operation {
                AnnotationKind::InstructionDispatch { discriminator, .. } => {
                    names.remove(discriminator)
                }
                _ => None,
            })
            .collect()
    }
}

pub(super) fn resolve(
    handoff: &Handoff,
    cases: &[Recognition],
    slot: i64,
) -> Option<(usize, Vec<(Recognition, Recognition)>)> {
    let (interface, names) = INTERFACES.iter().find_map(|i| Some((i, i.names(cases)?)))?;
    let gate = handoff
        .caller
        .block_containing(handoff.read.address.pc)?
        .instructions
        .last()?;
    let LowOperation::Branch {
        condition,
        taken,
        fallthrough,
    } = &gate.operation
    else {
        return None;
    };
    condition.test_load(handoff.read.address.pc, 0)?;
    let mut processors = [*taken, *fallthrough]
        .into_iter()
        .filter_map(|start| processor(handoff, start, slot).map(|p| (start, p)));
    let (success, processor) = processors.next()?;
    if processors.next().is_some() {
        return None;
    }
    let function = processor.function;
    let mut logs = BTreeMap::new();
    for block in &function.blocks {
        if let Some((name, log)) = named_log(handoff.context, block, interface.log_prefix) {
            if logs.insert(name, (block, log)).is_some() {
                return None;
            }
        }
    }
    if logs.len() != names.len() {
        return None;
    }

    let mut routes = Vec::new();
    let mut dynamic = false;
    for (case, name) in cases.iter().zip(names) {
        let (block, log) = logs.get(name)?;
        let [pred] = block.predecessors.as_slice() else {
            return None;
        };
        let branch = function.block(*pred)?.instructions.last()?;
        if !matches!(branch.operation, LowOperation::Branch { .. }) {
            return None;
        }
        let AnnotationKind::InstructionDispatch {
            match_block,
            ref discriminator,
            ..
        } = case.statement.operation
        else {
            return None;
        };
        let arm = Arm::new(handoff.decoder, case.statement.block, match_block);
        let mut stores = arm.outputs(handoff.width).into_iter().filter(|(_, word)| {
            word.is_none_or(|v| {
                condition.test_load(handoff.read.address.pc, v) == Some(success == *taken)
            })
        });
        let (store, word) = stores.next()?;
        if stores.next().is_some() {
            return None;
        }
        let mut payload = None;
        if processor.offset == 0 {
            if let Some(word) = word {
                processor.reaches(word, block.start_pc)?;
            } else if dynamic {
                return None;
            } else {
                // At most one data-bearing variant may be identified from
                // the complete signature and logs without a literal tag.
                dynamic = true;
            }
        } else {
            word?;
            let fields = arm.field(processor.offset, processor.width);
            let [(field, Some(tag))] = fields.as_slice() else {
                return None;
            };
            processor.reaches(*tag, block.start_pc)?;
            payload = Some(*field);
        }
        let mut decode = case.clone();
        decode.statement.operation = AnnotationKind::InstructionDecode {
            discriminator: discriminator.clone(),
            match_block,
            variant: None,
            dispatch_branch_pc: branch.address.pc,
        };
        decode.statement.recognizer = "interface_decoder".into();
        decode.statement.evidence.extend(payload);
        decode.statement.evidence.push(store);
        let mut handler = recognition(
            *pred,
            branch.range(),
            branch.address.pc,
            AnnotationKind::InstructionDispatch {
                match_block: block.start_pc,
                target_kind: HandlerTarget::InlineBlock,
                basis: DispatchBasis::SplInterface,
                discriminator: discriminator.clone(),
                discriminator_length: 8,
                target_pc: block.start_pc,
                target_name: format!(
                    "{}_{}",
                    interface
                        .namespace
                        .trim_start_matches("spl_")
                        .trim_end_matches("_interface"),
                    name
                ),
            },
            0.8,
            "interface_dispatch",
        );
        let proof = &mut handler.statement.evidence;
        proof.extend_from_slice(&decode.statement.evidence);
        proof.extend([
            handoff.call.range(),
            handoff.read.range(),
            gate.range(),
            processor.call.range(),
            processor.read.range(),
            *log,
        ]);
        routes.push((decode, handler));
    }
    Some((function.start_pc, routes))
}
