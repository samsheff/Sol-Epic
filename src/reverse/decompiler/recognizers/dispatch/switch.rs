//! Recover the last, implicit case of a switch on an instruction byte.
//! For example, after tag < 3 and tag != 0, the other edge of tag == 1
//! selects 2. Do not assign a tag to a default arm accepting several bytes.

use super::{
    find_instruction, AddressRange, BinaryOperator, Check, ComparisonOperator, Expression,
    LowBasicBlock, LowFunction, LowInstruction, LowOperation, MemoryWidth, Origin,
    ProgramInputLayout, SemanticExpression,
};
use std::collections::BTreeSet;

pub(super) fn implicit_cases<'a>(
    function: &'a LowFunction,
    block: &'a LowBasicBlock,
    layout: &ProgramInputLayout,
) -> Vec<Check<'a>> {
    let Some(branch) = block.instructions.last() else {
        return Vec::new();
    };
    let LowOperation::Branch {
        condition,
        taken,
        fallthrough,
    } = &branch.operation
    else {
        return Vec::new();
    };
    let Some(subject) = condition.subject() else {
        return Vec::new();
    };
    if taken == fallthrough {
        return Vec::new();
    }
    let (origin, mut evidence) = match subject {
        Expression::Load {
            address,
            width: MemoryWidth::U8,
            ..
        } if layout.role(address) == Some(SemanticExpression::InstructionDataPointer) => {
            (Origin::InstructionData, Vec::new())
        }
        _ => {
            // The ABI can preserve irrelevant upper bits. A mask of 255
            // leaves a known byte unchanged in every comparison.
            let value = match subject {
                Expression::Binary {
                    operator: BinaryOperator::BitAnd,
                    left,
                    right,
                    ..
                } if matches!(right.as_ref(), Expression::Constant { value: 255, .. }) => left,
                other => other,
            };
            let Some((reg, MemoryWidth::U8, proof)) = layout.split_tag(value) else {
                return Vec::new();
            };
            (Origin::SplitTag(reg), proof.to_vec())
        }
    };
    let Some(domain) = byte_domain(function, subject, block, &mut evidence) else {
        return Vec::new();
    };
    let (yes, no): (Vec<_>, Vec<_>) = domain
        .values
        .into_iter()
        .partition(|&n| condition.test_subject(subject, u64::from(n)) == Some(true));
    if yes.is_empty() || no.is_empty() {
        return Vec::new();
    }
    let mut result = Vec::new();
    for (values, matched, other, explicit) in [
        (&yes, *taken, *fallthrough, ComparisonOperator::Equal),
        (&no, *fallthrough, *taken, ComparisonOperator::NotEqual),
    ] {
        let [byte] = values.as_slice() else {
            continue;
        };
        if condition.operator == explicit || matched == block.start_pc {
            continue;
        }
        let Some(next) = function.block(matched) else {
            continue;
        };
        // A gap in a sparse switch can also leave exactly one byte. If
        // other arms reach this block, it may be their common rejection
        // path. Only infer a case with its own selected block.
        if next.predecessors != [block.start_pc] {
            continue;
        }
        // Prefer the compiler's explicit test when it repeats a comparison
        // already implied by an earlier range check.
        if next.instructions.last().is_some_and(|i| {
            matches!(&i.operation, LowOperation::Branch { condition, .. }
                if condition.test_subject(subject, 0).is_some())
        }) {
            continue;
        }
        result.push(Check {
            block: block.start_pc,
            branch,
            matched,
            other,
            origin,
            offset: 0,
            bytes: vec![*byte],
            evidence: evidence.clone(),
            formatted_name: None,
        });
    }
    result
}

pub(super) struct ByteDomain<'a> {
    pub values: Vec<u8>,
    /// The last guard on this byte, and its selected successor.
    pub guard: &'a LowInstruction,
    pub matched: usize,
}

// Only constrain the same byte along unique incoming edges. A join
// without a matching phi gives us no evidence from either incoming path.
pub(super) fn byte_domain<'a>(
    function: &'a LowFunction,
    subject: &Expression,
    mut current: &'a LowBasicBlock,
    evidence: &mut Vec<AddressRange>,
) -> Option<ByteDomain<'a>> {
    let start = if let Expression::Load { pc, .. } = subject {
        let (start, load) = find_instruction(function, *pc)?;
        evidence.push(load.range());
        start
    } else {
        function.start_pc
    };
    let mut seen = BTreeSet::new();
    let mut values = None;
    while current.start_pc != start {
        if !seen.insert(current.start_pc) {
            return None;
        }
        let [previous] = current.predecessors.as_slice() else {
            break;
        };
        let parent = function.block(*previous)?;
        let guard = parent.instructions.last()?;
        if let LowOperation::Branch {
            condition,
            taken,
            fallthrough,
        } = &guard.operation
        {
            if taken != fallthrough && condition.test_subject(subject, 0).is_some() {
                let domain = values.get_or_insert_with(|| ByteDomain {
                    values: (0..=u8::MAX).collect(),
                    guard,
                    matched: current.start_pc,
                });
                domain.values.retain(|b| {
                    condition.test_subject(subject, u64::from(*b))
                        == Some(*taken == current.start_pc)
                });
                evidence.push(guard.range());
            }
        }
        current = parent;
    }
    values
}
