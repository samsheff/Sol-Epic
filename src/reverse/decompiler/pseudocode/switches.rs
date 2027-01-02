//! Some dispatchers reload the same prefix before each equality test.
//! Only combine complete, consecutive comparisons of an unchanged slice.

use super::{
    AnnotationKind, ComparisonOperator, Context, Exit, Expr, LowFunction, Op, Sem,
    SemanticFunction, SemanticOperation,
};
use std::collections::BTreeSet;

impl Context<'_> {
    pub(super) fn switch(
        &self,
        low: &LowFunction,
        f: &SemanticFunction,
        start: usize,
    ) -> Option<(usize, Exit)> {
        let mut selector = None;
        let mut seen = BTreeSet::new();
        let mut cases = Vec::new();
        let mut previous = None;
        for (block, lifted) in low.blocks[start..].iter().zip(&f.blocks[start..]) {
            let pc = block.start_pc;
            if let Some((from, next)) = previous {
                if next != pc
                    || block.predecessors != [from]
                    || pc == low.start_pc
                    || !block.phis.is_empty()
                {
                    break;
                }
            }
            let [load, setup @ .., branch] = block.instructions.as_slice() else {
                break;
            };
            let Op::Load { address, width, .. } = &load.operation else {
                break;
            };
            let Op::Branch {
                condition,
                taken,
                fallthrough,
            } = &branch.operation
            else {
                break;
            };
            let [first, middle @ .., last] = lifted.statements.as_slice() else {
                break;
            };
            let [annotation] = last.annotations.as_slice() else {
                break;
            };
            let (wire, name, matching) = match &annotation.operation {
                AnnotationKind::InstructionDispatch {
                    discriminator,
                    target_name,
                    match_block,
                    ..
                } => (discriminator, target_name, match_block),
                AnnotationKind::FrameworkDispatch {
                    discriminator,
                    name,
                    match_block,
                } => (discriminator, name, match_block),
                _ => break,
            };
            if !matches!(
                first.operation,
                SemanticOperation::Load {
                    value: Sem::InstructionData { offset: 0, .. },
                    ..
                }
            ) || !first.annotations.is_empty()
                || middle.iter().any(|s| !s.annotations.is_empty())
                || !setup.iter().all(|i| {
                    matches!(
                        i.operation,
                        Op::Assign {
                            value: Expr::Constant { .. },
                            ..
                        }
                    ) && !self.uses.definition(i.address.pc)
                })
                || self.uses.reads.get(&pc) != Some(&1)
                || self.uses.definition(pc)
                || condition.operator != ComparisonOperator::Equal
                || matching != taken
                || wire.len() != usize::from(width.bytes())
                || condition.width < width.bytes() * 8
                || selector.is_some_and(|s| s != (address, width))
            {
                break;
            }
            let mut bytes = [0; 8];
            bytes[..wire.len()].copy_from_slice(wire);
            let value = u64::from_le_bytes(bytes);
            if !matches!((&condition.left, &condition.right),
                (Expr::Load { pc: read, .. }, Expr::Constant { .. })
                | (Expr::Constant { .. }, Expr::Load { pc: read, .. }) if *read == pc)
                || condition.test_load(pc, value) != Some(true)
                || !seen.insert(value)
            {
                break;
            }
            selector = Some((address, width));
            let header = format!(
                "case {value:#x}: {{  // {} | wire 0x{} (pc {}, {:.2})",
                name.escape_default(),
                hex::encode(wire),
                last.pc,
                annotation.confidence
            );
            cases.push((last.pc, header, self.edge(pc, *taken)));
            previous = Some((pc, *fallthrough));
        }
        if cases.len() < 3 {
            return None;
        }
        let (from, next) = previous?;
        let (address, width) = selector?;
        let value = self.read(address, *width, &f.blocks[start].statements[0]);
        Some((
            cases.len(),
            Exit::Switch {
                value,
                cases,
                default: self.edge(from, next),
            },
        ))
    }
}
