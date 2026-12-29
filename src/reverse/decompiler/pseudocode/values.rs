//! Keep the instructions with observable effects and follow only the values
//! they consume. In particular, most of the phis for clobbered ABI registers
//! after a call are never read.

use super::super::low_ir::{
    BinaryOperator, CallTarget, Expression, LowBasicBlock, LowOperation, LowProgram, ValueLocation,
};
use super::expressions::Names;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

type Mask = u16;
const ARGUMENTS: Mask = 0b11_1110;

fn registers(locations: &[ValueLocation]) -> Mask {
    locations.iter().fold(0, |mask, location| match location {
        ValueLocation::Register { register } if register.0 <= 10 => mask | (1 << register.0),
        _ => mask,
    })
}

#[derive(Default)]
pub(super) struct Inputs(BTreeMap<usize, Mask>);

impl Inputs {
    // Which argument registers can be read before a write? Propagate
    // requirements through direct calls as well as ordinary CFG edges. An
    // indirect or unresolved target must retain all five possible arguments.
    pub fn infer(program: &LowProgram) -> Self {
        let blocks = program
            .functions
            .iter()
            .flat_map(|f| &f.blocks)
            .map(|b| (b.start_pc, b))
            .collect::<BTreeMap<_, _>>();
        let mut users = BTreeMap::<usize, Vec<usize>>::new();
        for (&pc, block) in &blocks {
            for &next in &block.successors {
                users.entry(next).or_default().push(pc);
            }
            for insn in &block.instructions {
                if let LowOperation::Call {
                    target: CallTarget::Function { pc: target, .. },
                    ..
                } = insn.raw_operation
                {
                    users.entry(target).or_default().push(pc);
                }
            }
        }
        let mut inputs = Self(blocks.keys().map(|&pc| (pc, 0)).collect());
        let mut queue = blocks.keys().rev().copied().collect::<VecDeque<_>>();
        while let Some(pc) = queue.pop_front() {
            let block = blocks[&pc];
            let mut live = block.successors.iter().fold(0, |m, p| m | inputs.0[p]);
            for insn in block.instructions.iter().rev() {
                live &= !registers(&insn.writes);
                live |= match &insn.raw_operation {
                    LowOperation::Call {
                        target: CallTarget::Function { pc, .. },
                        ..
                    } => inputs.mask(*pc),
                    _ => registers(&insn.reads),
                };
            }
            if inputs.0[&pc] != live {
                inputs.0.insert(pc, live);
                if let Some(blocks) = users.get(&pc) {
                    queue.extend(blocks);
                }
            }
        }
        inputs
    }

    fn mask(&self, target: usize) -> Mask {
        self.0.get(&target).copied().unwrap_or(ARGUMENTS) & ARGUMENTS
    }

    pub fn arguments<'a>(
        &self,
        target: &CallTarget,
        args: &'a [Expression],
    ) -> impl Iterator<Item = &'a Expression> {
        let mask = match target {
            CallTarget::Function { pc, .. } => self.mask(*pc),
            _ => ARGUMENTS,
        };
        args.iter()
            .enumerate()
            .filter_map(move |(i, arg)| (mask & (2 << i) != 0).then_some(arg))
    }

    pub fn parameters(&self, pc: usize) -> impl Iterator<Item = u8> {
        let mask = self.mask(pc);
        (1..=5).filter(move |i| mask & (1 << i) != 0)
    }
}

#[derive(Clone, Copy, Ord, PartialOrd, Eq, PartialEq)]
pub(super) enum Reference {
    Join(usize, u8),
    Definition(usize),
    Call(usize),
}

#[derive(Default)]
pub(super) struct Uses {
    seen: BTreeSet<Reference>,
    pending: Vec<Reference>,
    pub reads: BTreeMap<usize, usize>,
}

impl Uses {
    pub fn references(&self) -> impl Iterator<Item = Reference> + '_ {
        self.seen.iter().copied()
    }

    fn need(&mut self, reference: Reference) {
        if self.seen.insert(reference) {
            self.pending.push(reference);
        }
    }

    fn visit(&mut self, expression: &Expression) {
        use Expression::*;
        match expression {
            Address { base, .. } | Unary { value: base, .. } | Cast { value: base, .. } => {
                self.visit(base)
            }
            Binary { left, right, .. } => {
                self.visit(left);
                self.visit(right);
            }
            Definition { address, .. } => self.need(Reference::Definition(address.pc)),
            CallResult { address } => self.need(Reference::Call(address.pc)),
            Phi {
                block,
                location: ValueLocation::Register { register },
            } => self.need(Reference::Join(*block, register.0)),
            // The address of a read is evaluated only at its defining PC.
            Load { pc, .. } => *self.reads.entry(*pc).or_default() += 1,
            _ => {}
        }
    }

    pub fn collect(
        blocks: &BTreeMap<usize, &LowBasicBlock>,
        inputs: &Inputs,
        entry_edge: Option<(usize, usize)>,
        names: &mut Names,
    ) -> Self {
        let mut uses = Self::default();
        let mut definitions = BTreeMap::new();
        for block in blocks.values() {
            names.bindings.clear();
            for insn in &block.instructions {
                match &insn.operation {
                    LowOperation::Assign { value, .. } => {
                        definitions.insert(insn.address.pc, value);
                        // Division and remainder may trap even if the result is dead.
                        let long = matches!(
                            value,
                            Expression::Binary { .. }
                                | Expression::Unary { .. }
                                | Expression::Cast { .. }
                        ) && names.value(value).len() > 44;
                        if long
                            || matches!(
                                &insn.raw_operation,
                                LowOperation::Assign {
                                    value: Expression::Binary {
                                        operator: BinaryOperator::Divide
                                            | BinaryOperator::SignedDivide
                                            | BinaryOperator::Modulo
                                            | BinaryOperator::SignedModulo,
                                        ..
                                    },
                                    ..
                                }
                            )
                        {
                            uses.need(Reference::Definition(insn.address.pc));
                            names.bindings.push((value.clone(), insn.address.pc));
                        }
                    }
                    LowOperation::Load { address, .. } => uses.visit(address),
                    LowOperation::Store { address, value, .. } => {
                        uses.visit(address);
                        uses.visit(value);
                    }
                    LowOperation::Call {
                        target,
                        target_value,
                        arguments,
                        ..
                    } => {
                        if let Some(expr) = target_value {
                            uses.visit(expr);
                        }
                        for arg in inputs.arguments(target, arguments) {
                            uses.visit(arg);
                        }
                    }
                    LowOperation::Syscall { arguments, .. } => {
                        for arg in arguments {
                            uses.visit(arg);
                        }
                    }
                    LowOperation::Branch { condition, .. } => {
                        uses.visit(&condition.left);
                        uses.visit(&condition.right);
                    }
                    LowOperation::Return { value } => uses.visit(value),
                    LowOperation::Jump { .. } | LowOperation::Unknown { .. } => {}
                }
            }
        }
        names.bindings.clear();
        // Use a work list because loop-carried values can reference one another.
        while let Some(reference) = uses.pending.pop() {
            match reference {
                Reference::Definition(pc) => {
                    if let Some(value) = definitions.get(&pc) {
                        uses.visit(value);
                    }
                }
                Reference::Join(pc, reg) => {
                    let Some(block) = blocks.get(&pc) else {
                        continue;
                    };
                    for phi in &block.phis {
                        if matches!(phi.location, ValueLocation::Register { register } if register.0 == reg)
                        {
                            for source in &phi.sources {
                                if source.block.is_none_or(|from| {
                                    blocks.contains_key(&from) || entry_edge == Some((from, pc))
                                }) {
                                    uses.visit(&source.value);
                                }
                            }
                        }
                    }
                }
                Reference::Call(_) => {}
            }
        }
        uses
    }

    pub fn call(&self, pc: usize) -> bool {
        self.seen.contains(&Reference::Call(pc))
    }

    pub fn definition(&self, pc: usize) -> bool {
        self.seen.contains(&Reference::Definition(pc))
    }

    pub fn join(&self, pc: usize, reg: u8) -> bool {
        self.seen.contains(&Reference::Join(pc, reg))
    }
}
