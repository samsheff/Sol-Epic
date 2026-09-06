use super::low_ir::{
    BinaryOperator, CallTarget, DefinitionUse, Expression, InstructionAddress, LowBasicBlock,
    LowFunction, LowOperation, LowProgram, MemoryWidth, PhiNode, PhiSource, Register,
    ValueLocation,
};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, Eq, PartialEq)]
struct TrackedValue {
    expression: Expression,
    definitions: Vec<InstructionAddress>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct StackValue {
    value: TrackedValue,
    width: MemoryWidth,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct State {
    registers: Vec<TrackedValue>,
    stack: BTreeMap<i64, StackValue>,
    memory_definitions: Vec<InstructionAddress>,
}

impl State {
    fn function_entry() -> Self {
        let mut registers = (0..=10)
            .map(|register| TrackedValue {
                expression: Expression::register(register),
                definitions: Vec::new(),
            })
            .collect::<Vec<_>>();
        registers[10].expression = Expression::StackAddress { offset: 0 };
        Self {
            registers,
            stack: BTreeMap::new(),
            memory_definitions: Vec::new(),
        }
    }

    fn register(&self, register: Register) -> TrackedValue {
        self.registers
            .get(register.0 as usize)
            .cloned()
            .unwrap_or_else(|| TrackedValue {
                expression: Expression::unknown(format!("invalid register r{}", register.0)),
                definitions: Vec::new(),
            })
    }

    fn define_register(
        &mut self,
        register: Register,
        expression: Expression,
        address: InstructionAddress,
    ) {
        if let Some(value) = self.registers.get_mut(register.0 as usize) {
            *value = TrackedValue {
                expression,
                definitions: vec![address],
            };
        }
    }

    fn clobber_call_registers(&mut self, address: InstructionAddress) {
        for register in 1..=5 {
            self.define_register(
                Register(register),
                Expression::unknown(format!(
                    "r{register} after call at {:#x}",
                    address.vm_address
                )),
                address,
            );
        }
    }
}

pub fn normalize_program(program: &mut LowProgram) {
    let rodata_start = program.rodata.vm_address;
    let rodata_end = rodata_start.saturating_add(program.rodata.length);
    for function in &mut program.functions {
        normalize_function(function, rodata_start, rodata_end);
    }
}

fn normalize_function(function: &mut LowFunction, rodata_start: u64, rodata_end: u64) {
    if function.blocks.is_empty() {
        return;
    }

    let raw_blocks: BTreeMap<usize, Vec<_>> = function
        .blocks
        .iter()
        .map(|block| {
            (
                block.start_pc,
                block
                    .instructions
                    .iter()
                    .map(|instruction| (instruction.address, instruction.raw_operation.clone()))
                    .collect(),
            )
        })
        .collect();
    let predecessors: BTreeMap<usize, Vec<usize>> = function
        .blocks
        .iter()
        .map(|block| (block.start_pc, block.predecessors.clone()))
        .collect();

    let mut entries = BTreeMap::new();
    let mut exits = BTreeMap::new();
    let iteration_limit = function.blocks.len().saturating_mul(4).max(1);
    for _ in 0..iteration_limit {
        let mut changed = false;
        for block in &function.blocks {
            let incoming = if block.start_pc == function.start_pc {
                Some(State::function_entry())
            } else {
                merge_predecessors(block.start_pc, &block.predecessors, &exits)
            };
            let Some(incoming) = incoming else {
                continue;
            };
            if entries.get(&block.start_pc) != Some(&incoming) {
                entries.insert(block.start_pc, incoming.clone());
                changed = true;
            }
            let mut outgoing = incoming;
            if let Some(instructions) = raw_blocks.get(&block.start_pc) {
                for (address, operation) in instructions {
                    transfer(&mut outgoing, operation, *address, rodata_start, rodata_end);
                }
            }
            if exits.get(&block.start_pc) != Some(&outgoing) {
                exits.insert(block.start_pc, outgoing);
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    for block in &mut function.blocks {
        block.phis = build_phi_nodes(block, entries.get(&block.start_pc), &exits);
        let Some(mut state) = entries.get(&block.start_pc).cloned() else {
            continue;
        };
        for instruction in &mut block.instructions {
            let (normalized, uses) = normalize_operation(
                &mut state,
                &instruction.raw_operation,
                instruction.address,
                rodata_start,
                rodata_end,
            );
            instruction.operation = normalized;
            instruction.uses = uses;
        }
    }

    let _ = predecessors;
}

fn merge_predecessors(
    block: usize,
    predecessors: &[usize],
    exits: &BTreeMap<usize, State>,
) -> Option<State> {
    let mut states = predecessors.iter().filter_map(|pc| exits.get(pc));
    let first = states.next()?.clone();
    Some(states.fold(first, |merged, state| merge_states(block, merged, state)))
}

fn merge_states(block: usize, mut left: State, right: &State) -> State {
    for register in 0..left.registers.len() {
        let right_value = &right.registers[register];
        let left_value = &mut left.registers[register];
        if left_value.expression != right_value.expression {
            left_value.expression = Expression::Phi {
                block,
                location: ValueLocation::Register {
                    register: Register(register as u8),
                },
            };
        }
        left_value
            .definitions
            .extend(right_value.definitions.iter().copied());
        dedup_addresses(&mut left_value.definitions);
    }

    left.stack.retain(|offset, value| {
        right
            .stack
            .get(offset)
            .map(|other| other == value)
            .unwrap_or(false)
    });
    left.memory_definitions
        .extend(right.memory_definitions.iter().copied());
    dedup_addresses(&mut left.memory_definitions);
    left
}

fn build_phi_nodes(
    block: &LowBasicBlock,
    entry: Option<&State>,
    exits: &BTreeMap<usize, State>,
) -> Vec<PhiNode> {
    let Some(entry) = entry else {
        return Vec::new();
    };
    entry
        .registers
        .iter()
        .enumerate()
        .filter_map(|(register, value)| {
            if !matches!(value.expression, Expression::Phi { block: phi_block, .. } if phi_block == block.start_pc)
            {
                return None;
            }
            let sources = block
                .predecessors
                .iter()
                .filter_map(|predecessor| {
                    exits.get(predecessor).map(|state| PhiSource {
                        block: *predecessor,
                        value: state.registers[register].expression.clone(),
                    })
                })
                .collect();
            Some(PhiNode {
                location: ValueLocation::Register {
                    register: Register(register as u8),
                },
                sources,
            })
        })
        .collect()
}

fn normalize_operation(
    state: &mut State,
    operation: &LowOperation,
    address: InstructionAddress,
    rodata_start: u64,
    rodata_end: u64,
) -> (LowOperation, Vec<DefinitionUse>) {
    let mut uses = operation_uses(operation, state);
    let normalized = match operation {
        LowOperation::Assign { destination, value } => {
            let value = resolve_expression(value, state, rodata_start, rodata_end);
            state.define_register(*destination, value.clone(), address);
            LowOperation::Assign {
                destination: *destination,
                value,
            }
        }
        LowOperation::Load {
            destination,
            address: load_address,
            width,
        } => {
            let load_address = resolve_expression(load_address, state, rodata_start, rodata_end);
            if let Expression::StackAddress { offset } = load_address {
                if let Some(stack_value) = state
                    .stack
                    .get(&offset)
                    .filter(|value| value.width == *width)
                {
                    uses.push(DefinitionUse {
                        resource: ValueLocation::Stack { offset },
                        definitions: stack_value.value.definitions.clone(),
                    });
                    let value = stack_value.value.expression.clone();
                    state.define_register(*destination, value.clone(), address);
                    LowOperation::Assign {
                        destination: *destination,
                        value,
                    }
                } else {
                    uses.push(DefinitionUse {
                        resource: ValueLocation::Memory,
                        definitions: state.memory_definitions.clone(),
                    });
                    let expression = Expression::Load {
                        address: Box::new(Expression::StackAddress { offset }),
                        width: *width,
                    };
                    state.define_register(*destination, expression, address);
                    LowOperation::Load {
                        destination: *destination,
                        address: Expression::StackAddress { offset },
                        width: *width,
                    }
                }
            } else {
                uses.push(DefinitionUse {
                    resource: ValueLocation::Memory,
                    definitions: state.memory_definitions.clone(),
                });
                let expression = Expression::Load {
                    address: Box::new(load_address.clone()),
                    width: *width,
                };
                state.define_register(*destination, expression, address);
                LowOperation::Load {
                    destination: *destination,
                    address: load_address,
                    width: *width,
                }
            }
        }
        LowOperation::Store {
            address: store_address,
            value,
            width,
        } => {
            let store_address = resolve_expression(store_address, state, rodata_start, rodata_end);
            let value = resolve_tracked(value, state, rodata_start, rodata_end);
            if let Expression::StackAddress { offset } = store_address {
                state.stack.insert(
                    offset,
                    StackValue {
                        value: TrackedValue {
                            expression: value.expression.clone(),
                            definitions: vec![address],
                        },
                        width: *width,
                    },
                );
                state.memory_definitions = vec![address];
                LowOperation::Store {
                    address: Expression::StackAddress { offset },
                    value: value.expression,
                    width: *width,
                }
            } else {
                state.memory_definitions = vec![address];
                LowOperation::Store {
                    address: store_address,
                    value: value.expression,
                    width: *width,
                }
            }
        }
        LowOperation::Branch {
            condition,
            taken,
            fallthrough,
        } => LowOperation::Branch {
            condition: super::low_ir::Condition {
                operator: condition.operator,
                left: resolve_expression(&condition.left, state, rodata_start, rodata_end),
                right: resolve_expression(&condition.right, state, rodata_start, rodata_end),
                width: condition.width,
            },
            taken: *taken,
            fallthrough: *fallthrough,
        },
        LowOperation::Call {
            target,
            arguments,
            result,
        } => {
            let target = match target {
                CallTarget::Indirect { register } => {
                    let value = state.register(*register).expression;
                    if let Expression::Register { register } = value {
                        CallTarget::Indirect { register }
                    } else {
                        target.clone()
                    }
                }
                _ => target.clone(),
            };
            let arguments = arguments
                .iter()
                .map(|argument| resolve_expression(argument, state, rodata_start, rodata_end))
                .collect();
            state.define_register(*result, Expression::CallResult { address }, address);
            state.clobber_call_registers(address);
            state.memory_definitions = vec![address];
            LowOperation::Call {
                target,
                arguments,
                result: *result,
            }
        }
        LowOperation::Syscall {
            name,
            hash,
            arguments,
            result,
        } => {
            let arguments = arguments
                .iter()
                .map(|argument| resolve_expression(argument, state, rodata_start, rodata_end))
                .collect();
            state.define_register(*result, Expression::CallResult { address }, address);
            state.clobber_call_registers(address);
            state.memory_definitions = vec![address];
            LowOperation::Syscall {
                name: name.clone(),
                hash: *hash,
                arguments,
                result: *result,
            }
        }
        LowOperation::Return { value } => LowOperation::Return {
            value: resolve_expression(value, state, rodata_start, rodata_end),
        },
        LowOperation::Unknown { destination, .. } => {
            state.define_register(
                *destination,
                Expression::unknown(format!("opcode {:#x}", operation_opcode(operation))),
                address,
            );
            operation.clone()
        }
        LowOperation::Jump { .. } => operation.clone(),
    };
    dedup_uses(&mut uses);
    (normalized, uses)
}

fn transfer(
    state: &mut State,
    operation: &LowOperation,
    address: InstructionAddress,
    rodata_start: u64,
    rodata_end: u64,
) {
    let _ = normalize_operation(state, operation, address, rodata_start, rodata_end);
}

fn operation_uses(operation: &LowOperation, state: &State) -> Vec<DefinitionUse> {
    let mut registers = BTreeSet::new();
    collect_operation_registers(operation, &mut registers);
    registers
        .into_iter()
        .map(|register| DefinitionUse {
            resource: ValueLocation::Register { register },
            definitions: state.register(register).definitions,
        })
        .collect()
}

fn collect_operation_registers(operation: &LowOperation, registers: &mut BTreeSet<Register>) {
    match operation {
        LowOperation::Assign { value, .. } | LowOperation::Return { value } => {
            collect_expression_registers(value, registers)
        }
        LowOperation::Load { address, .. } => collect_expression_registers(address, registers),
        LowOperation::Store { address, value, .. } => {
            collect_expression_registers(address, registers);
            collect_expression_registers(value, registers);
        }
        LowOperation::Branch { condition, .. } => {
            collect_expression_registers(&condition.left, registers);
            collect_expression_registers(&condition.right, registers);
        }
        LowOperation::Call {
            target, arguments, ..
        } => {
            if let CallTarget::Indirect { register } = target {
                registers.insert(*register);
            }
            for argument in arguments {
                collect_expression_registers(argument, registers);
            }
        }
        LowOperation::Syscall { arguments, .. } => {
            for argument in arguments {
                collect_expression_registers(argument, registers);
            }
        }
        LowOperation::Unknown { source, .. } => {
            registers.insert(*source);
        }
        LowOperation::Jump { .. } => {}
    }
}

fn collect_expression_registers(expression: &Expression, registers: &mut BTreeSet<Register>) {
    match expression {
        Expression::Register { register } => {
            registers.insert(*register);
        }
        Expression::Address { base, .. }
        | Expression::Unary { value: base, .. }
        | Expression::Cast { value: base, .. }
        | Expression::Load { address: base, .. } => collect_expression_registers(base, registers),
        Expression::Binary { left, right, .. } => {
            collect_expression_registers(left, registers);
            collect_expression_registers(right, registers);
        }
        Expression::Unknown { .. }
        | Expression::Constant { .. }
        | Expression::StackAddress { .. }
        | Expression::RodataReference { .. }
        | Expression::CallResult { .. }
        | Expression::Phi { .. } => {}
    }
}

fn resolve_tracked(
    expression: &Expression,
    state: &State,
    rodata_start: u64,
    rodata_end: u64,
) -> TrackedValue {
    match expression {
        Expression::Register { register } => state.register(*register),
        _ => TrackedValue {
            expression: resolve_expression(expression, state, rodata_start, rodata_end),
            definitions: Vec::new(),
        },
    }
}

fn resolve_expression(
    expression: &Expression,
    state: &State,
    rodata_start: u64,
    rodata_end: u64,
) -> Expression {
    let resolved = match expression {
        Expression::Register { register } => state.register(*register).expression,
        Expression::Address { base, offset } => {
            let base = resolve_expression(base, state, rodata_start, rodata_end);
            simplify_address(base, *offset)
        }
        Expression::Binary {
            operator,
            left,
            right,
            width,
        } => simplify_binary(
            *operator,
            resolve_expression(left, state, rodata_start, rodata_end),
            resolve_expression(right, state, rodata_start, rodata_end),
            *width,
        ),
        Expression::Unary {
            operator,
            value,
            width,
        } => Expression::Unary {
            operator: *operator,
            value: Box::new(resolve_expression(value, state, rodata_start, rodata_end)),
            width: *width,
        },
        Expression::Cast {
            value,
            width,
            signed,
        } => simplify_cast(
            resolve_expression(value, state, rodata_start, rodata_end),
            *width,
            *signed,
        ),
        Expression::Load { address, width } => Expression::Load {
            address: Box::new(resolve_expression(address, state, rodata_start, rodata_end)),
            width: *width,
        },
        _ => expression.clone(),
    };

    match resolved {
        Expression::Constant { value, .. } if value >= rodata_start && value < rodata_end => {
            Expression::RodataReference { address: value }
        }
        _ => resolved,
    }
}

fn simplify_address(base: Expression, offset: i64) -> Expression {
    match base {
        Expression::StackAddress { offset: base } => Expression::StackAddress {
            offset: base.saturating_add(offset),
        },
        Expression::Address {
            base,
            offset: inner,
        } => Expression::Address {
            base,
            offset: inner.saturating_add(offset),
        },
        Expression::Binary {
            operator: BinaryOperator::Add,
            left,
            right,
            ..
        } => {
            if let Some(constant) = signed_constant(&right) {
                simplify_address(*left, offset.saturating_add(constant))
            } else {
                Expression::Address {
                    base: Box::new(Expression::Binary {
                        operator: BinaryOperator::Add,
                        left,
                        right,
                        width: 64,
                    }),
                    offset,
                }
            }
        }
        _ if offset == 0 => base,
        _ => Expression::Address {
            base: Box::new(base),
            offset,
        },
    }
}

fn simplify_binary(
    operator: BinaryOperator,
    left: Expression,
    right: Expression,
    width: u8,
) -> Expression {
    if let (Some(left_value), Some(right_value)) = (constant(&left), constant(&right)) {
        let mask = if width == 32 {
            u32::MAX as u64
        } else {
            u64::MAX
        };
        let value = match operator {
            BinaryOperator::Add => left_value.wrapping_add(right_value),
            BinaryOperator::Subtract => left_value.wrapping_sub(right_value),
            BinaryOperator::Multiply => left_value.wrapping_mul(right_value),
            BinaryOperator::Divide if right_value != 0 => left_value / right_value,
            BinaryOperator::Modulo if right_value != 0 => left_value % right_value,
            BinaryOperator::BitAnd => left_value & right_value,
            BinaryOperator::BitOr => left_value | right_value,
            BinaryOperator::BitXor => left_value ^ right_value,
            BinaryOperator::ShiftLeft => left_value.wrapping_shl(right_value as u32),
            BinaryOperator::ShiftRight => left_value.wrapping_shr(right_value as u32),
            BinaryOperator::ArithmeticShiftRight => {
                ((left_value as i64).wrapping_shr(right_value as u32)) as u64
            }
            BinaryOperator::Divide | BinaryOperator::Modulo => {
                return Expression::Binary {
                    operator,
                    left: Box::new(left),
                    right: Box::new(right),
                    width,
                }
            }
        } & mask;
        return Expression::constant(value, None, width);
    }

    if operator == BinaryOperator::Add {
        if let Expression::StackAddress { offset } = left {
            if let Some(addend) = signed_constant(&right) {
                return Expression::StackAddress {
                    offset: offset.saturating_add(addend),
                };
            }
            return Expression::Binary {
                operator,
                left: Box::new(Expression::StackAddress { offset }),
                right: Box::new(right),
                width,
            };
        }
    }

    if operator == BinaryOperator::ShiftRight {
        if let Expression::Binary {
            operator: BinaryOperator::ShiftLeft,
            left: inner,
            right: shift_left,
            width: 64,
        } = &left
        {
            if constant(shift_left) == Some(32) && constant(&right) == Some(32) {
                return Expression::Cast {
                    value: inner.clone(),
                    width: 32,
                    signed: false,
                };
            }
        }
    }

    Expression::Binary {
        operator,
        left: Box::new(left),
        right: Box::new(right),
        width,
    }
}

fn simplify_cast(value: Expression, width: u8, signed: bool) -> Expression {
    if let Some(constant) = constant(&value) {
        let value = if width == 32 {
            constant & u32::MAX as u64
        } else {
            constant
        };
        Expression::constant(value, None, width)
    } else {
        Expression::Cast {
            value: Box::new(value),
            width,
            signed,
        }
    }
}

fn constant(expression: &Expression) -> Option<u64> {
    match expression {
        Expression::Constant { value, .. } => Some(*value),
        _ => None,
    }
}

fn signed_constant(expression: &Expression) -> Option<i64> {
    match expression {
        Expression::Constant {
            value,
            signed_value,
            ..
        } => signed_value.or(Some(*value as i64)),
        _ => None,
    }
}

fn operation_opcode(operation: &LowOperation) -> u8 {
    match operation {
        LowOperation::Unknown { opcode, .. } => *opcode,
        _ => 0,
    }
}

fn dedup_addresses(addresses: &mut Vec<InstructionAddress>) {
    addresses.sort_by_key(|address| (address.pc, address.vm_address));
    addresses.dedup();
}

fn dedup_uses(uses: &mut Vec<DefinitionUse>) {
    uses.retain(|usage| !usage.definitions.is_empty());
    uses.sort_by(|left, right| left.resource.cmp(&right.resource));
    let mut merged: Vec<DefinitionUse> = Vec::new();
    for mut usage in uses.drain(..) {
        dedup_addresses(&mut usage.definitions);
        if let Some(existing) = merged
            .iter_mut()
            .find(|existing| existing.resource == usage.resource)
        {
            existing.definitions.extend(usage.definitions);
            dedup_addresses(&mut existing.definitions);
        } else {
            merged.push(usage);
        }
    }
    *uses = merged;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn combines_copy_and_address_arithmetic() {
        let mut state = State::function_entry();
        let at = InstructionAddress {
            pc: 1,
            vm_address: 0x1008,
        };
        transfer(
            &mut state,
            &LowOperation::Assign {
                destination: Register(3),
                value: Expression::register(1),
            },
            at,
            0,
            0,
        );
        transfer(
            &mut state,
            &LowOperation::Assign {
                destination: Register(3),
                value: Expression::Binary {
                    operator: BinaryOperator::Add,
                    left: Box::new(Expression::register(3)),
                    right: Box::new(Expression::constant(8, Some(8), 64)),
                    width: 64,
                },
            },
            at,
            0,
            0,
        );

        assert_eq!(
            resolve_expression(
                &Expression::Address {
                    base: Box::new(Expression::register(3)),
                    offset: 32,
                },
                &state,
                0,
                0,
            ),
            Expression::Address {
                base: Box::new(Expression::register(1)),
                offset: 40,
            }
        );
    }

    #[test]
    fn propagates_stack_spills() {
        let mut state = State::function_entry();
        let at = InstructionAddress {
            pc: 1,
            vm_address: 0x1008,
        };
        transfer(
            &mut state,
            &LowOperation::Store {
                address: Expression::StackAddress { offset: -8 },
                value: Expression::constant(42, Some(42), 64),
                width: MemoryWidth::U64,
            },
            at,
            0,
            0,
        );
        let (operation, _) = normalize_operation(
            &mut state,
            &LowOperation::Load {
                destination: Register(2),
                address: Expression::StackAddress { offset: -8 },
                width: MemoryWidth::U64,
            },
            at,
            0,
            0,
        );
        assert!(matches!(
            operation,
            LowOperation::Assign {
                value: Expression::Constant { value: 42, .. },
                ..
            }
        ));
    }
}
