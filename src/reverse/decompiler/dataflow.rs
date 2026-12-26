use super::low_ir::{
    cast_integer, BinaryOperator, CallTarget, DefinitionUse, Expression, InstructionAddress,
    LowBasicBlock, LowFunction, LowOperation, LowProgram, MemoryWidth, PhiNode, PhiSource,
    Register, UnaryOperator, ValueLocation,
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
    sign_extend_alu32: bool,
    registers: Vec<TrackedValue>,
    stack: BTreeMap<i64, StackValue>,
    memory_definitions: Vec<InstructionAddress>,
}

impl State {
    fn function_entry(sign_extend_alu32: bool) -> Self {
        let mut registers = (0..=10)
            .map(|register| TrackedValue {
                expression: Expression::register(register),
                definitions: Vec::new(),
            })
            .collect::<Vec<_>>();
        registers[10].expression = Expression::StackAddress { offset: 0 };
        Self {
            sign_extend_alu32,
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
            // Repeated self-adds and long unrolled handlers otherwise grow expression
            // trees exponentially or exceed JSON readers' recursion limits.
            let expression = if within_budget(&expression, 24, &mut 96) {
                expression
            } else {
                Expression::Definition { address, register }
            };
            *value = TrackedValue {
                expression,
                definitions: vec![address],
            };
        }
    }

    fn invalidate_stack(&mut self, offset: i64, width: MemoryWidth) {
        let end = offset.saturating_add(i64::from(width.bytes()));
        self.stack.retain(|start, item| {
            *start >= end || start.saturating_add(i64::from(item.width.bytes())) <= offset
        });
    }

    fn clobber_call_registers(&mut self, address: InstructionAddress) {
        for register in 1..=5 {
            self.define_register(
                Register(register),
                Expression::unknown(format!("r{register} after call at pc {}", address.pc)),
                address,
            );
        }
    }
}

fn within_budget(value: &Expression, depth: usize, nodes: &mut usize) -> bool {
    if depth == 0 || *nodes == 0 {
        return false;
    }
    *nodes -= 1;
    match value {
        Expression::Address { base, .. }
        | Expression::Unary { value: base, .. }
        | Expression::Cast { value: base, .. }
        | Expression::Load { address: base, .. } => within_budget(base, depth - 1, nodes),
        Expression::Binary { left, right, .. } => {
            within_budget(left, depth - 1, nodes) && within_budget(right, depth - 1, nodes)
        }
        _ => true,
    }
}

#[derive(Default)]
struct FlowContext {
    rodata_start: u64,
    rodata_end: u64,
    // Only leaf functions whose writes provably miss the stack qualify.
    preserves_frame: BTreeSet<usize>,
}

pub fn normalize_program(program: &mut LowProgram) {
    let mut context = FlowContext {
        rodata_start: program.rodata.vm_address,
        rodata_end: program
            .rodata
            .vm_address
            .saturating_add(program.rodata.length),
        ..Default::default()
    };
    let sign_extend_alu32 = program.sbpf_version != "V2";
    // Normalize leaves first. This retains spilled values across e.g. an
    // allocator updating the heap cursor but never trusts an opaque call.
    let (leaves, callers): (Vec<_>, Vec<_>) = program.functions.iter_mut().partition(|f| {
        !f.blocks
            .iter()
            .flat_map(|b| &b.instructions)
            .any(|i| matches!(i.raw_operation, LowOperation::Call { .. }))
    });
    for function in leaves {
        normalize_function(function, &context, sign_extend_alu32);
        if function
            .blocks
            .iter()
            .flat_map(|b| &b.instructions)
            .all(|i| match &i.operation {
                LowOperation::Store {
                    address: Expression::Constant { value, .. },
                    ..
                } => (solana_sbpf::ebpf::MM_HEAP_START..solana_sbpf::ebpf::MM_INPUT_START)
                    .contains(value),
                LowOperation::Store { .. }
                | LowOperation::Syscall { .. }
                | LowOperation::Unknown { .. } => false,
                _ => true,
            })
        {
            context.preserves_frame.insert(function.start_pc);
        }
    }
    for function in callers {
        normalize_function(function, &context, sign_extend_alu32);
    }
}

fn normalize_function(function: &mut LowFunction, context: &FlowContext, sign_extend_alu32: bool) {
    if function.blocks.is_empty() {
        return;
    }

    let mut entries = BTreeMap::new();
    let mut exits = BTreeMap::new();
    let iteration_limit = function.blocks.len().saturating_mul(4).max(1);
    for _ in 0..iteration_limit {
        let mut changed = false;
        for block in &function.blocks {
            let incoming = merge_predecessors(block.start_pc, &block.predecessors, &exits);
            let incoming = if block.start_pc == function.start_pc {
                let initial = State::function_entry(sign_extend_alu32);
                Some(match incoming {
                    Some(back_edge) => merge_states(block.start_pc, initial, &back_edge),
                    None => initial,
                })
            } else {
                incoming
            };
            let Some(incoming) = incoming else {
                continue;
            };
            if entries.get(&block.start_pc) != Some(&incoming) {
                entries.insert(block.start_pc, incoming.clone());
                changed = true;
            }
            let mut outgoing = incoming;
            for instruction in &block.instructions {
                normalize_operation(
                    &mut outgoing,
                    &instruction.raw_operation,
                    instruction.address,
                    context,
                );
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
        block.phis = build_phi_nodes(
            block,
            entries.get(&block.start_pc),
            &exits,
            block.start_pc == function.start_pc,
        );
        let Some(mut state) = entries.get(&block.start_pc).cloned() else {
            continue;
        };
        for instruction in &mut block.instructions {
            let (normalized, uses) = normalize_operation(
                &mut state,
                &instruction.raw_operation,
                instruction.address,
                context,
            );
            instruction.operation = normalized;
            instruction.uses = uses;
        }
    }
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
        let Some(other) = right.stack.get(offset) else {
            return false;
        };
        if value.width != other.width || value.value.expression != other.value.expression {
            return false;
        }
        value
            .value
            .definitions
            .extend_from_slice(&other.value.definitions);
        dedup_addresses(&mut value.value.definitions);
        true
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
    is_entry: bool,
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
            let mut sources: Vec<_> = block
                .predecessors
                .iter()
                .filter_map(|predecessor| {
                    exits.get(predecessor).map(|state| PhiSource {
                        block: Some(*predecessor),
                        value: state.registers[register].expression.clone(),
                    })
                })
                .collect();
            if is_entry {
                sources.insert(0, PhiSource {
                    block: None,
                    value: if register == 10 { Expression::StackAddress { offset: 0 } } else { Expression::register(register as u8) },
                });
            }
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
    context: &FlowContext,
) -> (LowOperation, Vec<DefinitionUse>) {
    let (rodata_start, rodata_end) = (context.rodata_start, context.rodata_end);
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
                        pc: address.pc,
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
                    pc: address.pc,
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
            let value = resolve_expression(value, state, rodata_start, rodata_end);
            let value = if *width == MemoryWidth::U64 {
                value
            } else {
                simplify_cast(value, width.bytes() * 8, false)
            };
            if let Expression::StackAddress { offset } = store_address {
                state.invalidate_stack(offset, *width);
                state.stack.insert(
                    offset,
                    StackValue {
                        value: TrackedValue {
                            expression: value.clone(),
                            definitions: vec![address],
                        },
                        width: *width,
                    },
                );
                state.memory_definitions = vec![address];
                LowOperation::Store {
                    address: Expression::StackAddress { offset },
                    value,
                    width: *width,
                }
            } else {
                // A computed pointer can alias a prior spill (for example,
                // r10 plus a nonconstant index or a pointer from a phi).
                state.stack.clear();
                state.memory_definitions = vec![address];
                LowOperation::Store {
                    address: store_address,
                    value,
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
            target_value,
            arguments,
            result,
        } => {
            let target_value = target_value
                .as_ref()
                .map(|v| Box::new(resolve_expression(v, state, rodata_start, rodata_end)));
            let arguments = arguments
                .iter()
                .map(|argument| resolve_expression(argument, state, rodata_start, rodata_end))
                .collect::<Vec<_>>();
            // Pointers to the caller's frame can escape through memory, an
            // aggregate or a computed register, even on indirect calls.
            if !matches!(target, CallTarget::Function { pc, .. } if context.preserves_frame.contains(pc))
            {
                state.stack.clear();
            }
            state.define_register(*result, Expression::CallResult { address }, address);
            state.clobber_call_registers(address);
            state.memory_definitions = vec![address];
            LowOperation::Call {
                target: target.clone(),
                target_value,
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
                .collect::<Vec<_>>();
            if !name.starts_with("sol_log_")
                && !matches!(
                    name.as_str(),
                    "sol_get_stack_height"
                        | "sol_remaining_compute_units"
                        | "sol_set_return_data"
                        | "sol_get_epoch_stake"
                )
            {
                state.stack.clear();
            }
            if let Some(result) = result {
                state.define_register(*result, Expression::CallResult { address }, address);
                state.clobber_call_registers(address);
                state.memory_definitions = vec![address];
            }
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
            state.stack.clear();
            state.memory_definitions = vec![address];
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
        | Expression::Definition { .. }
        | Expression::Phi { .. } => {}
    }
}

fn resolve_expression(
    expression: &Expression,
    state: &State,
    rodata_start: u64,
    rodata_end: u64,
) -> Expression {
    match expression {
        Expression::Register { register } => state.register(*register).expression,
        Expression::Address { base, offset } => {
            let base = resolve_expression(base, state, rodata_start, rodata_end);
            // A numeric result overlapping the loaded image is still a number.
            // Interpret it as an address only when dereferenced.
            if let Some(value) = constant(&base) {
                let address = value.wrapping_add_signed(*offset);
                if (rodata_start..rodata_end).contains(&address) {
                    Expression::RodataReference { address }
                } else {
                    Expression::constant(address, None, 64)
                }
            } else {
                simplify_address(base, *offset)
            }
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
            state.sign_extend_alu32,
        ),
        Expression::Unary {
            operator,
            value,
            width,
        } => simplify_unary(
            *operator,
            resolve_expression(value, state, rodata_start, rodata_end),
            *width,
        ),
        Expression::Cast {
            value,
            width,
            signed,
        } => simplify_cast(
            resolve_expression(value, state, rodata_start, rodata_end),
            *width,
            *signed,
        ),
        Expression::Load { address, width, pc } => Expression::Load {
            pc: *pc,
            address: Box::new(resolve_expression(address, state, rodata_start, rodata_end)),
            width: *width,
        },
        _ => expression.clone(),
    }
}

fn simplify_address(base: Expression, offset: i64) -> Expression {
    match base {
        Expression::StackAddress { offset: base } => Expression::StackAddress {
            offset: base.wrapping_add(offset),
        },
        Expression::Address {
            base,
            offset: inner,
        } => Expression::Address {
            base,
            offset: inner.wrapping_add(offset),
        },
        Expression::Binary {
            operator: BinaryOperator::Add,
            left,
            right,
            width: 64,
        } => {
            if let Some(constant) = signed_constant(&right) {
                simplify_address(*left, offset.wrapping_add(constant))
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

fn simplify_unary(operator: UnaryOperator, value: Expression, width: u8) -> Expression {
    if let Some(input) = constant(&value) {
        let output = match operator {
            UnaryOperator::Negate => input.wrapping_neg(),
            UnaryOperator::ByteSwap => input.swap_bytes() >> (64 - width),
            UnaryOperator::LittleEndian => input,
        };
        return Expression::constant(output & width_mask(width), None, width);
    }
    Expression::Unary {
        operator,
        value: Box::new(value),
        width,
    }
}

fn width_mask(width: u8) -> u64 {
    u64::MAX >> (64 - width)
}

fn fold_binary(
    operator: BinaryOperator,
    left: u64,
    right: u64,
    width: u8,
    sign_extend_alu32: bool,
) -> Option<u64> {
    use BinaryOperator::*;
    let mask = width_mask(width);
    let (a, b) = (left & mask, right & mask);
    let shift = (b % u64::from(width)) as u32;
    let value = match operator {
        Add => a.wrapping_add(b),
        Subtract => a.wrapping_sub(b),
        Multiply => a.wrapping_mul(b),
        UnsignedMultiplyHigh => ((a as u128 * b as u128) >> 64) as u64,
        SignedMultiplyHigh => ((a as i64 as i128 * b as i64 as i128) >> 64) as u64,
        Divide => a.checked_div(b)?,
        Modulo => a.checked_rem(b)?,
        SignedDivide if width == 32 => (a as i32).checked_div(b as i32)? as u64,
        SignedModulo if width == 32 => (a as i32).checked_rem(b as i32)? as u64,
        SignedDivide => (a as i64).checked_div(b as i64)? as u64,
        SignedModulo => (a as i64).checked_rem(b as i64)? as u64,
        BitAnd => a & b,
        BitOr => a | b,
        HighOr => a | (b << 32),
        BitXor => a ^ b,
        ShiftLeft => a << shift,
        ShiftRight => a >> shift,
        ArithmeticShiftRight if width == 32 => ((a as i32) >> shift) as u64,
        ArithmeticShiftRight => ((a as i64) >> shift) as u64,
    };
    Some(
        if width == 32 && sign_extend_alu32 && matches!(operator, Add | Subtract | Multiply) {
            value as i32 as i64 as u64
        } else {
            value & mask
        },
    )
}

fn simplify_binary(
    operator: BinaryOperator,
    left: Expression,
    right: Expression,
    width: u8,
    sign_extend_alu32: bool,
) -> Expression {
    if let (Some(a), Some(b)) = (constant(&left), constant(&right)) {
        // Leave division by zero and signed overflow explicit.
        if let Some(value) = fold_binary(operator, a, b, width, sign_extend_alu32) {
            return Expression::constant(value, None, width);
        }
    }

    // LLVM's and32 -1 zero-extends a narrow load. Keep the ALU statement
    // and simplify only its result when no loaded bit can change.
    if operator == BinaryOperator::BitAnd {
        if let Expression::Load { width: size, .. } = &left {
            let loaded = width_mask(8 * size.bytes());
            if constant(&right).is_some_and(|mask| mask & width_mask(width) & loaded == loaded) {
                return left;
            }
        }
    }

    if width == 64 && operator == BinaryOperator::Add {
        if let Expression::StackAddress { offset } = left {
            if let Some(addend) = signed_constant(&right) {
                return Expression::StackAddress {
                    offset: offset.wrapping_add(addend),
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

    if width == 64 && operator == BinaryOperator::ShiftRight {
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
        let value = cast_integer(constant, width, signed);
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
        let mut state = State::function_entry(true);
        let at = InstructionAddress {
            pc: 1,
            vm_address: 0x1008,
        };
        normalize_operation(
            &mut state,
            &LowOperation::Assign {
                destination: Register(3),
                value: Expression::register(1),
            },
            at,
            &FlowContext::default(),
        );
        normalize_operation(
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
            &FlowContext::default(),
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
        let mut state = State::function_entry(true);
        let at = InstructionAddress {
            pc: 1,
            vm_address: 0x1008,
        };
        normalize_operation(
            &mut state,
            &LowOperation::Store {
                address: Expression::StackAddress { offset: -8 },
                value: Expression::constant(42, Some(42), 64),
                width: MemoryWidth::U64,
            },
            at,
            &FlowContext::default(),
        );
        let (operation, _) = normalize_operation(
            &mut state,
            &LowOperation::Load {
                destination: Register(2),
                address: Expression::StackAddress { offset: -8 },
                width: MemoryWidth::U64,
            },
            at,
            &FlowContext::default(),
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
