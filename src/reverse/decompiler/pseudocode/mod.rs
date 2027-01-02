//! Compact, C-like reading view. Keep the validated IR and PC listing separate:
//! presentation can fold copies and reorder blocks without changing evidence.

mod annotations;
mod control;
mod expressions;
mod switches;
mod values;

use self::{
    control::{Block, Code, Edge, Exit, Test},
    expressions::{join_name, Names},
    values::{Inputs, Reference, Uses},
};
use super::{
    low_ir::{
        CallTarget, ComparisonOperator, Expression as Expr, LowBasicBlock, LowFunction,
        LowOperation as Op, MemoryWidth, ValueLocation,
    },
    recognizers::{ProgramInputLayout, RecognizerContext},
    render,
    semantic::{
        AnnotationKind, HandlerTarget, InstructionHandler, SemanticExpression as Sem,
        SemanticFunction, SemanticOperation, SemanticProgram, SemanticStatement,
    },
    summary::Invocation,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write,
};

/// A one-based line in the C view. Only a branch can have its test
/// inverted, e.g. a jne that becomes if (a == b) on fallthrough.
#[derive(Clone, Copy)]
pub(super) struct SourceLine {
    pub number: usize,
    pub inverted: bool,
}

pub(super) struct Printer<'a> {
    layouts: &'a BTreeMap<usize, ProgramInputLayout>,
    pub labels: BTreeMap<usize, String>,
    inputs: Inputs,
    sign_extend_alu32: bool,
}

// Always retain the slot number on a non-entry symbol. ELF names and inferred
// handler names may be duplicated, mangled or contain punctuation.
fn identifier(name: &str, pc: usize) -> String {
    let clean = name
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect::<String>();
    let stem = clean.trim_matches('_');
    if stem.is_empty() || name == format!("function_{pc}") {
        format!("function_{pc}")
    } else if stem.starts_with(|c: char| c.is_ascii_digit()) {
        format!("fn_{stem}_{pc}")
    } else {
        format!("{stem}_{pc}")
    }
}

impl<'a> Printer<'a> {
    pub fn new(context: &'a RecognizerContext, program: &SemanticProgram) -> Self {
        let low = context.program;
        let mut aliases = BTreeMap::<usize, Vec<&str>>::new();
        for handler in &program.instruction_handlers {
            if handler.target_kind == HandlerTarget::Function {
                aliases
                    .entry(handler.target_pc)
                    .or_default()
                    .push(&handler.target_name);
            }
        }
        let labels = program
            .functions
            .iter()
            .map(|f| {
                let pc = f.start_pc;
                let name = match aliases.get(&pc).map(Vec::as_slice) {
                    Some([name]) if *name != format!("function_{pc}") => name,
                    _ if !f.instruction_handlers.is_empty() => "dispatch",
                    _ => f.name.as_str(),
                };
                (
                    pc,
                    if f.is_entrypoint {
                        "entrypoint".into()
                    } else {
                        identifier(name, pc)
                    },
                )
            })
            .collect();
        Self {
            labels,
            layouts: context.input_layouts,
            inputs: Inputs::infer(low),
            sign_extend_alu32: low.sbpf_version != "V2",
        }
    }

    pub fn function(
        &self,
        low: &LowFunction,
        f: &SemanticFunction,
        inline: Option<&InstructionHandler>,
    ) -> (String, Vec<(usize, SourceLine)>) {
        let pc = f.start_pc;
        let entry = inline.map_or(pc, |h| h.match_block);
        let entry_edge = inline.and_then(|h| {
            low.block_containing(h.branch_pc)
                .map(|b| (b.start_pc, entry))
        });
        let selected = inline
            .and_then(|h| h.effects.as_ref())
            .map(|e| &e.inline_block_pcs);
        let blocks = low
            .blocks
            .iter()
            .filter(|b| selected.is_none_or(|pcs| pcs.binary_search(&b.start_pc).is_ok()))
            .map(|b| (b.start_pc, b))
            .collect::<BTreeMap<_, _>>();
        let mut unknown = BTreeSet::new();
        for block in blocks.values() {
            for phi in &block.phis {
                if let ValueLocation::Register { register } = phi.location {
                    if phi
                        .sources
                        .iter()
                        .all(|s| matches!(s.value, Expr::Unknown { .. }))
                    {
                        unknown.insert((block.start_pc, register.0));
                    }
                }
            }
        }
        let layout = self.layouts.get(&pc);
        let mut used = BTreeSet::new();
        let inputs = self
            .inputs
            .parameters(pc)
            .map(|n| {
                let role = layout.and_then(|l| l.role(&Expr::register(n)));
                let name = match role {
                    Some(Sem::ProgramInput) => "program_input".into(),
                    Some(Sem::InstructionDataPointer) => "instruction_data".into(),
                    Some(Sem::InstructionDataLength) => "instruction_len".into(),
                    Some(Sem::InstructionData { offset: 0, .. }) => "prefix".into(),
                    _ if n == 1 && f.is_entrypoint => "program_input".into(),
                    _ => format!("arg{n}"),
                };
                let name = if used.insert(name.clone()) {
                    name
                } else {
                    format!("arg{n}")
                };
                (n, name)
            })
            .collect();
        let mut names = Names {
            inputs,
            loads: load_names(f, used),
            sign_extend_alu32: self.sign_extend_alu32,
            unknown,
            bindings: vec![],
        };
        let uses = Uses::collect(&blocks, &self.inputs, entry_edge, &mut names);
        let returns = blocks
            .values()
            .filter(|b| b.start_pc != entry)
            .filter_map(|b| forwarded_return(b, &uses).map(|values| (b.start_pc, values)))
            .collect();
        let mut context = Context {
            printer: self,
            names,
            uses,
            blocks,
            returns,
            layout,
            invocations: f.effects.invocations.iter().map(|ix| (ix.pc, ix)).collect(),
        };
        let mut output = String::new();

        if let Some(h) = inline {
            writeln!(
                output,
                "// Inline {} (0x{}) in {} at block {entry}. Values enter from branch pc {}.",
                h.target_name.escape_default(),
                hex::encode(&h.discriminator),
                self.labels[&pc],
                h.branch_pc
            )
            .unwrap();
            writeln!(output, "case 0x{}: {{", hex::encode(&h.discriminator)).unwrap();
            context.incoming_values(low, f, &mut output);
        } else {
            let args = context
                .names
                .inputs
                .values()
                .map(|name| format!("u64 {name}"))
                .collect::<Vec<_>>()
                .join(", ");
            writeln!(output, "u64 {}({args}) {{  // pc {pc}", self.labels[&pc]).unwrap();
        }
        let mut initial = Code::default();
        context.copies(entry_edge.map(|(from, _)| from), entry, &mut initial);
        let mut lines = Vec::new();
        let mut line = output.lines().count();
        initial.write(&mut output, &mut line, &mut lines);

        let mut graph = BTreeMap::new();
        let mut skip_until = 0;
        for (index, (b, lifted)) in low.blocks.iter().zip(&f.blocks).enumerate() {
            if index < skip_until {
                continue;
            }
            if !context.blocks.contains_key(&b.start_pc) {
                continue;
            }
            if context.returns.contains_key(&b.start_pc) {
                continue;
            }
            context.names.bindings.clear();
            let mut block = Block::default();
            if inline.is_none() {
                if let Some((count, switch)) = context.switch(low, f, index) {
                    skip_until = index + count;
                    block.exit = switch;
                    graph.insert(b.start_pc, block);
                    continue;
                }
            }
            let mut ops = b.instructions.iter().zip(&lifted.statements).peekable();
            while let Some((insn, statement)) = ops.next() {
                if let Some((next, next_stmt)) = ops.peek() {
                    if let Some(copy) =
                        context.direct_copy(&insn.operation, statement, &next.operation, next_stmt)
                    {
                        block.code.at(statement.pc, copy);
                        ops.next();
                        continue;
                    }
                }
                block.code.statement(statement.pc, |code| {
                    context.emit(code, &insn.operation, statement)
                });
            }
            let edge = |to| context.edge(b.start_pc, to);
            let last = b.instructions.last();
            block.exit = match last.map(|i| &i.operation) {
                Some(Op::Branch {
                    condition,
                    taken,
                    fallthrough,
                }) => Exit::Branch(
                    Test {
                        pc: last.unwrap().address.pc,
                        prefer_negative: condition.operator == ComparisonOperator::NotEqual,
                        positive: context.names.condition(condition, false),
                        negative: context.names.condition(condition, true),
                    },
                    edge(*taken),
                    edge(*fallthrough),
                ),
                Some(Op::Jump { target }) => Exit::Next(edge(*target)),
                _ => Exit::Next(b.successors.first().copied().map(edge).unwrap_or_default()),
            };
            graph.insert(b.start_pc, block);
        }
        control::structure(entry, graph, &mut output, &mut lines);
        output.push_str("}\n");
        (output, lines)
    }
}

fn load_names(f: &SemanticFunction, mut used: BTreeSet<String>) -> BTreeMap<usize, String> {
    let mut loads = BTreeMap::new();
    for s in f.blocks.iter().flat_map(|b| &b.statements) {
        let SemanticOperation::Load { value, .. } = &s.operation else {
            continue;
        };
        let name = match value {
            Sem::AccountCount => "account_count".into(),
            Sem::AccountsPointer => "accounts".into(),
            Sem::InstructionDataPointer => "instruction_data".into(),
            Sem::InstructionDataLength => "instruction_len".into(),
            Sem::ProgramId => "program_id".into(),
            Sem::InstructionData { offset: 0, .. } => format!("prefix_{}", s.pc),
            Sem::InstructionData { .. } => format!("data_{}", s.pc),
            Sem::AccountField { field, .. } => {
                format!("{}_{}", render::account_field_name(*field), s.pc)
            }
            _ => continue,
        };
        let name = if !used.insert(name.clone()) {
            format!("{name}_{}", s.pc)
        } else {
            name
        };
        loads.insert(s.pc, name);
    }
    loads
}

struct Context<'a> {
    printer: &'a Printer<'a>,
    names: Names,
    uses: Uses,
    blocks: BTreeMap<usize, &'a LowBasicBlock>,
    returns: BTreeMap<usize, BTreeMap<usize, &'a Expr>>,
    layout: Option<&'a ProgramInputLayout>,
    invocations: BTreeMap<usize, &'a Invocation>,
}

// A shared exit that only returns a phi can return its incoming value
// directly. Index these once, even for switches with many return edges.
fn forwarded_return<'a>(
    block: &'a LowBasicBlock,
    uses: &Uses,
) -> Option<BTreeMap<usize, &'a Expr>> {
    let (last, setup) = block.instructions.split_last()?;
    if block.predecessors.is_empty()
        || !setup
            .iter()
            .all(|i| matches!(i.operation, Op::Assign { .. }) && !uses.definition(i.address.pc))
    {
        return None;
    }
    let Op::Return {
        value: Expr::Phi {
            block: pc,
            ref location,
        },
    } = last.operation
    else {
        return None;
    };
    if pc != block.start_pc {
        return None;
    }
    let phi = block.phis.iter().find(|phi| &phi.location == location)?;
    let values = phi
        .sources
        .iter()
        .filter_map(|s| Some((s.block?, &s.value)))
        .collect::<BTreeMap<_, _>>();
    block
        .predecessors
        .iter()
        .all(|p| values.contains_key(p))
        .then_some(values)
}

impl Context<'_> {
    fn edge(&self, from: usize, to: usize) -> Edge {
        let mut edge = Edge::default();
        if let Some(values) = self.returns.get(&to) {
            edge.code
                .line(format!("return {};", self.names.value(values[&from])));
        } else if self.blocks.contains_key(&to) {
            self.copies(Some(from), to, &mut edge.code);
            edge.target = Some(to);
        } else {
            // Inline scopes can end at renewed dispatch. Do not accidentally
            // include another handler or pretend execution returned here.
            edge.code
                .line(format!("goto block_{to};  // outside this view"));
        }
        edge
    }

    fn copies(&self, from: Option<usize>, to: usize, code: &mut Code) {
        let mut targets = Vec::new();
        let mut values = Vec::new();
        for phi in &self.blocks[&to].phis {
            let ValueLocation::Register { register } = phi.location else {
                continue;
            };
            if !self.uses.join(to, register.0) || self.names.unknown.contains(&(to, register.0)) {
                continue;
            }
            let Some(source) = phi.sources.iter().find(|s| s.block == from) else {
                continue;
            };
            let name = join_name(to, register.0);
            let value = self.names.value(&source.value);
            if value != name {
                targets.push(name);
                values.push(value);
            }
        }
        // Loop-carried swaps must read every old value before writing any.
        match targets.len() {
            0 => {}
            1 => code.copy(targets.pop().unwrap(), values.pop().unwrap()),
            _ => code.line(format!(
                "({}) = ({});",
                targets.join(", "),
                values.join(", ")
            )),
        }
    }

    fn read(&self, address: &Expr, width: MemoryWidth, statement: &SemanticStatement) -> String {
        match &statement.operation {
            SemanticOperation::Load {
                value: Sem::InstructionData { offset, .. },
                ..
            } => {
                if width.bytes() == 1 {
                    format!("instruction_data[{offset}]")
                } else {
                    format!("read_u{}(instruction_data, {offset})", width.bytes() * 8)
                }
            }
            SemanticOperation::Load {
                value: Sem::AccountField { account, field },
                ..
            } => format!(
                "{}.{}",
                self.account(*account),
                render::account_field_name(*field)
            ),
            _ => self.names.memory(address, width),
        }
    }

    // In a serialized input the parser can be inlined. Bind the data name
    // only when the input recognizer proves the relationship to this length.
    fn data_after_length(&self, pc: usize, address: &Expr) -> Option<String> {
        if self.names.loads.get(&pc)? != "instruction_len" {
            return None;
        }
        let (base, offset) = match address {
            Expr::Address { base, offset } => (base.clone(), *offset),
            _ => (Box::new(address.clone()), 0),
        };
        let data = Expr::Address {
            base,
            offset: offset.checked_add(8)?,
        };
        (self.layout?.role(&data) == Some(Sem::InstructionDataPointer))
            .then(|| self.names.value(&data))
    }

    fn incoming_values(&self, low: &LowFunction, f: &SemanticFunction, out: &mut String) {
        // Explain references supplied by the dispatcher without replaying
        // its calls or executing the other arms in this excerpt.
        for reference in self.uses.references() {
            let pc = match reference {
                Reference::Join(pc, _) | Reference::Definition(pc) | Reference::Call(pc) => pc,
            };
            if low
                .block_containing(pc)
                .is_none_or(|b| self.blocks.contains_key(&b.start_pc))
            {
                continue;
            }
            match reference {
                Reference::Join(_, reg) => writeln!(
                    out,
                    "    // {} comes from r{reg} at dispatcher block {pc}",
                    join_name(pc, reg)
                ),
                Reference::Definition(_) => {
                    writeln!(out, "    // v{pc} was computed at dispatcher pc {pc}")
                }
                Reference::Call(_) => writeln!(
                    out,
                    "    // ret_{pc} is the result of the call at dispatcher pc {pc}"
                ),
            }
            .unwrap();
        }
        for &pc in self.uses.reads.keys() {
            let Some(block) = low.block_containing(pc) else {
                continue;
            };
            if self.blocks.contains_key(&block.start_pc) {
                continue;
            }
            let index = low
                .blocks
                .binary_search_by_key(&block.start_pc, |b| b.start_pc)
                .unwrap();
            let Ok(i) = block
                .instructions
                .binary_search_by_key(&pc, |insn| insn.address.pc)
            else {
                continue;
            };
            if let Op::Load { address, width, .. } = &block.instructions[i].operation {
                let rhs = self.read(address, *width, &f.blocks[index].statements[i]);
                writeln!(
                    out,
                    "    // {} was read from {rhs} at pc {pc}",
                    self.names.load(pc)
                )
                .unwrap();
                if let Some(data) = self.data_after_length(pc, address) {
                    writeln!(out, "    // instruction_data = {data}").unwrap();
                }
            }
        }
    }

    // Fuse only adjacent copies of a read with no other consumers. Moving
    // the read across a call, write or control edge could change its value.
    fn direct_copy(
        &self,
        op: &Op,
        statement: &SemanticStatement,
        next: &Op,
        after: &SemanticStatement,
    ) -> Option<String> {
        let Op::Load { address, width, .. } = op else {
            return None;
        };
        let Op::Store {
            address: to,
            width: size,
            value,
        } = next
        else {
            return None;
        };
        if !statement.annotations.is_empty()
            || !after.annotations.is_empty()
            || matches!(
                &statement.operation,
                SemanticOperation::Load {
                    value: Sem::InstructionDataLength | Sem::InstructionDataPointer,
                    ..
                }
            )
            || self.uses.reads.get(&statement.pc) != Some(&1)
            || self.uses.definition(statement.pc)
        {
            return None;
        }
        let value = stored(value, *size);
        if !matches!(value, Expr::Load { pc, .. } if *pc == statement.pc) {
            return None;
        }
        Some(format!(
            "{} = {};",
            self.names.memory(to, *size),
            self.read(address, *width, statement)
        ))
    }

    fn emit(&mut self, code: &mut Code, op: &Op, statement: &SemanticStatement) {
        let pc = statement.pc;
        let names = &self.names;
        self.notes(code, statement);
        let call = |text: String| {
            let lhs = if self.uses.call(pc) {
                format!("u64 ret_{pc} = ")
            } else {
                String::new()
            };
            format!("{lhs}{text};  // pc {pc}")
        };
        match op {
            Op::Assign { value, .. } if self.uses.definition(pc) => {
                code.line(format!("u64 v{pc} = {};", names.value(value)));
                self.names.bindings.push((value.clone(), pc));
            }
            Op::Assign { .. } | Op::Jump { .. } | Op::Branch { .. } => {}
            Op::Load { address, width, .. } => {
                let name = names.load(pc);
                let rhs = self.read(address, *width, statement);
                code.line(format!("u{} {name} = {rhs};", width.bytes() * 8));
                if let Some(data) = self.data_after_length(pc, address) {
                    code.line(format!("u8 *instruction_data = {data};"));
                }
            }
            Op::Store {
                address,
                width,
                value,
            } => {
                let value = stored(value, *width);
                code.line(format!(
                    "{} = {};",
                    names.memory(address, *width),
                    names.value(value)
                ));
            }
            Op::Call {
                target,
                target_value,
                arguments,
                ..
            } => {
                let args = self
                    .printer
                    .inputs
                    .arguments(target, arguments)
                    .map(|a| names.value(a))
                    .collect::<Vec<_>>()
                    .join(", ");
                let expr = match target {
                    CallTarget::Function { pc, .. } => {
                        format!("{}({args})", self.printer.labels[pc])
                    }
                    CallTarget::Unknown { key } => format!("unresolved_call({key:#x}, {args})"),
                    CallTarget::Indirect { register } => {
                        let pointer = target_value
                            .as_ref()
                            .map(|v| names.value(v))
                            .unwrap_or_else(|| format!("r{}", register.0));
                        format!("call_indirect({pointer}, {args})")
                    }
                };
                code.line(call(expr));
            }
            Op::Syscall {
                name,
                hash,
                arguments,
                ..
            } => {
                let args = match &statement.operation {
                    SemanticOperation::Log {
                        message: Some(message),
                        ..
                    } => format!("{message:?}"),
                    _ => arguments
                        .iter()
                        .map(|a| names.value(a))
                        .collect::<Vec<_>>()
                        .join(", "),
                };
                let text = if name == "unknown_syscall" {
                    format!("unknown_syscall({hash:#010x}, {args})")
                } else {
                    format!("{name}({args})")
                };
                code.line(call(text));
            }
            Op::Return { value } => code.line(format!("return {};", names.value(value))),
            Op::Unknown {
                opcode,
                destination,
                source,
                offset,
                immediate,
            } => {
                code.line(format!(
                    "unknown_op({opcode:#x}, r{}, r{}, {offset}, {immediate});  // pc {pc}",
                    destination.0, source.0
                ));
            }
        }
    }
}

fn stored(value: &Expr, width: MemoryWidth) -> &Expr {
    match value {
        Expr::Cast {
            value,
            width: bits,
            signed: false,
        } if *bits == width.bytes() * 8 => value,
        _ => value,
    }
}
