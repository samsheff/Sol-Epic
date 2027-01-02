//! Reduce single-entry regions. An arm may absorb a block only if no other
//! edge enters it. Any remaining edges retain explicit labels and gotos.

use super::SourceLine;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;

type Pc = usize;

enum Line {
    // Keep the originating instruction on the line through region reduction,
    // indentation and branch inversion. Synthetic braces have no source PC.
    Text(String, Option<(Pc, bool)>),
    JoinCopy(String, String),
}

#[derive(Default)]
pub(super) struct Code(Vec<(usize, Line)>);

impl Code {
    pub fn line(&mut self, text: impl Into<String>) {
        self.0.push((0, Line::Text(text.into(), None)));
    }

    pub fn at(&mut self, pc: Pc, text: String) {
        self.condition(pc, false, text);
    }

    fn condition(&mut self, pc: Pc, inverted: bool, text: String) {
        self.0.push((0, Line::Text(text, Some((pc, inverted)))));
    }

    pub fn statement(&mut self, pc: Pc, emit: impl FnOnce(&mut Self)) {
        let start = self.0.len();
        emit(self);
        for (_, line) in &mut self.0[start..] {
            if let Line::Text(text, origin) = line {
                if !text.starts_with("//") {
                    *origin = Some((pc, false));
                    break;
                }
            }
        }
    }

    pub fn copy(&mut self, name: String, value: String) {
        self.0.push((0, Line::JoinCopy(name, value)));
    }

    fn append(&mut self, other: Self) {
        self.0.extend(other.0);
    }

    fn nest(&mut self, body: Self) {
        self.0.extend(body.0.into_iter().map(|(i, s)| (i + 1, s)));
    }

    fn deep(&self) -> bool {
        self.0.iter().any(|(depth, _)| *depth >= 9)
    }

    fn branch(&mut self, test: Test, yes: Self, no: Self) {
        // Only collapse a diamond with one pure assignment per edge.
        // A load, call, memory store or annotation keeps the full branch.
        if let ([(0, Line::JoinCopy(a, x))], [(0, Line::JoinCopy(b, y))]) =
            (yes.0.as_slice(), no.0.as_slice())
        {
            if a == b {
                let (value, inverted) = match (x.as_str(), y.as_str()) {
                    ("1", "0") => (format!("({})", test.positive), false),
                    ("0", "1") => (format!("({})", test.negative), true),
                    _ if test.prefer_negative => (format!("{} ? {y} : {x}", test.negative), true),
                    _ => (format!("{} ? {x} : {y}", test.positive), false),
                };
                if a.len() + value.len() <= 76 {
                    self.condition(test.pc, inverted, format!("{a} = {value};"));
                    return;
                }
            }
        }
        let flip = yes.0.is_empty() || (!no.0.is_empty() && test.prefer_negative);
        let (condition, then, otherwise) = if flip {
            (test.negative, no, yes)
        } else {
            (test.positive, yes, no)
        };
        if then.0.is_empty() && otherwise.0.is_empty() {
            return;
        }
        self.condition(test.pc, flip, format!("if ({condition}) {{"));
        self.nest(then);
        if !otherwise.0.is_empty() {
            self.line("} else {");
            self.nest(otherwise);
        }
        self.line("}");
    }

    pub fn write(self, output: &mut String, number: &mut usize, lines: &mut Vec<(Pc, SourceLine)>) {
        for (depth, line) in self.0 {
            *number += 1;
            output.push_str(&"    ".repeat(1 + depth));
            match line {
                Line::Text(text, pc) => {
                    if let Some((pc, inverted)) = pc {
                        lines.push((
                            pc,
                            SourceLine {
                                number: *number,
                                inverted,
                            },
                        ));
                    }
                    writeln!(output, "{text}")
                }
                Line::JoinCopy(name, value) => writeln!(output, "{name} = {value};"),
            }
            .unwrap();
        }
    }
}

pub(super) struct Test {
    pub pc: Pc,
    pub prefer_negative: bool,
    pub positive: String,
    pub negative: String,
}

#[derive(Default)]
pub(super) struct Edge {
    // Includes parallel copies for live phis on this particular edge.
    pub code: Code,
    // None means a terminating path, e.g. a return or abort.
    pub target: Option<Pc>,
}

pub(super) enum Exit {
    Next(Edge),
    Branch(Test, Edge, Edge),
    Switch {
        value: String,
        cases: Vec<(Pc, String, Edge)>,
        default: Edge,
    },
}

#[derive(Default)]
pub(super) struct Block {
    pub code: Code,
    pub exit: Exit,
}

impl Default for Exit {
    fn default() -> Self {
        Self::Next(Edge::default())
    }
}

impl Exit {
    fn targets(&self) -> impl Iterator<Item = Pc> + '_ {
        let (a, b, cases) = match self {
            Self::Next(e) => (e.target, None, &[][..]),
            Self::Branch(_, a, b) => (a.target, b.target, &[][..]),
            Self::Switch { cases, default, .. } => (default.target, None, cases.as_slice()),
        };
        a.into_iter()
            .chain(b)
            .chain(cases.iter().filter_map(|(_, _, e)| e.target))
    }
}

fn absorb(
    edge: &mut Edge,
    blocks: &mut BTreeMap<Pc, Block>,
    incoming: &BTreeMap<Pc, usize>,
) -> bool {
    let Some(pc) = edge.target else { return false };
    if incoming[&pc] != 1
        || !blocks
            .get(&pc)
            .is_some_and(|b| matches!(b.exit, Exit::Next(_)) && !b.code.deep())
    {
        return false;
    }
    let block = blocks.remove(&pc).unwrap();
    let Exit::Next(next) = block.exit else {
        unreachable!()
    };
    edge.code.append(block.code);
    edge.code.append(next.code);
    edge.target = next.target;
    true
}

fn reduce(
    pc: Pc,
    block: &mut Block,
    blocks: &mut BTreeMap<Pc, Block>,
    incoming: &BTreeMap<Pc, usize>,
) -> bool {
    let mut changed = false;
    loop {
        match &mut block.exit {
            Exit::Next(edge) => {
                let Some(next) = edge.target else { break };
                if next == pc {
                    if block.code.deep() {
                        break;
                    }
                    let body = std::mem::take(&mut block.code);
                    block.code.line("while (true) {");
                    block.code.nest(body);
                    block.code.nest(std::mem::take(&mut edge.code));
                    block.code.line("}");
                    edge.target = None;
                    return true;
                }
                if incoming[&next] != 1 {
                    break;
                }
                let Some(child) = blocks.remove(&next) else {
                    break;
                };
                block.code.append(std::mem::take(&mut edge.code));
                block.code.append(child.code);
                block.exit = child.exit;
            }
            Exit::Switch { cases, default, .. } => {
                for edge in cases.iter_mut().map(|(_, _, e)| e).chain([default]) {
                    while absorb(edge, blocks, incoming) {
                        changed = true;
                    }
                }
                break;
            }
            Exit::Branch(_, yes, no) => {
                while absorb(yes, blocks, incoming) {
                    changed = true;
                }
                while absorb(no, blocks, incoming) {
                    changed = true;
                }
                if yes.code.deep() || no.code.deep() {
                    break;
                }
                let back_edge = yes.target == Some(pc) || no.target == Some(pc);
                if yes.target != no.target
                    && yes.target.is_some()
                    && no.target.is_some()
                    && !back_edge
                {
                    break;
                }
                if back_edge && block.code.deep() {
                    break;
                }
                let Exit::Branch(test, yes, no) = std::mem::take(&mut block.exit) else {
                    unreachable!()
                };
                if yes.target == no.target {
                    // A diamond, or two terminating arms.
                    block.code.branch(test, yes.code, no.code);
                    block.exit = Exit::Next(Edge {
                        target: yes.target,
                        ..Edge::default()
                    });
                } else if back_edge {
                    let inverted = yes.target != Some(pc);
                    let (repeat, leave, condition, stop) = if !inverted {
                        (yes, no, test.positive, test.negative)
                    } else {
                        (no, yes, test.negative, test.positive)
                    };
                    let body = std::mem::take(&mut block.code);
                    if body.0.is_empty() {
                        block
                            .code
                            .condition(test.pc, inverted, format!("while ({condition}) {{"));
                        block.code.nest(repeat.code);
                        block.code.line("}");
                    } else if repeat.code.0.is_empty() {
                        block.code.line("do {");
                        block.code.nest(body);
                        block
                            .code
                            .condition(test.pc, inverted, format!("}} while ({condition});"));
                    } else {
                        block.code.line("while (true) {");
                        block.code.nest(body);
                        block.code.0.push((
                            1,
                            Line::Text(format!("if ({stop}) break;"), Some((test.pc, !inverted))),
                        ));
                        block.code.nest(repeat.code);
                        block.code.line("}");
                    }
                    block.exit = Exit::Next(leave);
                } else if yes.target.is_none() {
                    block.code.branch(test, yes.code, Code::default());
                    block.exit = Exit::Next(no);
                } else {
                    block.code.branch(test, Code::default(), no.code);
                    block.exit = Exit::Next(yes);
                }
            }
        }
        changed = true;
    }
    changed
}

fn jump(edge: &mut Edge, next: Option<Pc>, labels: &mut BTreeSet<Pc>) {
    if let Some(pc) = edge.target.filter(|&pc| Some(pc) != next) {
        labels.insert(pc);
        edge.code.line(format!("goto block_{pc};"));
    }
}

pub(super) fn structure(
    entry: Pc,
    mut blocks: BTreeMap<Pc, Block>,
    out: &mut String,
    lines: &mut Vec<(Pc, SourceLine)>,
) {
    loop {
        let mut incoming = BTreeMap::from([(entry, 1usize)]);
        for pc in blocks.values().flat_map(|b| b.exit.targets()) {
            *incoming.entry(pc).or_default() += 1;
        }
        let mut changed = false;
        for pc in blocks.keys().copied().collect::<Vec<_>>() {
            let Some(mut block) = blocks.remove(&pc) else {
                continue;
            };
            changed |= reduce(pc, &mut block, &mut blocks, &incoming);
            blocks.insert(pc, block);
        }
        if !changed {
            break;
        }
    }

    // Fall through only to the actual next block. Put the entry first even
    // when an inline arm reaches shared continuations at lower PCs.
    let mut labels = BTreeSet::new();
    let mut result = Vec::new();
    let first = blocks.remove(&entry).map(|b| (entry, b));
    let mut order = first.into_iter().chain(blocks).peekable();
    while let Some((pc, mut block)) = order.next() {
        let next = order.peek().map(|(pc, _)| *pc);
        match block.exit {
            Exit::Next(mut edge) => {
                jump(&mut edge, next, &mut labels);
                block.code.append(edge.code);
            }
            Exit::Branch(test, mut yes, mut no) => {
                jump(&mut yes, next, &mut labels);
                jump(&mut no, next, &mut labels);
                block.code.branch(test, yes.code, no.code);
            }
            Exit::Switch {
                value,
                cases,
                default,
            } => {
                // Use break for a shared continuation, even when another
                // block (often the short-input error path) comes first.
                let mut counts = BTreeMap::new();
                for target in cases.iter().filter_map(|(_, _, e)| e.target) {
                    *counts.entry(target).or_insert(0) += 1;
                }
                let join = counts
                    .into_iter()
                    .filter(|(_, n)| *n > 1)
                    .max_by_key(|(_, n)| *n)
                    .map(|(pc, _)| pc)
                    .or(next);
                block.code.line(format!("switch ({value}) {{"));
                let mut arms = Code::default();
                let labels_and_edges = cases
                    .into_iter()
                    .map(|(pc, label, edge)| (Some(pc), label, edge));
                for (pc, label, mut edge) in
                    labels_and_edges.chain([(None, "default: {".into(), default)])
                {
                    if let Some(pc) = pc {
                        arms.at(pc, label);
                    } else {
                        arms.line(label);
                    }
                    if edge.target.is_some() && edge.target == join {
                        edge.code.line("break;");
                    } else {
                        jump(&mut edge, join, &mut labels);
                    }
                    arms.nest(edge.code);
                    arms.line("}");
                }
                block.code.nest(arms);
                block.code.line("}");
                if let Some(pc) = join.filter(|&pc| Some(pc) != next) {
                    labels.insert(pc);
                    block.code.line(format!("goto block_{pc};"));
                }
            }
        }
        result.push((pc, block.code));
    }
    let mut number = out.lines().count();
    for (pc, code) in result {
        if labels.contains(&pc) {
            writeln!(out, "block_{pc}:").unwrap();
            number += 1;
        }
        code.write(out, &mut number, lines);
    }
}
