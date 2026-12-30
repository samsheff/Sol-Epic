//! Read a program index without deserializing either IR or loading the ELF.

mod backtrace;

use super::{Body, Function, Handler, HandlerTarget, Program, ReverseReachability, VERSION};
use anyhow::{ensure, Context, Result};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    fmt::Write,
};

pub struct Graph<'a> {
    pub program: &'a Program,
    pub(super) functions: BTreeMap<usize, &'a Function>,
    pub reverse: ReverseReachability,
}

#[derive(Clone, Copy)]
pub struct Root<'a> {
    pub pc: usize,
    pub handler: Option<&'a Handler>,
}

impl<'a> Root<'a> {
    pub(super) fn function(pc: usize) -> Self {
        Self { pc, handler: None }
    }

    pub(super) fn handler(h: &'a Handler) -> Self {
        let pc = if h.inline.is_some() {
            h.dispatcher_pc
        } else {
            h.target_pc
        };
        Self {
            pc,
            handler: Some(h),
        }
    }
}

pub struct Walk<'a> {
    pub root: Root<'a>,
    pub(super) order: Vec<usize>,
    limit: usize,
    // One shortest path, with the actual call PC at each step.
    parent: BTreeMap<usize, (usize, usize)>,
    depth: BTreeMap<usize, usize>,
}

struct SearchPaths<'a> {
    term: &'a str,
    nodes: BTreeSet<usize>,
    // Function (or selected inline root) PC to its first matching line.
    hits: BTreeMap<usize, usize>,
}

impl Walk<'_> {
    fn steps(&self, mut pc: usize) -> Vec<(usize, usize)> {
        let mut steps = Vec::new();
        while let Some(&(from, site)) = self.parent.get(&pc) {
            steps.push((site, pc));
            pc = from;
        }
        steps.reverse();
        steps
    }

    fn path(&self, graph: &Graph<'_>, pc: usize) -> String {
        let mut path = graph.title(self.root);
        for (site, to) in self.steps(pc) {
            write!(path, " --{site}--> {}", graph.functions[&to].label).unwrap();
        }
        path
    }
}

impl Body {
    fn section<'a>(&self, lines: &'a [&str]) -> Result<&'a [&'a str]> {
        lines
            .get(self.first_line - 1..self.last_line)
            .context("index extends beyond pseudocode.c")
    }
}

impl<'a> Graph<'a> {
    pub fn new(program: &'a Program) -> Result<Self> {
        ensure!(
            program.schema_version == VERSION,
            "unsupported program.json version {}",
            program.schema_version
        );
        let functions = program
            .functions
            .iter()
            .map(|f| (f.pc, f))
            .collect::<BTreeMap<_, _>>();
        ensure!(
            functions.len() == program.functions.len(),
            "duplicate function PC"
        );
        ensure!(
            functions.contains_key(&program.entrypoint_pc),
            "missing entrypoint"
        );
        for h in &program.handlers {
            ensure!(
                functions.contains_key(&h.dispatcher_pc),
                "missing dispatcher at pc {}",
                h.dispatcher_pc
            );
            ensure!(
                match h.target_kind {
                    HandlerTarget::InlineBlock =>
                        h.inline.is_some() && h.target_pc == h.match_block,
                    HandlerTarget::Function =>
                        h.inline.is_none() && functions.contains_key(&h.target_pc),
                },
                "invalid handler at branch pc {}",
                h.branch_pc
            );
        }
        for body in program
            .functions
            .iter()
            .map(|f| &f.body)
            .chain(program.handlers.iter().filter_map(|h| h.inline.as_ref()))
        {
            ensure!(
                body.first_line > 0 && body.first_line <= body.last_line,
                "invalid pseudocode line range"
            );
            for call in &body.calls {
                ensure!(
                    functions.contains_key(&call.target_pc),
                    "missing function at pc {}",
                    call.target_pc
                );
            }
        }
        let mut graph = Self {
            program,
            functions,
            reverse: ReverseReachability::default(),
        };
        graph.reverse = ReverseReachability::build(&graph)?;
        if let Some(saved) = &program.reverse_reachability {
            ensure!(
                saved == &graph.reverse,
                "reverse_reachability does not match the forward call graph. Regenerate program.json with decompile"
            );
        }
        Ok(graph)
    }

    pub fn dispatcher(&self) -> Result<Root<'a>> {
        let mut dispatchers = self.program.handlers.iter().map(|h| h.dispatcher_pc);
        let pc = dispatchers
            .next()
            .context("no dispatcher identified. Use --code to inspect the entrypoint")?;
        ensure!(
            dispatchers.all(|other| other == pc),
            "multiple dispatchers. Use --function with a dispatcher PC from the overview"
        );
        Ok(Root::function(pc))
    }

    fn handler(&self, key: &str) -> Result<(usize, &'a Handler)> {
        let mut matches = self.program.handlers.iter().enumerate().filter(|(i, h)| {
            h.name.eq_ignore_ascii_case(key)
                || h.discriminator.eq_ignore_ascii_case(key)
                || key == format!("#{i}")
        });
        let found = matches
            .next()
            .with_context(|| format!("no handler matching {key:?}"))?;
        ensure!(
            matches.next().is_none(),
            "ambiguous handler {key:?}, use its #index from the overview"
        );
        Ok(found)
    }

    pub fn root(&self, handler: Option<&str>, function: Option<&str>) -> Result<Root<'a>> {
        if let Some(key) = handler {
            return Ok(Root::handler(self.handler(key)?.1));
        }
        if let Some(key) = function {
            if let Ok(pc) = key.parse::<usize>() {
                ensure!(
                    self.functions.contains_key(&pc),
                    "no function starting at pc {pc}"
                );
                return Ok(Root::function(pc));
            }
            let mut matches = self
                .functions
                .values()
                .filter(|f| f.label == key || f.name == key);
            let f = matches
                .next()
                .with_context(|| format!("no function matching {key:?}"))?;
            ensure!(
                matches.next().is_none(),
                "ambiguous function {key:?}, use a start PC"
            );
            return Ok(Root::function(f.pc));
        }
        Ok(Root::function(self.program.entrypoint_pc))
    }

    fn title(&self, root: Root<'_>) -> String {
        if let Some(h) = root.handler {
            let kind = if h.inline.is_some() {
                "inline block"
            } else {
                "function"
            };
            format!(
                "{} {} ({kind} {})",
                h.name.escape_default(),
                h.discriminator,
                h.target_pc
            )
        } else {
            self.functions[&root.pc].label.clone()
        }
    }

    fn node(&self, root: Root<'a>, pc: usize) -> Root<'a> {
        if pc == root.pc {
            root
        } else {
            Root::function(pc)
        }
    }

    fn body(&self, root: Root<'a>) -> &'a Body {
        root.handler
            .and_then(|h| h.inline.as_ref())
            .unwrap_or(&self.functions[&root.pc].body)
    }

    pub fn overview(&self) -> String {
        let mut out = String::new();
        let entry = self.program.entrypoint_pc;
        writeln!(
            out,
            "entrypoint pc {entry}  |  {} functions  |  {} handlers",
            self.functions.len(),
            self.program.handlers.len()
        )
        .unwrap();
        let mut dispatcher = None;
        for (i, h) in self.program.handlers.iter().enumerate() {
            if dispatcher != Some(h.dispatcher_pc) {
                dispatcher = Some(h.dispatcher_pc);
                let f = self.functions[&h.dispatcher_pc];
                writeln!(
                    out,
                    "\nDispatcher {}  (pc {}, pseudocode.c:{})",
                    f.label, f.pc, f.body.first_line
                )
                .unwrap();
            }
            let root = Root::handler(h);
            let body = self.body(root);
            writeln!(
                out,
                "  #{i}  {}  |  branch {}  |  pseudocode.c:{}-{}",
                self.title(root),
                h.branch_pc,
                body.first_line,
                body.last_line
            )
            .unwrap();
        }
        if dispatcher.is_none() {
            out.push_str("No discriminator identified. Starting at the entrypoint.\n");
            out.push_str(&self.tree(&self.walk(Root::function(entry), 1)));
        }
        out
    }

    pub fn walk(&self, root: Root<'a>, limit: usize) -> Walk<'a> {
        let mut walk = Walk {
            root,
            order: vec![],
            limit,
            parent: BTreeMap::new(),
            depth: BTreeMap::from([(root.pc, 0)]),
        };
        let mut queue = VecDeque::from([root.pc]);
        while let Some(pc) = queue.pop_front() {
            walk.order.push(pc);
            let depth = walk.depth[&pc];
            if depth == limit {
                continue;
            }
            let body = self.body(self.node(root, pc));
            for call in &body.calls {
                if let std::collections::btree_map::Entry::Vacant(slot) =
                    walk.depth.entry(call.target_pc)
                {
                    slot.insert(depth + 1);
                    walk.parent.insert(call.target_pc, (pc, call.pc));
                    queue.push_back(call.target_pc);
                }
            }
        }
        walk
    }

    pub fn tree(&self, walk: &Walk<'a>) -> String {
        let mut out = String::new();
        if let Some(h) = walk.root.handler {
            writeln!(
                out,
                "Dispatcher pc {}  ->  branch {}  ->  block {}",
                h.dispatcher_pc, h.branch_pc, h.match_block
            )
            .unwrap();
        }
        // Expand a shared helper only at its shortest path. Show the remaining
        // edges (including back edges) as references to the same function.
        let mut pending = vec![(walk.root.pc, None, true)];
        while let Some((pc, via, expand)) = pending.pop() {
            let node = self.node(walk.root, pc);
            let body = self.body(node);
            if let Some((depth, site)) = via {
                write!(out, "{}@{site} -> ", "  ".repeat(depth)).unwrap();
            }
            write!(out, "{}", self.title(node)).unwrap();
            if !expand {
                out.push_str("  (shared or recursive)\n");
                continue;
            }
            write!(
                out,
                "  [pseudocode.c:{}-{}]",
                body.first_line, body.last_line
            )
            .unwrap();
            if !body.syscalls.is_empty() {
                write!(
                    out,
                    "  {}",
                    body.syscalls.keys().cloned().collect::<Vec<_>>().join(", ")
                )
                .unwrap();
            }
            if !body.unresolved_call_pcs.is_empty() {
                write!(out, "  unresolved at {:?}", body.unresolved_call_pcs).unwrap();
            }
            out.push('\n');
            let depth = walk.depth[&pc] + 1;
            if depth > walk.limit {
                continue;
            }
            for call in body.calls.iter().rev() {
                if walk.depth.contains_key(&call.target_pc) {
                    let first = walk.parent.get(&call.target_pc) == Some(&(pc, call.pc));
                    pending.push((call.target_pc, Some((depth, call.pc)), first));
                }
            }
        }
        out
    }

    pub fn code(&self, text: &str, walk: &Walk<'a>) -> Result<String> {
        let lines = self.lines(text)?;
        let mut out = String::new();
        for &pc in &walk.order {
            if !out.is_empty() {
                out.push('\n');
            }
            for line in self.body(self.node(walk.root, pc)).section(&lines)? {
                writeln!(out, "{line}").unwrap();
            }
        }
        Ok(out)
    }

    fn lines<'b>(&self, text: &'b str) -> Result<Vec<&'b str>> {
        ensure!(
            super::digest(text) == self.program.pseudocode_sha256,
            "pseudocode.c does not match program.json. Regenerate them together with decompile"
        );
        Ok(text.lines().collect())
    }

    pub fn search(
        &self,
        text: &str,
        walk: Option<&Walk<'a>>,
        term: &str,
        dot: bool,
    ) -> Result<String> {
        let lines = self.lines(text)?;
        let needle = term.to_lowercase();
        let matches = |s: &str| s.to_lowercase().contains(&needle);
        let mut out = String::new();
        let mut found = BTreeMap::new();
        // A global search includes disconnected functions. Show which handlers
        // lead to each helper, without ascribing all of a dispatcher's code
        // to every inline handler in it.
        if walk.is_none() {
            for h in &self.program.handlers {
                let root = Root::handler(h);
                let body = self.body(root);
                let inline_hit =
                    h.inline.is_some() && body.section(&lines)?.iter().any(|s| matches(s));
                if inline_hit || matches(&self.title(root)) {
                    writeln!(
                        out,
                        "{}  [pseudocode.c:{}]",
                        self.title(root),
                        body.first_line
                    )
                    .unwrap();
                }
            }
        }
        let mut visit = |node: Root<'a>| -> Result<()> {
            let body = self.body(node);
            let mut hits = body
                .section(&lines)?
                .iter()
                .enumerate()
                .filter(|(_, line)| matches(line))
                .peekable();
            let title = self.title(node);
            let name = &self.functions[&node.pc].name;
            let alias = node.handler.is_none_or(|h| h.inline.is_none()) && matches(name);
            if hits.peek().is_none() && !matches(&title) && !alias {
                return Ok(());
            }
            let first = hits
                .peek()
                .map_or(body.first_line, |(i, _)| body.first_line + i);
            found.insert(node.pc, first);
            if dot {
                return Ok(());
            }
            let path = walk.map(|w| w.path(self, node.pc)).unwrap_or(title);
            write!(out, "{path}").unwrap();
            if alias && name != &self.functions[&node.pc].label {
                write!(out, " ({})", name.escape_default()).unwrap();
            }
            let handlers = &self.reverse.functions[&node.pc].handler_indices;
            if walk.is_none() && !handlers.is_empty() {
                let names = handlers
                    .iter()
                    .map(|&i| self.program.handlers[i].name.as_str())
                    .collect::<Vec<_>>();
                write!(out, "  via {}", names.join(", ").escape_default()).unwrap();
            }
            writeln!(
                out,
                "  [pseudocode.c:{}-{}]",
                body.first_line, body.last_line
            )
            .unwrap();
            for (i, line) in hits {
                writeln!(out, "  {}  {}", body.first_line + i, line.trim()).unwrap();
            }
            Ok(())
        };
        if let Some(walk) = walk {
            for &pc in &walk.order {
                visit(self.node(walk.root, pc))?;
            }
        } else {
            for f in &self.program.functions {
                visit(Root::function(f.pc))?;
            }
        }
        ensure!(
            !found.is_empty() || !out.is_empty(),
            "no matches for {term:?}"
        );
        if dot {
            let walk = walk.context("a graph search needs a root")?;
            let mut on_path = BTreeSet::new();
            for &pc in found.keys() {
                let mut current = pc;
                while on_path.insert(current) {
                    let Some(&(parent, _)) = walk.parent.get(&current) else {
                        break;
                    };
                    current = parent;
                }
            }
            return Ok(self.render_dot(
                Some(walk),
                Some(&SearchPaths {
                    term,
                    nodes: on_path,
                    hits: found,
                }),
            ));
        }
        Ok(out)
    }

    /// A solid edge is a real call. Dashed edges describe a recognized
    /// dispatch route and do not assert another call instruction.
    pub fn dot(&self, walk: Option<&Walk<'a>>) -> String {
        self.render_dot(walk, None)
    }

    fn dot_node(&self, out: &mut String, node: Root<'_>, id: &str, hit: Option<&usize>) {
        let body = self.body(node);
        let color = if hit.is_some() {
            "#b45309"
        } else if node.handler.is_some() {
            "#0f766e"
        } else if node.pc == self.program.entrypoint_pc {
            "#2563eb"
        } else {
            "#64748b"
        };
        let mut label = self.title(node);
        if !body.syscalls.is_empty() {
            label.push('\n');
            label.push_str(&body.syscalls.keys().cloned().collect::<Vec<_>>().join(", "));
        }
        if let Some(line) = hit {
            write!(label, "\npseudocode.c:{line}").unwrap();
        }
        writeln!(
            out,
            "  {id} [label={}, color=\"{color}\", tooltip=\"pseudocode.c:{}-{}\"];",
            quote(&label),
            body.first_line,
            body.last_line
        )
        .unwrap();
    }

    fn render_dot(&self, walk: Option<&Walk<'a>>, filter: Option<&SearchPaths<'_>>) -> String {
        let mut out = String::from(DOT_HEADER);
        if let Some(filter) = filter {
            writeln!(
                out,
                "  graph [label={}, labelloc=t, fontname=\"Helvetica\"];",
                quote(&format!("Paths to \"{}\"", filter.term))
            )
            .unwrap();
        }
        let mut draw = |node: Root<'a>, id: &str, depth: usize| {
            let body = self.body(node);
            if filter.is_some_and(|f| !f.nodes.contains(&node.pc)) {
                return;
            }
            let hit = filter.and_then(|f| f.hits.get(&node.pc));
            self.dot_node(&mut out, node, id, hit);
            if walk.is_some_and(|w| depth >= w.limit) {
                return;
            }
            for call in &body.calls {
                if let (Some(walk), Some(filter)) = (walk, filter) {
                    if !filter.nodes.contains(&call.target_pc)
                        || walk.parent.get(&call.target_pc) != Some(&(node.pc, call.pc))
                    {
                        continue;
                    }
                }
                writeln!(
                    out,
                    "  {id} -> f{} [label=\"{}\"];",
                    call.target_pc, call.pc
                )
                .unwrap();
            }
            if filter.is_some() {
                return;
            }
            for pc in &body.unresolved_call_pcs {
                writeln!(
                    out,
                    "  unresolved_{pc} [shape=diamond, label=\"? @ {pc}\"];"
                )
                .unwrap();
                writeln!(out, "  {id} -> unresolved_{pc} [style=dotted];").unwrap();
            }
        };
        if let Some(walk) = walk {
            for &pc in &walk.order {
                draw(self.node(walk.root, pc), &format!("f{pc}"), walk.depth[&pc]);
            }
        } else {
            for f in &self.program.functions {
                draw(Root::function(f.pc), &format!("f{}", f.pc), 0);
            }
            for (i, h) in self.program.handlers.iter().enumerate() {
                if h.inline.is_some() {
                    draw(Root::handler(h), &format!("h{i}"), 0);
                }
            }
            for (i, h) in self.program.handlers.iter().enumerate() {
                let dest = if h.inline.is_some() {
                    format!("h{i}")
                } else {
                    format!("f{}", h.target_pc)
                };
                let label = format!("{} {} @{}", h.discriminator, h.name, h.branch_pc);
                writeln!(
                    out,
                    "  f{} -> {dest} [style=dashed, color=\"#0f766e\", label={}];",
                    h.dispatcher_pc,
                    quote(&label)
                )
                .unwrap();
            }
        }
        out.push_str("}\n");
        out
    }
}

const DOT_HEADER: &str =
    "digraph program {\n  rankdir=LR;\n  node [shape=box, fontname=\"Helvetica\"];\n";

fn quote(s: &str) -> String {
    let clean = s
        .chars()
        .map(|c| if c.is_control() && c != '\n' { ' ' } else { c })
        .collect::<String>();
    format!(
        "\"{}\"",
        clean
            .replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('\n', "\\n")
    )
}
