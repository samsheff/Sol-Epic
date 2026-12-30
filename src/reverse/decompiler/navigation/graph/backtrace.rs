//! Answer reverse queries using the same scoped walks as forward exploration.
//! A path to an unresolved instruction ends there, without a guessed callee.

use super::{quote, Graph, Root, DOT_HEADER};
use crate::reverse::decompiler::navigation::reachability::UnresolvedCall;
use anyhow::{Context, Result};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write,
};

#[derive(Clone, Copy)]
struct Target<'a> {
    function_pc: usize,
    site: Option<usize>,
    handlers: &'a [usize],
    from_entrypoint: bool,
}

impl<'a> Target<'a> {
    fn unresolved(pc: usize, call: &'a UnresolvedCall) -> Self {
        Self {
            function_pc: call.function_pc,
            site: Some(pc),
            handlers: &call.handler_indices,
            from_entrypoint: call.from_entrypoint,
        }
    }
}

impl Graph<'_> {
    pub fn reverse_function(&self, pc: usize, dot: bool) -> String {
        let function = &self.reverse.functions[&pc];
        self.trace(
            Target {
                function_pc: pc,
                site: None,
                handlers: &function.handler_indices,
                from_entrypoint: function.from_entrypoint,
            },
            dot,
        )
    }

    pub fn unresolved_site(&self, pc: usize, dot: bool, code: Option<&str>) -> Result<String> {
        let call = self.reverse.unresolved_calls.get(&pc).with_context(|| {
            format!("no unresolved call at pc {pc}. Use --reverse to list sites")
        })?;
        let mut out = self.trace(Target::unresolved(pc, call), dot);
        if let Some(code) = code {
            // Locate the instruction in the owning function, even when the
            // same site is repeated in one or more inline excerpts.
            let body = &self.functions[&call.function_pc].body;
            let lines = self.lines(code)?;
            let section = body.section(&lines)?;
            let marker = format!(";  // pc {pc}");
            let hit = section
                .iter()
                .position(|line| line.ends_with(&marker))
                .with_context(|| format!("missing call at pc {pc} in pseudocode.c"))?;
            writeln!(out, "\npseudocode.c:{}", body.first_line + hit).unwrap();
            let start = hit.saturating_sub(3);
            let excerpt = &section[start..(hit + 4).min(section.len())];
            let indent = excerpt
                .iter()
                .filter(|line| !line.is_empty())
                .map(|line| line.len() - line.trim_start_matches(' ').len())
                .min()
                .unwrap_or(0);
            for (offset, line) in excerpt.iter().enumerate() {
                let i = start + offset;
                let mark = if i == hit { '>' } else { ' ' };
                writeln!(
                    out,
                    "{mark} {:5}  {}",
                    body.first_line + i,
                    line.get(indent..).unwrap_or("")
                )
                .unwrap();
            }
        }
        Ok(out)
    }

    fn write_handlers(&self, out: &mut String, caption: &str, indices: &[usize]) {
        let mut line = String::from(caption);
        for (pos, &i) in indices.iter().enumerate() {
            let name = format!("#{i} {}", self.program.handlers[i].name.escape_default());
            if pos != 0 {
                line.push(',');
            }
            if line.len() + name.len() > 95 {
                writeln!(out, "{line}").unwrap();
                line.clear();
                line.push(' ');
            }
            write!(line, " {name}").unwrap();
        }
        writeln!(out, "{line}").unwrap();
    }

    pub fn unresolved_list(&self, handler: Option<&str>, dot: bool) -> Result<String> {
        let filter = handler
            .map(|key| self.handler(key).map(|(i, _)| i))
            .transpose()?;
        let targets = self
            .reverse
            .unresolved_calls
            .iter()
            .filter(|(_, c)| filter.is_none_or(|i| c.handler_indices.binary_search(&i).is_ok()))
            .map(|(&pc, c)| Target::unresolved(pc, c))
            .collect::<Vec<_>>();
        if dot {
            return Ok(self.trace_dot(&targets, filter));
        }
        let mut out = String::new();
        if let Some(i) = filter {
            writeln!(
                out,
                "Unresolved calls reachable from #{} {}",
                i,
                self.title(Root::handler(&self.program.handlers[i]))
            )
            .unwrap();
        }
        writeln!(
            out,
            "{} unresolved call site{}  |  {} reached from handlers  |  {} from entrypoint",
            targets.len(),
            if targets.len() == 1 { "" } else { "s" },
            targets.iter().filter(|t| !t.handlers.is_empty()).count(),
            targets.iter().filter(|t| t.from_entrypoint).count()
        )
        .unwrap();
        // Keep the most specific matches first. A shared helper can have
        // dozens of indirect calls with exactly the same set of handlers.
        let mut groups = BTreeMap::<_, Vec<_>>::new();
        for t in targets {
            groups
                .entry((t.handlers, t.from_entrypoint))
                .or_default()
                .push(t);
        }
        let mut groups = groups.into_iter().collect::<Vec<_>>();
        groups.sort_by_key(|((handlers, entry), _)| (handlers.is_empty(), handlers.len(), !entry));
        for ((handlers, entry), sites) in groups {
            out.push('\n');
            let origin = if entry {
                "From entrypoint"
            } else {
                "No entrypoint path"
            };
            if handlers.is_empty() {
                writeln!(out, "{origin}  |  no handler path").unwrap();
            } else {
                self.write_handlers(&mut out, &format!("{origin}  | "), handlers);
            }
            for t in sites {
                let f = self.functions[&t.function_pc];
                writeln!(out, "  @{} in {} (pc {})", t.site.unwrap(), f.label, f.pc).unwrap();
            }
        }
        Ok(out)
    }

    fn trace(&self, target: Target<'_>, dot: bool) -> String {
        if dot {
            return self.trace_dot(&[target], None);
        }
        let mut out = String::new();
        let pc = target.function_pc;
        let f = self.functions[&pc];
        let incoming = &self.reverse.functions[&pc];
        if let Some(site) = target.site {
            write!(out, "Unresolved call @{site} in ").unwrap();
        }
        writeln!(
            out,
            "{} (pc {pc})  [pseudocode.c:{}-{}]",
            f.label, f.body.first_line, f.body.last_line
        )
        .unwrap();
        if target.site.is_none() {
            writeln!(out, "Direct call sites ({})", incoming.callers.len()).unwrap();
            for group in incoming.callers.chunk_by(|a, b| a.caller_pc == b.caller_pc) {
                let caller = self.functions[&group[0].caller_pc];
                write!(out, "  {} (pc {})", caller.label, caller.pc).unwrap();
                for call in group {
                    write!(out, "  @{}", call.call_pc).unwrap();
                }
                out.push('\n');
            }
            if !incoming.inline_handler_indices.is_empty() {
                self.write_handlers(
                    &mut out,
                    "Contains inline handlers ",
                    &incoming.inline_handler_indices,
                );
            }
        }
        writeln!(out, "\nReaching handlers ({})", target.handlers.len()).unwrap();
        for &i in target.handlers {
            let h = &self.program.handlers[i];
            writeln!(
                out,
                "  #{i}  {} {}  [dispatcher {}, branch {}, block {}]",
                h.name.escape_default(),
                h.discriminator,
                h.dispatcher_pc,
                h.branch_pc,
                h.match_block
            )
            .unwrap();
            self.write_path(&mut out, Root::handler(h), target);
        }
        if target.from_entrypoint {
            out.push_str("\nEntrypoint path\n");
            self.write_path(&mut out, Root::function(self.program.entrypoint_pc), target);
        } else {
            out.push_str("\nNo resolved path from the entrypoint\n");
        }
        out
    }

    fn write_path(&self, out: &mut String, root: Root<'_>, target: Target<'_>) {
        let walk = self.walk(root, usize::MAX);
        let mut line = match root.handler {
            Some(h) if h.inline.is_some() => format!("    inline block {}", h.match_block),
            _ => format!("    {}", self.functions[&root.pc].label),
        };
        // Wrap between edges so a call PC always stays beside its destination.
        let steps = walk.steps(target.function_pc);
        let resolved = steps
            .iter()
            .map(|&(site, to)| (site, self.functions[&to].label.as_str()));
        for (site, label) in resolved.chain(target.site.map(|site| (site, "?"))) {
            let edge = format!(" --{site}--> {label}");
            if line.len() + edge.len() > 96 {
                writeln!(out, "{line}").unwrap();
                line.clear();
                line.push_str("     ");
            }
            line.push_str(&edge);
        }
        writeln!(out, "{line}").unwrap();
    }

    /// Group endpoints by root so even a program-wide query only needs one
    /// breadth-first walk per handler. Shared suffixes are drawn once.
    fn trace_dot(&self, targets: &[Target<'_>], filter: Option<usize>) -> String {
        let mut out = String::from(DOT_HEADER);
        let mut routes = BTreeMap::<Option<usize>, Vec<Target<'_>>>::new();
        let mut functions = BTreeSet::new();
        let mut edges = BTreeSet::new();
        let mut highlight = None;
        for &t in targets {
            if let Some(site) = t.site {
                writeln!(
                    out,
                    "  unresolved_{site} [shape=diamond, color=\"#b45309\", label=\"? @ {site}\"];"
                )
                .unwrap();
            } else {
                highlight = Some(t.function_pc);
            }
            if let Some(i) = filter {
                routes.entry(Some(i)).or_default().push(t);
                continue;
            }
            if t.from_entrypoint {
                routes.entry(None).or_default().push(t);
            }
            for &i in t.handlers {
                routes.entry(Some(i)).or_default().push(t);
            }
            if !t.from_entrypoint && t.handlers.is_empty() {
                functions.insert(t.function_pc);
                if let Some(site) = t.site {
                    edges.insert(format!(
                        "f{} -> unresolved_{site} [style=dotted]",
                        t.function_pc
                    ));
                }
            }
        }
        for (index, endpoints) in routes {
            let mut inline = None;
            let root = if let Some(i) = index {
                let h = &self.program.handlers[i];
                let root = Root::handler(h);
                let label = format!(
                    "#{i} {}\ndispatcher {} | branch {} | block {}",
                    self.title(root),
                    h.dispatcher_pc,
                    h.branch_pc,
                    h.match_block
                );
                writeln!(out, "  h{i} [label={}, color=\"#0f766e\"];", quote(&label)).unwrap();
                if h.inline.is_some() {
                    inline = Some(i);
                } else {
                    edges.insert(format!(
                        "h{i} -> f{} [style=dashed, color=\"#0f766e\"]",
                        root.pc
                    ));
                }
                root
            } else {
                Root::function(self.program.entrypoint_pc)
            };
            let walk = self.walk(root, usize::MAX);
            let mut node = |pc| {
                if let Some(i) = inline.filter(|_| pc == root.pc) {
                    return format!("h{i}");
                }
                functions.insert(pc);
                format!("f{pc}")
            };
            let mut seen = BTreeSet::new();
            for t in endpoints {
                let mut pc = t.function_pc;
                let mut to = node(pc);
                if let Some(site) = t.site {
                    edges.insert(format!("{to} -> unresolved_{site} [style=dotted]"));
                }
                while seen.insert(pc) {
                    let Some(&(parent, site)) = walk.parent.get(&pc) else {
                        break;
                    };
                    let from = node(parent);
                    edges.insert(format!("{from} -> {to} [label=\"{site}\"]"));
                    pc = parent;
                    to = from;
                }
            }
        }
        for pc in functions {
            let line = (highlight == Some(pc)).then_some(&self.functions[&pc].body.first_line);
            self.dot_node(&mut out, Root::function(pc), &format!("f{pc}"), line);
        }
        for edge in edges {
            writeln!(out, "  {edge};").unwrap();
        }
        out.push_str("}\n");
        out
    }
}
