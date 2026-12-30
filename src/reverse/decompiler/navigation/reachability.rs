//! Reverse lookup by function start PC or unresolved instruction PC.
//! The keys of both maps are decimal slot PCs when serialized to JSON.

use super::{graph::Root, Body, Graph};
use anyhow::{ensure, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct ReverseReachability {
    pub functions: BTreeMap<usize, FunctionReachability>,
    pub unresolved_calls: BTreeMap<usize, UnresolvedCall>,
}

#[derive(Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct FunctionReachability {
    pub callers: Vec<Caller>,
    pub handler_indices: Vec<usize>,
    /// Hosting an inline arm doesn't make the entire dispatcher reachable
    /// from that arm. Keep these two relationships separate.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub inline_handler_indices: Vec<usize>,
    pub from_entrypoint: bool,
}

#[derive(Deserialize, Eq, PartialEq, Serialize)]
pub struct Caller {
    pub caller_pc: usize,
    pub call_pc: usize,
}

#[derive(Deserialize, Eq, PartialEq, Serialize)]
pub struct UnresolvedCall {
    pub function_pc: usize,
    pub handler_indices: Vec<usize>,
    pub from_entrypoint: bool,
}

impl Body {
    fn sites(&self) -> impl Iterator<Item = (usize, Option<usize>)> + '_ {
        self.calls
            .iter()
            .map(|c| (c.pc, Some(c.target_pc)))
            .chain(self.unresolved_call_pcs.iter().map(|&pc| (pc, None)))
    }
}

impl ReverseReachability {
    pub(super) fn build(graph: &Graph<'_>) -> Result<Self> {
        let mut functions = graph
            .functions
            .keys()
            .map(|&pc| (pc, FunctionReachability::default()))
            .collect::<BTreeMap<_, _>>();
        let mut unresolved_calls = BTreeMap::new();
        let mut sites = BTreeMap::new();
        // Index each physical instruction once, even if it also appears in
        // several excerpts of the same dispatcher.
        for (&caller_pc, f) in &graph.functions {
            for (call_pc, target) in f.body.sites() {
                ensure!(
                    sites.insert(call_pc, (caller_pc, target)).is_none(),
                    "duplicate call site at pc {call_pc}"
                );
                if let Some(pc) = target {
                    functions
                        .get_mut(&pc)
                        .unwrap()
                        .callers
                        .push(Caller { caller_pc, call_pc });
                } else {
                    unresolved_calls.insert(
                        call_pc,
                        UnresolvedCall {
                            function_pc: caller_pc,
                            handler_indices: Vec::new(),
                            from_entrypoint: false,
                        },
                    );
                }
            }
        }

        let entry = Root::function(graph.program.entrypoint_pc);
        for pc in graph.walk(entry, usize::MAX).order {
            functions.get_mut(&pc).unwrap().from_entrypoint = true;
        }
        for site in unresolved_calls.values_mut() {
            site.from_entrypoint = functions[&site.function_pc].from_entrypoint;
        }

        // Walk each distinct route, including tags sharing a target. Each
        // walk visits a body once, so the resulting indices are sorted sets.
        for (i, h) in graph.program.handlers.iter().enumerate() {
            let root = Root::handler(h);
            if let Some(inline) = &h.inline {
                let mut seen = BTreeSet::new();
                for (pc, target) in inline.sites() {
                    ensure!(
                        seen.insert(pc),
                        "duplicate call site at pc {pc} in inline handler #{i}"
                    );
                    ensure!(
                        sites.get(&pc) == Some(&(h.dispatcher_pc, target)),
                        "inline handler #{i} has a call at pc {pc} inconsistent with its dispatcher"
                    );
                }
                functions
                    .get_mut(&h.dispatcher_pc)
                    .unwrap()
                    .inline_handler_indices
                    .push(i);
            }
            for pc in graph.walk(root, usize::MAX).order {
                let body = match &h.inline {
                    Some(inline) if pc == root.pc => inline,
                    _ => {
                        functions.get_mut(&pc).unwrap().handler_indices.push(i);
                        &graph.functions[&pc].body
                    }
                };
                for site in &body.unresolved_call_pcs {
                    unresolved_calls
                        .get_mut(site)
                        .unwrap()
                        .handler_indices
                        .push(i);
                }
            }
        }
        Ok(Self {
            functions,
            unresolved_calls,
        })
    }
}
