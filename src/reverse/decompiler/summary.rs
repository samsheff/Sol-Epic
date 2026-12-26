//! Static site counts. Count each instruction once, even when a helper is
//! recursive, has several callers or is reached along both sides of a branch.

use super::{
    cpi::CpiAction,
    low_ir::CallTarget,
    semantic::{AnnotationKind, HandlerTarget, SemanticBlock, SemanticFunction, SemanticOperation},
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct OperationCounts {
    pub instructions: usize,
    pub arithmetic: usize,
    pub assignments: usize,
    pub branches: usize,
    pub jumps: usize,
    pub returns: usize,
    pub unknown: usize,
    pub loads: usize,
    pub stores: usize,
    pub calls: usize,
    pub unresolved_calls: usize,
    pub syscalls: usize,
    pub unknown_syscalls: usize,
    pub cpi_calls: usize,
    pub token_transfers: usize,
    pub system_transfers: usize,
    pub by_syscall: BTreeMap<String, usize>,
    pub by_mnemonic: BTreeMap<String, usize>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct CallSite {
    pub pc: usize,
    pub target_pc: usize,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct Invocation {
    /// Register and stack references in the action belong to this function.
    pub context_function_pc: usize,
    pub confidence: f32,
    pub pc: usize,
    pub syscall: String,
    pub signed: Option<bool>,
    pub program_id: Option<String>,
    pub action: Option<CpiAction>,
    pub call_path: Vec<CallSite>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct HandlerEffects {
    pub direct: OperationCounts,
    /// For an inline arm, the reachable subset of the dispatcher's CFG.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub inline_block_pcs: Vec<usize>,
    /// Includes the target itself. These are potential effects, not an execution trace.
    pub reachable: OperationCounts,
    pub reachable_function_count: usize,
    pub reachable_function_pcs: Vec<usize>,
    pub invocations: Vec<Invocation>,
    pub wrapped_requests: Vec<Invocation>,
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Serialize)]
pub struct FunctionEffects {
    pub counts: OperationCounts,
    pub direct_calls: Vec<CallSite>,
    pub unresolved_call_pcs: Vec<usize>,
    pub invocations: Vec<Invocation>,
    pub wrapped_requests: Vec<Invocation>,
}

impl FunctionEffects {
    pub(super) fn from_blocks<'a>(
        function_pc: usize,
        blocks: impl IntoIterator<Item = &'a SemanticBlock>,
    ) -> Self {
        let mut effects = Self::default();
        let counts = &mut effects.counts;
        for statement in blocks.into_iter().flat_map(|b| &b.statements) {
            counts.instructions += 1;
            if let Some(hash) = statement.syscall_hash {
                counts.syscalls += 1;
                let name = crate::reverse::syscalls::resolve_syscall_name(hash)
                    .map(str::to_string)
                    .unwrap_or_else(|| format!("unknown_{hash:#010x}"));
                *counts.by_syscall.entry(name).or_default() += 1;
            }
            let mnemonic = statement
                .assembly
                .split_whitespace()
                .next()
                .unwrap_or("unknown");
            *counts.by_mnemonic.entry(mnemonic.into()).or_default() += 1;
            for annotation in &statement.annotations {
                if let AnnotationKind::CpiRequest { request } = &annotation.operation {
                    counts.count_action(request.action.as_ref());
                    effects.wrapped_requests.push(*request.clone());
                }
            }
            match &statement.operation {
                SemanticOperation::Arithmetic { .. } => counts.arithmetic += 1,
                SemanticOperation::Assign { .. } => counts.assignments += 1,
                SemanticOperation::Branch { .. } => counts.branches += 1,
                SemanticOperation::Jump { .. } => counts.jumps += 1,
                SemanticOperation::Return { .. } => counts.returns += 1,
                SemanticOperation::Unknown { .. } => counts.unknown += 1,
                SemanticOperation::Load { .. } => counts.loads += 1,
                SemanticOperation::Store { .. } => counts.stores += 1,
                SemanticOperation::Call { target, .. } => {
                    counts.calls += 1;
                    if let CallTarget::Function { pc, .. } = target {
                        effects.direct_calls.push(CallSite {
                            pc: statement.pc,
                            target_pc: *pc,
                        });
                    } else {
                        counts.unresolved_calls += 1;
                        effects.unresolved_call_pcs.push(statement.pc);
                    }
                }
                SemanticOperation::Syscall { name, .. } if name == "unknown_syscall" => {
                    counts.unknown_syscalls += 1;
                }
                SemanticOperation::Invoke {
                    name,
                    signed,
                    decoded,
                    ..
                } => {
                    let action = decoded.as_ref().and_then(|d| d.action.clone());
                    counts.cpi_calls += 1;
                    counts.count_action(action.as_ref());
                    effects.invocations.push(Invocation {
                        context_function_pc: function_pc,
                        confidence: decoded
                            .as_ref()
                            .map_or(statement.confidence, |ix| ix.confidence),
                        pc: statement.pc,
                        syscall: name.clone(),
                        signed: *signed,
                        program_id: decoded.as_ref().and_then(|d| d.program_id.clone()),
                        action,
                        call_path: Vec::new(),
                    });
                }
                _ => {}
            }
        }
        effects
    }
}

impl OperationCounts {
    fn count_action(&mut self, action: Option<&CpiAction>) {
        match action {
            Some(CpiAction::TokenTransfer { .. }) => self.token_transfers += 1,
            Some(CpiAction::SystemTransfer { .. }) => self.system_transfers += 1,
            None => {}
        }
    }

    pub(super) fn add(&mut self, other: &Self) {
        self.instructions += other.instructions;
        self.arithmetic += other.arithmetic;
        self.assignments += other.assignments;
        self.branches += other.branches;
        self.jumps += other.jumps;
        self.returns += other.returns;
        self.unknown += other.unknown;
        self.loads += other.loads;
        self.stores += other.stores;
        self.calls += other.calls;
        self.unresolved_calls += other.unresolved_calls;
        self.syscalls += other.syscalls;
        self.unknown_syscalls += other.unknown_syscalls;
        self.cpi_calls += other.cpi_calls;
        self.token_transfers += other.token_transfers;
        self.system_transfers += other.system_transfers;
        for (name, count) in &other.by_syscall {
            *self.by_syscall.entry(name.clone()).or_default() += count;
        }
        for (name, count) in &other.by_mnemonic {
            *self.by_mnemonic.entry(name.clone()).or_default() += count;
        }
    }
}

pub(super) fn summarize(
    functions: &mut [SemanticFunction],
) -> (OperationCounts, Option<HandlerEffects>) {
    let mut total = OperationCounts::default();
    let mut graph = BTreeMap::new();
    for function in functions.iter() {
        total.add(&function.effects.counts);
        graph.insert(function.start_pc, &function.effects);
    }
    let mut handlers = BTreeMap::new();
    let mut implementations: BTreeMap<usize, BTreeSet<usize>> = BTreeMap::new();
    for function in functions
        .iter()
        .filter(|f| !f.instruction_handlers.is_empty())
    {
        for handler in &function.instruction_handlers {
            let root = handler.implementation_pc();
            implementations
                .entry(root)
                .or_default()
                .insert(handler.branch_pc);
            // Leave missing targets without a summary so coverage validation
            // reports a malformed handler instead of indexing a missing node.
            let Some(&implementation) = graph.get(&root) else {
                continue;
            };
            handlers
                .entry((root, handler.target_pc))
                .or_insert_with(|| {
                    if handler.target_kind == HandlerTarget::Function {
                        return reachable(&graph, root, implementation);
                    }
                    let blocks = inline_blocks(function, handler.match_block);
                    let direct = FunctionEffects::from_blocks(root, blocks.values().copied());
                    let mut effects = reachable(&graph, root, &direct);
                    effects.inline_block_pcs = blocks.into_keys().collect();
                    effects
                });
        }
    }
    let entrypoint_effects = functions
        .iter()
        .find(|f| handlers.is_empty() && f.is_entrypoint)
        .map(|f| reachable(&graph, f.start_pc, &f.effects));
    for function in functions {
        function.handler_branch_pcs = implementations
            .remove(&function.start_pc)
            .unwrap_or_default()
            .into_iter()
            .collect();
        for handler in &mut function.instruction_handlers {
            handler.effects = handlers
                .get(&(handler.implementation_pc(), handler.target_pc))
                .cloned();
        }
    }
    (total, entrypoint_effects)
}

// A matched arm can include branches, loops and shared continuations. Never
// restart dispatch, or count all siblings just because they share a function.
fn inline_blocks(function: &SemanticFunction, start: usize) -> BTreeMap<usize, &SemanticBlock> {
    let mut selected = BTreeMap::new();
    let mut pending = vec![start];
    let mut seen = BTreeSet::new();
    while let Some(pc) = pending.pop() {
        if !seen.insert(pc) {
            continue;
        }
        let Ok(index) = function.blocks.binary_search_by_key(&pc, |b| b.start_pc) else {
            continue;
        };
        let block = &function.blocks[index];
        if pc != start
            && block
                .statements
                .iter()
                .flat_map(|s| &s.annotations)
                .any(|a| {
                    matches!(
                        a.operation,
                        AnnotationKind::InstructionDispatch { .. }
                            | AnnotationKind::FrameworkDispatch { .. }
                    )
                })
        {
            continue;
        }
        selected.insert(pc, block);
        pending.extend_from_slice(&block.successors);
    }
    selected
}

fn reachable(
    graph: &BTreeMap<usize, &FunctionEffects>,
    root: usize,
    direct: &FunctionEffects,
) -> HandlerEffects {
    let mut reachable = OperationCounts::default();
    let mut invocations = Vec::new();
    let mut wrapped_requests = Vec::new();
    let mut queue = VecDeque::from([root]);
    let mut parents = BTreeMap::from([(root, None)]);
    while let Some(pc) = queue.pop_front() {
        let function = if pc == root { direct } else { graph[&pc] };
        reachable.add(&function.counts);
        for (sites, output) in [
            (&function.invocations, &mut invocations),
            (&function.wrapped_requests, &mut wrapped_requests),
        ] {
            for site in sites {
                let mut path = Vec::new();
                let mut node = pc;
                while let Some((parent, call)) = parents[&node] {
                    path.push(call);
                    node = parent;
                }
                path.reverse();
                path.extend_from_slice(&site.call_path);
                output.push(Invocation {
                    call_path: path,
                    ..site.clone()
                });
            }
        }
        for call in &function.direct_calls {
            if graph.contains_key(&call.target_pc) && !parents.contains_key(&call.target_pc) {
                parents.insert(call.target_pc, Some((pc, *call)));
                queue.push_back(call.target_pc);
            }
        }
    }
    HandlerEffects {
        direct: direct.counts.clone(),
        inline_block_pcs: Vec::new(),
        reachable,
        reachable_function_count: parents.len(),
        reachable_function_pcs: parents.keys().copied().collect(),
        invocations,
        wrapped_requests,
    }
}
