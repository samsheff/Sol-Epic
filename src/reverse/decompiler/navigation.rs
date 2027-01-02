//! Small adjacency list and inclusive, one-based ranges into pseudocode.c.
//! A function is indexed once regardless of how many routes reach it.

mod graph;
pub use graph::Graph;
mod reachability;
pub use reachability::ReverseReachability;

use super::{
    pseudocode::{Printer, SourceLine},
    recognizers::RecognizerContext,
    semantic::{DispatchBasis, HandlerTarget, SemanticProgram},
    summary::{CallSite, FunctionEffects},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, fmt::Write};

pub const VERSION: u32 = 1;

fn digest(code: &str) -> String {
    hex::encode(Sha256::digest(code.as_bytes()))
}

#[derive(Deserialize, Serialize)]
pub struct Program {
    pub schema_version: u32,
    pub pseudocode_sha256: String,
    pub entrypoint_pc: usize,
    pub sbpf_version: String,
    pub text_vm_address: u64,
    pub handlers: Vec<Handler>,
    pub functions: Vec<Function>,
    /// Absent in early schema-v1 indexes. The explorer can reconstruct it
    /// using only the forward edges and the inline handler bodies.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reverse_reachability: Option<ReverseReachability>,
}

#[derive(Deserialize, Serialize)]
pub struct Handler {
    pub name: String,
    pub discriminator: String,
    pub dispatcher_pc: usize,
    pub branch_pc: usize,
    pub match_block: usize,
    pub target_kind: HandlerTarget,
    pub target_pc: usize,
    pub basis: DispatchBasis,
    pub confidence: f32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inline: Option<Body>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub inline_block_pcs: Vec<usize>,
}

#[derive(Deserialize, Serialize)]
pub struct Function {
    pub pc: usize,
    pub name: String,
    pub label: String,
    #[serde(flatten)]
    pub body: Body,
}

#[derive(Deserialize, Serialize)]
pub struct Body {
    pub first_line: usize,
    pub last_line: usize,
    pub calls: Vec<CallSite>,
    pub unresolved_call_pcs: Vec<usize>,
    pub syscalls: BTreeMap<String, usize>,
}

struct Listing {
    code: String,
    lines: usize,
}

impl Listing {
    fn append(&mut self, body: &str, effects: &FunctionEffects) -> Body {
        self.code.push('\n');
        let first_line = self.lines + 2;
        self.code.push_str(body);
        self.lines += 1 + body.lines().count();
        Body {
            first_line,
            last_line: self.lines,
            calls: effects.direct_calls.clone(),
            unresolved_call_pcs: effects.unresolved_call_pcs.clone(),
            syscalls: effects.counts.by_syscall.clone(),
        }
    }
}

pub(super) fn build(context: &RecognizerContext, program: &SemanticProgram) -> (Program, String) {
    let (index, code, _) = build_mapped(context, program);
    (index, code)
}

/// The map references canonical function bodies. Inline handler excerpts
/// can duplicate those statements elsewhere in the same file.
pub(super) fn build_mapped(
    context: &RecognizerContext,
    program: &SemanticProgram,
) -> (Program, String, BTreeMap<usize, SourceLine>) {
    let mut pc_lines = BTreeMap::new();
    let low = context.program;
    let printer = Printer::new(context, program);
    let mut code = format!(
        "// Sol-Azy C-like pseudocode ({}) | entrypoint pc {}\n",
        program.sbpf_version, program.entrypoint_pc
    );
    code.push_str(
        "// Inferred names and static paths. See decompiled.txt for the exact instruction slots.\n",
    );
    code.push_str("// Values are VM words. local_N starts N hex bytes below the frame. Tuple assignments are simultaneous.\n");
    for h in &program.instruction_handlers {
        let target = match h.target_kind {
            HandlerTarget::Function => printer.labels[&h.target_pc].clone(),
            HandlerTarget::InlineBlock => format!("inline block {}", h.match_block),
        };
        writeln!(
            code,
            "// {} @{} | 0x{} {} -> {target}",
            printer.labels[&h.dispatcher_pc],
            h.branch_pc,
            hex::encode(&h.discriminator),
            h.target_name.escape_default()
        )
        .unwrap();
    }
    let mut listing = Listing {
        lines: code.lines().count(),
        code,
    };
    let mut functions = Vec::new();
    let mut order = low
        .functions
        .iter()
        .zip(&program.functions)
        .collect::<Vec<_>>();
    order.sort_by_key(|(_, f)| {
        (
            !f.is_entrypoint,
            f.instruction_handlers.is_empty(),
            f.handler_branch_pcs.is_empty(),
            f.start_pc,
        )
    });
    for (original, f) in order {
        let (body, lines) = printer.function(original, f, None);
        let body = listing.append(&body, &f.effects);
        pc_lines.extend(lines.into_iter().map(|(pc, mut line)| {
            line.number += body.first_line - 1;
            (pc, line)
        }));
        functions.push(Function {
            pc: f.start_pc,
            name: f.name.clone(),
            label: printer.labels[&f.start_pc].clone(),
            body,
        });
    }
    let mut handlers = Vec::new();
    for h in &program.instruction_handlers {
        let inline = if h.target_kind == HandlerTarget::InlineBlock {
            let index = program
                .functions
                .binary_search_by_key(&h.dispatcher_pc, |f| f.start_pc)
                .unwrap();
            let f = &program.functions[index];
            let pcs = &h.effects.as_ref().unwrap().inline_block_pcs;
            let selected = f
                .blocks
                .iter()
                .filter(|b| pcs.binary_search(&b.start_pc).is_ok());
            let effects = FunctionEffects::from_blocks(f.start_pc, selected);
            let (code, _) = printer.function(&low.functions[index], f, Some(h));
            Some(listing.append(&code, &effects))
        } else {
            None
        };
        handlers.push(Handler {
            name: h.target_name.clone(),
            discriminator: format!("0x{}", hex::encode(&h.discriminator)),
            dispatcher_pc: h.dispatcher_pc,
            branch_pc: h.branch_pc,
            match_block: h.match_block,
            target_kind: h.target_kind,
            target_pc: h.target_pc,
            basis: h.basis,
            confidence: h.confidence,
            inline,
            inline_block_pcs: h.effects.as_ref().unwrap().inline_block_pcs.clone(),
        });
    }
    (
        Program {
            schema_version: VERSION,
            pseudocode_sha256: digest(&listing.code),
            entrypoint_pc: program.entrypoint_pc,
            sbpf_version: program.sbpf_version.clone(),
            text_vm_address: program.text_vm_address,
            handlers,
            functions,
            reverse_reachability: None,
        },
        listing.code,
        pc_lines,
    )
}
