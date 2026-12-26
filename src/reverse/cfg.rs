// Portions of this file are adapted from the `sbpf` project from anza,
// licensed under the MIT license.
// See https://github.com/anza-xyz/sbpf
use solana_sbpf::static_analysis::Analysis;
use std::collections::{BTreeSet, HashSet};

use crate::reverse::utils::{Disassembly, MAX_BYTES_USED_TO_READ_FOR_IMMEDIATE_STRING_REPR};
use crate::reverse::OutputFile;
use std::fs::File;
use std::io::Write;
use std::path::Path;

use super::utils::RegisterTracker;

/// Exports the control flow graph (CFG) of a program to a Graphviz-compatible DOT file.
/// Each function is rendered as a subgraph showing basic blocks (`lbb_XXX`) and instruction-level content.
///
/// This function is a modified version of `visualize_graphically` from the `sbpf-solana` project,
/// and supports advanced filtering for cleaner output in complex programs.
///
pub(super) fn export_cfg_to_dot(
    image: &Disassembly,
    analysis: &Analysis,
    path: &Path,
    reduced: bool,
    only_entrypoint: bool,
) -> std::io::Result<()> {
    let mut output = File::create(path.join(OutputFile::Cfg.default_filename()))?;

    /// Escapes a string for safe inclusion in HTML (used in DOT labels).
    fn html_escape(string: &str) -> String {
        string
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('\"', "&quot;")
    }

    fn emit_cfg_node<W: std::io::Write>(
        image: &Disassembly,
        output: &mut W,
        analysis: &Analysis,
        visited_nodes: &mut HashSet<usize>,
        cfg_node_start: usize,
    ) -> std::io::Result<()> {
        let cfg_node = &analysis.cfg_nodes[&cfg_node_start];
        let insns = &analysis.instructions[cfg_node.instructions.clone()];
        let mut tracker = RegisterTracker::default();
        visited_nodes.insert(cfg_node_start);

        writeln!(output, "    lbb_{} [label=<<table border=\"0\" cellborder=\"0\" cellpadding=\"3\">{}</table>>];",
            cfg_node_start,
            insns.iter()
            .enumerate().map(|(pc, insn)| {
                let mut desc = image.instruction(analysis, insn);

                // next instruction lookup to gather information (like for string and their length when it uses MOV64_IMM)
                let next_insn = insns.get(pc + 1);
                // append immediate string representation if available
                let str_repr = image.preview(insn, next_insn, &mut tracker);

                if !str_repr.is_empty() {
                    desc.push_str(" --> ");
                    desc.push_str(&str_repr);
                }
                if let Some(split_index) = desc.find(' ') {
                    let mut rest = desc[split_index+1..].to_string();
                    if rest.len() > MAX_CELL_CONTENT_LENGTH + 1 {
                        rest.truncate(rest.floor_char_boundary(MAX_CELL_CONTENT_LENGTH));
                        rest = format!("{rest}…");
                    }
                    format!("<tr><td align=\"left\">{}</td><td align=\"left\">{}</td></tr>", html_escape(&desc[..split_index]), html_escape(&rest))
                } else {
                    format!("<tr><td align=\"left\">{}</td></tr>", html_escape(&desc))
                }
            }).collect::<String>()
        )?;

        for child in &cfg_node.dominated_children {
            emit_cfg_node(image, output, analysis, visited_nodes, *child)?;
        }

        Ok(())
    }

    writeln!(
        output,
        "digraph {{
graph [
rankdir=LR;
concentrate=True;
style=filled;
color=lightgrey;
];
node [
shape=rect;
style=filled;
fillcolor=white;
fontname=\"Courier New\";
];
edge [
fontname=\"Courier New\";
];"
    )?;

    const MAX_CELL_CONTENT_LENGTH: usize = 15 + MAX_BYTES_USED_TO_READ_FOR_IMMEDIATE_STRING_REPR;

    let mut is_entrypoint_visited = false;
    let mut visited_nodes = HashSet::new();

    for function_start in analysis.functions.keys() {
        let label = &analysis.cfg_nodes[function_start].label;
        if (reduced || only_entrypoint)
            && !is_entrypoint_visited
            && *function_start != analysis.entrypoint
        {
            continue;
        }
        if is_entrypoint_visited && only_entrypoint {
            break;
        }
        if *function_start == analysis.entrypoint {
            is_entrypoint_visited = true;
        }
        writeln!(output, "  subgraph cluster_{} {{", *function_start)?;
        writeln!(output, "    label={:?};", html_escape(label))?;
        writeln!(output, "    tooltip=lbb_{};", *function_start)?;

        emit_cfg_node(
            image,
            &mut output,
            analysis,
            &mut visited_nodes,
            *function_start,
        )?;
        writeln!(output, "  }}")?;
    }

    for (_, cfg_node_start, cfg_node) in analysis.iter_cfg_by_function() {
        if reduced || only_entrypoint {
            if !visited_nodes.contains(&cfg_node_start) {
                continue;
            }
            if cfg_node_start != cfg_node.dominator_parent {
                writeln!(
                    output,
                    "  lbb_{} -> lbb_{} [style=dotted; arrowhead=none];",
                    cfg_node_start, cfg_node.dominator_parent,
                )?;
            }
        }

        let edges: BTreeSet<_> = cfg_node.destinations.iter().collect();
        if !edges.is_empty() {
            writeln!(
                output,
                "  lbb_{} -> {{{}}};",
                cfg_node_start,
                edges
                    .into_iter()
                    .map(|destination| format!("lbb_{destination}"))
                    .collect::<Vec<String>>()
                    .join(" ")
            )?;
        }
    }

    writeln!(output, "}}")?;
    Ok(())
}
