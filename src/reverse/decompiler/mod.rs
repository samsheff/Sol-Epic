pub mod cpi;
pub mod dataflow;
pub(crate) mod execution;
pub mod low_ir;
pub mod navigation;
mod pseudocode;
pub mod recognizers;
pub mod render;
pub mod semantic;
pub mod summary;
mod trace;
mod validation;

use self::{
    dataflow::normalize_program, low_ir::build_low_ir, render::render_pseudocode,
    semantic::SemanticProgram,
};
use crate::reverse::{analyze_executable, load_executable, OutputFile};
use anyhow::{Context, Result};
use serde::Serialize;
use std::{
    fs::{self, File},
    io::{BufWriter, Write},
    path::Path,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DecompilationStats {
    pub functions: usize,
    pub instruction_handlers: usize,
    pub total_low_operations: usize,
    pub unknown_operations: usize,
    pub arithmetic: usize,
    pub add64: usize,
    pub cpi_calls: usize,
    pub token_transfers: usize,
    pub system_transfers: usize,
    pub unresolved_calls: usize,
    pub unknown_syscalls: usize,
}

pub fn decompile_program(
    target_bytecode: impl AsRef<Path>,
    out_dir: impl AsRef<Path>,
    labeling: bool,
) -> Result<DecompilationStats> {
    let out_dir = out_dir.as_ref();
    fs::create_dir_all(out_dir)
        .with_context(|| format!("failed to create output directory {}", out_dir.display()))?;
    let executable = load_executable(target_bytecode.as_ref(), labeling)?;
    with_program(&executable, |context, semantic_ir| {
        write_json(
            out_dir.join(OutputFile::LowIr.default_filename()),
            context.program,
        )?;
        write_json(
            out_dir.join(OutputFile::SemanticIr.default_filename()),
            semantic_ir,
        )?;
        write_json(
            out_dir.join(OutputFile::Functions.default_filename()),
            &semantic_ir.function_index(),
        )?;
        fs::write(
            out_dir.join(OutputFile::Decompiled.default_filename()),
            render_pseudocode(semantic_ir),
        )
        .context("failed to write decompiled pseudocode")?;

        let (mut program, code) = navigation::build(context, semantic_ir);
        let graph = navigation::Graph::new(&program)?;
        fs::write(
            out_dir.join(OutputFile::Pseudocode.default_filename()),
            code,
        )
        .context("failed to write C-like pseudocode")?;
        fs::write(
            out_dir.join(OutputFile::CallGraph.default_filename()),
            graph.dot(None),
        )
        .context("failed to write call graph")?;
        program.reverse_reachability = Some(graph.reverse);
        write_json(
            out_dir.join(OutputFile::Program.default_filename()),
            &program,
        )?;

        Ok(stats(semantic_ir))
    })
}

/// Share the same lifting, recognition and validation pass between the CLI
/// exporter and the execution debugger. Neither needs to parse a text dump.
fn with_program<T>(
    executable: &solana_sbpf::elf::Executable<test_utils::TestContextObject>,
    consume: impl FnOnce(&recognizers::RecognizerContext, &SemanticProgram) -> Result<T>,
) -> Result<T> {
    let analysis = analyze_executable(executable)?;
    let mut low_ir = build_low_ir(executable, &analysis);
    normalize_program(&mut low_ir);

    let ro_region = executable.get_ro_region();
    let context = recognizers::RecognizerContext {
        program: &low_ir,
        rodata_bytes: executable.get_ro_section(),
        rodata_vm_address: ro_region.vm_addr,
        input_layouts: &recognizers::program_input_layouts(&low_ir),
    };
    let semantic_ir = semantic::build_from_context(&context);
    validation::validate_coverage(&analysis, &low_ir, &semantic_ir)?;
    drop(analysis);
    consume(&context, &semantic_ir)
}

fn write_json(path: impl AsRef<Path>, value: &impl Serialize) -> Result<()> {
    let output = File::create(path.as_ref())
        .with_context(|| format!("failed to create {}", path.as_ref().display()))?;
    let mut output = BufWriter::new(output);
    serde_json::to_writer_pretty(&mut output, value)
        .with_context(|| format!("failed to serialize {}", path.as_ref().display()))?;
    output
        .flush()
        .with_context(|| format!("failed to flush {}", path.as_ref().display()))
}

fn stats(program: &SemanticProgram) -> DecompilationStats {
    DecompilationStats {
        functions: program.functions.len(),
        instruction_handlers: program.instruction_handlers.len(),
        total_low_operations: program.total_low_operations,
        unknown_operations: program.unknown_operations,
        arithmetic: program.counts.arithmetic,
        add64: program
            .counts
            .by_mnemonic
            .get("add64")
            .copied()
            .unwrap_or_default(),
        cpi_calls: program.counts.cpi_calls,
        token_transfers: program.counts.token_transfers,
        system_transfers: program.counts.system_transfers,
        unresolved_calls: program.counts.unresolved_calls,
        unknown_syscalls: program.counts.unknown_syscalls,
    }
}

#[cfg(test)]
mod tests;
