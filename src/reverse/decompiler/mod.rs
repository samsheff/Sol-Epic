pub mod cpi;
pub mod dataflow;
pub mod low_ir;
pub mod recognizers;
pub mod render;
pub mod semantic;
pub mod summary;
mod validation;

use self::{
    dataflow::normalize_program,
    low_ir::build_low_ir,
    render::render_pseudocode,
    semantic::{build_semantic_ir, SemanticProgram},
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
    fs::create_dir_all(out_dir.as_ref()).with_context(|| {
        format!(
            "failed to create output directory {}",
            out_dir.as_ref().display()
        )
    })?;
    let executable = load_executable(target_bytecode.as_ref(), labeling)?;
    let analysis = analyze_executable(&executable)?;
    let mut low_ir = build_low_ir(&executable, &analysis);
    normalize_program(&mut low_ir);

    let ro_region = executable.get_ro_region();
    let semantic_ir = build_semantic_ir(&low_ir, executable.get_ro_section(), ro_region.vm_addr);
    validation::validate_coverage(&analysis, &low_ir, &semantic_ir)?;
    write_json(
        out_dir.as_ref().join(OutputFile::LowIr.default_filename()),
        &low_ir,
    )?;
    write_json(
        out_dir
            .as_ref()
            .join(OutputFile::SemanticIr.default_filename()),
        &semantic_ir,
    )?;
    write_json(
        out_dir
            .as_ref()
            .join(OutputFile::Functions.default_filename()),
        &semantic_ir.function_index(),
    )?;
    let mut output = File::create(
        out_dir
            .as_ref()
            .join(OutputFile::Decompiled.default_filename()),
    )
    .context("failed to create decompiled pseudocode output")?;
    output
        .write_all(render_pseudocode(&semantic_ir).as_bytes())
        .context("failed to write decompiled pseudocode")?;

    Ok(stats(&semantic_ir))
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
        instruction_handlers: program
            .functions
            .iter()
            .map(|function| function.instruction_handlers.len())
            .sum(),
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
