pub mod dataflow;
pub mod low_ir;
pub mod recognizers;
pub mod render;
pub mod semantic;

use self::{
    dataflow::normalize_program,
    low_ir::build_low_ir,
    render::render_pseudocode,
    semantic::{build_semantic_ir, SemanticProgram},
};
use crate::reverse::{load_executable, OutputFile};
use anyhow::{Context, Result};
use serde::Serialize;
use solana_sbpf::static_analysis::Analysis;
use std::{
    fs::{self, File},
    io::Write,
    path::Path,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DecompilationStats {
    pub functions: usize,
    pub instruction_handlers: usize,
    pub total_low_operations: usize,
    pub unknown_operations: usize,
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
    let analysis = Analysis::from_executable(&executable)
        .map_err(|error| anyhow::anyhow!("failed to analyze executable: {error:?}"))?;
    let mut low_ir = build_low_ir(&executable, &analysis);
    normalize_program(&mut low_ir);

    let ro_region = executable.get_ro_region();
    let semantic_ir = build_semantic_ir(&low_ir, executable.get_ro_section(), ro_region.vm_addr);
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
    serde_json::to_writer_pretty(output, value)
        .with_context(|| format!("failed to serialize {}", path.as_ref().display()))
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
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn decompiles_native_fixture_end_to_end() {
        let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("test_cases/base_sbf_addition_checker/bytecodes/addition_checker.so");
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let out_dir = std::env::temp_dir().join(format!(
            "sol-azy-decompiler-test-{}-{unique}",
            std::process::id()
        ));

        let stats = decompile_program(&fixture, &out_dir, true).unwrap();
        assert_eq!(stats.unknown_operations, 0);
        assert!(stats.functions > 1);
        for output in [
            OutputFile::Decompiled,
            OutputFile::SemanticIr,
            OutputFile::LowIr,
            OutputFile::Functions,
        ] {
            assert!(out_dir.join(output.default_filename()).is_file());
        }
        let pseudocode = fs::read_to_string(out_dir.join("decompiled.txt")).unwrap();
        assert!(pseudocode.contains("parse_program_input(program_input)"));
        assert!(pseudocode.contains("instruction_data.length"));
        assert!(pseudocode.contains("1337"));
        assert!(pseudocode.contains("You win!"));
        let semantic: SemanticProgram =
            serde_json::from_reader(File::open(out_dir.join("semantic_ir.json")).unwrap()).unwrap();
        assert_eq!(
            semantic.schema_version,
            semantic::SEMANTIC_IR_SCHEMA_VERSION
        );
        assert_eq!(semantic.unknown_operations, 0);

        fs::remove_dir_all(out_dir).unwrap();
    }
}
