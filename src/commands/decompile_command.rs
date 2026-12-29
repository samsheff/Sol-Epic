use crate::{helpers::BeforeCheck, reverse::decompiler::decompile_program, Commands};
use anyhow::Result;
use log::{debug, error, info};
use std::path::Path;

pub struct DecompileCmd {
    pub bytecodes_file: String,
    pub out_dir: String,
    pub labeling: bool,
}

impl DecompileCmd {
    pub fn new_from_clap(command: &Commands) -> Self {
        let Commands::Decompile {
            bytecodes_file,
            out_dir,
            labeling,
        } = command
        else {
            unreachable!()
        };
        Self {
            bytecodes_file: bytecodes_file.clone(),
            out_dir: out_dir.clone(),
            labeling: *labeling,
        }
    }
}

pub fn run(command: &DecompileCmd) -> Result<()> {
    let input = Path::new(&command.bytecodes_file);
    let checks = [BeforeCheck {
        error_msg: format!(
            "Target bytecodes file '{}' is not a file.",
            command.bytecodes_file
        ),
        result: input.is_file(),
    }];
    for check in checks {
        if !check.result {
            error!("{}", check.error_msg);
            return Err(anyhow::anyhow!(check.error_msg));
        }
    }
    debug!("Decompiling {}", command.bytecodes_file);
    let stats = decompile_program(input, &command.out_dir, command.labeling)?;
    let unknown_percent = if stats.total_low_operations == 0 {
        0.0
    } else {
        stats.unknown_operations as f64 * 100.0 / stats.total_low_operations as f64
    };
    info!(
        "Decompiled {} functions and {} instruction handlers. Unknown operations = {}/{} ({:.2}%).",
        stats.functions,
        stats.instruction_handlers,
        stats.unknown_operations,
        stats.total_low_operations,
        unknown_percent
    );
    info!(
        "Validated {} instructions. ALU operations = {} ({} add64), CPI sites = {}, token transfer requests = {}, system transfer requests = {}, unresolved calls = {}, unknown syscalls = {}.",
        stats.total_low_operations, stats.arithmetic, stats.add64, stats.cpi_calls, stats.token_transfers,
        stats.system_transfers, stats.unresolved_calls, stats.unknown_syscalls,
    );
    info!(
        "Read pseudocode.c or browse handlers with sol-azy explore {:?}",
        command.out_dir
    );
    Ok(())
}
