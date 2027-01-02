//! Bridge between VM slot PCs and both decompiler views. C-like code can
//! fold away an operation, so keep the exact semantic statement for every PC.
use super::{
    low_ir::LowOperation, navigation, render, semantic::SemanticAnnotation, with_program,
    write_json,
};
use crate::reverse::executable_from_bytes;
use anyhow::{ensure, Result};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    io::{BufWriter, Write},
    path::Path,
};

pub(crate) struct Site {
    pub function: usize,
    pub block: usize,
    pub line: Option<usize>,
    pub inverted: bool,
    pub assembly: String,
    pub statement: String,
    pub operation: LowOperation,
    pub annotations: Box<[SemanticAnnotation]>,
}

pub(crate) struct Listing {
    pub program: navigation::Program,
    pub text_hash: [u8; 32],
    // PCs are dense text slots. A wide instruction leaves its second slot
    // empty. Direct indexing avoids a tree lookup on every traced operation.
    sites: Box<[Option<Site>]>,
    labels: BTreeMap<usize, String>,
    code: String,
    line_offsets: Vec<usize>,
}

impl Listing {
    pub fn load(elf: &[u8]) -> Result<Self> {
        let executable = executable_from_bytes(elf, false)?;
        let text = executable.get_text_bytes().1;
        let text_hash = Sha256::digest(text).into();
        with_program(&executable, |ctx, semantic| {
            let (program, code, lines) = navigation::build_mapped(ctx, semantic);
            let labels = program
                .functions
                .iter()
                .map(|f| (f.pc, f.label.clone()))
                .collect();
            let line_offsets = std::iter::once(0)
                .chain(code.match_indices('\n').map(|(offset, _)| offset + 1))
                .collect();
            let slots = text.len() / solana_sbpf::ebpf::INSN_SIZE;
            let mut sites = Vec::with_capacity(slots);
            sites.resize_with(slots, || None);
            let mut count = 0;
            for (low, function) in ctx.program.functions.iter().zip(&semantic.functions) {
                for (original, block) in low.blocks.iter().zip(&function.blocks) {
                    for (insn, statement) in original.instructions.iter().zip(&block.statements) {
                        let mut text = String::new();
                        render::render_statement(&mut text, statement, &program.sbpf_version);
                        let pc = statement.pc;
                        ensure!(pc < slots && sites[pc].is_none(), "invalid mapped PC {pc}");
                        sites[pc] = Some(Site {
                            function: function.start_pc,
                            block: block.start_pc,
                            line: lines.get(&pc).map(|l| l.number),
                            inverted: lines.get(&pc).is_some_and(|l| l.inverted),
                            assembly: statement.assembly.clone(),
                            statement: text.trim().to_owned(),
                            operation: insn.raw_operation.clone(),
                            annotations: statement.annotations.clone().into_boxed_slice(),
                        });
                        count += 1;
                    }
                }
            }
            ensure!(
                count == semantic.total_low_operations,
                "incomplete source map"
            );
            Ok(Self {
                program,
                sites: sites.into_boxed_slice(),
                labels,
                code,
                line_offsets,
                text_hash,
            })
        })
    }

    pub fn slots(&self) -> usize {
        self.sites.len()
    }

    pub fn site(&self, pc: usize) -> Option<&Site> {
        self.sites.get(pc)?.as_ref()
    }

    pub fn first_pc_for_line(&self, line: usize) -> Option<usize> {
        self.sites
            .iter()
            .position(|site| site.as_ref().is_some_and(|s| s.line == Some(line)))
    }

    pub fn label(&self, pc: usize) -> &str {
        self.labels.get(&pc).map(String::as_str).unwrap_or("?")
    }

    pub fn line(&self, number: usize) -> Option<&str> {
        let start = *self.line_offsets.get(number.checked_sub(1)?)?;
        let end = *self.line_offsets.get(number)?;
        Some(self.code[start..end].trim_end())
    }

    pub fn export(&self, directory: &Path, hits: &BTreeMap<usize, usize>) -> Result<()> {
        fs::create_dir_all(directory)?;
        write_json(directory.join("program.json"), &self.program)?;
        fs::write(directory.join("pseudocode.c"), &self.code)?;
        let mut counts = BTreeMap::new();
        let mut visited = BufWriter::new(fs::File::create(directory.join("executed.txt"))?);
        writeln!(
            visited,
            "# Hits by instruction slot. See trace.json for execution order."
        )?;
        let mut function = None;
        for (pc, count) in hits {
            let Some(site) = self.site(*pc) else {
                continue;
            };
            if function != Some(site.function) {
                writeln!(
                    visited,
                    "\n{} (pc {})",
                    self.label(site.function),
                    site.function
                )?;
                function = Some(site.function);
            }
            if let Some(n) = site.line {
                *counts.entry(n).or_insert(0usize) += count;
            }
            writeln!(
                visited,
                "{count:>8}x  {}   // {}",
                site.statement, site.assembly
            )?;
        }
        visited.flush()?;
        let mut coverage = BufWriter::new(fs::File::create(directory.join("coverage.c"))?);
        for (i, line) in self.code.lines().enumerate() {
            if let Some(n) = counts.get(&(i + 1)) {
                writeln!(coverage, "/* {n:>8}x */ {line}")?;
            } else {
                writeln!(coverage, "                {line}")?;
            }
        }
        coverage.flush()?;
        Ok(())
    }
}
