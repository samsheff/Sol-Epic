// Portions of this file are adapted from the `sbpf` project from anza,
// licensed under the MIT license.
// See https://github.com/anza-xyz/sbpf

use super::{
    immediate_tracker::ImmediateTracker,
    rusteq::translate_to_rust,
    syscalls::get_syscall_signature,
    utils::{
        format_bytes, Disassembly, RegisterTracker,
        MAX_BYTES_USED_TO_READ_FOR_IMMEDIATE_STRING_REPR,
    },
    OutputFile,
};
use indicatif::ProgressIterator;
use solana_sbpf::{ebpf, static_analysis::Analysis};
use std::{
    fs::File,
    io::{self, BufWriter, Write},
    path::Path,
};

/// Write the disassembly and a table of referenced ranges of the loaded
/// read-only region. Its VM base can differ from the raw ELF file offset.
pub(super) fn disassemble_wrapper(
    image: &Disassembly,
    analysis: &Analysis,
    path: &Path,
) -> io::Result<()> {
    let file = File::create(path.join(OutputFile::Disassembly.default_filename()))?;
    let mut output = BufWriter::new(file);
    let mut last_basic_block = usize::MAX;
    let mut tracker = RegisterTracker::default();
    let mut immediates = ImmediateTracker::new(image.rodata.len());

    for (index, insn) in analysis.instructions.iter().enumerate().progress() {
        analysis.disassemble_label(&mut output, index == 0, insn.ptr, &mut last_basic_block)?;
        if analysis.cfg_nodes.contains_key(&insn.ptr) {
            tracker = RegisterTracker::default();
        }
        if insn.opc == ebpf::LD_DW_IMM {
            if let Some(offset) = image.offset(insn.imm as u64) {
                immediates.register_offset(offset);
            }
        }
        let mut line = image.instruction(analysis, insn);
        if let Some(signature) = line
            .strip_prefix("syscall ")
            .and_then(get_syscall_signature)
        {
            line = format!("{line:<48}{signature}");
        }
        let preview = image.preview(insn, analysis.instructions.get(index + 1), &mut tracker);
        if !preview.is_empty() {
            line.push_str(" --> ");
            // The preview is escaped ASCII. Never truncate the instruction.
            let limit = 2 * MAX_BYTES_USED_TO_READ_FOR_IMMEDIATE_STRING_REPR;
            if preview.len() > limit {
                line.push_str(&preview[..limit]);
                line.push('…');
            } else {
                line.push_str(&preview);
            }
        }
        if let Some(rust) = translate_to_rust(insn, image.version) {
            writeln!(output, "    {line:<40}        {rust}")?;
        } else {
            writeln!(output, "    {line}")?;
        }
    }
    output.flush()?;

    let table = File::create(path.join(OutputFile::ImmediateDataTable.default_filename()))?;
    let mut output = BufWriter::new(table);
    for (&start, &end) in immediates.get_ranges() {
        let address = image.base + start as u64;
        let repr = format_bytes(&image.rodata[start..end]);
        writeln!(output, "{address:#x} (+ {start:#x}): {repr}")?;
    }
    output.flush()
}
