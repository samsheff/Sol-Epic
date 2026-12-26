use solana_sbpf::{
    ebpf::{self, Insn},
    elf::Executable,
    program::SBPFVersion,
    static_analysis::Analysis,
    vm::ContextObject,
};
use std::{collections::BTreeMap, fmt::Write as _};

pub const MAX_BYTES_USED_TO_READ_FOR_IMMEDIATE_STRING_REPR: usize = 50;

/// Use the same call targets and loaded bytes for text, DOT and IR. The
/// disassembler in sbpf 0.14 can print an empty name for an unlabelled call
/// and uses the source field to classify even legacy (hash-based) calls.
pub(super) struct Disassembly<'a> {
    pub version: SBPFVersion,
    pub rodata: &'a [u8],
    pub base: u64,
    pub functions: BTreeMap<u32, (usize, String)>,
}

impl<'a> Disassembly<'a> {
    pub fn new<C: ContextObject>(executable: &'a Executable<C>, analysis: &Analysis) -> Self {
        let version = executable.get_sbpf_version();
        let mut functions = BTreeMap::new();
        for (&pc, (key, name)) in &analysis.functions {
            // Disconnected roots get synthetic hashes in Analysis. They are
            // not registered legacy call targets.
            if !version.static_syscalls()
                && executable
                    .get_function_registry()
                    .lookup_by_key(*key)
                    .is_none()
            {
                continue;
            }
            let key = if version.static_syscalls() {
                pc as u32
            } else {
                *key
            };
            let name = if name.is_empty() {
                format!("function_{pc}")
            } else {
                name.clone()
            };
            functions.insert(key, (pc, name));
        }
        Self {
            version,
            rodata: executable.get_ro_section(),
            base: executable.get_ro_region().vm_addr,
            functions,
        }
    }

    pub fn instruction(&self, analysis: &Analysis, insn: &Insn) -> String {
        if insn.opc == ebpf::CALL_IMM {
            let key = self
                .version
                .calculate_call_imm_target_pc(insn.ptr, insn.imm);
            if !self.version.static_syscalls() || insn.src == 1 {
                if let Some((_, name)) = self.functions.get(&key) {
                    return format!("call {name}");
                }
                if self.version.static_syscalls() {
                    return format!("call {key}");
                }
            }
        }
        analysis.disassemble_instruction(insn, insn.ptr)
    }

    pub fn offset(&self, address: u64) -> Option<usize> {
        let index = usize::try_from(address.checked_sub(self.base)?).ok()?;
        (index < self.rodata.len()).then_some(index)
    }

    /// A preview of bytes in the loaded region, never an assertion that a
    /// numeric constant represents a string. Only follow constants within
    /// the current basic block, and read a source before replacing its value.
    pub fn preview(
        &self,
        insn: &Insn,
        next: Option<&Insn>,
        tracker: &mut RegisterTracker,
    ) -> String {
        let source = tracker.get(insn.src);
        tracker.update(insn, self.version);
        let load = if self.version.move_memory_instruction_classes() {
            matches!(
                insn.opc,
                ebpf::LD_1B_REG | ebpf::LD_2B_REG | ebpf::LD_4B_REG | ebpf::LD_8B_REG
            )
        } else {
            matches!(
                insn.opc,
                ebpf::LD_B_REG | ebpf::LD_H_REG | ebpf::LD_W_REG | ebpf::LD_DW_REG
            )
        };
        let address = if load {
            source.and_then(|base| base.checked_add_signed(i64::from(insn.off)))
        } else if insn.opc == ebpf::LD_DW_IMM && self.base != 0 {
            Some(insn.imm as u64)
        } else {
            None
        };
        let Some(start) = address.and_then(|a| self.offset(a)) else {
            return String::new();
        };
        let available = &self.rodata[start..];
        let length = next
            .filter(|i| matches!(i.opc, ebpf::MOV64_IMM | ebpf::MOV32_IMM) && i.imm > 0)
            .map(|i| i.imm as usize)
            .unwrap_or(available.len())
            .min(available.len())
            .min(MAX_BYTES_USED_TO_READ_FOR_IMMEDIATE_STRING_REPR);
        format_bytes(&available[..length])
    }
}

#[derive(Default)]
pub(super) struct RegisterTracker([Option<u64>; 11]);

impl RegisterTracker {
    fn get(&self, register: u8) -> Option<u64> {
        self.0.get(register as usize).copied().flatten()
    }

    fn update(&mut self, insn: &Insn, version: SBPFVersion) {
        let value = match insn.opc {
            ebpf::MOV32_IMM => Some(insn.imm as u32 as u64),
            ebpf::MOV64_IMM | ebpf::LD_DW_IMM => Some(insn.imm as u64),
            ebpf::MOV64_REG => self.get(insn.src),
            ebpf::HOR64_IMM if version.enable_pqr() => self
                .get(insn.dst)
                .map(|low| low | ((insn.imm as u64) << 32)),
            ebpf::CALL_IMM | ebpf::CALL_REG => {
                self.0[..6].fill(None);
                return;
            }
            _ => None,
        };
        if let Some(slot) = self.0.get_mut(insn.dst as usize) {
            *slot = value;
        }
    }
}

pub fn format_bytes(slice: &[u8]) -> String {
    let mut result = String::from("b\"");
    for &b in slice {
        match b {
            b'"' | b'\\' => {
                result.push('\\');
                result.push(b as char);
            }
            b' '..=b'~' => result.push(b as char),
            _ => write!(&mut result, "\\x{b:02x}").unwrap(),
        }
    }
    result.push('"');
    result
}
