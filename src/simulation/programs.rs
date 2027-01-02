//! Index only executed images. Nothing is cached by address: a deployment
//! can change at the very same address between two simulation requests.
use super::inspect::Capture;
use crate::reverse::decompiler::{
    execution::Listing,
    low_ir::{decode_operation, CallTarget, LowOperation as Op},
};
use anyhow::{ensure, Context, Result};
use litesvm::LiteSVM;
use sha2::{Digest, Sha256};
use solana_account::ReadableAccount;
use solana_address::Address;
use solana_loader_v3_interface::state::UpgradeableLoaderState;
use solana_loader_v4_interface::state::{LoaderV4State, LoaderV4Status};
use solana_program_runtime::{
    invoke_context::Executable, program_cache_entry::ProgramCacheEntryType,
};
use solana_sbpf::{
    ebpf,
    program::{BuiltinProgram, FunctionRegistry, SBPFVersion},
};
use solana_sdk_ids::{bpf_loader_upgradeable, loader_v4};
use std::{
    collections::{BTreeMap, VecDeque},
    fs,
    path::Path,
    sync::{Arc, Mutex},
};

#[derive(Clone)]
pub struct Image {
    pub text: Vec<u8>,
    pub text_address: u64,
    pub file_offset: u64,
    pub entrypoint: usize,
    pub version: String,
    functions: BTreeMap<u32, (usize, String)>,
}

impl Image {
    pub fn read(executable: &Executable) -> Self {
        let (text_address, text) = executable.get_text_bytes();
        Self {
            text: text.to_vec(),
            text_address,
            file_offset: executable.get_text_section_offset(),
            entrypoint: executable.get_entrypoint_instruction_offset(),
            version: format!("{:?}", executable.get_sbpf_version()),
            functions: executable
                .get_function_registry()
                .iter()
                .map(|(key, (_, pc))| (key, (pc, format!("function_{pc}"))))
                .collect(),
        }
    }

    /// A very large or incompatible ELF can still be decoded one instruction
    /// at a time. Use the VM's relocated bytes and registered legacy targets.
    fn instruction(&self, pc: usize) -> Option<(ebpf::Insn, SBPFVersion)> {
        let version = match self.version.as_str() {
            "V0" => SBPFVersion::V0,
            "V1" => SBPFVersion::V1,
            "V2" => SBPFVersion::V2,
            "V3" => SBPFVersion::V3,
            "V4" => SBPFVersion::V4,
            _ => return None,
        };
        if pc >= self.text.len() / 8 {
            return None;
        }
        let mut insn = ebpf::get_insn(&self.text, pc);
        if insn.opc == ebpf::LD_DW_IMM && !version.disable_lddw() {
            if pc + 1 >= self.text.len() / 8 {
                return None;
            }
            ebpf::augment_lddw_unchecked(&self.text, &mut insn);
        }
        Some((insn, version))
    }

    pub fn operation(&self, pc: usize) -> Option<Op> {
        let (insn, version) = self.instruction(pc)?;
        Some(decode_operation(&insn, version, &self.functions))
    }

    pub fn assembly(&self, pc: usize) -> Option<String> {
        let (insn, version) = self.instruction(pc)?;
        let raw = || {
            solana_sbpf::disassembler::disassemble_instruction(
                &insn,
                pc,
                &BTreeMap::new(),
                &FunctionRegistry::default(),
                &BuiltinProgram::<test_utils::TestContextObject>::new_builtin(),
                version,
            )
        };
        Some(match decode_operation(&insn, version, &self.functions) {
            Op::Branch { taken, .. } => raw().replace("[invalid]", &format!("pc {taken}")),
            Op::Jump { target } => format!("ja pc {target}"),
            Op::Call {
                target: CallTarget::Function { pc, .. },
                ..
            } => format!("call function_{pc}"),
            Op::Call {
                target: CallTarget::Unknown { key },
                ..
            } => format!("call pc {key}"),
            Op::Syscall { name, hash, .. } => format!("syscall {name} ({hash:#x})"),
            _ => raw(),
        })
    }

    pub fn for_debugger(svm: &LiteSVM, address: &Address) -> Result<Self> {
        let entry = svm
            .accounts_db()
            .programs_cache
            .find(address)
            .context("missing VM program")?;
        let ProgramCacheEntryType::Loaded(executable) = &entry.program else {
            anyhow::bail!("no sBPF image for {address}");
        };
        Ok(Self::read(executable))
    }
}

#[derive(Default)]
pub struct Cache(Mutex<VecDeque<([u8; 32], Arc<Listing>)>>);

// Allow a multi-program transaction to keep its whole working set. The
// Jupiter/PumpSwap fixture alone uses over 500k slots across five ELFs.
const MAX_CACHED_SLOTS: usize = 600_000;

impl Cache {
    pub fn listing(&self, bytes: &[u8], image: &Image) -> Result<Arc<Listing>> {
        let hash: [u8; 32] = Sha256::digest(bytes).into();
        let mut cache = self.0.lock().unwrap();
        let listing = if let Some(i) = cache.iter().position(|(key, _)| *key == hash) {
            cache.remove(i).unwrap().1
        } else {
            // Keep pathological images out of the whole-program analysis.
            // They still have an exact VM trace, including raw instructions.
            ensure!(image.text.len() / 8 <= 400_000, "over 400000 text slots");
            let listing = std::panic::catch_unwind(|| Listing::load(bytes))
                .map_err(|_| anyhow::anyhow!("static analysis panicked"))??;
            Arc::new(listing)
        };
        // Sol-Azy's static loader and Agave use different sbpf versions.
        // Refuse to label a PC if relocation, layout or ISA disagrees.
        ensure!(
            listing.program.entrypoint_pc == image.entrypoint
                && listing.program.text_vm_address == image.text_address
                && listing.program.sbpf_version == image.version
                && listing.text_hash == <[u8; 32]>::from(Sha256::digest(&image.text)),
            "decompiler image differs from the executed text"
        );
        cache.push_front((hash, listing.clone()));
        while cache.len() > 8
            || cache.iter().map(|(_, l)| l.slots()).sum::<usize>() > MAX_CACHED_SLOTS
        {
            cache.pop_back();
        }
        Ok(listing)
    }
}

pub struct Program {
    pub elf_hash: String,
    pub elf_len: usize,
    pub deployment: Option<Deployment>,
    pub listing: Option<Arc<Listing>>,
    pub hits: BTreeMap<usize, usize>,
}

pub struct Deployment {
    pub slot: u64,
    pub program_data: Option<Address>,
    pub deployed: bool,
}

/// Read the on-chain header directly. The VM's transient cache labels a
/// freshly loaded image as deployed one slot ago, regardless of its age.
pub fn deployment(svm: &LiteSVM, key: &Address) -> Option<Deployment> {
    let db = svm.accounts_db();
    let account = db.get_account_ref(key)?;
    if account.owner() == &bpf_loader_upgradeable::ID {
        let UpgradeableLoaderState::Program {
            programdata_address,
        } = wincode::deserialize(account.data()).ok()?
        else {
            return None;
        };
        let data = db
            .get_account_ref(&programdata_address)
            .filter(|data| data.owner() == &bpf_loader_upgradeable::ID)?;
        let UpgradeableLoaderState::ProgramData { slot, .. } =
            wincode::deserialize(data.data()).ok()?
        else {
            return None;
        };
        Some(Deployment {
            slot,
            program_data: Some(programdata_address),
            deployed: true,
        })
    } else if account.owner() == &loader_v4::ID {
        // The loader-v4 header is repr(C) with LE u64 fields. Do not
        // reinterpret untrusted bytes as a Rust enum.
        let data = account.data().get(..LoaderV4State::program_data_offset())?;
        let status = u64::from_le_bytes(data.get(40..48)?.try_into().ok()?);
        Some(Deployment {
            slot: u64::from_le_bytes(data[..8].try_into().ok()?),
            program_data: None,
            deployed: status == LoaderV4Status::Deployed as u64
                || status == LoaderV4Status::Finalized as u64,
        })
    } else {
        None
    }
}

pub type Programs = BTreeMap<Address, Program>;

pub fn index(
    svm: &LiteSVM,
    capture: &mut Capture,
    cache: &Cache,
    output: Option<&Path>,
) -> Result<Programs> {
    let mut programs = Programs::new();
    for (key, image) in &capture.images {
        let mut hits = BTreeMap::new();
        for frame in capture.frames.iter().filter(|f| &f.program_id == key) {
            for regs in &frame.registers {
                *hits.entry(regs[11] as usize).or_default() += 1;
            }
        }
        let elf = svm
            .accounts_db()
            .try_program_elf_bytes(key)
            .with_context(|| format!("missing executed ELF for {key}"))?;
        let listing = match cache.listing(elf, image) {
            Ok(listing) => Some(listing),
            Err(error) => {
                capture
                    .warnings
                    .push(format!("{key}: {error:#}. Showing raw VM instructions."));
                None
            }
        };
        if let Some(output) = output {
            let directory = output.join(key.to_string());
            fs::create_dir_all(&directory)?;
            fs::write(directory.join("program.so"), elf)?;
            if let Some(source) = &listing {
                source.export(&directory, &hits)?;
            }
        }
        programs.insert(
            *key,
            Program {
                elf_hash: hex::encode(Sha256::digest(elf)),
                elf_len: elf.len(),
                deployment: deployment(svm, key),
                listing,
                hits,
            },
        );
    }
    Ok(programs)
}
