//! Solana syscall utilities for disassembly and analysis.

use solana_sbpf::ebpf;
use solana_sbpf::{
    declare_builtin_function, error::EbpfError, memory_region::MemoryMapping,
    program::BuiltinProgram,
};
use test_utils::TestContextObject;

// Declare a single stub syscall that does nothing for all syscalls.
declare_builtin_function!(
    SyscallStub,
    fn rust(
        _context: &mut TestContextObject,
        _arg1: u64,
        _arg2: u64,
        _arg3: u64,
        _arg4: u64,
        _arg5: u64,
        _memory_mapping: &mut MemoryMapping,
    ) -> Result<u64, Box<dyn std::error::Error>> {
        unreachable!("not used by disassembly and not intended to be called");
    }
);

/// Solana syscall names and the number of ABI argument registers they read.
/// Keep the loader, disassembler and low IR on the same table.
#[rustfmt::skip]
const SYSCALLS: &[(&str, u8)] = &[
    // Terminal syscalls
    ("abort", 0),
    ("sol_panic_", 4),

    // Logging
    ("sol_log_", 2),
    ("sol_log_64_", 5),
    ("sol_log_compute_units_", 0),
    ("sol_log_pubkey", 1),
    ("sol_log_data", 2),

    // Memory
    ("sol_memcpy_", 3),
    ("sol_memmove_", 3),
    ("sol_memset_", 3),
    ("sol_memcmp_", 4),

    // Sysvars (Legacy & Unified)
    ("sol_get_sysvar", 4),
    ("sol_get_clock_sysvar", 1),
    ("sol_get_epoch_schedule_sysvar", 1),
    ("sol_get_epoch_stake", 1),
    ("sol_get_fees_sysvar", 1),
    ("sol_get_epoch_rewards_sysvar", 1),
    ("sol_get_leader", 1),
    ("sol_get_last_restart_slot", 1),
    ("sol_get_rent_sysvar", 1),

    // Runtime Info
    ("sol_get_stack_height", 0),
    ("sol_remaining_compute_units", 0),
    ("sol_get_processed_sibling_instruction", 5),

    // Crypto & Math
    ("sol_sha256", 3),
    ("sol_sha512", 3),
    ("sol_keccak_p1600", 2),
    ("sol_keccak256", 3),
    ("sol_blake3", 3),
    ("sol_poseidon", 5),
    ("sol_big_mod_exp", 2),
    ("sol_secp256k1_recover", 4),
    ("sol_curve_validate_point", 3),
    ("sol_curve_group_op", 5),
    ("sol_curve_multiscalar_mul", 5),
    ("sol_curve_pairing_map", 5),
    ("sol_curve_decompress", 3),
    ("sol_alt_bn128_compression", 4),
    ("sol_alt_bn128_group_op", 4),

    // CPI & PDAs
    ("sol_invoke_signed_c", 5),
    ("sol_invoke_signed_rust", 5),
    ("sol_set_return_data", 2),
    ("sol_get_return_data", 3),
    ("sol_create_program_address", 4),
    ("sol_try_find_program_address", 5),

    // Deprecated
    ("sol_alloc_free_", 2),
];

/// Register all Solana syscalls as stubs on an existing loader.
pub(crate) fn register_solana_syscalls(
    loader: &mut BuiltinProgram<TestContextObject>,
) -> Result<(), EbpfError> {
    for &(name, _) in SYSCALLS {
        loader.register_function(name, SyscallStub::vm)?;
    }
    Ok(())
}

pub(crate) fn syscall_arity(name: &str) -> Option<u8> {
    SYSCALLS
        .iter()
        .find(|(key, _)| *key == name)
        .map(|(_, arity)| *arity)
}

pub(crate) fn is_terminal(name: &str) -> bool {
    matches!(name, "abort" | "sol_panic_")
}

pub(crate) fn get_syscall_signature(name: &str) -> Option<String> {
    let args = (1..=syscall_arity(name)?)
        .map(|n| format!("r{n}"))
        .collect::<Vec<_>>()
        .join(", ");
    let prefix = if is_terminal(name) { "" } else { "r0 = " };
    Some(format!("{prefix}{name}({args})"))
}

pub(crate) fn resolve_syscall_name(hash: u32) -> Option<&'static str> {
    SYSCALLS
        .iter()
        .map(|(name, _)| *name)
        .find(|name| ebpf::hash_symbol_name(name.as_bytes()) == hash)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registered_syscalls_round_trip() {
        for &(name, arity) in SYSCALLS {
            assert!(arity <= 5);
            assert_eq!(
                resolve_syscall_name(ebpf::hash_symbol_name(name.as_bytes())),
                Some(name)
            );
        }
        assert_eq!(
            get_syscall_signature("sol_log_").as_deref(),
            Some("r0 = sol_log_(r1, r2)")
        );
        assert_eq!(get_syscall_signature("abort").as_deref(), Some("abort()"));
    }
}
