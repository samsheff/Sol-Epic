# Disassembly

[`reverse --mode disass`](../cli/reverse.md) writes one indented instruction per
line to `disassembly.out`. Labels such as `entrypoint`, `function_308` and
`lbb_58` identify functions and blocks. The optional right column gives a
Rust-like explanation for supported opcodes.

```sh
cargo run --release -- reverse --mode disass \
  --bytecodes-file test_cases/base_sbf_addition_checker/bytecodes/addition_checker.so \
  --out-dir ./out
```

This excerpt shows how to read a byte preview and the following syscall.

```text
    lddw r1, 0x1000043e0 --> b"You win!"            r1 = 0x1000043e0_u64
    mov64 r2, 8                                     r2 = 8_i32 as i64 as u64
    syscall sol_log_                                r0 = sol_log_(r1, r2)
```

The first instruction loads a 64-bit constant. The next instruction puts
eight in r2. The `sol_log_` call uses r1 as a pointer and r2 as a byte
count. See [Immediate tracking](immediates.md) for how the preview is chosen.

## Resolve calls

The loader, disassembler and decompiler share the syscall names and register
counts in `src/reverse/syscalls.rs`. For example, `sol_get_stack_height`
uses no argument registers, `sol_log_` uses two, and both
`sol_invoke_signed_c` and `sol_invoke_signed_rust` use five. Their names
identify the ABI. A nonzero fifth argument establishes the use of signer seeds.

Older sBPF versions resolve immediate calls by key. V3 and V4 distinguish
static syscalls from relative function calls. The latter use the slot PC
of the call plus one plus the signed displacement. The register encoding for
`callx` is version-specific. A generated function name ends in its decimal
start PC. An external call with an unfamiliar hash remains visible, with the
hash and up to five register arguments in semantic IR.

## Cross-check an instruction

Run [`decompile`](../cli/decompile.md) on the same file. Each primary
statement's `assembly` is the instruction before the optional explanations.
Slot PCs start at zero and advance by one, except that `lddw` advances by two.
V2 replaces `lddw` with other instructions such as `mov32` and `hor64`.
V3 and V4 support `lddw` again. The CFG and IR use the same loaded image and
the same call targets as the text output.
