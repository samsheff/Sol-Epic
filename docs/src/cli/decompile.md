# Decompile a Solana program

Use `decompile` to trace what a compiled program can do, starting at a handler and
following its helpers back to individual sBPF instructions. The command reads a
local ELF. It does not execute the program or need an RPC connection.

```sh
cargo run --release -- decompile \
  --bytecodes-file test_cases/base_sbf_addition_checker/bytecodes/addition_checker.so \
  --out-dir ./out
```

Add `--labeling` to use ELF symbols where available. Stripped functions get names
such as `function_308`. Set `RUST_LOG=sol_azy=info` for a CLI summary. A load,
coverage, or output error returns a nonzero status. Use a fresh output directory
or check the exit status before reading results from a previous run.

## Choose an output

| File | What to look for |
| --- | --- |
| `functions.json` | Program totals, function PCs, call edges, handler summaries, and CPI paths. Start here on large programs. |
| `decompiled.txt` | Handler overview followed by every function, block, and instruction. Look for `[   42]` to locate slot 42. |
| `semantic_ir.json` | Typed operations, data flow, branch destinations, annotations, confidence, and VM address evidence. |
| `low_ir.json` | Decoded `raw_operation`, normalized `operation`, register reads and writes, reaching definitions, and the control flow graph. |

All three JSON files use `schema_version: 2`. Consumers of the earlier semantic
format should read the primary operation from `statement.operation` and inferred
patterns from `statement.annotations[]?`. An annotation can explain several
instructions. It never replaces or adds to the instruction count.

## Compare arithmetic with the assembly

The native example above has **2,044 instructions, 360 ALU operations and 192
`add64` instructions**. These commands compare the same program and label mode.

```sh
cargo run --release -- reverse --mode disass \
  --bytecodes-file test_cases/base_sbf_addition_checker/bytecodes/addition_checker.so \
  --out-dir ./out
awk '/^    add64 / {n++} END {print n+0}' out/disassembly.out
jq '.counts | {instructions, arithmetic, add64: (.by_mnemonic.add64 // 0)}' out/functions.json
jq '[.functions[].blocks[].statements[]
     | select(.operation.kind == "arithmetic" and (.assembly | startswith("add64 ")))]
    | length' out/semantic_ir.json
```

`arithmetic` includes binary and unary ALU instructions, bitwise operations,
shifts, endian conversions, and pointer or stack arithmetic. It includes
operations that fold to constants, become casts, or have unused results. To
count one opcode, use `by_mnemonic`. To check the exact inputs, inspect
`operation.operands`, `operator`, `width`, `destination`, and the normalized
`result`. Counting nested expressions can count a reused value several times.

Each primary statement has a slot `pc`, numeric `opcode`, `assembly`, and
half-open VM range `[start, end)`. Compute `start = text_vm_address + 8 * pc`.
A two-slot `lddw` has one statement with 16 bytes of evidence. Its next PC advances
by two. Other instructions occupy eight bytes. These addresses refer to the
loaded program. A line number or raw ELF byte offset does not identify a PC.

### Check with an independent disassembler

Sol-Azy shares its decoder between `reverse` and `decompile`. For a second
decoder, use the Solana platform tools' `llvm-objdump`. This command selects
the legacy sBPF instruction set for the checked-in addition example. It should
print `192`.

```sh
llvm-objdump --triple=sbf-solana-solana --mcpu=generic -d \
  test_cases/base_sbf_addition_checker/bytecodes/addition_checker.so \
  | awk '/[[:space:]]add64[[:space:]]/ {n++} END {print n+0}'
```

For an ELF marked `elf64-sbf`, start with `llvm-objdump -d program.so` so LLVM
can select the instruction set from the ELF. In the byte-address listing,
subtract the address of the first instruction in `.text` and divide by eight to
obtain the slot PC. On older ELFs a `call -0x1` can refer to a relocation.
Match its address against `llvm-objdump -R program.so` and check
`llvm-objdump --dynamic-syms program.so` for imported syscall names.
Sol-Azy displays the loaded program after relocation.

### Inspect the evidence

To inspect one operation and any related inferences, change `pc` in this query.

```sh
jq --argjson pc 5 '.functions[].blocks[].statements[]
  | select(.pc == $pc) | {pc, assembly, operation, evidence, annotations}' out/semantic_ir.json
```

In pseudocode, `entry_r3` means the value in r3 on entry to the current function.
`read_42` refers to the value loaded at PC 42, even after a later write.
`call_result_6` is the value of r0 after the call at PC 6. The JSON expression
includes both the call's slot PC and its VM address.
`r3_at_pc_42` links back to a definition when expanding its expression would
be too large. A `phi` lists values from incoming blocks. An entry-loop phi
uses a null source block for the initial input. A `terminate` statement marks
`abort` or `sol_panic_`. Its block has no successors. Later instructions still
appear in the listing and can have other incoming paths.

## Follow a handler

The following queries are useful on an Anchor program such as the repository's
`decompiler_anchor_corpus`. A program without recognized dispatch still has
all of its function summaries and statements.

```sh
jq '.functions[].instruction_handlers[] | {
  name: .target_name, pc: .target_pc, confidence,
  direct_add64: (.effects.direct.by_mnemonic.add64 // 0),
  reachable_add64: (.effects.reachable.by_mnemonic.add64 // 0),
  cpi_sites: .effects.reachable.cpi_calls,
  token_requests: .effects.reachable.token_transfers,
  unresolved_calls: .effects.reachable.unresolved_calls
}' out/functions.json
```

- Each function's `effects.counts` covers its own instructions. Its
  `effects.direct_calls` lists resolved call PCs and target function PCs.
  Use `effects.unresolved_call_pcs` to locate calls without a resolved target.
  For `callx`, `operation.target.register` identifies the encoded register and
  `operation.target_value` shows its value before the call. Follow a load's
  `pc` to inspect the read that supplied the function pointer.
- The dispatcher's `instruction_handlers[]` names the target and records the
  discriminator bytes in wire order. `effects.direct` counts that target.
  `effects.reachable` also includes each resolved helper once, even through
  recursion or repeated calls. See `reachable_function_pcs` for the exact set.
- Reachable counts cover potential paths, including error paths. A branch may
  never execute. Indirect or missing targets in `unresolved_calls` can hide
  further effects. Adding several handlers' totals can double-count shared code.
- Verified Anchor name hashes support names. Stripped siblings can have
  lower-confidence generated names. Reserved IDL and event-CPI branches carry
  `framework_dispatch` annotations outside the application handler list.

To see a handler's direct and wrapped CPI requests, follow the call paths in
the index. A path entry has the instruction PC of a call and its target function
PC. The final `pc` on the invocation is the syscall site.

```sh
jq --arg handler send_tokens '.functions[].instruction_handlers[]
  | select(.target_name == $handler) | .effects
  | {syscalls: .reachable.by_syscall, invocations, wrapped_requests}' out/functions.json

jq '.functions[].blocks[].statements[]
  | select(.operation.kind == "invoke" or
           any(.annotations[]?; .operation.kind == "cpi_request"))
  | {pc, assembly, operation, annotations}' out/semantic_ir.json
```

`invocations` counts distinct `sol_invoke_signed_c` and `sol_invoke_signed_rust`
sites. A known payload at a direct site appears under `operation.decoded`.
When several callers use a shared helper, each identifiable request is
attached to its caller as a `cpi_request` and appears in `wrapped_requests`.
A helper can process both token and non-token requests. A single CPI site
can therefore correspond to several transfer requests. Register and stack
expressions belong to `context_function_pc`.

The decoder looks for the target program ID, data tag, length, and supporting
stores or copies. Recognized actions include SPL Token and Token-2022
`transfer` and `transfer_checked`, Token-2022 `transfer_checked_with_fee`, and
System Program `system_transfer`. Amounts use base units. An account's
`is_signer` is the requested account metadata flag. The invocation's `signed`
reports whether the signer-seed group count is nonzero. A null value indicates
that the count could not be proved. Neither flag guarantees authorization or
a successful transfer.

## Check the limits of an inference

```sh
jq '.counts | {unknown, unknown_syscalls, unresolved_calls, by_syscall}' out/functions.json
jq '.functions[].blocks[].statements[] | .annotations[]?
  | select(.operation.kind == "anchor_error" or .operation.kind == "require_account")
  | {operation, confidence, recognizer, evidence}' out/semantic_ir.json
```

An unknown opcode keeps its raw fields. A generic syscall retains its hash
and arguments. `unknown: 0` only measures opcode coverage. It says nothing
about how many Rust types, account checks, or transfer payloads were recovered.
Confidence scores describe recognizer strength, without statistical calibration.
For custom errors, inspect `operation.source.file` and `operation.source.line`
when present. For a suspected transfer with no decoded action, inspect the
invoke arguments and caller stores. Optimized, custom or dynamic instruction
builders may leave an action, program ID, account, amount, or signer count unknown.

See also [Disassembly](../reverse/disassembly.md) and [Immediate tracking](../reverse/immediates.md).
