# Decompile a Solana program

Use `decompile` to trace what a compiled program can do, starting at a handler and
following its helpers back to individual sBPF instructions. The command reads a
local ELF. It does not execute the program or need an RPC connection.

```sh
cargo run --release -- decompile \
  --bytecodes-file test_cases/base_sbf_addition_checker/bytecodes/addition_checker.so \
  --out-dir ./out
./target/release/sol-azy explore ./out
```

Add `--labeling` to use ELF symbols where available. Stripped programs and
programs whose optional function names exceed the loader's limits use generated
labels such as `function_308`. Set `RUST_LOG=sol_azy=info` for a CLI summary. A load,
coverage, or output error returns a nonzero status. Use a fresh output directory
or check the exit status before reading results from a previous run.

## Choose an output

| File | What to look for |
| --- | --- |
| `pseudocode.c` | C-like control flow and inferred names. The entrypoint, dispatchers and handler implementations come first. Inline excerpts follow the functions. |
| `program.json` | [Navigation index](explore.md#read-the-index-directly) with handlers, call edges, [reverse reachability](explore.md#look-up-a-pc-in-json) and line ranges in `pseudocode.c`. |
| `calls.dot` | Graphviz graph of the entire program. Use [`explore`](explore.md) for a smaller graph. |
| `functions.json` | Program totals, function PCs, call edges, handler summaries, and CPI paths. |
| `decompiled.txt` | Handler overview followed by every function, block, and instruction. Look for `[   42]` to locate slot 42. |
| `semantic_ir.json` | Typed operations, data flow, branch destinations, annotations, confidence, and VM address evidence. |
| `low_ir.json` | Decoded `raw_operation`, normalized `operation`, register reads and writes, reaching definitions, and the control flow graph. |

The two IR files and `functions.json` use schema version 2. The independent
`program.json` navigation schema starts at version 1.
Consumers of the earlier semantic format should read the primary operation from `statement.operation` and inferred
patterns from `statement.annotations[]?`. An annotation can explain several
instructions. It never replaces or adds to the instruction count.

## Compare the same branch

Both views come from one run of the addition example above. In
`decompiled.txt`, slots 46–63 load two words, add them and keep the low
32 bits. The jump at slot 51 takes the losing branch. At block 63 the listing
records all six register merges, including the ones the program never uses.

```text
    [   46] r1 = load32(stack[-0xa8])
    [   47] r2 = load32(stack[-0xa4])
    [   48] r2 = add64(r2, r1)
    [   49] r2 = lsh64(r2, 32)
    [   50] r2 = rsh64(r2, 32)  # u32(add64(read_47, read_46))
    [   51] if u32(add64(read_47, read_46)) != 1337: goto block_58 else block_52
block_52:
    [   52] r1 = 4294984672
    [   54] r2 = 8
    [   55] call_result_55 = log("You win!")
    [   56] r1 = 987654321
    [   57] goto block_63
block_58:
    [   58] r1 = 4294984680
    [   60] r2 = 9
    [   61] call_result_61 = log("You lose!")
    [   62] r1 = 123456789
block_63:
    phi_block_63_r0 = phi(block_52: call_result_55, block_58: call_result_61)
    phi_block_63_r1 = phi(block_52: 987654321, block_58: 123456789)
    phi_block_63_r2 = phi(block_52: unknown<r2 after call at pc 55>, block_58: unknown<r2 after call at pc 61>)
    phi_block_63_r3 = phi(block_52: unknown<r3 after call at pc 55>, block_58: unknown<r3 after call at pc 61>)
    phi_block_63_r4 = phi(block_52: unknown<r4 after call at pc 55>, block_58: unknown<r4 after call at pc 61>)
    phi_block_63_r5 = phi(block_52: unknown<r5 after call at pc 55>, block_58: unknown<r5 after call at pc 61>)
    [   63] store64(stack[-0x68], phi_block_63_r1)
```

In `pseudocode.c`, the same branch reads as a test for the winning sum.
The cast preserves truncation. The two assignments to `v63_1` show exactly
which value reaches the shared store.

```c
u32 v46 = local_a8.u32;
u32 v47 = local_a4.u32;
if ((u32)(v47 + v46) == 1337) {
    sol_log_("You win!");  // pc 55
    v63_1 = 987654321;
} else {
    sol_log_("You lose!");  // pc 61
    v63_1 = 123456789;
}
local_68.u64 = v63_1;
```

To find this region again, search for the log or the comparison. The
`--code` query prints only the entrypoint, including the earlier length
check and the loop that releases accounts.

```sh
./target/release/sol-azy explore out --search 'You win!'
./target/release/sol-azy explore out --code
grep -nF '[   51]' out/decompiled.txt
wc -lc out/decompiled.txt out/pseudocode.c
```

### Read the C-like view

Use it to understand control flow and choose where to inspect the evidence.
It is pseudocode. It cannot recover the original Rust or C types and is
unsuitable for recompilation or instruction counting.

- `arg3` is an inferred input in r3. `entry_r0` is the incoming value of r0.
  `v46` refers to a value produced at PC 46 and `ret_42` to the result of
  a call at PC 42. A register can be reused without changing an older value.
- `v63_1` is r1 at the join at block 63. `result_N` is the same convention
  for r0. Tuple assignments read all right-hand sides before writing any
  left-hand side, which matters when two loop variables swap.
- `local_a8.u32` accesses four bytes at frame offset `-0xa8`. A stack name
  identifies an offset and can overlap another access. `&local_a8` passes
  its address. Arithmetic uses VM words, with explicit casts for narrower
  or signed operations. `read_u64` reads a little-endian word.
- Simple regions become `if`/`else`, early returns, loops or a `switch`.
  A case constant is a number. Its comment shows the corresponding bytes in
  wire order. Labels and `goto` remain for paths that cannot be safely nested.
- Comments identify inferred checks, errors and CPI requests. A key pointer
  can identify a read site even when the public key is unknown. A signer flag belongs to
  requested account metadata. Signer seeds describe the invocation.
  `?` and `unknown()` mark unavailable information.
- `call_indirect`, `unresolved_call` and `unknown_syscall` retain unresolved
  operations. Search follows resolved calls only. [Explore](explore.md)
  explains how to read a handler, bound the depth and generate a graph.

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
decoder, run the repository's verification script with the same ELF and
output directory. It needs Python 3.9 or newer and the Solana platform tools'
`llvm-objdump`. Omit `--llvm-objdump` if that binary is on your `PATH`.

```sh
python3 scripts/check_decompile.py \
  test_cases/base_sbf_addition_checker/bytecodes/addition_checker.so ./out \
  --llvm-objdump /path/to/platform-tools/llvm/bin/llvm-objdump
```

The verifier prints JSON totals on success. A mismatch or unsupported listing
returns a nonzero status. It checks instruction coverage, opcodes, VM ranges,
ALU operands, memory operands in the assembly, immediate values, call targets,
branch predicates and destinations, syscall IDs and operation kinds.
It replays direct comparisons on identified instruction bytes and on
concrete enum variants. It follows the selected edge to each called
implementation, then walks the selected blocks and
calls to check both JSON indexes, including the transfer counts and CPI paths.
It uses the IR's handler annotations and decoded requests for those checks.
It cannot prove every discriminator was found, every payload was decoded,
or a transfer succeeded.

Use an ELF with a named `.text` section and an instruction set supported by
your platform tools. The verifier reads ELF64 call and address relocations
directly. This accounts for older EM_BPF files where LLVM prints an unknown
relocation type and for v2 addresses split between `mov32` and `hor64`.
Strict v3 and v4 ELFs use static syscall IDs. The decompiler also accepts
some sectionless programs that LLVM cannot list.

To run the end-to-end C SDK regressions, install the Solana CLI with its C SDK
and platform tools. If the SDK lives elsewhere, set `SBF_SDK_PATH` to its
`sbf` directory. Eleven builds check that only tag 1 reaches a token transfer.
Four builds of a second program take no accounts. Only tag 2 multiplies its
input, and tags 2 and 7 share a return-data call.

```sh
cargo test --test decompile c_sdk_dispatch -- --ignored
```

With `cargo-build-sbf` installed, the Borsh regression builds 24 programs
across sBPF v0, v1 and v2. It varies logging, payloads and inlining. Only
`Update` should multiply its input, and `Init` should skip the return-data call.

```sh
cargo test --test decompile borsh_handlers_start_in_the_selected_processor_arm -- --ignored
```

To count just `add64` by hand, this command selects the legacy sBPF
instruction set for the checked-in addition example. It should print `192`.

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

In `decompiled.txt`, `entry_r3` means the value in r3 on entry to the current function.
`read_42` refers to the value loaded at PC 42, even after a later write.
`call_result_6` is the value of r0 after the call at PC 6. The JSON expression
includes both the call's slot PC and its VM address.
`r3_at_pc_42` links back to a definition when expanding its expression would
be too large. A `phi` lists values from incoming blocks. An entry-loop phi
uses a null source block for the initial input. A `terminate` statement marks
`abort` or `sol_panic_`. Its block has no successors. Later instructions still
appear in the listing and can have other incoming paths.

## Follow a handler

For a quick overview, run `./target/release/sol-azy explore out`.
To examine the evidence, start with the **top-level** `instruction_handlers` array in either
`functions.json` or `semantic_ir.json`. For an example with nine handlers,
use the repository's `decompiler_anchor_corpus`.

```sh
jq '.instruction_handlers[] | {
  name: .target_name, discriminator, basis, confidence,
  dispatcher_pc, branch_pc, match_block, target_kind, target_pc,
  direct_add64: (.effects.direct.by_mnemonic.add64 // 0),
  reachable_add64: (.effects.reachable.by_mnemonic.add64 // 0),
  cpi_sites: .effects.reachable.cpi_calls,
  token_requests: .effects.reachable.token_transfers,
  unresolved_calls: .effects.reachable.unresolved_calls
}' out/functions.json
```

The `discriminator` array contains bytes in wire order. A tag of `[0]` is
valid. Find the comparison at `branch_pc` in the function at `dispatcher_pc`.
Its matching successor is `match_block`. Two tags can select opposite edges
of a single comparison, so use the tag and branch together when looking up a
handler.

| `target_kind` | Where to read the implementation | What `effects.direct` counts |
| --- | --- | --- |
| `function` | Function starting at `target_pc` | All instructions in that function |
| `inline_block` | Block starting at `target_pc` inside `dispatcher_pc` | Blocks listed in `effects.inline_block_pcs`, including reachable shared continuations |

The dispatcher's local `functions[].instruction_handlers` array is retained
for existing consumers. A separate implementation often has an empty local
array. Its `handler_branch_pcs` link to the program-wide index. These queries
locate implementations and print only the selected blocks of the first
inline arm, if one exists.

```sh
jq '.functions[] | select((.handler_branch_pcs // []) | length > 0)
  | {start_pc, name, handler_branch_pcs}' out/functions.json

jq 'first(.instruction_handlers[] | select(.target_kind == "inline_block")) as $h
  | .functions[] | select(.start_pc == $h.dispatcher_pc) | .blocks[]
  | .start_pc as $pc | select($h.effects.inline_block_pcs | index($pc))
  | .statements[] | {pc, assembly, operation}' out/semantic_ir.json
```

If the array is empty, inspect `entrypoint_effects`. The addition example
handles a single input without a recognized tag. Other programs may use a
dispatch pattern the decompiler cannot prove. The entrypoint summary still
exposes reachable arithmetic, CPI sites and transfer requests.

```sh
jq 'select(.instruction_handlers == []) | {entrypoint_pc,
  reachable: .entrypoint_effects.reachable,
  invocations: .entrypoint_effects.invocations,
  requests: .entrypoint_effects.wrapped_requests}' out/functions.json
```

### Interpret the evidence

The decompiler follows instruction data through direct forwarding calls,
including thin wrappers around the entrypoint. It recognizes the standard
Rust parser, the caller-provided account array used by
`entrypoint_no_alloc!`, the C SDK's `sol_deserialize`, and observed Pinocchio
layouts. For programs that reject all accounts, the decompiler can also
recognize the serialized length and data at input offsets 8 and 16 after
checking the account-count and length branches.
A caller can also pass the tag and the remaining slice separately.
For that pattern the evidence includes the original prefix read, length check
and call. The pointer must advance and the length must shrink by the tag's
width. An ambiguous caller, overwritten slice, or unfamiliar parser can
leave the input unidentified.

| `basis` | Evidence |
| --- | --- |
| `anchor_hash` | The eight wire bytes match the SHA-256 prefix for the candidate Anchor name. |
| `instruction_log` | The selected arm or its callee logs `Instruction: Name`. A log can be misleading. |
| `instruction_data` | The comparison reads an identified instruction prefix. Prior comparisons can leave only one possible byte on an edge into a distinct arm. |
| `decoded_variant` | An unpacker writes a concrete enum value, and the caller's comparisons lead to a logged arm. |
| `merged_variant` | Inlined parsing paths meet at a phi. Each wire tag selects a concrete value and a distinct processor arm. |
| `checked_variant` | The caller checks a returned status and switches on a separate enum field. The value comes from the decoder's output store. |
| `spl_interface` | A complete set of SPL Token Metadata or Token Group identifiers, a checked decoder result, and the receiving processor's logs agree. |
| `formatted_enum` | A bounded wire byte indexes an enum formatter's name and length tables before a switch on the reloaded slot. This assumes the formatter preserves that byte. |
| `anchor_sibling` | Another comparison on the same input has a verified Anchor name or reserved framework tag. |
| `comparison_chain` | A weaker structural match on distinct wide constants with distinct callees. Input provenance is unknown. |

For a two-stage dispatch, `instruction_decode` records the wire check and
points to the processor's `dispatch_branch_pc`. The wire bytes can differ
from the Rust `variant`. A null `variant` means there is no asserted numeric
enum value. A single range check can accept several tag bytes. Sol-Azy
separates them when the decoder returns that byte unchanged and the caller
selects a distinct arm for every accepted value. A name such as `block_169`
identifies a destination whose source name is unknown.

The handler's effects start at the selected processor arm. Inspect the
decoder separately for parsing work and rejection paths. This query follows
the first decoded tag through both stages.

```sh
jq 'first(.functions[].blocks[].statements[] | .annotations[]?
    | select(.operation.kind == "instruction_decode")) as $d
  | .instruction_handlers[]
  | select(.branch_pc == $d.operation.dispatch_branch_pc
           and .discriminator == $d.operation.discriminator)
  | {wire: .discriminator, variant: $d.operation.variant,
     decoder_block: $d.block, branch_pc, target_pc, target_name, basis}' out/semantic_ir.json
```

- Each function's `effects.counts` covers its own instructions. Its
  `effects.direct_calls` lists resolved call PCs and target function PCs.
  Use `effects.unresolved_call_pcs` to locate calls without a resolved target.
  [Trace a function or unresolved call back to its handlers](explore.md#trace-a-pc-back-to-its-handlers)
  with `explore out --function PC --reverse` or `explore out --unresolved PC`.
  For `callx`, `operation.target.register` identifies the encoded register and
  `operation.target_value` shows its value before the call. Follow a load's
  `pc` to inspect the read that supplied the function pointer.
- `effects.reachable` includes each resolved helper once, even through recursion
  or repeated calls. For an inline arm, `reachable_function_pcs` includes the
  dispatcher but only the listed inline blocks contribute its instructions.
- Reachable counts cover potential paths, including error paths. A branch may
  never execute. Indirect or missing targets in `unresolved_calls` can hide
  further effects. Adding several handlers' totals can double-count shared code.
- Reserved Anchor IDL and event-CPI branches carry
  `framework_dispatch` annotations outside the application handler list.

### Follow CPI requests

To see a handler's direct and wrapped CPI requests, follow the call paths in
the index. A path entry has the instruction PC of a call and its target function
PC. The final `pc` on the invocation is the syscall site.

```sh
jq --arg handler send_tokens '.instruction_handlers[]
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
A dispatch arm that prepares a request for an invoke helper stays inline.
Its direct effects include the request, and its reachable effects include
the syscall in the helper.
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
