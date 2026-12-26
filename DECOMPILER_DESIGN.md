# Semantic decompiler design

The decompiler preserves the decoded program and attaches higher-level
interpretations to their evidence. See the [CLI guide](docs/src/cli/decompile.md)
for runnable queries and the [Anchor corpus](test_cases/decompiler_anchor_corpus/README.md)
for a reproducible example.

## Schema v2 and coverage

The `decompile` and `reverse` commands share an ELF loader, Anza's
`solana-sbpf` analysis, and the instruction formatter. Version-specific call
targets are resolved from the loaded program. The formatter supplies names for
stripped functions and reads previews from the loaded read-only region.
The analyzer restores missing fallthroughs from a function's first block into a
loop header. It ends a block at `abort` or `sol_panic_` and removes the impossible
fallthrough. It recomputes disconnected roots and dominance after these edits.

For each element of `Analysis::instructions`, there is exactly one low instruction,
one primary semantic statement, and one PC-labelled pseudocode instruction.
Traversal order in the JSON is function, block, then instruction, all by slot PC.
Pseudocode puts the entrypoint and recognized handler targets first.

- `pc` is `Insn::ptr`. It counts eight-byte slots from the start of loaded text.
- The statement carries the opcode, assembly, and a half-open VM evidence range.
  The start is `text_vm_address + 8 * pc`. A two-slot `lddw` spans 16 bytes.
- `annotations` are optional and additive. A branch used for an account check
  remains a branch. A call used to infer dispatch, an Anchor error, or a transfer
  remains a call. Evidence for an annotation can span instructions, functions
  and read-only data.
- The validator walks the decoded stream and both IR layers in lockstep before
  publishing files. It checks contiguous coverage, categories, operands for
  arithmetic, call and branch targets, syscall hashes, ranges, and per-function
  and program counts against the assembly. A mismatch fails the command.
- Unsupported instructions remain `unknown` with their operand fields. An
  unresolved call and an unknown syscall are counted separately. Complete
  opcode coverage gives no guarantee of complete high-level recognition.

Schema v1 consumers need to move inference lookups to
`statements[].annotations[]?.operation`. Primary operation counts now include
previously omitted moves, arithmetic, loads, stores, calls and control flow.
Every JSON output includes a schema version.

## Data flow

`low_ir.json` contains typed raw and normalized operations, reads, writes,
reaching definitions, predecessor and successor PCs, dominators and register
phis. The raw operation controls the statement kind. For example, an ALU
instruction that computes a stack address is still `arithmetic`, with the
decoded operands and a stack expression for its result. A forwarded reload
is still a `load`. Unary ALU operations, shifts, endian conversion, pointer
arithmetic, and dead results all contribute to the arithmetic count.

The forward analysis handles width and extension rules for the selected sBPF
version. It folds wrapping arithmetic while retaining expressions for traps.
At joins, conflicting register values yield phis. A null source block denotes
the original input to a function with a loop back to its entry. Stack values
must agree in width and value on incoming paths. Partial overwrites, possible
aliases and opaque calls invalidate spills. A leaf with no possible stack writes
can preserve a caller's spill. Reused expressions refer to the PC of the
original read, and a definition reference bounds expansion of large trees.

`semantic_ir.json` contains the lifted statements, named syscall operations,
inferred accounts and candidate structures. The input parser recognizer checks
the callee's output stores to distinguish two observed Rust layouts. Roles bind
to specific reads. Dispatch recognition groups comparisons by the origin of
the instruction-data pointer. It uses eight-byte Anchor discriminators and
checks candidate names against the SHA-256 prefix of `global:<name>`.
Anchor's IDL and event-CPI cases have separate framework annotations.

Account checks require a comparison, the corresponding error path, and a
compatible field. A public-key comparison needs four distinct consecutive
words of the same key along the success edges. Built-in Anchor error conversion
requires multiple distinct recognized codes at a common callee. The custom
error store pattern also requires a plausible Rust file and line in the observed
layout. The recognizers can miss other compilation patterns. Structure types,
account constraints, and source interpretations remain hypotheses.

## Calls, paths and actions

`functions.json` contains a compact projection of the semantic program. The
program and each function have `by_mnemonic` and `by_syscall` histograms.
`calls` covers function calls and `syscalls` covers runtime calls, including
`cpi_calls`. A handler's `direct` counts refer to its target, while `reachable`
uses a breadth-first traversal of resolved calls. It counts each function once
and supplies one deterministic path to each invocation. This includes helper
and error paths and excludes unknown indirect targets. The summaries count
static sites, independent of loop iterations or actual execution.

Indirect calls keep both the target register and its pre-call value. The
function index lists unresolved call PCs without assuming a destination.

The CPI decoder reads byte-level stack stores, bounded memory copies and
read-only data on a unique predecessor path. It distinguishes C
`SolInstruction` and Rust `StableInstruction`, including their different
account metadata layouts. It checks the program ID, wire tag, payload length,
and account-count compatibility when known. It can describe SPL Token and
Token-2022 transfers, checked transfers, Token-2022 checked transfers with
fees, and System Program transfers.

For shared Rust invoke helpers, `cpi/wrappers.rs` also checks preserved
instruction arguments, conversion to the stable layout, copies of the program
ID, and the builder and serialization patterns. The SPL packer must return the
identified buffer and the correct length on the matching branch. Where supported,
the account decoder follows the metadata vector and verifies all four words of each
copied public key. The role, key pointer and requested flags are separate
from signer-seed information. The fifth invocation argument determines seed
use when its value is known.

`invocations` records actual syscall sites. A recognized caller-specific
`cpi_request` also appears in `wrapped_requests`. This avoids assigning one
caller's transfer to all callers of a shared helper. Request counts can exceed
the number of syscall sites. `context_function_pc` scopes any registers or
stack references in the action. Confidence values are heuristic scores.
An absent action or unknown amount does not rule out a transfer. A decoded
request cannot establish success, runtime frequency, or balance changes.

## Verification

```sh
cargo test --offline reverse::
cargo test --offline --test decompile
cargo test --offline --test decompile -- --include-ignored
```

The final command also compiles the Anchor corpus and requires
`cargo-build-sbf` and its dependencies. The native tests use checked-in
ELFs. Synthetic tests compare arithmetic results with the pinned sBPF
interpreter and exercise conflicts, malformed evidence, wrapper ambiguity,
recursion and unknown operations. CLI tests compare every statement with the
text disassembly, independently traverse handler edges and check pseudocode
coverage. The decompiler itself never executes the analyzed program.
