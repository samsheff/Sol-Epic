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
one primary semantic statement, and one PC-labelled instruction in
`decompiled.txt`. Traversal order in the two IR files is function, block,
then instruction, all by slot PC. The separate C-like reading view can
combine several instructions in one expression.

- `pc` is `Insn::ptr`. It counts eight-byte slots from the start of loaded text.
- The statement carries the opcode, assembly, and a half-open VM evidence range.
  The start is `text_vm_address + 8 * pc`. A two-slot `lddw` spans 16 bytes.
- `annotations` are optional and additive. A branch used for an account check
  remains a branch. A call used to infer dispatch, an Anchor error, or a transfer
  remains a call. Evidence for an annotation can span instructions, functions
  and read-only data.
- Before publishing files, the validator compares the decoded stream with
  both IR layers. It checks contiguous coverage, function and block boundaries,
  control flow edges, arithmetic operands, moves, memory widths, base registers,
  offsets, stored values, branch predicates and call targets. It also checks
  syscall hashes, argument registers, operation kinds, evidence ranges and
  instruction counts. A mismatch fails the command.
- Unsupported instructions remain `unknown` with their operand fields. An
  unresolved call and an unknown syscall are counted separately. Complete
  opcode coverage gives no guarantee of complete high-level recognition.

Consumers of semantic IR v1 need to move inference lookups to
`statements[].annotations[]?.operation`. Primary operation counts now include
previously omitted moves, arithmetic, loads, stores, calls and control flow.
Every JSON output includes a schema version.

## Reading and navigation

The [C-like view](docs/src/cli/decompile.md#compare-the-same-branch) consumes
the validated low and semantic programs with a shared input layout. It
renders the entrypoint, dispatchers and called handlers before the remaining
functions. Each inline handler also has a standalone excerpt. The original
PC listing and all three schema v2 files remain available for verification.

A backwards fixed point propagates live argument registers through the CFG
and direct calls. Unresolved calls retain all five possible arguments. A
second work list follows uses from observable operations to definitions,
call results and register joins. Edge-specific simultaneous assignments
represent live phis. The renderer keeps the PC of each read, fusing a read
into an adjacent store only for a single use. It uses infix expressions,
casts and explicit temporaries for large trees or potentially trapping
arithmetic. Stack labels represent byte offsets, so differently sized
accesses can overlap.

Single-entry regions can be combined into straight-line code, conditionals
and loops. A pair of single assignments to the same join variable can
become a comparison or a short conditional expression. Calls and stores
stay on their original paths.
A chain of at least three annotated equality tests can become a
switch when each reads the same prefix at the same width. Intermediate
blocks must have a single predecessor, no intervening effects and no other
consumer of the prefix read. The numeric case constant and wire bytes are
displayed together. Remaining non-fallthrough edges use labelled jumps.
An inline excerpt stops at its selected block boundary, marking any exit
to another part of the dispatcher.

[`program.json`](docs/src/cli/explore.md#read-the-index-directly) has an
independent schema version, currently 1. It contains an adjacency list
keyed by function start PC and ranges into `pseudocode.c`. The index
stores inline arms separately, restricting their callees to the selected
blocks. Reads of the pseudocode check its SHA-256 digest. A breadth-first
walk records one shortest path to each function for exploration, with a
visited set for cycles. The full `calls.dot` distinguishes actual calls,
dispatch relationships and unresolved sites. A keyword graph retains the
union of the shortest paths selected for the matching functions. These
queries do not require the ELF or the instruction-sized IR files.

The additive [reverse index](docs/src/cli/explore.md#look-up-a-pc-in-json)
records every incoming call site once per physical instruction. A separate
walk from each handler assigns its index to the functions and unresolved
calls it reaches. Inline roots contribute only their selected calls.
Their dispatcher records the arms it contains separately, so siblings
can share a continuation without inheriting each other's private calls.
Entrypoint reachability is independent of handler recognition. Unresolved
calls retain their owning function and stop the path at the call PC.
The explorer checks the saved map against forward edges and reconstructs
it for older v1 files. It builds shortest paths on demand, keeping shared
helpers and cycles out of the serialized path data.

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
the callee's output stores to distinguish the two observed Rust Vec layouts.
For `deserialize_into`, it checks the caller's account array, the four-word
result and the relationship between the length, data and program ID.
For the C SDK's `sol_deserialize`, it checks the copied account count and
the same slice relationship at the offsets of `SolParameters`. It leaves
the C account pointer untyped because `SolAccountInfo` has a different
layout from Rust's `AccountInfo`.
An entrypoint that forwards its inputs and returns a single callee's result
can move either runtime input to a different register. The recognizer tracks
the original registers through these calls only when the callee has a single
direct caller. Roles bind to specific reads. The recognizer also checks the
length word adjacent to the runtime instruction pointer. For an inlined
account loop, it follows the zero-account path to the length at `input + 8`.
If the compiler checks the length separately on each path, the corresponding
cursor and length must come from matching predecessors.
For programs that reject every nonzero account count, a direct load from
`input + 8` can identify the instruction length. The count and length
rejection edges must return immediately before the recognizer can treat
`input + 16` as instruction data.

Direct calls can pass data and length through registers, a pointer to
stack arguments, or the caller's current `r10` on sBPF v1 and v2. Incoming
roles must agree across all direct calls. A partial overwrite, a caller with
an unknown argument, or a recursive dependency can prevent propagation.
When a caller splits a prefix from the slice, the prefix argument retains its
wire width. Its load must follow a sufficient length check. The other arguments
must contain the original pointer advanced by that width and the corresponding
shortened length. This avoids labeling comparisons on arbitrary scalar arguments.

Account checks require a comparison, the corresponding error path, and a
compatible field. A public-key comparison needs four distinct consecutive
words of the same key along the success edges. Built-in Anchor error conversion
requires multiple distinct recognized codes at a common callee. The custom
error store pattern also requires a plausible Rust file and line in the observed
layout. The recognizers can miss other compilation patterns. Structure types,
account constraints, and source interpretations remain hypotheses.

## Dispatch and implementations

The program-wide `instruction_handlers` array is the ordered projection of
all dispatcher-local handlers. `handler_branch_pcs` gives the reverse lookup
on each implementing function. One comparison can select two arms and one
function can implement multiple tags. Always retain the wire bytes with the
branch PC. When the index is empty, `entrypoint_effects` gives an alternate
starting point without inventing a discriminator.

The dispatcher groups comparisons by the origin of the instruction-data
pointer. It handles little-endian prefixes of one to eight bytes, including
zero, partial-width comparisons, masks, equality lowered to a zero test,
and contiguous multi-load comparisons. On a byte switch the recognizer
evaluates prior comparisons on the same read along a unique predecessor
chain. It promotes a remaining case only if one byte selects that edge and
the destination has no other predecessor. A gap in a sparse switch can
otherwise appear to be a handler at a shared error block.
The first comparison can also filter candidates for a longer identifier.
For a direct comparison on a typed instruction read, the validator extracts
the relevant bytes from the handler index and checks that the comparison
really selects the recorded edge, including operand order and integer casts.

Anchor names require a matching SHA-256 prefix of `global:<name>` for
`anchor_hash`. Reserved IDL and event-CPI branches have separate
`framework_dispatch` annotations. A log in the selected arm, an Anchor
sibling or a structural comparison chain has a distinct `basis`. For
`formatted_enum`, recognition requires a bounded input byte, a saved
formatter argument, matching name and length tables, a log and a switch
on the reloaded byte. This local hypothesis assumes formatting preserves
the slot. It never restores an invalidated spill to the general analysis.

An unpacker can translate wire tags into a Rust enum with different numbering.
The recognizer follows the matched edge through phi inputs to a final output
store. It checks the caller's output slot, load width and comparisons leading
to an instruction log. The unpacker receives `instruction_decode` and the
processor receives `instruction_dispatch`. For SPL Token Metadata and Token
Group it checks the complete interface signature, the caller's result check,
the receiving function's enum read and its matching log set. Where concrete,
the encoded values must select the expected log. One data-bearing variant
can lack a literal enum tag. `spl_interface` records the inference without
assigning a numeric variant. The validator checks the cross-function links
and replays concrete caller comparisons before publishing either index.

Two further forms occur with Borsh deserialization. In an inlined decoder
the recognizer follows the incoming phi values at the processor switch.
For a returned aggregate it checks the status store, the selected status edge,
the adjacent enum field and both caller reads. It handles a shared `hor64`
when v2 builds the status constant in two steps. Unit variants may use a
range-checked instruction byte directly. Both forms require distinct processor
arms for the whole recovered domain. An instruction log can supply a name.
An ambiguous join leaves the original wire checks in place.

If the matching edge only prepares arguments and forwards to one direct
implementation, the handler targets that function. The validator follows
the selected edge to the first call and checks its PC and target against
the handler evidence. Arithmetic beyond slice setup, stores through non-stack
pointers, syscalls, invoke wrappers, ambiguous calls and arm-specific
post-call work keep the handler inline. The inline scope starts
at `match_block`, follows successors including shared continuations, and stops
at renewed dispatch. Its `inline_block_pcs` identifies the exact root blocks
counted. The dispatcher's other blocks remain in the whole-function totals.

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
fees, and System Program transfers. The validator cross-checks each decoded
action against its program ID, account roles and applicable fields. For
direct requests it also checks the tag, payload length, evidence and minimum
account count when known.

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

The final command compiles the Anchor corpus, the
[Borsh program](test_cases/decompiler_borsh_dispatch/src/lib.rs) and the
[C SDK fixture](test_cases/decompiler_c_dispatch/dispatch.c). It needs
`cargo-build-sbf`, its dependencies, the Solana C SDK with platform tools,
and Python 3.9 or newer. Set `SBF_SDK_PATH` to the SDK's `sbf` directory if
it is outside the Solana CLI installation. Eleven C builds exercise inlining,
optimization levels and sBPF versions. Only tag 1 should lead to the
TransferChecked request. Four builds of a [second C fixture](test_cases/decompiler_c_dispatch/no_accounts.c)
check dispatch without an account loop. Another 24 builds exercise Borsh dispatch with
and without logs, separate decoding, or payloads across v0 through v2.
The native tests use checked-in
ELFs. Synthetic tests compare arithmetic results with the pinned sBPF
interpreter and exercise conflicts, malformed evidence, wrapper ambiguity,
recursion and unknown operations. CLI tests compare every statement with the
text disassembly, independently traverse handler edges and check the PC
listing. They also verify every body range, call site, syscall histogram
and resolved graph edge against the disassembly. Separate tests cover
loop-carried swaps, switch eligibility, depth limits, recursive paths,
inline isolation and mismatched code and index files. The stripped v3 test exercises called and inline arms with and
without ELF labels. Dispatcher regressions include a 128-`add64` inline arm
with a transfer in a helper, changed enum numbering, malformed formatter
tables, and conflicting processor evidence. The decompiler itself never
executes the analyzed program.

The [independent verifier](scripts/check_decompile.py) reads a Solana LLVM
listing and the ELF's relocation entries. It checks the JSON instructions and
reconstructs the effects of each selected arm from the checked edges. See
the [CLI guide](docs/src/cli/decompile.md#check-with-an-independent-disassembler)
for the command and coverage limits.
