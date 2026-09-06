# Semantic Decompiler Design

## Existing architecture

`reverse_command::run` selects an output mode and calls `reverse::analyze_program`. That function
creates a `solana_sbpf::program::BuiltinProgram`, registers the Solana syscall names from
`reverse::syscalls`, loads the ELF with `Executable::from_elf`, and constructs
`solana_sbpf::static_analysis::Analysis`.

The Anza `solana-sbpf` types are the structured reverse-engineering core and are reused directly:

- `Executable` owns the relocated text, loaded read-only region, sBPF version, entrypoint, function
  registry, and loader syscall registry.
- `Analysis::instructions` contains decoded `Insn` values. `Insn::ptr` is an instruction-slot PC;
  it is not the compact vector index after a two-slot legacy `lddw`.
- `Analysis::functions` maps function PCs to symbol keys and names.
- `Analysis::cfg_nodes` contains predecessor/successor edges, instruction ranges, dominators, and
  block labels. `iter_cfg_by_function` associates blocks with function ranges.
- `Analysis::dfg_forward_edges` and `dfg_reverse_edges` provide register/memory def-use edges and
  phi nodes. The first decompiler pass records its own expression-level def-use information while
  retaining these CFG merge points.

Existing Sol-Azy output code is deliberately not an input to the decompiler. `disass.rs` and
`cfg.rs` format `Analysis` directly into text/DOT, `rusteq.rs` adds per-instruction strings, and
`utils::RegisterTracker` performs path-insensitive constant tracking for string annotations. The
new pipeline consumes `Executable` and `Analysis` before those renderers. In particular, read-only
data is read from `Executable::get_ro_region()` rather than by treating raw ELF file offsets as
virtual addresses.

Function discovery and labels remain those produced by the ELF relocator/symbol registry and
Anza's disconnected-CFG-root detection. The existing CFG is intraprocedural because calls retain
only their fallthrough edge; the decompiler records direct call targets separately.

## New pipeline

The `decompile` command uses the same loader and analysis construction as `reverse` and then runs
three separate stages:

1. `reverse::decompiler::low_ir` translates every decoded instruction into serializable typed
   operations, expressions, memory widths, register reads/writes, calls, syscalls, blocks, and
   functions. Addresses retain both slot PC and loaded text virtual address.
2. `reverse::decompiler::dataflow` performs forward block data flow. It propagates constants,
   copies, address arithmetic, and stack spills/reloads; builds expression trees and def-use links;
   and emits explicit register phi nodes at joins.
3. `reverse::decompiler::semantic` runs independent recognizers over normalized functions. It
   models program-input parsing, instruction dispatch, AccountInfo fields, constraints when an
   error edge supports them, logging, memory/crypto/sysvar syscalls, CPI, and PDA operations. Each
   semantic statement has confidence and source-address evidence.

`reverse::decompiler::render` consumes only Semantic IR and emits Python/Anchor-like pseudocode.
Unsupported constructs remain explicit low-level or unknown operations. Rendering never performs
semantic inference.

The command writes:

- `low_ir.json`: normalized machine-oriented functions, blocks, operations, CFG, phis, and def-use
- `semantic_ir.json`: Solana/Anchor statements, inferred accounts/layouts, confidence, and evidence
- `functions.json`: compact function, dispatcher, and coverage index
- `decompiled.txt`: human-readable pseudocode

The recognizer interface returns independent matches and consumed evidence addresses. This keeps
Anchor/compiler patterns extensible without a monolithic detector and lets low-confidence or
conflicting matches fall back to explicit normalized operations instead of fabricated semantics.

## Initial scope

The first version prioritizes complete low-IR opcode coverage, CFG/data-flow normalization,
program-input and instruction-data identification, dispatcher checks, known Solana syscalls,
direct AccountInfo flag checks, simple error-path constraints, and field-access layout evidence.
Complex Rust drop glue, interprocedural type propagation, multiword Pubkey comparisons, complete
Borsh recovery, seed-array reconstruction, and all Anchor initialization/reallocation patterns are
left explicit for later recognizers.
