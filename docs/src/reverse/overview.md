# Reverse overview

Sol-Azy uses [Anza's solana-sbpf](https://github.com/anza-xyz/sbpf) to load and
analyze local program binaries. The loader supplies the version, relocated
text, entrypoint, function registry, and read-only memory.

1. The decoder produces instructions in slot-PC order. A legacy `lddw` uses
   two slots and has a single decoded instruction.
2. Static analysis divides text into basic blocks, records control flow and
   identifies functions. Sol-Azy supplies names for stripped targets and
   restores missing fallthroughs into loop headers.
3. [Disassembly](disassembly.md) shows the instructions, known syscall
   signatures and candidate [byte ranges](immediates.md). The optional
   [control flow graph](cfg.md) shows intraprocedural block edges.
4. [Decompilation](../cli/decompile.md) adds typed operations, propagated
   values, annotations and function summaries. Its call graph records
   resolved function calls separately from the block graph.
5. [Explore](../cli/explore.md) reads the saved index, follows a handler
   through direct calls and extracts matching C-like pseudocode.

Run both commands against the same binary and with the same label setting
to cross-check a program.

```sh
cargo run --release -- reverse --mode both --bytecodes-file ./program.so --out-dir ./out
cargo run --release -- decompile --bytecodes-file ./program.so --out-dir ./out
```
