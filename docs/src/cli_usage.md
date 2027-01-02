# CLI Usage

sol-azy provides a command-line interface (CLI) for interacting with Solana programs through various operations:

- Building programs
- Generate Anchor programs audit-friendly summary
- Running static analysis
- Reversing compiled bytecode
- Decompiling sBPF into semantic IR and C-like pseudocode
- Browsing handlers, searching pseudocode and exporting call graphs
- Simulating transactions and stepping through deployed programs on live or recorded forks
- Modifying CFG .dot files
- Fetching deployed bytecode
- (Future) Fuzzing and testing support

All commands are accessible via:

```bash
cargo run -- <command> [options]
```

> IMPORTANT: Using the --release is wayyyyy faster, so if you don’t need debug logs, I’d recommend using it

---

## Available Commands

### [`build`](cli/build.md)

Compiles a Solana project using either Anchor or the native SBF toolchain.

```bash
cargo run -- build --target-dir ./my_project --out-dir ./out/
```

---

### [`recap`](cli/recap.md)

Generate a compact, audit-friendly summary (per IDL / program) of an Anchor project.  

```bash
cargo run -- recap -d ../my-solana-project
```

---

### [`sast`](cli/sast.md)

Runs static analysis using Starlark-based rules on the project's source code.

```bash
cargo run -- sast --target-dir ./my_project --rules-dir ./rules/ --syn-scan-only
```

---

### [`reverse`](cli/reverse.md)

Performs disassembly, control flow graph (CFG) generation, and immediate value extraction on compiled `.so` files.

```bash
cargo run -- reverse --mode both --out-dir ./out --bytecodes-file ./program.so --labeling
```

---

### [`decompile`](cli/decompile.md)

Read the program in `pseudocode.c`. Trace arithmetic and cross-program invocations back to individual instructions in `decompiled.txt`.

```sh
cargo run --release -- decompile --bytecodes-file ./program.so --out-dir ./out
```

---

### [`explore`](cli/explore.md)

Start at the dispatcher, select a handler, search every function or trace
a call back to the handlers that can reach it. The tool prints results or
Graphviz DOT to standard output.

```sh
cargo run --release -- explore ./out
cargo run --release -- explore ./out --handler '#0' --depth 1
cargo run --release -- explore ./out --reverse
cargo run --release -- explore ./out --search sol_invoke --dot > invokes.dot
```

---

### [`simulate`, `debug` and `rpc`](cli/simulate.md)

Run a transaction against deployed bytecode, follow its trace in pseudocode,
or pause the interpreter at a branch. Serve the same bank to JSON-RPC clients.

```sh
app=./target/release/sol-azy
"$app" simulate --rpc-url https://api.mainnet-beta.solana.com \
  --transaction-file test_cases/mainnet_simulation/route-v1.tx \
  --replace-recent-blockhash --html --out-dir target/route
"$app" debug --snapshot target/route/snapshot.json
"$app" rpc --snapshot target/route/snapshot.json
```

---

### [`dotting`](reverse/dotting.md)

Allows you to edit a reduced control flow graph (`.dot`) by selectively re-inserting functions from the full graph.
This is especially useful when working with large binaries where the full CFG is too dense.

```bash
cargo run -- dotting \
  -c temp_config.json \
  -r cfg_reduced.dot \
  -f cfg.dot
```

---

### [`fetcher`](cli/fetcher.md)

Fetches an on-chain deployed Solana program’s bytecode (`.so`) using its program ID.
Useful when you want to analyze a program without having its local source or compiled artifact.

```bash
cargo run -- fetcher \
  --program-id 4MEX8vDCZzAxQkuyd6onJCTeFdof6c1HJgznEtCGqA1N \
  --out-dir ./bytecodes/
```

Optional RPC override:

```bash
cargo run -- fetcher \
  -p 4MEX8vDCZzAxQkuyd6onJCTeFdof6c1HJgznEtCGqA1N \
  -o ./bytecodes/ \
  -r https://api.mainnet-beta.solana.com
```

---

### `test` *(TO DO)*

---

### `fuzz` *(TO DO)*

---

## Quickstart

To get started with sol-azy:

1. [Install prerequisites](installation.md)
2. [Build your project](cli/build.md)
3. [Run static analysis](cli/sast.md)
4. [Reverse engineer the bytecode](cli/reverse.md)
5. [Decompile a program](cli/decompile.md)
6. [Explore handlers and call paths](cli/explore.md)
7. [Run a transaction and explain its result](cli/simulate.md)

---

## Related

- [Architecture Overview](architecture/app_state.md)
- [Writing Custom Rules](rules/format.md)
