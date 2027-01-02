# Introduction

**sol-azy** is a modular, CLI-based toolchain designed for working with Solana programs.  
It combines static analysis, decompilation, project builds and live transaction debugging.

---

## What Is sol-azy?

sol-azy provides tools for:

- **Building Solana programs**:
  - Supports both `Anchor` and native `SBF` workflows
  - Handles compilation and artifact organization

- **Recap**:
  - Produces a compact, audit-friendly summary per program/IDL
  - Extracts instruction-level metadata (Signers, Writable, Constrained, Seeded, Memory)
  - Maps IDLs to Anchor crates and performs lightweight source parsing to surface constraints, seeds and memory usage
  - Ideal as a quick starting report for security reviews and audits

- **Static Application Security Testing (SAST)**:
  - Uses a custom Starlark-based rule engine
  - Applies pattern-matching on the Rust AST
  - Enables writing domain-specific security rules

- **Reverse Engineering**:
  - Disassembles compiled sBPF bytecode
  - Exports Control Flow Graphs in `.dot` format
  - Tracks and formats immediate data from RODATA
  - Annotations simplified with Rust-like pseudocode

- [**Simulation and debugging**](cli/simulate.md)
  - Runs deployed bytecode against a single-slot capture of the accounts used by a transaction
  - Shows instruction results, CPI failures and the executed path in pseudocode
  - Serves a read-only JSON-RPC endpoint for local clients

- **Dotting**:
  - Lets you manually reinsert functions into reduced CFGs from the full `.dot` graph
  - Useful for selectively exploring large or complex programs

- **Fetcher**:
  - Retrieves deployed `.so` binaries from Solana RPC endpoints using a program ID
  - Makes it easy to reverse-engineer or audit programs without local builds


---

## Why sol-azy?

While tools like `solana`, `cargo build-sbf`, or `anchor build` focus on building and deployment, sol-azy targets:

- **Security auditing workflows**
- **Automated code review pipelines**
- **Understanding bytecode-level structure**
- **Writing and applying custom static rules**

It integrates tightly with Solana's BPF toolchain and `syn` parsing to provide source-level and binary-level insights in one place.

---

## Project Structure

sol-azy is structured into several engines and CLI commands:

* [`build`](cli/build.md) – Compile programs and prepare artifacts
* [`recap`](cli/recap.md) – Generate quick IDL+source summaries for audits (instruction tables, constraints, seeds, memory flags)
* [`sast`](cli/sast.md) – Run static analysis with Starlark rules
* [`reverse`](cli/reverse.md) – Perform bytecode reverse engineering
* [`dotting`](reverse/dotting.md) – Post-process `.dot` graphs to manually restore functions in reduced CFGs
* [`fetcher`](cli/fetcher.md) – Retrieve deployed on-chain bytecode for offline inspection

See the full [CLI Usage](cli_usage.md) section for more details.

---

## Requirements

- Rust + Cargo
- Solana Toolchain (for `cargo build-sbf`)
- (Optional) [`anchor`](https://www.anchor-lang.com/) for Anchor support
- [`mdbook`] if you are contributing to or browsing the documentation locally

---

## Next Steps

- 👉 [Installation](installation.md)
- 👉 [Build your first project](cli/build.md)
- 👉 [Write a custom rule](rules/format.md)
