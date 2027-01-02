# sol-azy

**sol-azy** decompiles Solana sBPF programs and runs transactions against
a read-only fork of a Solana cluster. Step through a deployed program,
follow cross-program invocations (CPIs) and see the branches that led to a
result. Closed-source programs work without a local build, debug symbols or
an IDL.

## Features

- [Simulate, debug and replay transactions](docs/src/cli/simulate.md) from a live RPC or a portable snapshot
- Serve `simulateTransaction` and `debugTransaction` over local JSON-RPC
- Follow the execution path in a standalone HTML report or the live terminal debugger
- Match executed instructions to assembly, C-like pseudocode, branch values and their input bytes
- Compile Solana programs (Anchor or native SBF)
- Build an audit-friendly snapshot of each program in an Anchor project. **(NEW)**
- Perform static AST-based security analysis with Starlark rules
- Reverse-engineer `.so` bytecode: disassembly (& rust equivalences), control flow graphs, and immediate value decoding
- Read C-like pseudocode, browse a dispatcher by handler and search or graph its call paths
- Trace arithmetic, direct calls, CPIs, and transfer requests from a handler to the underlying sBPF instructions
- Modular CFG editing (`dotting`)
- On-chain binary or raw AccountInfo retrieval (`fetcher`)

## Getting Started

### Prerequisites

- [Rust + Cargo](https://www.rust-lang.org/tools/install) 1.97.1 or newer
- [Solana CLI](https://docs.solana.com/cli/install-solana-cli-tools) for building Solana programs
- (Optional) [Anchor](https://www.anchor-lang.com/) for Anchor-based projects

### Installation

```bash
git clone https://github.com/samsheff/Sol-Epic.git
cd Sol-Epic
cargo build --release --locked
```

Or for development:

```bash
cargo run -- <command> [options]
```

## Usage

### Debug a mainnet transaction

Try the [unsigned Jupiter and PumpSwap fixture](test_cases/mainnet_simulation/README.md)
from the repository root. The commands only read mainnet state. No wallet is needed.

```sh
app=./target/release/sol-azy
rpc=https://api.mainnet-beta.solana.com
"$app" simulate --rpc-url "$rpc" \
  --transaction-file test_cases/mainnet_simulation/route-v1.tx \
  --replace-recent-blockhash --html --out-dir target/route

"$app" debug --snapshot target/route/snapshot.json
```

Open `target/route/trace.html` locally to follow calls, step through branches
and see the corresponding pseudocode. At the debugger prompt, try `input`,
`accounts`, `list`, `regs`, `s` and `c`. To revisit a specific event, run
`debug --snapshot target/route/snapshot.json --break-step N` with its global
step number. On a failed transaction, `--break-on-error` goes straight to
the last instruction of the failing program or its caller's CPI.

Use `--level summary` for a quick failure explanation. For an LLM, start
with `--json --level path` or stream all instructions with
`--level full --export-steps --out-dir target/full`. To give another tool
access to the same bank, run the read-only server.

```sh
"$app" rpc --snapshot target/route/snapshot.json --bind 127.0.0.1:8899
```

Use `rpc --rpc-url "$rpc"` for a fresh fork per request. The server never
submits transactions. To check a specific run against a validator, explicitly
add `--verify-with-rpc` to a live CLI simulation. This sends the transaction
to the configured provider's `simulateTransaction` and compares every result
field at the same slot. Outcomes can change as accounts and programs change.

Read the [simulation guide](docs/src/cli/simulate.md) for JSON-RPC examples,
trace fields, limitations and a failure walkthrough. See the
[CLI reference](docs/src/cli_usage.md) for the other commands.

### Build a project

```bash
cargo run -- build --target-dir ./my_project --out-dir ./out/
```

### Generate an audit-friendly snapshot of each program

```bash
cargo run -- recap -d ../my-solana-project
```

> Helium protocol used as an example here

#### Program `fanout`
_Crate: /home/ectario/Documents/solana/helium-program-library/programs/fanout_

| Instruction | Signers | Writable | Constrained | Seeded | Memory |
|---|---|---|---|---|---|
| distribute_v0 | payer | fanout, payer, to_account, token_account, voucher | fanout(has_one); receipt_account(constraint,spl); to_account(spl); voucher(has_one) | voucher | — |
| initialize_fanout_v0 | payer | collection, collection_account, fanout, master_edition, metadata, payer, token_account | collection(spl); collection_account(spl); token_account(spl) | collection, fanout, master_edition, metadata | fanout(space) |
| stake_v0 | payer, staker | collection_metadata, fanout, from_account, master_edition, metadata, mint, payer, receipt_account, stake_account, voucher | fanout(has_one); from_account(spl); mint(constraint,spl); receipt_account(spl); stake_account(spl) | collection_master_edition, collection_metadata, master_edition, metadata, voucher | voucher(space) |
| unstake_v0 | payer, voucher_authority | fanout, mint, payer, receipt_account, sol_destination, stake_account, to_account, voucher | fanout(has_one); receipt_account(constraint,spl); to_account(spl); voucher(has_one) | voucher | — |

#### Program `rewards_oracle`
_Crate: /home/ectario/Documents/solana/helium-program-library/programs/rewards-oracle_

| Instruction | Signers | Writable | Constrained | Seeded | Memory |
|---|---|---|---|---|---|
| set_current_rewards_wrapper_v0 | oracle | oracle, recipient | key_to_asset(constraint); recipient(has_one) | oracle_signer | — |
| set_current_rewards_wrapper_v1 | oracle | oracle, recipient | key_to_asset(constraint); recipient(has_one) | oracle_signer | — |
| set_current_rewards_wrapper_v2 | payer | payer, recipient | key_to_asset(constraint); recipient(has_one); sysvar_instructions(address) | oracle_signer | — |

#### Program `lazy_transactions`
_Crate: /home/ectario/Documents/solana/helium-program-library/programs/lazy-transactions_

| Instruction | Signers | Writable | Constrained | Seeded | Memory |
|---|---|---|---|---|---|
| close_canopy_v0 | authority | canopy, lazy_transactions, refund | lazy_transactions(has_one) | — | — |
| close_marker_v0 | authority | block, executed_transactions, lazy_transactions, refund | lazy_transactions(has_one) | block | — |
| execute_transaction_v0 | payer | executed_transactions, lazy_signer, lazy_transactions, payer | block(constraint); lazy_transactions(has_one,constraint) | block, lazy_signer | — |
| initialize_lazy_transactions_v0 | payer | canopy, executed_transactions, lazy_transactions, payer | canopy(owner,constraint); executed_transactions(owner,constraint) | lazy_transactions | lazy_transactions(space) |
| set_canopy_v0 | authority | canopy, lazy_transactions | lazy_transactions(has_one) | — | — |
| update_lazy_transactions_v0 | authority | canopy, executed_transactions, lazy_transactions | canopy(owner,constraint); executed_transactions(owner,constraint); lazy_transactions(has_one) | — | — |

**.... SNIP ....**


### Run static analysis

```bash
cargo run -- sast --target-dir ./my_project --rules-dir ./rules/
```

> HIGHLY RECOMMENDED: Using the --release is wayyyyy faster, so if you don’t need debug logs, I’d recommend using it

![sastout](docs/src/images/sast_result_abr_cpi_example.png)

### Read a compiled program

```sh
cargo build --release
app=./target/release/sol-azy
"$app" decompile \
  --bytecodes-file test_cases/base_sbf_addition_checker/bytecodes/addition_checker.so \
  --out-dir ./out
"$app" explore out
"$app" explore out --search 'You win!'
"$app" explore out --code
```

The checked-in addition checker has 2,044 instructions. Its entrypoint reads
two numbers directly. Open `out/pseudocode.c` to see the decision in context.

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

[Compare both renderings of this branch](docs/src/cli/decompile.md#compare-the-same-branch).
The C-like view is inferred pseudocode. It keeps explicit jumps where control
flow is ambiguous. For the exact instructions, open `decompiled.txt` at a
reported PC or look up its statement in `semantic_ir.json`.

For a program with a dispatcher, try the [Anchor corpus](test_cases/decompiler_anchor_corpus/README.md).
After building and decompiling it, run the following from the repository root.

```sh
dir=test_cases/decompiler_anchor_corpus/target/ir
"$app" explore "$dir" --dispatcher --code
"$app" explore "$dir" --handler send_tokens --depth 1
"$app" explore "$dir" --handler send_tokens --code
"$app" explore "$dir" --search transfer_checked
"$app" explore "$dir" --reverse --handler send_tokens
"$app" explore "$dir" --search transfer_checked --dot > transfer.dot
dot -Tsvg transfer.dot -o transfer.svg
```

Only the last command needs Graphviz. [Explore](docs/src/cli/explore.md)
reads the compact `program.json` index and uses `pseudocode.c` for code and
search. It works offline without the ELF. `calls.dot` holds the full call graph.

To [trace a PC back to its handlers](docs/src/cli/explore.md#trace-a-pc-back-to-its-handlers),
use a function start PC from search or a call site from `--reverse`.
These example PCs come from the reference Anchor build.

```sh
"$app" explore "$dir" --function 19730 --reverse
"$app" explore "$dir" --unresolved 7066 --code
"$app" explore "$dir" --unresolved 29242 --dot > shared.dot
```

The `reverse_reachability` map in `program.json` includes every function
and unresolved call site. Each path stops at the last known instruction.

For instruction totals and CPI evidence, see [the decompile guide](docs/src/cli/decompile.md).
With Solana's `llvm-objdump` on your path, run
`python3 scripts/check_decompile.py program.so ./out` to
[verify the IR](scripts/check_decompile.py) against independent disassembly.

### Reverse engineer a compiled `.so`

```sh
cargo run --release -- reverse --mode both --out-dir ./out --bytecodes-file ./program.so --labeling --reduced
```

The example below shows a few ranges from `immediate_data_table.out` for the addition checker.
Offsets are relative to the loaded read-only region.

```text
0x1000043e0 (+ 0x42c0): b"You win!"
0x1000043e8 (+ 0x42c8): b"You lose! + "
0x1000043f4 (+ 0x42d4): b"Not enough data. Need two u32 values.src/entrypoint.rs"
```

In `disassembly.out` the byte preview is a hint. The log's arguments establish its requested length.

```asm
    add64 r2, r1                                    r2 += r1   ///  r2 = r2.wrapping_add(r1)
    lsh64 r2, 32                                    r2 <<= 32   ///  r2 = r2.wrapping_shl(32)
    rsh64 r2, 32                                    r2 >>= 32   ///  r2 = r2.wrapping_shr(32)
    jne r2, 1337, lbb_58                            if r2 != (1337_i32 as i64 as u64) { pc += 6 }
    lddw r1, 0x1000043e0 --> b"You win!"            r1 = 0x1000043e0_u64
    mov64 r2, 8                                     r2 = 8_i32 as i64 as u64
    syscall sol_log_                                r0 = sol_log_(r1, r2)
    mov64 r1, 987654321                             r1 = 987654321_i32 as i64 as u64
```

The command also writes `cfg.dot` for Graphviz.

![cfg](docs/src/images/reverse_cfg_full_example.png)


### Fetch deployed bytecode from the mainnet

```bash
cargo run -- fetcher --program-id <PROGRAM_ID> --out-dir ./out/
```

1. **Executable Accounts (Programs):**
    - The fetcher automatically detects whether the account is marked as executable.
    - If the program uses the **Upgradeable Loader** (common on Solana), it transparently resolves the indirection to locate the actual `ProgramData`.
    - It trims any unnecessary bytes before the ELF header and saves a clean `.so` binary ready for disassembly or reverse engineering.
2. **Non-Executable Accounts (AccountInfo):**
    - If the account isn’t executable, fetcher simply dumps the raw byte content to a `.bin` file.
    - Fetch Anchor's struct *discriminator*

### Reinsert functions in a reduced CFG

```bash
cargo run -- dotting -c functions.json -r reduced.dot -f full.dot
```

From:

![img](docs/src/images/dotting_cfg.svg)

To:

![img2](docs/src/images/dotting_cfg_updated.svg)

## Documentation

See the [mdBook contents](docs/src/SUMMARY.md) for the full guide.

### Serve the docs

```bash
cd docs
mdbook serve
```

### Build the docs

```bash
cd docs
mdbook build
```

## License

This project is licensed under the [Server Side Public License v1](./LICENSE)

## Contact

If you have any questions, suggestions, or need support:

- Feel free to [open an issue](https://github.com/FuzzingLabs/sol-azy/issues).
- You can also reach out directly to _(responses may take longer than issue depending on individual availability)_:
    - [FuzzingLabs](https://x.com/FuzzingLabs)
    - [MohaFuzzingLabs](https://github.com/MohaFuzzingLabs)
    - [Ectario](https://x.com/Ectari0)

We're happy to help and value community engagement!
