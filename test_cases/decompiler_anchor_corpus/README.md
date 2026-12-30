# Decompiler Anchor corpus

This local Anchor program exercises nine application handlers. It includes
account checks, PDA seeds, initialization, resizing, closing, zero-copy
reads, custom errors, and token and System Program CPIs. Build and analyze it
from the repository root without deploying a program or generating an IDL.

```sh
corpus=test_cases/decompiler_anchor_corpus
cargo build-sbf \
  --manifest-path "$corpus/programs/decompiler_anchor_corpus/Cargo.toml" \
  --sbf-out-dir "$corpus/target/deploy"
cargo run --release -- decompile \
  --bytecodes-file "$corpus/target/deploy/decompiler_anchor_corpus.so" \
  --out-dir "$corpus/target/ir"
jq '.instruction_handlers[] |
  {name: .target_name, basis, dispatcher_pc, branch_pc, target_kind, target_pc,
   direct_add64: (.effects.direct.by_mnemonic.add64 // 0),
   reachable_add64: (.effects.reachable.by_mnemonic.add64 // 0),
   invokes: .effects.reachable.cpi_calls,
   actions: [.effects.wrapped_requests[].action | {kind, variant}]}' \
  "$corpus/target/ir/functions.json"
```

To move from the dispatcher to a single request, use the saved index.
The last command writes a Graphviz graph of the path to the matching helper.

```sh
app=./target/release/sol-azy
dir=test_cases/decompiler_anchor_corpus/target/ir
"$app" explore "$dir"
"$app" explore "$dir" --dispatcher --code
"$app" explore "$dir" --handler send_tokens --depth 1
"$app" explore "$dir" --handler send_tokens --search transfer_checked
"$app" explore "$dir" --search transfer_checked --dot > "$dir/checked.dot"
```

Use `"$app" explore "$dir" --reverse --handler send_tokens` to list
unresolved sites reachable through that handler. In the reference build,
`--unresolved 7066` leads back to `send_tokens` alone and
`--unresolved 29242` finds seven handlers. For a resolved helper, use
`--function 19730 --reverse` to recover the path to the checked transfer.
See [Explore](../../docs/src/cli/explore.md) for the example output and
the JSON format.

The [integration test](../../tests/decompile.rs) builds in a temporary output
directory and checks the CLI against the assembly. Run it with

```sh
cargo test --test decompile anchor_handlers -- --ignored
```

## Expected observations

| Handler | Evidence to check |
| --- | --- |
| `send_tokens` | SPL Token `transfer_checked` with source, mint, destination and authority |
| `move_tokens` | SPL Token `transfer` with source, destination and authority |
| `transfer_from_pda` | A System Program transfer request, separate from token transfers |
| `initialize_associated_token` | A CPI path without a token transfer classification |
| `validate` | No reachable invoke in the reference build, with custom error evidence for 6000, 6001 and 6002 |
| `initialize`, `resize`, `read_zero_copy`, `close` | Account processing and helper paths, including possible System transfers during initialization or resizing |

The reference build has 32,161 decoded instructions, 4,242 ALU operations,
2,734 `add64` instructions, and one shared Rust invoke syscall. Two token
requests and one System transfer request reach it from distinct builders.
The source uses signer seeds for `transfer_from_pda`. Where the compiled code
merges incompatible seed-count definitions, the decompiler leaves `signed`
unknown. Anchor's IDL and event-CPI branches are separate framework annotations.
The nine application handlers have `basis: "anchor_hash"` in the reference build.
An implementation can have an empty local `instruction_handlers` array because
the dispatcher is a different function. Its `handler_branch_pcs` link back to
the comparisons in the program-wide index.

Compiler and dependency versions can change the instruction counts, addresses,
inlining, layouts and recognizer coverage. Use the [decompile guide](../../docs/src/cli/decompile.md)
to inspect the supporting instructions for a particular build.
