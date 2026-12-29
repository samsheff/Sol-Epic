# Explore a decompiled program

Use `explore` to answer one question at a time. Start with the list of
handlers, inspect one implementation, then follow calls only as far as
needed. It reads the output of [`decompile`](decompile.md) locally. You can
copy just `program.json` and `pseudocode.c` to another machine.

## Start with the dispatcher

These commands build the repository's Anchor example with `cargo-build-sbf`.
If you already have a decompilation, set `dir` to its output directory and
skip the two build steps and `decompile`.

```sh
cargo build --release
app=./target/release/sol-azy
corpus=test_cases/decompiler_anchor_corpus
dir="$corpus/target/ir"
cargo build-sbf \
  --manifest-path "$corpus/programs/decompiler_anchor_corpus/Cargo.toml" \
  --sbf-out-dir "$corpus/target/deploy"
"$app" decompile \
  --bytecodes-file "$corpus/target/deploy/decompiler_anchor_corpus.so" \
  --out-dir "$dir"
"$app" explore "$dir"
```

The overview groups handlers by dispatcher. This build has 344 functions
and nine application handlers. Here are two neighboring entries.

```text
Dispatcher dispatch_4474  (pc 4474, pseudocode.c:57)
  #5  send_tokens 0x34dfb1eb87ab4960 (function 7042)  |  branch 4527  |  pseudocode.c:820-883
  #6  move_tokens 0xfb5a2345d8d00a93 (function 7135)  |  branch 4531  |  pseudocode.c:885-948
```

PCs count eight-byte instruction slots. `branch 4527` is the comparison.
It selects block 4610, which prepares arguments and calls the implementation
at PC 7042. Use the PCs and line numbers from your own build. Compiler and
dependency versions can change both.

The dispatcher reads an integer in little-endian order. Its case comment
preserves the discriminator in wire order. This excerpt shows the case
that calls `send_tokens`.

```c
case 0x6049ab87ebb1df34: {  // send_tokens | wire 0x34dfb1eb87ab4960 (pc 4527, 0.99)
    local_ff8.u64 = instruction_len - 8;
    local_1000.u64 = instruction_data + 8;
    u64 ret_4617 = send_tokens_7042(&local_90, arg2, arg3, arg4, &frame);  // pc 4617
    u64 v4618 = local_88.u64;
    u64 v4619 = local_90.u64;
    (result_4671, v4671_7, v4671_8) = (ret_4617, v4618, v4619);
    break;
}
```

```sh
"$app" explore "$dir" --dispatcher --code
"$app" explore "$dir" --handler send_tokens --code
"$app" explore "$dir" --handler send_tokens --depth 1
"$app" explore "$dir" --function 7927 --code
```

Use one starting point at a time.

| Selector | Scope |
| --- | --- |
| `--dispatcher` | The single recognized dispatcher. With several, select one by PC. |
| `--handler send_tokens` | A case-insensitive handler name. |
| `--handler 0x34dfb1eb87ab4960` | Exact wire bytes in hex, including leading zeros. |
| `--handler '#5'` | Zero-based index from the overview. Quote it to protect the shell comment marker. |
| `--function 7042` | A decimal function start PC, exact ELF name or pseudocode label such as `send_tokens_7042`. |

When the implementation is inline, `--handler` opens just its selected
blocks, including shared continuations. Its `case` heading uses wire bytes
as an identifier. Comments explain values supplied by the dispatcher.
Use `--dispatcher --code` to see the preceding checks and alternative
branches. For a program without a recognized discriminator, the overview
shows the entrypoint and its direct callees. Try `--code` or `--depth 2`.

## Find a path to an operation

Search is a case-insensitive literal match on names and pseudocode,
including logs, error names and inference comments. For this build, the
following search isolates the checked token request.

```sh
"$app" explore "$dir" --search transfer_checked
```

```text
function_19730  via send_tokens  [pseudocode.c:17617-17856]
  17760  // Inferred (0.85, pc 19913) CPI token.transfer_checked(amount=arg3, decimals=(u8)arg4)
```

The result gives a function to open, a handler to follow and an instruction
to verify. The first scoped search follows the request through two calls.
The second continues to the shared invocation syscall.

```sh
"$app" explore "$dir" --handler send_tokens --search transfer_checked
"$app" explore "$dir" --handler send_tokens --search sol_invoke
"$app" explore "$dir" --function 19730 --code
jq '.functions[].blocks[].statements[] | select(.pc == 19913)
    | {pc, assembly, annotations}' "$dir/semantic_ir.json"
```

The checked request and its eventual syscall occur at different PCs.
`move_tokens` reaches the same syscall with a different request. Searching
that handler for `transfer_checked` returns no matches in this build.
A matching call path describes static reachability. Conditional branches
can prevent execution, and an unresolved call can hide more code.

| Query | Default behavior |
| --- | --- |
| No selector or option | Show the handler overview. |
| A selector or `--depth N` | Show a tree. With a selector alone, follow one level of calls. |
| `--code` | Extract the root alone. Add `--depth N` to include helpers once each, in breadth-first order. |
| `--search TEXT` | Search all functions, including disconnected ones, and name handlers that can reach a matching helper. With a selector or depth, show a shortest call path to each matching body in scope. |
| `--dot` | Export the entire graph. With a selector or depth, export only the selected call neighborhood. |
| `--search TEXT --dot` | Keep one shortest resolved call path per matching body. Start at the entrypoint unless a selector is given. |

`--depth 0` restricts a query to the root. Each additional level follows
one direct function call. Scoped searches and graphs have no depth limit
unless you supply one. When a root is needed and none is specified, it is
the entrypoint. A tree expands shared or recursive callees once and shows
references for later visits. `@7119` marks the call site, while
`function_7927` names its target.

`--code` is separate from search and DOT export. Output goes to standard
output. An unknown or ambiguous selector, empty search result, unreadable
index or mismatched pseudocode returns a nonzero status. An ambiguous name
can be resolved with a handler index or function PC.

## Draw a smaller graph

```sh
"$app" explore "$dir" --search transfer_checked --dot > checked.dot
"$app" explore "$dir" --handler send_tokens --depth 1 --dot > direct.dot
dot -Tsvg checked.dot -o checked.svg
dot -Tsvg direct.dot -o direct.svg
```

Graphviz is only needed to render DOT. The first graph in this example has
five nodes. Its edges carry the PCs of the calls.

```text
entrypoint (8480)
  @8496 -> dispatch_4474
    @4617 -> send_tokens_7042
      @7119 -> function_7927
        @8162 -> function_19730
```

The complete `calls.dot` also includes disconnected functions, dashed
dispatch links and dotted edges to unresolved sites. Dashed links express
a handler selection. Only solid edges represent resolved calls. A scoped
graph starts directly at the selected function or inline arm. Search graphs
include the search term and highlight each matching body with its first
matching line, or the start of the body for a name-only hit.
For basic-block edges within a function, use
[the control flow graph](../reverse/cfg.md).

## Read the index directly

`program.json` is ordinary JSON with `schema_version` 1. Each function
appears once. Build a lookup keyed by `functions[].pc` and follow
`calls[].target_pc` with a visited set. The array order follows the
pseudocode listing. This representation preserves cycles and shared
callees without recursively duplicating subtrees.

| Record | Fields |
| --- | --- |
| Program | `entrypoint_pc`, `sbpf_version`, `text_vm_address`, `handlers`, `functions`, `pseudocode_sha256` |
| Handler | `name`, `discriminator` in wire order, `dispatcher_pc`, `branch_pc`, `match_block`, `target_kind`, `target_pc`, `basis`, `confidence` |
| Function | `pc`, original `name`, pseudocode `label` and the body fields below |
| Body | Inclusive, one-based `first_line` and `last_line`, direct `calls` with `pc` and `target_pc`, `unresolved_call_pcs` and a `syscalls` histogram |

For `target_kind: "function"`, look up the function at `target_pc`. For
`"inline_block"`, use the handler's `inline` body and `inline_block_pcs`.
The inline `target_pc` belongs to the dispatcher. Both kinds can be read
with one query.

```sh
jq --arg name send_tokens '
  . as $p | .handlers[] | select(.name == $name) | . as $h
  | ($h.inline // ($p.functions[] | select(.pc == $h.target_pc)))
  | {first_line, last_line, calls, unresolved_call_pcs, syscalls}
' "$dir/program.json"
```

Tree and graph queries can run on the index alone. Code and keyword queries
verify the SHA-256 of the exact bytes of `pseudocode.c` before using its line
ranges. Regenerate both files together if they differ. Use the
[semantic IR and function summaries](decompile.md#follow-a-handler) for
instruction evidence, handler confidence and reachable effect counts.
