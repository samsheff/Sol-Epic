# Simulate, debug and serve a Solana fork

Use `simulate` to explain a transaction, `debug` to pause the live sBPF
interpreter, and `rpc` to give other tools a read-only Solana endpoint.
All three load deployed bytecode and account contents. A closed-source
program needs no local build, IDL, source tree or symbol server.

Each execution starts with a fresh VM. A transaction can change state across
its own instructions and CPIs. The next request starts from the selected
bank again. Nothing signs, submits or persists an on-chain transaction.

## Start with a real swap

From the repository root, use the unsigned v1 Jupiter route in the test
fixtures. It exercises token account creation and a PumpSwap swap on a
compatible mainnet bank. As the pool, balances and program versions change,
the same input may fail. A failure still gives you an execution trace.

```sh
cargo build --release --locked
app=./target/release/sol-azy
rpc=https://api.mainnet-beta.solana.com
route=test_cases/mainnet_simulation/route-v1.tx

"$app" simulate --rpc-url "$rpc" --transaction-file "$route" \
  --replace-recent-blockhash --html --out-dir target/route
```

Read the status, slot, compute and fee first. Follow the indented invocations.
Each `ix` is the zero-based transaction instruction. Each `f` is a runtime
invocation ID. A nested `from PC` is the CPI syscall in its caller. Costs
reported by programs can include nested calls, so use `unitsConsumed` for
the transaction total. Account changes describe the simulated end state.

Freeze the bank once and inspect it offline as many times as needed.

```sh
bank=target/route/snapshot.json
jupiter=JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4
"$app" simulate --snapshot "$bank" --level calls
"$app" simulate --snapshot "$bank" --level full --program-id "$jupiter" \
  --instruction-index 5 --tail --max-steps 12 --json > target/jupiter-tail.json
"$app" explore "target/route/$jupiter" --dispatcher
"$app" debug --snapshot "$bank"
```

The Jupiter examples assume the route reached that program. `explore` also accepts
`--function PC --code`, where PC is a function's start. See [Explore](explore.md).

## Follow the path in the browser

Open `target/route/trace.html` directly in a local browser. The file contains
the report and the nearby lines from each mapped listing. It works offline.

1. Select an invocation on the left to inspect its instruction, accounts and
   caller. A failure opens at the last recorded stop when it is on the page.
2. Use the arrow keys, slider or **Step** field to move through execution.
   Filter by frame or event type. Switch **Step** to **PC** or **C line**
   and press Enter to jump to the next matching visit in this invocation.
   The search wraps at the end of the page. **Same PC** moves between
   visits to a loop or repeated condition. The highlighted line shows
   the decompiler's interpretation of that instruction.
3. At a branch, compare the operands and observed destination. A **Load**
   link goes to the instruction that supplied an operand when it is on the
   page. Use `--level full` for individual loads, stores and register changes.
4. Check **Changes** for the final and discarded account changes. **Logs**
   shows the runtime output. To pause the interpreter at the selected event,
   use the displayed `debug --break-step` command from the capture directory
   with `sol-azy` on your PATH.

The HTML contains the selected trace page. The lower edge of the slider
shows its offset and any next page. Generate another page from the snapshot
with `--offset N --html --out-dir target/next`, keeping the same filters
and level. With an unfiltered full trace, the offset equals the global step.
For path traces and filtered views, the offset counts matching events.

## Choose the transaction and bank

Supply exactly one bank, either `--rpc-url URL` or `--snapshot FILE`.
Live reads default to `--commitment finalized`. Use `confirmed` or
`processed` for more recent state with weaker finality. `--min-context-slot N`
sets a lower bound. It cannot select a specific historical slot.

| Input | When to use it |
| --- | --- |
| `--transaction BASE64` | You already have an encoded serialized transaction. |
| `--transaction-file FILE` | Read the encoded text from disk. Use `-` for standard input with `simulate`. |
| `--signature SIGNATURE` | Fetch a public transaction using `getTransaction` at confirmed or finalized commitment. |
| No input with `--snapshot` | Replay the saved transaction, signature and blockhash policy, and requested accounts. |

The wire format includes signature slots even when the signatures are zero.
A message alone, an instruction payload or a JSON transaction object will
fail decoding. CLI input defaults to base64. Pass `--encoding base58` for
base58 text. The SDK wire size limits are 1,232 bytes for legacy and v0 and
4,096 bytes for v1. V1 also requires the feature to be active at the bank
and uses its own budget fields. Omitted v1 limits can be zero.

- Use `--replace-recent-blockhash` for an expired or cleared blockhash. The
  original transaction stays in the snapshot. `value.replacementBlockhash`
  contains the hash and last valid block height used for the simulation.
- Signatures are unchecked by default. Use `--sig-verify` to validate the
  original signed message locally. Changing its blockhash would invalidate
  the signatures, so the two flags are mutually exclusive. Keep the original
  hash to test a durable nonce.
- Repeat `--account ADDRESS` for post-simulation base64 account data. A failed
  simulation returns null entries. `trace.accountChanges` still reports fee
  deductions and any durable nonce advance after rollback.
- A different transaction can reuse a snapshot if every dependency and
  requested output account is present, including explicit nulls for keys that
  did not exist. A missing key is an error. Use a new live capture to add it.

```sh
"$app" simulate --rpc-url "$rpc" --signature "$signature" \
  --replace-recent-blockhash --level calls --out-dir target/replay
```

**A public signature locates the original transaction bytes.** The simulator
runs them against current state. Compare `trace.originalTransactionSlot` with
`context.slot`. Saved snapshots preserve both slots when you replay the
recorded transaction. A new bank can have different balances, blockhashes, account
owners and deployed code. Reconstructing the historical state immediately
before a landed transaction requires a separate ledger replay service.

## Diagnose a failure

Generate a few unsigned inputs locally with Python 3.9 or newer. This mode
of the script only writes files. The next command reads a mainnet fork.

```sh
python3 scripts/check_simulation.py --fixtures-only --out-dir target/inputs
"$app" simulate --rpc-url "$rpc" --transaction-file target/inputs/duplicate.tx \
  --replace-recent-blockhash --html --level full --out-dir target/failed
"$app" debug --snapshot target/failed/snapshot.json --break-on-error
```

In a check at finalized slot 488729015 the first ledger creation succeeded.
Instruction 2 tried to create the same ledger again. The runtime reported
custom error `0x0`. The CPI stack identified the System Program as the
origin and its error table resolved that code to `AccountAlreadyInUse`.
Jupiter's call site was PC 80609, global step 7876. The next instruction
never executed. `failure.earlierCreation` links to the earlier successful
System call for that address, including the caller at step 7624. The token
account and ledger creations moved 1,207,675 lamports before rollback.
Only the 10,000 lamport fee remained in the final account changes.

In the HTML report, use **Show earlier creation** to inspect the successful
call, then **Show stop** to return to the failure. To inspect the caller
live, substitute the `earlierCreation.callerStep` from your own capture.

```sh
"$app" debug --snapshot target/failed/snapshot.json --break-step 7624
```

To inspect a failure **before** any CPI, replace `duplicate.tx` with
`empty.tx`. In the same capture, Jupiter compared the instruction length
against 7 at PC 80678. A value of 0 took the jump to PC 81982. The program
eventually invoked `sol_panic_` at PC 115792. The log supplied a source
location of `programs/jupiter/src/lib.rs:128:41`. The comparison explains
the short-input path. The last PC alone only identifies the panic.

The original result is in `value.err`. Use `value.trace.failure` for the
stage, instruction, invocation stack, relevant log lines, last location,
active internal calls and observed decisions when available. System and
SPL error names are scoped to the failing program. Program-provided Anchor
messages and inferred sites have separate fields. A program can log any
text. Treat recognizer predictions and logs as evidence to check.
Missing inputs, stale hashes, signature failures and account loading
errors can occur before the first VM instruction. Such failures have no PC.

## Step through running code

`debug` stops before the first sBPF instruction. It displays the program,
depth, current PC, remaining compute units, assembly, semantic statement
and any corresponding line of `pseudocode.c`. At a branch, it also shows
the live operands and both successors. Type the commands below at the
`(sol-azy)` prompt. Addresses and PCs accept decimal and hexadecimal.

| Command | Action |
| --- | --- |
| `s`, `step` or Enter | Execute one instruction. A CPI to an sBPF program can stop inside the callee. |
| `n`, `next` | Step over an internal call or CPI. Breakpoints still apply. |
| `c`, `continue` | Run to the next breakpoint or completion. |
| `u 80678` | Run to PC 80678 within this invocation. |
| `b 80678`, `b @107` | Break at a PC or a mapped one-based pseudocode line in the current program. |
| `b PROGRAM:PC`, `b PROGRAM:entry` | Break in a different program by base58 address. |
| `handlers [FILTER]`, `b NAME` | List inferred handlers and set a breakpoint at the matched handler block. |
| `bt` | Display the active sBPF program stack. |
| `breaks`, `d 80678` | List breakpoints or delete one using its original form. |
| `where`, `list [PC]` | Show the current location or nearby assembly and pseudocode. |
| `regs` | Print r0 through r10, the PC and remaining compute units. |
| `input [OFFSET [LEN]]` | Read the active invocation's instruction bytes. |
| `accounts` | List the active invocation's accounts, duplicates, privileges, lamports and current lengths. |
| `account N [OFFSET [LEN]]` | Inspect the owner and data of local account N, counting from zero in `accounts`. |
| `x r1 16`, `x r10-32 32` | Read 1–256 bytes from a VM address or register plus an offset. |
| `help`, `q` | Show help or finish execution without further prompts. EOF also finishes. |

`input` and `account` use the live VM's memory and read up to 256 bytes at a
time. The interpreter may already have changed these bytes. If the program
increases an account's length, `account` limits reads to the original
allocation. The debugger checks the input layout at invocation entry.
An unavailable mapping leaves raw register and memory commands available.

For an exact occurrence, choose `--break-step N` with a global step number
from the same bank and transaction. `--break-on-error` selects the failing
invocation's last observed sBPF instruction. A native CPI failure stops at
the caller's invoke syscall. Both modes run the transaction once locally
to locate the event and again on the same bank to pause **before** it.
The debugger checks the invocation, visit count and full register file.
The preliminary run does not write to the bank. Successes and failures
without an sBPF stop still produce a report with `--break-on-error`.

To skip earlier invocations, give `debug` a program ID with `--break-at`.
You can append a PC, a mapped line or a recognized handler name. An
unreached breakpoint prints a notice and still returns the simulation.

```sh
swap=pAMMBay6oceH9fJKBRHGP5D4bD4sWpmSwMn52FMfXEA
"$app" debug --snapshot "$bank" --break-at "$swap"
"$app" debug --snapshot "$bank" --break-at "$swap:buy_exact_quote_in_v2"
```

To follow a CPI, find its `callerPc` and the parent program ID in an
earlier trace from the **same snapshot**. For the verified swap this was
`b JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4:174473`, then `c` and `s`.
That entered PumpSwap. PCs may change with each deployment.

Use a file for the transaction when debugging so stdin is free for commands.
Prompts and interpreter messages go to stderr. `debug --json` writes only the
final result to stdout. The debugger uses Agave's temporary loopback GDB
stub. Use it on a trusted host. Only the CLI enables the stub. Read only
mapped addresses. The upstream stub can leave unmapped bytes unfilled
without reporting a fault. Native
builtins appear as frames and logs without sBPF registers or stops.

## Choose how much detail to collect

| Level | What the trace adds |
| --- | --- |
| `summary` | Effective limits, rollback, account changes, warnings and failure evidence. Lowest overhead. |
| `calls` | Transaction account keys, invocation IDs, accounts and privileges, instruction bytes, log ranges and final PCs. |
| `path` | Default. Includes program maps, invocation entry and exit, branches, jumps, calls, syscalls and returns. |
| `full` | Every observed sBPF instruction with before-registers, changes and decoded memory accesses where available. |

Filters affect the displayed events only. `--program-id ADDRESS` selects
invocations of that program at any depth. `--instruction-index N` includes
CPIs under that top-level instruction. `--frame N` restricts the selection
to one invocation by its frame ID, excluding children. `--pc N` shows all
visits to a decimal PC, including individual loads and stores at path
level. Scope a PC with a program or frame because different images can use
the same PC. Filters combine, and `trace.filters` records them when supplied.
The machine always runs the whole
transaction up to completion or its first error. The frame tree and coverage
describe the entire execution.

For example, the duplicate-ledger run reached the same Jupiter syscall
twice. Use the first command to compare the calls. The second selects only
the failing invocation in that capture.

```sh
"$app" simulate --snapshot target/failed/snapshot.json --program-id "$jupiter" --pc 80609
"$app" simulate --snapshot target/failed/snapshot.json --frame 2 --pc 80609 --level full --json
```

`--max-steps N` controls page size, from 1 to 20,000. The default is 80
events in the terminal, 2,000 for JSON or RPC and 20,000 with `--html`.
Use `--tail` to show
the last page before a failure or `--offset N` to skip N matching events.
Use the same snapshot, filters and level for successive pages. A different
live request may see a different slot.

```sh
"$app" simulate --snapshot target/failed/snapshot.json \
  --level full --tail --max-steps 10 --export-steps --out-dir target/full
```

| Output under `--out-dir` | Contents |
| --- | --- |
| `snapshot.json` | Versioned fork, original base64 transaction, options, accounts, blockhash, features and stake data. |
| `trace.json` | Same report as CLI `--json`, including the selected page. |
| `trace.html` | With `--html`, a self-contained interactive view of that page, the frame tree, logs and nearby decompiler lines. |
| `validator.json` | Independent validator response when `--verify-with-rpc` is requested. |
| `steps.jsonl` | With `--export-steps`, every matching path or full event in order, including its program, instruction index and location. Paging does not restrict this file. |
| `<PROGRAM>/program.so` | Deployed executable bytes used by the VM at path or full level. |
| `<PROGRAM>/pseudocode.c` and `program.json` | Canonical decompiler listing and [Explore](explore.md) index for mapped images. |
| `<PROGRAM>/coverage.c` and `executed.txt` | Hit counts by mapped line and by executed instruction. Use the step trace for order. |

Use a fresh output directory per capture. Files can include signed transaction
bytes, account data, program logs and secrets an application put in memory.
Protect them as you would the input. Full register traces and code listings
for large programs can take hundreds of megabytes.

### Read the JSON from code or an LLM

Start with `context.slot`, `value.err`, `value.trace.failure`,
`value.trace.warnings` and `value.trace.accountChanges`. An RPC response
wraps this object in `result`. The following fields describe trace version 1.

- `accountKeys[i]` identifies `preBalances[i]`, `postBalances[i]` and token
  balance `accountIndex`. A `lookup` names the v0 table and entry.
  `accountChanges` includes hashes, the first changed bytes and decimal-string
  deltas. Token changes include the raw delta and a decimal-adjusted display
  string for the same mint.
- For failed executions at `calls`, `path` or `full` level, `rolledBackChanges`
  compares the retained state (`before`) to the last observed transaction
  state (`after`). It isolates discarded changes, excluding retained fees
  and nonce advances. Writes undone inside the program or never copied out of
  its VM memory may be invisible here. Use the full memory trace for those.
- `instructions` describes the input message. Only `frames` records executed
  invocations. Join `step.frame` to `frame.id`. IDs are runtime indices and
  can be out of order or have gaps. `parent` and `cpiFrame` link callers and
  children. `callerPc` and `callerStep` refer to the caller. Each frame has
  exact account indices and privileges, instruction data in hex and an
  optional SDK decoding. `instructionLog` comes from the program.
- `step` is the global zero-based sBPF execution number. `pc` is an
  eight-byte instruction slot within a program's relocated text. A wide
  `lddw` uses two slots and one step. `nextPc` is the next observation in
  this invocation, so a CPI's child steps may intervene.
- `programs[programId].sources[String(pc)]` resolves a PC on the current
  page. It gives instruction bytes, assembly, the semantic statement and,
  when available, the function start, block, C line and pseudocode. Each
  program includes ELF and pseudocode hashes, loader and deployment details.
  Optimizations can fold several operations into one expression.
- `branch.left` and `right` are decimal strings with signedness and width
  determined by the instruction. `taken` describes the observed VM edge.
  The printer can invert a condition, so use `pseudocodeCondition` for the
  C test. An unavailable or indistinguishable outcome is null.
- A branch's optional `leftSource` or `rightSource` links an input operand
  back to its load, including `step`, `pc`, byte width, address and value.
  Direct register copies and exact stack or heap spills can preserve this
  link. Arithmetic, overlapping writes and uncertain effects can drop it.
  Missing evidence does not rule out a dependency on an input.
- In a full step, `registers[0..10]` are hex strings before the instruction.
  `changed` and load values use the next observation. Store values describe
  attempted writes. A trap can prevent a write. `callDepth` counts internal
  calls within a frame. `frame.depth` counts invocations, starting at 1.
- `memory.source` and branch sources label the VM region. Where the loader
  ABI permits, `field` and `offset` identify bytes in the instruction,
  account metadata or data. `accountIndex` here indexes `accountKeys`
  across the whole transaction. The debugger prompt uses invocation-local
  account positions. A resize can prevent reconstruction of later account
  boundaries. Check the address in the paused VM if a label is missing.
- `stepCount` counts all observed sBPF instructions. `matchingSteps` counts
  events at the requested level after filtering. A non-null `nextOffset`
  is the next page's offset.

This Python snippet prints observed comparisons alongside the exact
decompiled lines in the saved page.

```python
import json
from pathlib import Path

report = json.loads(Path("target/failed/trace.json").read_text())
trace = report["value"]["trace"]
frames = {frame["id"]: frame for frame in trace["frames"]}
for event in trace["steps"]:
    if "branch" in event:
        program = frames[event["frame"]]["programId"]
        site = trace["programs"][program]["sources"][str(event["pc"])]
        print(program, event["pc"], site.get("pseudocode") or site.get("statement"),
              event["branch"], "next", event["nextPc"])
```

## Run a local JSON-RPC endpoint

Start one of these commands and use a second shell for the calls.

```sh
# Capture current state separately on every request.
./target/release/sol-azy rpc --rpc-url https://api.mainnet-beta.solana.com

# Or serve the recorded slot with no upstream connection.
./target/release/sol-azy rpc --snapshot target/route/snapshot.json --jobs 1
```

Both examples below use an unsigned transaction with a cleared blockhash.
The regular method follows the Solana `simulateTransaction` result shape.
`debugTransaction` adds `result.value.trace`. Passing a `trace` options object
to `simulateTransaction` also enables tracing.

```sh
url=http://127.0.0.1:8899
tx=$(cat test_cases/mainnet_simulation/route-v1.tx)
curl -sS "$url" -H 'Content-Type: application/json' --data-binary @- <<JSON
{"jsonrpc":"2.0","id":1,"method":"simulateTransaction",
 "params":["$tx",{"encoding":"base64","replaceRecentBlockhash":true,"innerInstructions":true}]}
JSON

curl -sS "$url" -H 'Content-Type: application/json' --data-binary @- <<JSON
{"jsonrpc":"2.0","id":2,"method":"debugTransaction",
 "params":["$tx",{"encoding":"base64","replaceRecentBlockhash":true,
 "trace":{"level":"path","instructionIndex":5,"tail":true,"maxSteps":20}}]}
JSON
```

RPC input defaults to base58. Other simulation options include `commitment`,
`minContextSlot`, `sigVerify`, `replaceRecentBlockhash`, `innerInstructions`,
`innerInstructionsEncoding` (`jsonParsed` or `json`), and `accounts`
with `addresses` and `encoding` (`base64`, `base64+zstd` or `jsonParsed`).
Use `trace.level`, `trace.maxSteps`, `trace.offset`, `trace.tail`,
`trace.programId`, `trace.instructionIndex`, `trace.frame` and `trace.pc`
for the corresponding CLI controls. Errors in the request or fork appear
as JSON-RPC `error`.
A simulated transaction failure is a successful request with non-null
`result.value.err`. The CLI also returns success for a completed simulation
whose transaction failed. Check `value.err` in scripts.

Other supported requests help SDK clients prepare and inspect simulations.

| Methods | Result |
| --- | --- |
| `getHealth`, `getVersion` | Local service availability and runtime version. |
| `getSlot`, `getLatestBlockhash`, `getBlockHeight` | Current or captured bank metadata. |
| `getFeeForMessage` | Fee in lamports for a base64 serialized message, including precompile signature counts and priority fees. This estimate does not validate the blockhash. |
| `getMinimumBalanceForRentExemption` | Rent threshold at the bank for a data size in bytes. |
| `getBalance`, `getAccountInfo`, `getMultipleAccounts` | Pre-execution account reads. |
| `getTokenAccountBalance`, `getTokenSupply` | SPL Token or Token-2022 amount and mint decimals, including support for scaled or interest-bearing UI amounts. |

Snapshot reads are limited to captured addresses, including any mint
needed for a token balance. Each live request can see a newer slot.
The server rejects `sendTransaction` and unknown methods. There is no
general-purpose RPC proxy or remote debugger.

For repeated queries use one server with `--snapshot`. The first `path`
or `full` request decompiles each executed sBPF image. The server keeps
up to eight listings, bounded by 600,000 total text slots. It keys the
cache by ELF hash and checks the executed text on every use. A program
upgrade at the same address gets a new listing. Simulated writes never
enter the cache. Large images can take seconds and more than 1 GiB of RAM
on the first request. Use `calls` for quick inspection without decompiling.

The default bind address is `127.0.0.1:8899`. Keep the service on a trusted
network. It has no authentication or TLS. `--jobs` defaults to 2 and limits
concurrent simulations and account reads. Reduce it for large images. A
busy server returns `-32005`. HTTP request bodies are limited to 256 KiB,
batches to 16 requests, raw returned account data to 64 MiB and combined
JSON results to 96 MiB. Use filters, pagination or smaller batches when a
reply would exceed these bounds.

## Check accuracy at a single slot

Ordinary runs read accounts and metadata. A signature lookup shares that
signature with the provider. **Only enable `--verify-with-rpc` if you trust
the provider with the entire transaction.** This CLI flag opts into an
independent upstream `simulateTransaction` call. It is unavailable through
the local server.

```sh
"$app" simulate --rpc-url "$rpc" --transaction-file "$route" \
  --replace-recent-blockhash --verify-with-rpc --level calls \
  --out-dir target/checked --json > target/checked-result.json
```

The client retries until the reference simulation and final account reads
share a slot, or returns an error. It compares the entire standard `value`,
including fees, logs, inner instructions, token balances and returned data.
`trace.comparison` gives the fields checked and a JSON pointer to the first
difference in each mismatched field. A mismatch produces a report and a
nonzero exit code. A match covers **that input, set of options and bank**.
Only the local VM supplies the instruction trace. Public RPC does not return
a validator register trace.

### How the fork is captured and what can differ

1. Resolve static accounts, lookup tables, loaded keys, upgradeable
   ProgramData, token mints, bank sysvars and requested account data. Re-read
   the complete set after discovery. Batches of at most 100 keys must agree
   on one context slot. The client refuses a mixed result. The fork supports
   up to 800 accounts and 96 MiB of decoded account data.
2. Validate the Clock, epoch schedule and recent blockhash queue. Derive
   the bank's blockhash and height by counting intervening recorded hashes,
   which handles skipped slots. Read feature activations in the same epoch
   and commitment. When a provider blocks feature scans the client reads
   the runtime's known feature accounts and records a warning.
3. Run a fresh LiteSVM 0.18.6 instance using Agave 4.3.2 runtime components.
   Expose the actual VM trace and match the relocated text, entrypoint, ISA
   and address to the static decompiler. If mapping fails or the program
   exceeds 400,000 text slots, the trace falls back to VM instructions and
   reports a warning. C-like code is inferred and cannot recover original
   source, comments or arbitrary private error names.

A public RPC supplies the account data needed for execution. A full
validator ledger also contains information outside this snapshot.
The simulator trusts that provider and cannot reconstruct its global
signature-status cache, concurrent transactions or an arbitrary past bank.
`getVoteAccounts` lacks slot context. When a program needs epoch stake, the
client brackets this read within the same epoch and flags it in the trace.
Feature activations and validator versions can move ahead of the local
runtime. `trace.runtime` lists the upstream API and local versions, the
feature scan scope and the number of recognized active features. A scan
can include retired feature accounts as well as new ones. The difference
between the counts alone cannot establish a behavioral discrepancy.
Use the comparison option on representative inputs before relying
on a result. Public providers may rate-limit large captures. A dedicated
endpoint can improve consistency and throughput.
