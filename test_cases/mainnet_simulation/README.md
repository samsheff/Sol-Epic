# Read-only mainnet checks

These checks compare a local Agave-based simulation with an independent
mainnet validator at the same finalized slot. They use only public account
data and unsigned test transactions. No wallet, signing or submission is
involved. A live check sends the fixtures to the provider's
`simulateTransaction` endpoint. Run from the repository root with Python
3.9 or newer.

```sh
cargo build --release --locked
python3 scripts/check_simulation.py --debugger
python3 scripts/check_simulation.py --route --debugger
```

The default RPC is `https://api.mainnet-beta.solana.com`. Set
`SOLANA_RPC_URL` to a mainnet endpoint with sufficient request capacity
if the default provider throttles the concurrent calls. Use `--out-dir DIR`
to keep each capture separately. The default location is
`target/simulation-check`, with a `route` subdirectory for the swap.

The script discovers the accounts through the CLI, then issues concurrent
account, latest blockhash and reference simulation reads. It retries until
the responses share a slot. It refreshes all accounts in the portable
snapshot, checks the dependency set and starts a temporary loopback server.
Both local `simulateTransaction` and `debugTransaction` must match the
validator's standard result fields, including logs, exact balances, fees,
CPIs and returned account bytes. Additional checks cover executed PCs,
source maps, CPI call sites, error attribution, discarded writes, fee
estimates and pre-transaction token balances.

With `--debugger` the default cases pause on a failed native CPI and on
a Jupiter panic. With `--route --debugger` the checks set a breakpoint at
the captured call site, step from Jupiter into PumpSwap and inspect live
instruction bytes, accounts, registers and memory. A second run stops at
an exact step inside a loop in a nested invocation. Each check compares the
debugger's entire final JSON report against uninterrupted execution.

Repeat the comparison offline, including after a local code change.

```sh
python3 scripts/check_simulation.py --offline --debugger
python3 scripts/check_simulation.py --offline --route --debugger
```

To generate the smaller inputs without any network access, use
`python3 scripts/check_simulation.py --fixtures-only`. The CLI can simulate
each `.tx` file directly with `--replace-recent-blockhash`. See the
[simulation guide](../../docs/src/cli/simulate.md).

## Fixtures and provenance

- The default checks build five unsigned messages in Python. The v0 pair
  uses a mainnet lookup table for System, wrapped SOL and Token. The success
  case creates an associated token account, creates a Jupiter token ledger
  and sets it. The duplicate case repeats creation to exercise a nested
  System error and rollback. The legacy input has empty Jupiter instruction
  data. The v1 pair demonstrates explicit and omitted execution limits.
- [route-v1.tx](route-v1.tx) is a base64 transaction derived from
  [a public mainnet transaction at slot 488729143](https://explorer.solana.com/tx/4yp1LJVNpqAbdbq5yK5GmaZFvJwrL3goENRjHNcQVHbdwzSTMY83y7g1WbfZinuMAsVqypzGUmPGhrXiqhR5RKeZ).
  The v1 lifetime bytes at offsets 8 through 39 and the final two 64-byte
  signatures have been replaced by zeroes. The script checks this before
  sending it. The instruction bytes and account list are preserved.
  This route calls Jupiter's `RouteWithAttestation` and PumpSwap's
  `BuyExactQuoteInV2`. It exercises the Associated Token, System, Token
  and Token-2022 programs. The simulator obtains the executable images from
  the fork. It needs neither the swap programs' source nor their IDLs.

## Observed results

These measurements came from finalized mainnet captures using validator
API 4.5.2 and LiteSVM 0.18.6 with Agave 4.3.2. Both local methods matched
all 14 standard result fields in each case. The instruction counts come
from the local register trace. The validator API does not expose PCs.

| Wire input | Slot | Validator result | CU | sBPF steps | Invocations |
| --- | ---: | --- | ---: | ---: | ---: |
| `ledger` | 488729015 | Success | 15,490 | 7,965 | 8 |
| `duplicate` | 488729015 | System `AccountAlreadyInUse` under instruction 2 | 16,588 | 7,877 | 9 |
| `empty` | 488729015 | Jupiter `ProgramFailedToComplete` | 224 | 97 | 1 |
| `v1-budget` | 488729015 | Success with 333 lamports priority fee | 1,578 | 252 | 2 |
| `v1-zero` | 488729015 | `MaxLoadedAccountsDataSizeExceeded` | 0 | 0 | 0 |
| `route` | 488729806 | Success | 115,694 | 64,351 | 21 |
| `route` | 488746924 | Success, including another token account creation | 129,407 | 73,289 | 25 |

The five smaller cases matched again at slot 488747141. The two swap
captures illustrate why the bank matters. At instruction 3 the second
bank required four more CPIs to create and initialize a Token-2022 account.
The same transaction followed different paths through the same binaries.
The resulting path traces contained 12,542 and 14,666 events respectively.
In each swap the debugger checks matched 752 VM reads to public keys,
instruction bytes and immutable account data, and 488 branch operands to
their producing loads. Filtering to one PumpSwap frame and PC 8389
reproduced all 515 visits to that branch, with their original step numbers.
The independent validator comparisons cover the
standard RPC results. VM-level evidence comes from local execution.

The two largest program images involved in the swap had the following
SHA-256 digests, including any trailing program allocation bytes.

| Program | ID | ELF SHA-256 |
| --- | --- | --- |
| Jupiter | `JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4` | `167d078a49f20942f044a6113bd15cafe564a6ec3a677b1dc0762eee7b483e21` |
| PumpSwap | `pAMMBay6oceH9fJKBRHGP5D4bD4sWpmSwMn52FMfXEA` | `f805e0e4f4af4113e4b131b845de63d4c3562c0c7dc26a7d92b1717253e2f47e` |

Live account balances, pool prices, lookup tables, active features and
deployed code change over time. A fixture can stop reaching its intended
program or a swap can fail. The script reports changed coverage and
validator disagreements as errors. Use a saved snapshot and its matching
`*-validator.json` files to test the same bank again. A successful comparison
only establishes agreement for the inputs, options and slots checked.
