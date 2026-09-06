# Decompiler Anchor corpus

This synthetic program exercises Anchor instruction dispatch, account discriminators,
signer/writable/owner/address/executable/has-one/custom constraints, PDA seeds and bumps,
init/init-if-needed/realloc/close/zero/rent behavior, token and associated-token checks,
CPI with signer seeds, zero-copy accounts, custom errors, and scalar/Option/Vec/String layouts.

Build the sBPF fixture without requiring IDL generation:

```sh
cargo build-sbf \
  --manifest-path programs/decompiler_anchor_corpus/Cargo.toml \
  --sbf-out-dir target/deploy
```
