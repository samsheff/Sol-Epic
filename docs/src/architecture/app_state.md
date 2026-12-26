# `AppState` Architecture

The `AppState` struct acts as the central orchestrator for sol-azy’s CLI runtime.  
It coordinates the execution of commands like `build`, `sast` and `reverse`, and stores the resulting internal states across executions.

---

## Where It Lives

File: `src/state/app_state.rs`

---

## Responsibilities

- Dispatch the subcommand parsed by Clap via `run_cli()`
- Track cumulative state (e.g., build results, SAST matches)
- Encapsulate application-wide control flow

---

## Structure

```rust
pub struct AppState {
    pub cli: Cli,
    pub build_states: Vec<BuildState>,
    pub sast_states: Vec<SastState>,
}
```

- `cli`: The parsed `Cli` object from Clap, holding user input
- `build_states`: Stores results of `build_command::run(...)`
- `sast_states`: Stores results of `sast_command::run(...)`

---

## Command dispatch

`main` awaits the command dispatcher and returns its result.

```rust
pub async fn run_cli(&mut self) -> anyhow::Result<()>
```

`run_cli` matches the selected `Commands` variant. The build and SAST
handlers collect their results in `build_states` and `sast_states`.
[`reverse`](../cli/reverse.md) and [`decompile`](../cli/decompile.md)
write their results to disk and propagate errors to `main`. A caller can
check the exit status before reading the output directory.

---

## Why is `AppState` needed?

sol-azy is a **multi-command CLI application**, and `AppState` provides:

- A consistent runtime container to track what’s been executed
- A clean separation of CLI logic from actual analysis logic

---

## Example Flow

```bash
cargo run -- build --target-dir myproj --out-dir myproj/out
```

Leads to:

1. `AppState::run_cli()`
2. → `AppState::build_project(...)`
3. → `build_command::run(...)`
4. → Result stored in `app_state.build_states`

---

## Related

- [CLI Overview](../cli_usage.md)
- [Architecture](../architecture.md)
