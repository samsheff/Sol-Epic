//! Read-only transaction simulation, fork capture and source-level debugging.
mod balances;
mod compare;
mod debugger;
mod diagnosis;
mod display;
mod fork;
mod input;
mod inspect;
mod programs;
mod runtime;
mod server;
pub use server::RpcCmd;
mod steps;
mod trace;
mod viewer;
mod wire;

use anyhow::{ensure, Context, Result};
use clap::Args;
use fork::{Snapshot, Upstream};
use solana_address::Address;
use solana_transaction::versioned::VersionedTransaction;
use std::{
    fs,
    io::{self, Read},
    path::{Path, PathBuf},
    sync::Arc,
};
use wire::{
    decode_transaction, Commitment, Config, Encoding, Level, ReturnedAccounts, TraceOptions,
};

#[derive(Args)]
#[group(id = "bank", required = true, multiple = false)]
pub struct ForkArgs {
    /// Read from this Solana JSON-RPC endpoint. Never submits transactions.
    #[arg(long)]
    rpc_url: Option<String>,
    /// Replay the exact accounts recorded in snapshot.json, without network access.
    #[arg(long)]
    snapshot: Option<PathBuf>,
}

#[derive(Clone)]
enum Source {
    Live(Upstream),
    Frozen(Arc<Snapshot>),
}

impl ForkArgs {
    fn open(&self) -> Result<Source> {
        if let Some(file) = &self.snapshot {
            Ok(Source::Frozen(Arc::new(Snapshot::read(file)?)))
        } else {
            Ok(Source::Live(Upstream::new(
                self.rpc_url.as_deref().context("missing --rpc-url")?,
            )?))
        }
    }
}

impl Source {
    fn snapshot(&self) -> Option<&Snapshot> {
        match self {
            Self::Frozen(f) => Some(f),
            _ => None,
        }
    }

    async fn load(&self, tx: &VersionedTransaction, config: &Config) -> Result<Arc<Snapshot>> {
        match self {
            Self::Live(client) => Ok(Arc::new(client.capture(tx, config).await?)),
            Self::Frozen(snapshot) => {
                snapshot.validate_request(tx, config)?;
                Ok(snapshot.clone())
            }
        }
    }
}

#[derive(Args)]
pub struct DebugCmd {
    #[command(flatten)]
    simulation: SimulateCmd,
    /// Run to a program entry, PC or recognized handler before prompting.
    #[arg(long, value_name = "PROGRAM[:PC|HANDLER]", group = "start")]
    break_at: Option<String>,
    /// Pause before this exact global sBPF step from a trace of the same transaction and bank.
    #[arg(long, value_name = "N", group = "start")]
    break_step: Option<usize>,
    /// Pause before the failing invocation's last sBPF instruction or its caller's CPI.
    #[arg(long, group = "start")]
    break_on_error: bool,
}

impl DebugCmd {
    pub async fn run(&self) -> Result<()> {
        let start = if self.break_on_error {
            debugger::Start::Error
        } else if let Some(n) = self.break_step {
            debugger::Start::Step(n)
        } else {
            self.break_at
                .as_deref()
                .map_or(debugger::Start::First, debugger::Start::At)
        };
        self.simulation.run_with(Some(start)).await
    }
}

#[derive(Args)]
pub struct SimulateCmd {
    #[command(flatten)]
    fork: ForkArgs,
    /// Serialized transaction, including the signature vector.
    #[arg(long, alias = "tx", group = "input")]
    transaction: Option<String>,
    /// File containing an encoded transaction. Use - for stdin.
    #[arg(long, group = "input")]
    transaction_file: Option<PathBuf>,
    /// Fetch a confirmed transaction and run it against current state.
    #[arg(long, group = "input", requires = "rpc_url")]
    signature: Option<String>,
    #[arg(long, value_enum, default_value = "base64")]
    encoding: Encoding,
    #[arg(long, value_enum)]
    commitment: Option<Commitment>,
    #[arg(long, default_value_t = 0)]
    min_context_slot: u64,
    /// Verify transaction signatures locally.
    #[arg(long, conflicts_with = "replace_recent_blockhash")]
    sig_verify: bool,
    /// Use the selected bank's blockhash to run stale or unsigned input.
    #[arg(long)]
    replace_recent_blockhash: bool,
    /// Also send the transaction to upstream simulateTransaction for a same-slot comparison.
    /// Exit with an error on any mismatch. This is the only option that shares transaction bytes.
    #[arg(long, requires = "rpc_url")]
    verify_with_rpc: bool,
    /// Include a post-simulation account in the result (repeatable).
    #[arg(long = "account")]
    accounts: Vec<Address>,
    #[arg(long, value_enum, default_value = "path")]
    level: Level,
    /// Maximum displayed trace events (1..20000). Execution is never cut short.
    #[arg(long)]
    max_steps: Option<usize>,
    /// Skip this many matching events. Use with a snapshot for stable pagination.
    #[arg(long, default_value_t = 0)]
    offset: usize,
    /// Show the last matching events, e.g. the instructions preceding a failure.
    #[arg(long, conflicts_with = "offset")]
    tail: bool,
    /// Stream every matching event to steps.jsonl in the output directory.
    #[arg(long, requires = "out_dir")]
    export_steps: bool,
    /// Show steps only for this program, including its CPI invocations.
    #[arg(long)]
    program_id: Option<Address>,
    /// Show steps only under this zero-based top-level instruction.
    #[arg(long)]
    instruction_index: Option<usize>,
    /// Select a single invocation by its trace frame ID, excluding child invocations.
    #[arg(long)]
    frame: Option<usize>,
    /// Show all visits to this sBPF PC. Combine with --program-id or --frame to scope it.
    #[arg(long)]
    pc: Option<usize>,
    /// Save a portable fork, JSON report and executed program listings.
    #[arg(long)]
    out_dir: Option<PathBuf>,
    /// Add a self-contained trace.html with source navigation (default page size 20,000).
    #[arg(long, requires = "out_dir")]
    html: bool,
    /// Write the machine-readable simulation result to stdout.
    #[arg(long)]
    json: bool,
}

impl SimulateCmd {
    async fn input(&self, source: &Source) -> Result<(VersionedTransaction, Config, Option<u64>)> {
        let snapshot = source.snapshot();
        let replay = self.transaction.is_none()
            && self.transaction_file.is_none()
            && self.signature.is_none();
        let commitment = self
            .commitment
            .or_else(|| snapshot.map(|s| s.commitment))
            .unwrap_or_default();
        let mut source_slot = snapshot
            .filter(|_| replay)
            .and_then(|s| s.original_transaction_slot);
        let (input, encoding) = if let Some(tx) = &self.transaction {
            (tx.clone(), self.encoding)
        } else if let Some(file) = &self.transaction_file {
            let input: Box<dyn Read> = if file.as_os_str() == "-" {
                Box::new(io::stdin())
            } else {
                Box::new(fs::File::open(file)?)
            };
            let mut data = String::new();
            input.take(8193).read_to_string(&mut data)?;
            ensure!(data.len() <= 8192, "encoded transaction too large");
            (data, self.encoding)
        } else if let (Some(sig), Source::Live(client)) = (&self.signature, source) {
            let (data, slot) = client.transaction(sig, commitment).await?;
            source_slot = Some(slot);
            (data, Encoding::Base64)
        } else {
            (
                snapshot
                    .context("supply --transaction, --transaction-file, --signature or --snapshot")?
                    .transaction
                    .clone(),
                Encoding::Base64,
            )
        };
        let recorded = snapshot.filter(|_| replay).map(|s| &s.config);
        let mut config = Config {
            encoding: Encoding::Base64,
            commitment,
            min_context_slot: self.min_context_slot.max(source_slot.unwrap_or_default()),
            sig_verify: self.sig_verify,
            replace_recent_blockhash: self.replace_recent_blockhash,
            inner_instructions: true,
            inner_instructions_encoding: Default::default(),
            accounts: (!self.accounts.is_empty()).then(|| ReturnedAccounts {
                encoding: Some(solana_account_decoder::UiAccountEncoding::Base64),
                addresses: self.accounts.clone(),
            }),
            trace: Some(TraceOptions {
                level: self.level,
                max_steps: self.max_steps.unwrap_or(if self.html {
                    20_000
                } else if self.json {
                    2000
                } else {
                    80
                }),
                offset: self.offset,
                tail: self.tail,
                program_id: self.program_id,
                instruction_index: self.instruction_index,
                frame: self.frame,
                pc: self.pc,
            }),
        };
        if let Some(saved) = recorded {
            if !self.sig_verify && !self.replace_recent_blockhash {
                config.sig_verify = saved.sig_verify;
                config.replace_recent_blockhash = saved.replace_recent_blockhash;
            }
            if config.accounts.is_none() {
                config.accounts = saved.accounts.clone()
            }
        }
        let tx = decode_transaction(input.trim(), encoding)?;
        if let Some(signature) = &self.signature {
            ensure!(
                tx.signatures
                    .first()
                    .is_some_and(|s| s.to_string() == *signature),
                "getTransaction returned a different transaction signature"
            );
        }
        config.validate_for(&tx)?;
        Ok((tx, config, source_slot))
    }

    pub async fn run(&self) -> Result<()> {
        self.run_with(None).await
    }

    async fn run_with(&self, start: Option<debugger::Start<'_>>) -> Result<()> {
        ensure!(
            !self.export_steps || matches!(self.level, Level::Path | Level::Full),
            "--export-steps requires --level path or full"
        );
        let source = self.fork.open()?;
        let (tx, config, source_slot) = self.input(&source).await?;
        let (fork, reference) = if self.verify_with_rpc {
            let Source::Live(client) = &source else {
                anyhow::bail!("--verify-with-rpc needs --rpc-url")
            };
            let (fork, reference) = client.capture_verified(&tx, &config).await?;
            (Arc::new(fork), Some(reference))
        } else {
            (source.load(&tx, &config).await?, None)
        };
        let output = self.out_dir.as_deref().map(|dir| Output {
            dir,
            export_steps: self.export_steps,
        });
        if let Some(Output { dir, .. }) = output {
            fs::create_dir_all(dir)?;
            fork.write(&dir.join("snapshot.json"), &tx, &config, source_slot)?;
        }
        let mut report = simulate(
            &fork,
            tx,
            &config,
            &programs::Cache::default(),
            output,
            start,
        )?;
        if let Some(slot) = source_slot {
            report["value"]["trace"]["originalTransactionSlot"] = serde_json::json!(slot);
        }
        if let Some(reference) = reference {
            let comparison = compare::compare(&reference, &report)?;
            report["value"]["trace"]["comparison"] = comparison;
            if let Some(Output { dir, .. }) = output {
                write_report(&dir.join("validator.json"), &reference)?;
            }
        }
        if let Some(Output { dir, .. }) = output {
            write_report(&dir.join("trace.json"), &report)?;
            if self.html {
                viewer::write(dir, &report)?;
                eprintln!(
                    "Open {}",
                    display::safe(&dir.join("trace.html").display().to_string())
                );
            }
        }
        let mut stdout = io::stdout().lock();
        if self.json {
            serde_json::to_writer_pretty(&mut stdout, &report)?;
            std::io::Write::write_all(&mut stdout, b"\n")?;
        } else {
            display::write(&mut stdout, &report, !self.html)?;
        }
        ensure!(
            report["value"]["trace"]["comparison"]["matched"] != false,
            "local simulation differs from the same-slot validator result. See trace.comparison"
        );
        Ok(())
    }
}

fn write_report(path: &Path, report: &serde_json::Value) -> Result<()> {
    use io::Write;
    let mut output = io::BufWriter::new(fs::File::create(path)?);
    serde_json::to_writer_pretty(&mut output, report)?;
    output.flush()?;
    Ok(())
}

#[derive(Clone, Copy)]
struct Output<'a> {
    dir: &'a Path,
    export_steps: bool,
}

fn simulate(
    fork: &Snapshot,
    mut tx: VersionedTransaction,
    config: &Config,
    cache: &programs::Cache,
    output: Option<Output<'_>>,
    start: Option<debugger::Start<'_>>,
) -> Result<serde_json::Value> {
    let loaded = fork::loaded_addresses(&tx, &fork.accounts, fork.context.slot)?;
    let mut svm = runtime::prepare(fork, &mut tx, config, start.is_some_and(|s| s.seeks()))?;
    let keep_steps = config
        .trace
        .as_ref()
        .is_some_and(|t| matches!(t.level, Level::Path | Level::Full));
    let mut execution = if let Some(start) = start {
        debugger::run(&mut svm, &tx, cache, keep_steps, start)?
    } else {
        runtime::execute(&mut svm, &tx, None, keep_steps)
    };
    let keys = solana_message::AccountKeys::new(tx.message.static_account_keys(), Some(&loaded));
    execution.rollback(&svm, &tx, &keys)?;
    let mut report = execution.response(config, fork, &keys, &loaded)?;
    if config.trace.is_some() {
        let programs = if keep_steps {
            programs::index(&svm, &mut execution.capture, cache, output.map(|o| o.dir))?
        } else {
            programs::Programs::new()
        };
        let sink = output
            .filter(|o| o.export_steps)
            .map(|o| fs::File::create(o.dir.join("steps.jsonl")))
            .transpose()?;
        report["value"]["trace"] =
            trace::build(&execution, &programs, &tx, config, fork, &keys, sink)?;
    }
    Ok(report)
}
