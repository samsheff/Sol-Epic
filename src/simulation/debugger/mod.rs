//! The interpreter is suspended while the user inspects each stop. No
//! simulated or replayed steps: reads go to the live sBPF machine.
mod inputs;
mod remote;
mod seek;

use super::{
    display::{operator, safe},
    programs::{Cache, Image},
    runtime::{self, Execution},
    steps::Step,
};
use crate::reverse::decompiler::execution::Listing;
use anyhow::{bail, ensure, Context, Result};
use inputs::Inputs;
use litesvm::LiteSVM;
use remote::Remote;
use solana_account::ReadableAccount;
use solana_address::Address;
use solana_transaction::versioned::VersionedTransaction;
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    thread,
    time::Duration,
};

const HELP: &str = "\
step | s              execute one instruction, stepping into calls
next | n              step over a call
continue | c          run until a breakpoint
until PC | u PC       run to a PC in this invocation
break PC | b PC       break at PC, @line, entry, handler or PROGRAM:target
delete PC | d PC      remove a breakpoint
breaks                list breakpoints
handlers [FILTER]     list inferred handler names and their match PCs
bt                    show the active sBPF invocation stack
where | w             show the current decompiled instruction
list [PC] | l [PC]    show surrounding assembly and pseudocode
regs | r              show r0..r10 and remaining compute units
input [OFFSET [LEN]]  inspect instruction data for the current invocation
accounts              list instruction accounts, privileges, lamports and sizes
account N [OFF [LEN]] show owner and up to 256 data bytes for account N
x ADDRESS [LEN]       read 1..256 VM bytes, e.g. x r10-32 32 or x 0x400000000
quit | q              finish the simulation without stopping
help | h              show these commands";

#[derive(Clone, Copy)]
pub enum Start<'a> {
    First,
    At(&'a str),
    Step(usize),
    Error,
}

impl Start<'_> {
    pub fn seeks(self) -> bool {
        matches!(self, Self::Step(_) | Self::Error)
    }
}

fn number(s: &str) -> Result<u64> {
    Ok(if let Some(hex) = s.strip_prefix("0x") {
        u64::from_str_radix(hex, 16)?
    } else {
        s.parse()?
    })
}

fn resolve(target: &str, image: &Image, listing: Option<&Listing>) -> Result<usize> {
    let pc = if target == "entry" {
        image.entrypoint
    } else if let Some(line) = target.strip_prefix('@') {
        let line = line.parse()?;
        listing
            .context("no decompiler mapping")?
            .first_pc_for_line(line)
            .context("no PC for that line")?
    } else if let Ok(pc) = number(target) {
        pc.try_into()?
    } else {
        let mut handlers = listing
            .context("no decompiler mapping")?
            .program
            .handlers
            .iter()
            .filter(|h| h.name == target || h.discriminator == target);
        let pc = handlers
            .next()
            .context("unknown PC or handler. Type handlers to list matches")?
            .match_block;
        ensure!(
            handlers.all(|h| h.match_block == pc),
            "ambiguous handler. Use the match PC"
        );
        pc
    };
    ensure!(
        pc < image.text.len() / 8
            && image.text[pc * 8] != 0
            && listing.is_none_or(|l| l.site(pc).is_some()),
        "no instruction at PC {pc}"
    );
    Ok(pc)
}

fn range(words: &[&str]) -> Result<(u64, Option<u64>)> {
    let offset = words.first().map(|s| number(s)).transpose()?.unwrap_or(0);
    let size = words.get(1).map(|s| number(s)).transpose()?;
    Ok((offset, size))
}

fn address(s: &str, regs: &[u64; 12]) -> Result<u64> {
    let Some(expr) = s.strip_prefix('r') else {
        return number(s);
    };
    let end = expr.find(['+', '-']).unwrap_or(expr.len());
    let base = *regs
        .get(expr[..end].parse::<usize>()?)
        .context("unknown register")?;
    match expr.as_bytes().get(end) {
        Some(b'+') => base
            .checked_add(number(&expr[end + 1..])?)
            .context("address overflow"),
        Some(b'-') => base
            .checked_sub(number(&expr[end + 1..])?)
            .context("address underflow"),
        _ => Ok(base),
    }
}

fn show(step: &Step, remaining: u64) {
    let pc = step.pc();
    eprintln!("PC {pc}   {remaining} CU left");
    if let (Some(listing), Some(site)) = (step.listing, step.site()) {
        eprintln!(
            "  {} / block {}    {}",
            safe(listing.label(site.function)),
            site.block,
            safe(&site.assembly)
        );
        if let Some((line, code)) = site.line.and_then(|n| Some((n, listing.line(n)?))) {
            eprintln!("  pseudocode.c:{line}    {}", safe(code.trim()));
        }
        eprintln!("  {}", safe(&site.statement));
        if step.kind() == "branch" {
            let details = step.details(false);
            let cond = &details["branch"];
            eprintln!(
                "  {} {} {}    target {}    fallthrough {}",
                cond["left"].as_str().unwrap_or("?"),
                operator(cond["operator"].as_str().unwrap_or("?")),
                cond["right"].as_str().unwrap_or("?"),
                cond["targetPc"],
                cond["fallthroughPc"]
            );
        }
    } else {
        eprintln!("  {}", step.location());
    }
}

enum Run {
    Step,
    Next,
    Continue,
    Until(usize),
}

struct Session<'a> {
    addr: SocketAddr,
    cache: &'a Cache,
    svm: &'a LiteSVM,
    breaks: BTreeMap<Address, BTreeSet<usize>>,
    target: Option<seek::Target>,
    callers: Vec<Address>,
    first: bool,
    prompted: bool,
    done: bool,
}

impl Session<'_> {
    fn target(&self, address: &str, target: &str) -> Result<(Address, usize)> {
        let key: Address = address.parse().context("expected a base58 program ID")?;
        let image = Image::for_debugger(self.svm, &key)?;
        let listing = if target == "entry" || number(target).is_ok() {
            None
        } else {
            let elf = self.svm.accounts_db().try_program_elf_bytes(&key)?;
            Some(self.cache.listing(elf, &image)?)
        };
        Ok((key, resolve(target, &image, listing.as_deref())?))
    }

    fn command(
        &mut self,
        command: &str,
        key: Address,
        step: &Step,
        remaining: u64,
        remote: &mut Remote,
        inputs: Option<&Inputs>,
    ) -> Result<Option<Run>> {
        let words: Vec<_> = command.split_whitespace().collect();
        let parse_pc = |s: &str| resolve(s, step.image, step.listing);
        match words.as_slice() {
            [] | ["s" | "step"] => return Ok(Some(Run::Step)),
            ["n" | "next"] => return Ok(Some(Run::Next)),
            ["c" | "continue"] => return Ok(Some(Run::Continue)),
            ["u" | "until", pc] => return Ok(Some(Run::Until(parse_pc(pc)?))),
            ["q" | "quit"] => {
                self.done = true;
                return Ok(Some(Run::Continue));
            }
            ["r" | "regs"] => {
                for (i, value) in step.regs[..11].iter().enumerate() {
                    eprintln!("  r{i:<2}  {value:#018x}  {value}");
                }
                eprintln!("  PC {}   {remaining} CU left", step.pc());
            }
            ["w" | "where"] => show(step, remaining),
            ["bt" | "backtrace"] => {
                for (index, program) in self.callers.iter().enumerate() {
                    eprintln!("  #{} {program}", index + 1);
                }
                eprintln!("  #{} {key}  PC {}", self.callers.len() + 1, step.pc());
            }
            ["handlers"] | ["handlers", _] => {
                let listing = step.listing.context("no decompiler mapping")?;
                let query = words.get(1).copied().unwrap_or("");
                for h in listing
                    .program
                    .handlers
                    .iter()
                    .filter(|h| h.name.contains(query))
                {
                    eprintln!(
                        "  PC {:>7}    {}    {}    confidence {:.2}",
                        h.match_block,
                        safe(&h.name),
                        safe(&h.discriminator),
                        h.confidence
                    );
                }
            }
            ["l" | "list"] | ["l" | "list", _] => {
                let center = words
                    .get(1)
                    .map(|s| parse_pc(s))
                    .transpose()?
                    .unwrap_or(step.pc());
                let listing = step.listing.context("no decompiler mapping")?;
                for pc in center.saturating_sub(6)..=center.saturating_add(6) {
                    let Some(site) = listing.site(pc) else {
                        continue;
                    };
                    let marker = if pc == step.pc() { ">" } else { " " };
                    let code = site
                        .line
                        .and_then(|n| listing.line(n))
                        .map(str::trim)
                        .unwrap_or("");
                    eprintln!(
                        "{marker} {pc:>7}  {:<35}  {}",
                        safe(&site.assembly),
                        safe(code)
                    );
                }
            }
            ["x", addr] | ["x", addr, _] => {
                let start = address(addr, step.regs)?;
                let size = words.get(2).map(|n| number(n)).transpose()?.unwrap_or(32) as usize;
                remote.dump(start, size)?;
            }
            ["input", args @ ..] if args.len() <= 2 => {
                let (offset, size) = range(args)?;
                inputs
                    .context("no Solana input mapping")?
                    .instruction(remote, offset, size)?;
            }
            ["accounts"] => {
                inputs
                    .context("no Solana input mapping")?
                    .show(remote, None, 0, None)?;
            }
            ["account", index, args @ ..] if args.len() <= 2 => {
                let (offset, size) = range(args)?;
                inputs.context("no Solana input mapping")?.show(
                    remote,
                    Some(number(index)?.try_into()?),
                    offset,
                    size,
                )?;
            }
            [op @ ("b" | "break" | "d" | "delete"), value] => {
                let (program, pc) = if let Some((program, pc)) = value.split_once(':') {
                    self.target(program, pc)?
                } else {
                    (key, parse_pc(value)?)
                };
                let set = self.breaks.entry(program).or_default();
                if matches!(*op, "b" | "break") {
                    set.insert(pc);
                    eprintln!("Breakpoint set at {program} PC {pc}");
                } else {
                    ensure!(set.remove(&pc), "no such breakpoint");
                }
            }
            ["breaks"] => {
                for (program, pcs) in &self.breaks {
                    for pc in pcs {
                        eprintln!("  {program} PC {pc}");
                    }
                }
            }
            ["h" | "help" | "?"] => eprintln!("{HELP}"),
            _ => bail!("unknown command or arguments. Type help for commands"),
        }
        Ok(None)
    }

    fn prompt(
        &mut self,
        key: Address,
        step: &Step,
        remaining: u64,
        remote: &mut Remote,
        inputs: Option<&Inputs>,
    ) -> Result<Run> {
        self.prompted = true;
        show(step, remaining);
        loop {
            eprint!("(sol-azy) ");
            io::stderr().flush()?;
            let mut input = String::new();
            if io::stdin().read_line(&mut input)? == 0 {
                self.done = true;
                return Ok(Run::Continue);
            }
            match self.command(&input, key, step, remaining, remote, inputs) {
                Ok(Some(mode)) => return Ok(mode),
                Ok(None) => {}
                Err(e) => eprintln!("  {}", safe(&e.to_string())),
            }
        }
    }

    fn invocation(&mut self, stream: TcpStream, stop_on_entry: bool) -> Result<()> {
        let mut remote = Remote::new(stream)?;
        let (key, depth) = remote.metadata()?;
        let image = Image::for_debugger(self.svm, &key)?;
        let mut target = self.target.take_if(|t| t.enter(key));
        let mut installed = BTreeSet::new();
        let mut stop = stop_on_entry
            || target.as_ref().is_some_and(|t| t.pc() == image.entrypoint)
            || self.first
            || self
                .breaks
                .get(&key)
                .is_some_and(|b| b.contains(&image.entrypoint));
        self.first = false;
        let inputs = if !self.done
            && (stop || target.is_some() || self.breaks.get(&key).is_some_and(|b| !b.is_empty()))
        {
            let legacy = self
                .svm
                .accounts_db()
                .get_account_ref(&key)
                .is_some_and(|a| a.owner() == &solana_sdk_ids::bpf_loader_deprecated::ID);
            let (regs, _) = remote.registers(image.file_offset)?;
            Inputs::read(&mut remote, key, &regs, legacy)
                .map_err(|e| {
                    eprintln!("Solana input mapping unavailable. {}", safe(&e.to_string()));
                })
                .ok()
        } else {
            None
        };
        let mut listing = None;
        eprintln!("Program {key}   depth {}", depth + 1);
        loop {
            let mut single = false;
            let mut enter = false;
            let mut temporary = None;
            if let Some(point) = target.as_mut().filter(|_| stop) {
                let (regs, _) = remote.registers(image.file_offset)?;
                stop = point.reached(&regs)?;
                if stop {
                    target = None;
                }
            }
            if stop && !self.done {
                if listing.is_none() {
                    let elf = self.svm.accounts_db().try_program_elf_bytes(&key)?;
                    listing = Some(
                        self.cache
                            .listing(elf, &image)
                            .map_err(|e| {
                                eprintln!("Decompilation unavailable: {e:#}");
                            })
                            .ok(),
                    );
                }
                let (regs, remaining) = remote.registers(image.file_offset)?;
                let step = Step {
                    image: &image,
                    listing: listing.as_ref().and_then(Option::as_deref),
                    regs: &regs,
                    next: None,
                };
                match self.prompt(key, &step, remaining, &mut remote, inputs.as_ref())? {
                    Run::Step => {
                        single = true;
                        enter = true;
                    }
                    Run::Next if step.kind() == "call" => temporary = Some(step.pc() + 1),
                    Run::Next => single = true,
                    Run::Until(pc) => temporary = Some(pc),
                    Run::Continue => {}
                }
            }
            let mut requested = if self.done {
                BTreeSet::new()
            } else {
                self.breaks.get(&key).cloned().unwrap_or_default()
            };
            requested.extend(temporary);
            requested.extend(target.as_ref().map(seek::Target::pc));
            requested.retain(|pc| *pc < image.text.len() / 8);
            for pc in installed.difference(&requested) {
                remote.breakpoint(image.file_offset, *pc, false)?;
            }
            for pc in requested.difference(&installed) {
                remote.breakpoint(image.file_offset, *pc, true)?;
            }
            installed = requested;
            self.callers.push(key);
            let paused = remote.resume(single, || {
                if let Ok(child) = TcpStream::connect(self.addr) {
                    self.invocation(child, enter)?;
                }
                Ok(())
            })?;
            self.callers.pop();
            if !paused {
                return Ok(());
            }
            stop = true;
        }
    }
}

pub fn run(
    svm: &mut LiteSVM,
    tx: &VersionedTransaction,
    cache: &Cache,
    keep_steps: bool,
    start: Start,
) -> Result<Execution> {
    let target = if start.seeks() {
        let probe = runtime::execute(svm, tx, None, true);
        let Some(point) = seek::Target::locate(&probe, start)? else {
            if probe.error.is_some() {
                eprintln!("This failure has no sBPF instruction to pause at.");
            }
            return Ok(probe);
        };
        Some(point)
    } else {
        None
    };
    // The interpreter opens a fresh listener on this port for each invocation.
    // Only the foreground CLI enables it. RPC clients cannot open debug ports.
    let addr = TcpListener::bind("127.0.0.1:0")?.local_addr()?;
    let view = svm.clone();
    let mut session = Session {
        addr,
        cache,
        svm: &view,
        breaks: BTreeMap::new(),
        target,
        callers: Vec::new(),
        first: matches!(start, Start::First),
        prompted: false,
        done: false,
    };
    if let Start::At(address) = start {
        let (program, target) = address.split_once(':').unwrap_or((address, "entry"));
        let (key, pc) = session.target(program, target)?;
        session.breaks.entry(key).or_default().insert(pc);
        eprintln!("Breakpoint set at {key} PC {pc}");
    }
    eprintln!("Live sBPF debugger. Type help for commands. EOF continues to the end.");
    thread::scope(|scope| {
        let vm = scope.spawn(|| runtime::execute(svm, tx, Some(addr.port()), keep_steps));
        while !vm.is_finished() {
            if let Ok(stream) = TcpStream::connect(addr) {
                if let Err(error) = session.invocation(stream, false) {
                    // The interpreter's stub aborts execution on disconnect.
                    // Join it explicitly to preserve the original client error.
                    let _ = vm.join();
                    return Err(error);
                }
            } else {
                thread::sleep(Duration::from_millis(5));
            }
        }
        let execution = vm
            .join()
            .map_err(|_| anyhow::anyhow!("sBPF debugger worker failed"))?;
        if !session.prompted {
            ensure!(
                !start.seeks(),
                "execution ended before reaching the selected trace location"
            );
            eprintln!("Execution ended before reaching a debugger stop.");
        }
        Ok(execution)
    })
}
