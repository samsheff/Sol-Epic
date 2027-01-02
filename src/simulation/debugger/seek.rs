//! A single local run can identify the exact occurrence of a PC. A second
//! run over the same immutable bank pauses before that instruction. Check
//! the entire pre-instruction register file before accepting the stop.
use super::{runtime::Execution, Start, Step};
use crate::simulation::{
    diagnosis,
    inspect::{Capture, Frame},
};
use anyhow::{bail, ensure, Context, Result};
use solana_address::Address;
use solana_transaction_error::TransactionError;

pub(super) struct Target {
    program: Address,
    frame: usize,
    instruction: usize,
    earlier_invocations: usize,
    earlier_visits: usize,
    registers: [u64; 12],
}

/// Follow the same depth-first order as the trace, counting native programs
/// as invocations without giving them synthetic instruction steps.
fn find_step<'a>(
    capture: &'a Capture,
    frame: &'a Frame,
    remaining: &mut usize,
) -> Option<(&'a Frame, usize)> {
    let mut children = capture.children(frame).peekable();
    if children.peek().is_none() {
        if *remaining < frame.registers.len() {
            return Some((frame, *remaining));
        }
        *remaining -= frame.registers.len();
        return None;
    }
    if let Some(image) = capture.images.get(&frame.program_id) {
        for (i, regs) in frame.registers.iter().enumerate() {
            if *remaining == 0 {
                return Some((frame, i));
            }
            *remaining -= 1;
            let step = Step {
                image,
                listing: None,
                regs,
                next: frame.registers.get(i + 1),
            };
            if step.is_cpi() {
                if let Some(target) = children
                    .next()
                    .and_then(|f| find_step(capture, f, remaining))
                {
                    return Some(target);
                }
            }
        }
    }
    children.find_map(|f| find_step(capture, f, remaining))
}

impl Target {
    pub(super) fn locate(run: &Execution, start: Start<'_>) -> Result<Option<Self>> {
        let capture = &run.capture;
        let frames = &capture.frames;
        let (frame, i) = match start {
            Start::Step(n) => {
                let mut remaining = n;
                frames
                    .iter()
                    .filter(|f| f.parent.is_none())
                    .find_map(|frame| find_step(capture, frame, &mut remaining))
                    .with_context(|| {
                        format!(
                            "step {n} is outside this transaction ({} sBPF steps)",
                            n - remaining
                        )
                    })?
            }
            Start::Error => {
                let Some(error) = &run.error else {
                    eprintln!("Transaction succeeded. No error breakpoint to reach.");
                    return Ok(None);
                };
                eprintln!("Simulation failed. {error}");
                let TransactionError::InstructionError(index, _) = error else {
                    return Ok(None);
                };
                let mut failed = diagnosis::origin(frames, *index as usize);
                while let Some(frame) = failed {
                    if !frame.registers.is_empty() {
                        break;
                    }
                    // A native failure can only be inspected at the caller's
                    // CPI. There is no sBPF location in a native program.
                    failed = frame
                        .parent
                        .and_then(|id| frames.iter().find(|f| f.id == id));
                }
                let Some(frame) = failed else { return Ok(None) };
                (frame, frame.registers.len() - 1)
            }
            _ => bail!("missing debugger seek target"),
        };
        let registers = frame.registers[i];
        let earlier_invocations = frames
            .iter()
            .take_while(|f| f.id != frame.id)
            .filter(|f| f.program_id == frame.program_id && !f.registers.is_empty())
            .count();
        let earlier_visits = frame.registers[..i]
            .iter()
            .filter(|r| r[11] == registers[11])
            .count();
        Ok(Some(Self {
            program: frame.program_id,
            frame: frame.id,
            instruction: frame.instruction_index,
            earlier_invocations,
            earlier_visits,
            registers,
        }))
    }

    pub(super) fn enter(&mut self, program: Address) -> bool {
        if program != self.program {
            return false;
        }
        if self.earlier_invocations > 0 {
            self.earlier_invocations -= 1;
            return false;
        }
        true
    }

    pub(super) fn pc(&self) -> usize {
        self.registers[11] as usize
    }

    pub(super) fn reached(&mut self, regs: &[u64; 12]) -> Result<bool> {
        ensure!(
            regs[11] == self.registers[11],
            "unexpected PC during debugger seek"
        );
        if self.earlier_visits > 0 {
            self.earlier_visits -= 1;
            return Ok(false);
        }
        ensure!(
            *regs == self.registers,
            "live registers diverged from the selected trace step"
        );
        eprintln!(
            "Reached ix {}  f{}  {}  PC {}. All registers match the trace.",
            self.instruction,
            self.frame,
            self.program,
            self.pc()
        );
        Ok(true)
    }
}
