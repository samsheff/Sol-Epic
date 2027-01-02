//! A VM trace row is the register file *before* executing r11. Use the next
//! row for observed control flow and load results, even across lddw slots.
use super::programs::Image;
use crate::reverse::{
    decompiler::{
        execution::{Listing, Site},
        low_ir::{ComparisonOperator, Expression, LowOperation as Op},
    },
    syscalls::resolve_syscall_name,
};
use serde_json::{json, Value};
use solana_sbpf::ebpf;
use std::borrow::Cow;

type Registers = [u64; 12];

#[derive(Clone, Copy)]
pub struct Step<'a> {
    pub image: &'a Image,
    pub listing: Option<&'a Listing>,
    pub regs: &'a Registers,
    pub next: Option<&'a Registers>,
}

pub(super) fn eval(value: &Expression, regs: &Registers) -> Option<u64> {
    match value {
        Expression::Register { register } => regs.get(register.0 as usize).copied(),
        Expression::Constant { value, .. } => Some(*value),
        Expression::Address { base, offset } => {
            Some(eval(base, regs)?.wrapping_add_signed(*offset))
        }
        _ => None,
    }
}

fn narrow(value: u64, width: u8) -> u64 {
    value & (u64::MAX >> (64 - width))
}

fn hex_word(value: u64) -> String {
    format!("{value:#x}")
}

fn comparison(value: u64, width: u8, op: ComparisonOperator) -> String {
    use ComparisonOperator::*;
    if matches!(
        op,
        SignedGreaterThan | SignedGreaterOrEqual | SignedLessThan | SignedLessOrEqual
    ) {
        if width == 32 {
            (value as i32).to_string()
        } else {
            (value as i64).to_string()
        }
    } else {
        narrow(value, width).to_string()
    }
}

impl<'a> Step<'a> {
    pub fn pc(&self) -> usize {
        self.regs[11] as usize
    }

    pub fn next_pc(&self) -> Option<usize> {
        self.next.map(|row| row[11] as usize)
    }

    pub fn site(&self) -> Option<&'a Site> {
        self.listing?.site(self.pc())
    }

    fn bytes(&self) -> &[u8] {
        let start = self.pc().saturating_mul(8);
        let length =
            if self.image.text.get(start) == Some(&ebpf::LD_DW_IMM) && self.image.version != "V2" {
                16
            } else {
                8
            };
        self.image
            .text
            .get(start..start.saturating_add(length))
            .unwrap_or_default()
    }

    pub(super) fn operation(&self) -> Option<Cow<'a, Op>> {
        if let Some(site) = self.site() {
            Some(Cow::Borrowed(&site.operation))
        } else {
            self.image.operation(self.pc()).map(Cow::Owned)
        }
    }

    pub fn kind(&self) -> &'static str {
        match self.operation().as_deref() {
            Some(Op::Branch { .. }) => "branch",
            Some(Op::Jump { .. }) => "jump",
            Some(Op::Call { .. }) => "call",
            Some(Op::Syscall { .. }) => "syscall",
            Some(Op::Return { .. }) => "return",
            Some(Op::Load { .. }) => "load",
            Some(Op::Store { .. }) => "store",
            Some(Op::Assign { .. }) => "assign",
            _ => match self.bytes().first().copied() {
                Some(ebpf::CALL_IMM) if self.syscall().is_some() => "syscall",
                Some(ebpf::CALL_REG | ebpf::CALL_IMM) => "call",
                Some(ebpf::EXIT) => "return",
                Some(ebpf::JA) => "jump",
                Some(op) if matches!(op & 7, ebpf::BPF_JMP64 | ebpf::BPF_JMP32) => "branch",
                _ => "raw",
            },
        }
    }

    pub fn syscall(&self) -> Option<&str> {
        if let Some(site) = self.site() {
            return match &site.operation {
                Op::Syscall { name, .. } => Some(name),
                _ => None,
            };
        }
        let bytes = self.bytes();
        if *bytes.first()? != ebpf::CALL_IMM {
            return None;
        }
        let Op::Syscall { hash, .. } = self.image.operation(self.pc())? else {
            return None;
        };
        resolve_syscall_name(hash).or(Some("unknown_syscall"))
    }

    pub fn is_cpi(&self) -> bool {
        matches!(
            self.syscall(),
            Some("sol_invoke_signed_c" | "sol_invoke_signed_rust")
        )
    }

    pub fn location(&self) -> Value {
        let pc = self.pc();
        let mut location = json!({
            "pc":pc,
            "vmAddress":hex_word(self.image.text_address.saturating_add((pc as u64).saturating_mul(8))),
            "instructionHex":hex::encode(self.bytes()),
        });
        if let (Some(listing), Some(site)) = (self.listing, self.site()) {
            location["function"] = json!(listing.label(site.function));
            location["functionPc"] = json!(site.function);
            location["blockPc"] = json!(site.block);
            location["assembly"] = json!(site.assembly);
            location["statement"] = json!(site.statement);
            if !site.annotations.is_empty() {
                location["inferences"] = json!(site.annotations);
            }
            if let Some(line) = site.line {
                if matches!(site.operation, Op::Branch { .. }) {
                    location["conditionInverted"] = json!(site.inverted);
                }
                location["line"] = json!(line);
                location["pseudocode"] = json!(listing.line(line).map(str::trim));
            }
        } else if let Some(assembly) = self.image.assembly(pc) {
            location["assembly"] = json!(assembly);
        }
        location
    }

    pub fn details(&self, full: bool) -> Value {
        self.mapped_details(full, None)
    }

    pub fn mapped_details(&self, full: bool, layout: Option<&super::input::Layout>) -> Value {
        let mut event = json!({
            "pc":self.pc(), "nextPc":self.next_pc(), "kind":self.kind(),
        });
        if full {
            // JSON numbers cannot represent every VM word in JS. Always use
            // strings for 64-bit registers, addresses and memory values.
            event["registers"] = json!(self.regs[..11]
                .iter()
                .copied()
                .map(hex_word)
                .collect::<Vec<_>>());
            if let Some(next) = self.next {
                let mut changed = json!({});
                for i in 0..=10 {
                    if next[i] != self.regs[i] {
                        changed[format!("r{i}")] = json!(hex_word(next[i]));
                    }
                }
                event["changed"] = changed;
            }
        }
        match self.operation().as_deref() {
            Some(Op::Branch {
                condition,
                taken,
                fallthrough,
            }) => {
                let operand = |expr| {
                    eval(expr, self.regs)
                        .map(|n| comparison(n, condition.width, condition.operator))
                };
                let decision = self.next_pc().and_then(|next| {
                    if taken == fallthrough {
                        None
                    } else if next == *taken {
                        Some(true)
                    } else if next == *fallthrough {
                        Some(false)
                    } else {
                        None
                    }
                });
                event["branch"] = json!({
                    "left":operand(&condition.left), "right":operand(&condition.right),
                    "operator":condition.operator, "width":condition.width,
                    "taken":decision, "targetPc":taken, "fallthroughPc":fallthrough,
                    "pseudocodeCondition":self.site().filter(|s| s.line.is_some())
                        .and_then(|s| decision.map(|jumped| jumped ^ s.inverted)),
                });
            }
            Some(Op::Load {
                address,
                width,
                destination,
            }) => {
                let address = eval(address, self.regs);
                event["memory"] = json!({
                    "address":address.map(hex_word), "bytes":width.bytes(),
                    "value":self.next.map(|r| hex_word(r[destination.0 as usize])),
                    "source":layout.zip(address).map(|(l,a)|l.describe(a,width.bytes())),
                });
            }
            Some(Op::Store {
                address,
                width,
                value,
            }) => {
                let address = eval(address, self.regs);
                event["memory"] = json!({
                    "address":address.map(hex_word), "bytes":width.bytes(),
                    "value":eval(value,self.regs).map(|v| hex_word(narrow(v,width.bytes()*8))),
                    "source":layout.zip(address).map(|(l,a)|l.describe(a,width.bytes())),
                });
            }
            _ => {}
        }
        if let Some(name) = self.syscall() {
            event["syscall"] = json!(name);
            let argc = crate::reverse::syscalls::syscall_arity(name).unwrap_or(5) as usize;
            event["arguments"] = json!(self.regs[1..1 + argc]
                .iter()
                .copied()
                .map(hex_word)
                .collect::<Vec<_>>());
            event["result"] = json!(self.next.map(|r| hex_word(r[0])));
        }
        if self.kind() == "return" {
            event["r0"] = json!(hex_word(self.regs[0]));
        }
        event
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use litesvm::LiteSVM;
    use solana_address::Address;

    #[test]
    fn unmapped_executables_retain_vm_operands_and_instruction_width() {
        let mut svm = LiteSVM::new_debuggable(true);
        let id = Address::new_from_array([1; 32]);
        svm.add_program(
            id,
            include_bytes!(
                "../../test_cases/base_sbf_addition_checker/bytecodes/addition_checker.so"
            ),
        )
        .unwrap();
        let image = Image::for_debugger(&svm, &id).unwrap();
        let mut regs = [0u64; 12];
        regs[11] = 51;
        regs[2] = 100;
        let mut next = regs;
        next[11] = 58;
        let step = Step {
            image: &image,
            listing: None,
            regs: &regs,
            next: Some(&next),
        };
        let branch = step.details(false)["branch"].clone();
        assert_eq!(branch["left"], "100");
        assert_eq!(branch["right"], "1337");
        assert_eq!(branch["taken"], true);
        assert!(branch["pseudocodeCondition"].is_null());
        assert!(step.location()["assembly"]
            .as_str()
            .unwrap()
            .contains("pc 58"));
        assert!(step.location().get("line").is_none());
        assert_eq!(
            image.assembly(55).unwrap().split_whitespace().nth(1),
            Some("sol_log_")
        );
        assert!(image.assembly(usize::MAX).is_none());
    }
}
