//! Print normalized values. Loads and calls always refer to their original
//! result, even when intervening instructions may have changed memory.

use super::super::low_ir::{
    BinaryOperator as Bin, ComparisonOperator as Cmp, Condition, Expression as Expr, MemoryWidth,
    UnaryOperator, ValueLocation,
};
use std::collections::{BTreeMap, BTreeSet};

pub(super) struct Names {
    pub inputs: BTreeMap<u8, String>,
    pub loads: BTreeMap<usize, String>,
    pub sign_extend_alu32: bool,
    pub unknown: BTreeSet<(usize, u8)>,
    // A normalized operand refers to an earlier calculation in this block.
    // Do not carry these aliases across a join or a loop back edge.
    pub bindings: Vec<(Expr, usize)>,
}

pub(super) fn stack(offset: i64) -> String {
    match offset.cmp(&0) {
        std::cmp::Ordering::Less => format!("local_{:x}", offset.unsigned_abs()),
        std::cmp::Ordering::Greater => format!("frame_plus_{offset:x}"),
        std::cmp::Ordering::Equal => "frame".into(),
    }
}

pub(super) fn join_name(pc: usize, register: u8) -> String {
    if register == 0 {
        format!("result_{pc}")
    } else {
        format!("v{pc}_{register}")
    }
}

fn integer(value: u64) -> String {
    if value > u32::MAX as u64 {
        format!("{value:#x}")
    } else {
        value.to_string()
    }
}

impl Names {
    pub fn load(&self, pc: usize) -> String {
        self.loads
            .get(&pc)
            .cloned()
            .unwrap_or_else(|| format!("v{pc}"))
    }

    pub fn value(&self, e: &Expr) -> String {
        self.expr(e, 0)
    }

    pub fn memory(&self, address: &Expr, width: MemoryWidth) -> String {
        let bits = width.bytes() * 8;
        if let Expr::StackAddress { offset } = address {
            format!("{}.u{bits}", stack(*offset))
        } else {
            format!("*(u{bits} *)({})", self.value(address))
        }
    }

    // C precedence. Parenthesize a right operand of equal precedence so a
    // subtraction, shift or division can never silently change grouping.
    fn expr(&self, e: &Expr, outer: u8) -> String {
        if matches!(
            e,
            Expr::Binary { .. } | Expr::Unary { .. } | Expr::Cast { .. }
        ) {
            if let Some((_, pc)) = self.bindings.iter().rev().find(|(value, _)| value == e) {
                return format!("v{pc}");
            }
        }
        match e {
            Expr::Unknown { .. } => "unknown()".into(),
            Expr::Constant { value, .. } => integer(*value),
            Expr::Register { register } => self
                .inputs
                .get(&register.0)
                .cloned()
                .unwrap_or_else(|| format!("entry_r{}", register.0)),
            Expr::RodataReference { address } => format!("rodata({address:#x})"),
            Expr::StackAddress { offset } => format!("&{}", stack(*offset)),
            Expr::Address { base, offset: 0 } => self.expr(base, outer),
            Expr::Address { base, offset } => {
                let op = if *offset < 0 { "-" } else { "+" };
                group(
                    format!("{} {op} {:#x}", self.expr(base, 12), offset.unsigned_abs()),
                    12,
                    outer,
                )
            }
            Expr::Binary {
                operator,
                left,
                right,
                width,
            } => self.binary(*operator, left, right, *width, outer),
            Expr::Unary {
                operator,
                value,
                width,
            } => match operator {
                UnaryOperator::Negate => {
                    let expr = format!("-({})", self.value(value));
                    if *width == 32 {
                        format!("(u32){expr}")
                    } else {
                        expr
                    }
                }
                UnaryOperator::ByteSwap => format!("bswap{width}({})", self.value(value)),
                UnaryOperator::LittleEndian => format!("(u{width}){}", self.expr(value, 14)),
            },
            Expr::Cast {
                value,
                width,
                signed,
            } => {
                let ty = if *signed { "i" } else { "u" };
                format!("({ty}{width}){}", self.expr(value, 14))
            }
            Expr::Load { pc, .. } => self.load(*pc),
            Expr::Definition { address, .. } => format!("v{}", address.pc),
            Expr::CallResult { address } => format!("ret_{}", address.pc),
            Expr::Phi {
                block,
                location: ValueLocation::Register { register },
            } => {
                if self.unknown.contains(&(*block, register.0)) {
                    "unknown()".into()
                } else {
                    join_name(*block, register.0)
                }
            }
            Expr::Phi { .. } => "unknown()".into(),
        }
    }

    fn binary(&self, op: Bin, left: &Expr, right: &Expr, width: u8, outer: u8) -> String {
        use Bin::*;
        let (symbol, prec) = match op {
            Add => ("+", 12),
            Subtract => ("-", 12),
            Multiply => ("*", 13),
            Divide | SignedDivide => ("/", 13),
            Modulo | SignedModulo => ("%", 13),
            BitAnd => ("&", 8),
            BitOr => ("|", 6),
            BitXor => ("^", 7),
            ShiftLeft => ("<<", 11),
            ShiftRight | ArithmeticShiftRight => (">>", 11),
            SignedMultiplyHigh | UnsignedMultiplyHigh | HighOr => {
                let name = match op {
                    SignedMultiplyHigh => "mul_high_i64",
                    UnsignedMultiplyHigh => "mul_high_u64",
                    _ => "or_high_u32",
                };
                return format!("{name}({}, {})", self.value(left), self.value(right));
            }
        };
        let signed = matches!(op, SignedDivide | SignedModulo | ArithmeticShiftRight);
        let shift = matches!(op, ShiftLeft | ShiftRight | ArithmeticShiftRight);
        let mut lhs = self.expr(left, prec);
        let mut rhs = self.expr(right, prec + 1);
        let mut symbol = symbol;
        if signed {
            lhs = format!("(i{width}){}", self.expr(left, 14));
            if !shift {
                rhs = format!("(i{width}){}", self.expr(right, 14));
            }
        } else if width == 32 && (shift || matches!(op, Divide | Modulo)) {
            lhs = format!("(u32){}", self.expr(left, 14));
            if !shift {
                rhs = format!("(u32){}", self.expr(right, 14));
            }
        } else if let (Add, Expr::Constant { value, .. }) = (op, right) {
            if (*value as i64) < 0 {
                symbol = "-";
                rhs = integer((*value as i64).unsigned_abs());
            }
        }
        if shift {
            rhs = match right {
                Expr::Constant { value, .. } => (value % u64::from(width)).to_string(),
                _ => format!("({} & {})", self.expr(right, 9), width - 1),
            };
        }
        let text = format!("{lhs} {symbol} {rhs}");
        if width == 32 {
            let ty = if self.sign_extend_alu32 && matches!(op, Add | Subtract | Multiply) {
                "i32"
            } else {
                "u32"
            };
            format!("({ty})({text})")
        } else {
            group(text, prec, outer)
        }
    }

    pub fn condition(&self, condition: &Condition, invert: bool) -> String {
        use Cmp::*;
        let Condition {
            operator,
            left,
            right,
            width,
        } = condition;
        let signed = matches!(
            operator,
            SignedGreaterThan | SignedGreaterOrEqual | SignedLessThan | SignedLessOrEqual
        );
        let side = |e: &Expr| {
            if let Expr::Constant { value, .. } = e {
                return match (signed, width) {
                    (true, 32) => (*value as i32).to_string(),
                    (true, _) => (*value as i64).to_string(),
                    (false, 32) => integer(*value as u32 as u64),
                    _ => integer(*value),
                };
            }
            if signed {
                format!("(i{width}){}", self.expr(e, 14))
            } else if *width == 32 {
                format!("(u32){}", self.expr(e, 14))
            } else {
                self.expr(e, 11)
            }
        };
        if *operator == BitSet {
            let cmp = if invert { "==" } else { "!=" };
            return format!("({} & {}) {cmp} 0", side(left), side(right));
        }
        let swap = matches!(left, Expr::Constant { .. }) && !matches!(right, Expr::Constant { .. });
        let (a, b) = if swap { (right, left) } else { (left, right) };
        let (normal, negated) = match operator {
            Equal => ("==", "!="),
            NotEqual => ("!=", "=="),
            GreaterThan | SignedGreaterThan if !swap => (">", "<="),
            LessThan | SignedLessThan if swap => (">", "<="),
            GreaterOrEqual | SignedGreaterOrEqual if !swap => (">=", "<"),
            LessOrEqual | SignedLessOrEqual if swap => (">=", "<"),
            GreaterThan | SignedGreaterThan | LessThan | SignedLessThan => ("<", ">="),
            _ => ("<=", ">"),
        };
        let comparison = if invert { negated } else { normal };
        format!("{} {comparison} {}", side(a), side(b))
    }
}

fn group(text: String, prec: u8, outer: u8) -> String {
    if prec < outer {
        format!("({text})")
    } else {
        text
    }
}
