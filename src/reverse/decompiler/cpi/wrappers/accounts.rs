//! Recover the fixed account prefix when an instruction builder fills a Rust
//! Vec<AccountMeta>. A role alone is insufficient evidence of an account.

use super::{
    all_sources, constant, dominates, instructions, last_store, load_from, stack, unique_spill,
    AddressRange, Expression, LowFunction, LowInstruction, LowOperation,
};
use crate::reverse::decompiler::{
    cpi::{TransferAccount, TransferRole},
    semantic::SemanticExpression,
};

struct Write<'a> {
    insn: &'a LowInstruction,
    offset: i64,
    width: u8,
    value: &'a Expression,
}

fn field<'a>(
    writes: &[Write<'a>],
    offset: i64,
    size: u8,
    evidence: &mut Vec<AddressRange>,
) -> Option<&'a Expression> {
    let mut overlapping = writes.iter().filter(|w| {
        w.offset < offset + i64::from(size) && w.offset.saturating_add(i64::from(w.width)) > offset
    });
    let write = overlapping.next()?;
    if overlapping.next().is_some() || write.offset != offset || write.width != size {
        return None;
    }
    evidence.push(write.insn.range());
    Some(write.value)
}

pub(super) fn recover(
    builder: &LowFunction,
    header: i64,
    output: &[&LowInstruction],
    roles: &[TransferRole],
    evidence: &mut Vec<AddressRange>,
    mut in_caller: impl FnMut(&Expression, &mut Vec<AddressRange>) -> Option<SemanticExpression>,
) -> Option<Vec<TransferAccount>> {
    let (pointer, read) = last_store(output, header.checked_add(8)?, 8)?;
    let (allocation, buffer, slot) = if matches!(read, Expression::CallResult { .. }) {
        (pointer, read, None)
    } else {
        let (allocation, buffer) = unique_spill(builder, read)?;
        if !matches!(buffer, Expression::CallResult { .. }) {
            return None;
        }
        (allocation, buffer, Some(stack(load_from(read, 0)?)?))
    };
    let mut writes = Vec::new();
    for i in instructions(builder) {
        let LowOperation::Store {
            address,
            width,
            value,
        } = &i.operation
        else {
            continue;
        };
        let (base, offset) = match address {
            Expression::Address { base, offset } => (base.as_ref(), *offset),
            _ => (address, 0),
        };
        // Vec growth may join the original pointer and a reload of this
        // same Vec's pointer. An alternative buffer is not interchangeable.
        if !all_sources(builder, base, |expr| {
            expr == buffer || (slot.is_some() && load_from(expr, 0).and_then(stack) == slot)
        }) {
            continue;
        }
        if !dominates(builder, i.address.pc, pointer.address.pc) {
            return None;
        }
        writes.push(Write {
            insn: i,
            offset,
            width: width.bytes(),
            value,
        });
    }
    let mut accounts = Vec::new();
    for (index, role) in roles.iter().enumerate() {
        let start = (index * 34) as i64;
        let mut proof = Vec::new();
        // Check four different words of the same input key, in wire order.
        let Some(key) = field(&writes, start, 8, &mut proof).and_then(|v| load_from(v, 0)) else {
            continue;
        };
        if ![8, 16, 24].into_iter().all(|delta| {
            field(&writes, start + delta, 8, &mut proof).and_then(|v| load_from(v, delta))
                == Some(key)
        }) {
            continue;
        }
        let key = if let Some((spill, origin)) = unique_spill(builder, key) {
            proof.push(spill.range());
            origin
        } else {
            key
        };
        let Some(key) = in_caller(key, &mut proof) else {
            continue;
        };
        let flag = |n| match n {
            0 => Some(false),
            1 => Some(true),
            _ => None,
        };
        let (is_signer, is_writable) =
            if let Some(n) = field(&writes, start + 32, 2, &mut proof).and_then(constant) {
                (flag(n & 0xff), flag(n >> 8))
            } else {
                let mut get = |delta| {
                    field(&writes, start + delta, 1, &mut proof)
                        .and_then(constant)
                        .and_then(flag)
                };
                (get(32), get(33))
            };
        evidence.extend(proof);
        accounts.push(TransferAccount {
            index,
            role: *role,
            pubkey: None,
            pubkey_pointer: Some(key),
            is_signer,
            is_writable,
        });
    }
    if !accounts.is_empty() {
        evidence.push(pointer.range());
        if allocation.range() != pointer.range() {
            evidence.push(allocation.range());
        }
    }
    Some(accounts)
}
