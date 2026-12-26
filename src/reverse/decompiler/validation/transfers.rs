//! Check the public instruction ABI even if the JSON indexes agree with
//! each other. A dynamic amount or missing account remains unknown.

use super::{ensure, Invocation, Result};
use crate::reverse::decompiler::{
    cpi::{CpiAction, CpiInstruction, TokenTransferKind, TransferRole, SYSTEM, TOKEN, TOKEN_2022},
    semantic::SemanticExpression,
};

pub(super) fn validate(site: &Invocation, decoded: Option<&CpiInstruction>) -> Result<()> {
    let Some(action) = &site.action else {
        return Ok(());
    };
    let pc = site.pc;
    let (tag, length, roles): (_, _, &[TransferRole]) = match action {
        CpiAction::TokenTransfer {
            variant,
            decimals,
            fee,
            ..
        } => {
            use TokenTransferKind::*;
            ensure!(
                matches!(site.program_id.as_deref(), Some(TOKEN | TOKEN_2022)),
                "unknown token program at pc {pc}"
            );
            ensure!(
                !matches!(
                    decimals,
                    Some(SemanticExpression::Constant { value: 256.., .. })
                ),
                "invalid transfer decimals at pc {pc}"
            );
            let (tag, length) = match variant {
                Transfer if decimals.is_none() && fee.is_none() => (3, 9),
                TransferChecked if fee.is_none() => (12, 10),
                TransferCheckedWithFee if site.program_id.as_deref() == Some(TOKEN_2022) => {
                    (26, 19)
                }
                _ => anyhow::bail!("incompatible transfer fields at pc {pc}"),
            };
            (tag, length, variant.roles())
        }
        CpiAction::SystemTransfer { .. } => {
            ensure!(
                site.program_id.as_deref() == Some(SYSTEM),
                "wrong system program at pc {pc}"
            );
            (2, 12, &[TransferRole::Source, TransferRole::Destination])
        }
    };
    let accounts = action.accounts();
    ensure!(
        accounts
            .windows(2)
            .all(|pair| pair[0].index < pair[1].index)
            && accounts.iter().all(|a| roles.get(a.index) == Some(&a.role)),
        "incorrect transfer account role or index at pc {pc}"
    );
    if let Some(ix) = decoded {
        ensure!(
            ix.data_tag == Some(tag)
                && ix.data.is_some()
                && matches!(ix.data_length, Some(SemanticExpression::Constant {value, ..}) if value == length)
                && !matches!(ix.account_count, Some(SemanticExpression::Constant {value, ..}) if value < roles.len() as u64)
                && !ix.evidence.is_empty(),
            "transfer disagrees with the decoded instruction at pc {pc}"
        );
    }
    Ok(())
}
