//! Each request has its own ephemeral VM. We use LiteSVM's simulation API,
//! which neither commits the transaction nor updates signature history.
use super::{
    balances::View,
    fork::{Accounts, Snapshot},
    inspect::{Capture, Inspector},
    wire::{Config, InnerEncoding, Level},
};
use anyhow::{ensure, Context, Result};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use litesvm::{types::TransactionMetadata, LiteSVM};
use serde_json::{json, Value};
use solana_account::Account;
use solana_account_decoder::UiAccountEncoding;
use solana_message::{v0::LoadedAddresses, AccountKeys, SanitizedMessage, VersionedMessage};
use solana_nonce::{
    state::{DurableNonce, State},
    versions::Versions,
};
use solana_program_runtime::{
    invoke_context::InvokeContext,
    program_cache_entry::{ProgramCacheEntry, ProgramCacheEntryOwner},
};
use solana_runtime_transaction::transaction_meta::TransactionConfiguration;
use solana_sysvar::clock::Clock;
use solana_transaction::{sanitized::SanitizedTransaction, versioned::VersionedTransaction};
use solana_transaction_error::TransactionError;
use solana_transaction_status::{
    map_inner_instructions, parse_ui_inner_instructions, UiInnerInstructions,
};
use std::sync::Arc;

pub struct Execution {
    pub meta: TransactionMetadata,
    pub error: Option<TransactionError>,
    pub capture: Capture,
    pub writes: Accounts,
    pub fee: Option<u64>,
    pub budget: Option<TransactionConfiguration>,
}

pub fn prepare(
    fork: &Snapshot,
    tx: &mut VersionedTransaction,
    config: &Config,
    seek: bool,
) -> Result<LiteSVM> {
    let features = fork.features.runtime();
    ensure!(
        !matches!(tx.message, VersionedMessage::V1(_))
            || features.is_active(&agave_feature_set::enable_tx_v1::ID),
        "transaction v1 is inactive at this slot"
    );
    if config.replace_recent_blockhash {
        tx.message.set_recent_blockhash(fork.latest.blockhash);
    }
    let tracing = seek
        || config
            .trace
            .as_ref()
            .is_some_and(|t| t.level != Level::Summary);
    // LiteSVM's own hash queue contains only the newest hash. Check the
    // captured queue first and let the runtime validate durable nonces.
    let mut svm = LiteSVM::new_debuggable(tracing)
        .with_feature_set(features)
        .with_builtins()
        .with_precompiles()
        .with_sigverify(config.sig_verify)
        .with_blockhash_check(!fork.contains_hash(tx.message.recent_blockhash())?)
        .with_transaction_history(0);
    svm.set_latest_blockhash(fork.latest.blockhash);
    svm.set_epoch_stakes(fork.vote_stakes.iter().map(|(&key, &stake)| (key, stake)))?;
    // The executable loader consults ProgramData and Clock while populating
    // its cache. A null response must also remove any bundled test account.
    for executable in [false, true] {
        for (&key, account) in &fork.accounts {
            if account.as_ref().is_some_and(|a| a.executable) == executable {
                svm.set_account(key, account.clone().unwrap_or_default())
                    .with_context(|| format!("could not load fork account {key}"))?;
            }
        }
    }
    Ok(svm)
}

/// LiteSVM makes programs added through set_account immediately visible.
/// A real bank delays a deployment until the next slot, including for CPIs.
/// Install Agave's cache entries before executing the first instruction.
pub fn enforce_visibility(svm: &LiteSVM, tx: &SanitizedTransaction, ctx: &mut InvokeContext) {
    let slot = svm.get_sysvar::<Clock>().slot;
    for key in tx.message().account_keys().iter() {
        let Some(deployment) = super::programs::deployment(svm, key) else {
            continue;
        };
        let owner = if deployment.program_data.is_some() {
            ProgramCacheEntryOwner::LoaderV3
        } else {
            ProgramCacheEntryOwner::LoaderV4
        };
        let entry = if !deployment.deployed {
            ProgramCacheEntry::new_closed_tombstone(slot, owner)
        } else if deployment.slot >= slot {
            ProgramCacheEntry::new_delay_visibility_tombstone(
                deployment.slot,
                owner,
                Arc::default(),
            )
        } else {
            continue;
        };
        ctx.program_cache_for_tx_batch
            .replenish(*key, Arc::new(entry));
    }
}

pub fn execute(
    svm: &mut LiteSVM,
    tx: &VersionedTransaction,
    debug_port: Option<u16>,
    keep_steps: bool,
) -> Execution {
    let inspector = Inspector {
        debug_port,
        keep_steps,
        ..Inspector::default()
    };
    svm.set_invocation_inspect_callback(inspector.clone());
    let (mut meta, mut error, writes) = match svm.simulate_transaction(tx.clone()) {
        Ok(info) => {
            let writes = info
                .post_accounts
                .into_iter()
                .map(|(address, account)| {
                    let account = Account::from(account);
                    (address, (account.lamports > 0).then_some(account))
                })
                .collect();
            (info.meta, None, writes)
        }
        Err(failure) => (failure.meta, Some(failure.err), Accounts::new()),
    };
    let mut capture = std::mem::take(&mut *inspector.capture.lock().unwrap());
    capture.attach_logs(&meta.logs);
    // Current Agave preloads the payer with a filter and reports a missing
    // account as InvalidAccountForFee. LiteSVM still returns AccountNotFound.
    if error == Some(TransactionError::AccountNotFound)
        && svm
            .get_account(&tx.message.static_account_keys()[0])
            .is_none()
    {
        error = Some(TransactionError::InvalidAccountForFee);
    }
    // Fees-only transactions fail after payer validation during account load.
    // LiteSVM also returns the *calculated* fee on a failed payer check.
    let charged = capture.entered
        || matches!(
            error,
            Some(
                TransactionError::ProgramAccountNotFound
                    | TransactionError::InvalidProgramForExecution
                    | TransactionError::MaxLoadedAccountsDataSizeExceeded
            )
        );
    let fee = charged.then_some(meta.fee);
    // The budget parser only uses program IDs and instruction data, so
    // reserved account write-lock demotions have no effect on this calculation.
    let budget = tx
        .message
        .clone()
        .try_into()
        .ok()
        .and_then(|message| {
            SanitizedMessage::try_new(message, svm.accounts_db(), &Default::default()).ok()
        })
        .and_then(|message| {
            TransactionConfiguration::try_from_sanitized_message(
                &message,
                svm.get_feature_set_ref(),
            )
            .ok()
        });
    if let Some(limits) = &budget {
        // Agave caps the reported byte count when the last load crosses the
        // configured limit. LiteSVM includes the whole offending account.
        meta.loaded_accounts_data_size = meta
            .loaded_accounts_data_size
            .min(limits.loaded_accounts_data_size_limit);
    }
    Execution {
        meta,
        error,
        capture,
        writes,
        fee,
        budget,
    }
}

impl Execution {
    /// The simulation API discards all failed writes. Validators retain the
    /// fee and, when a durable nonce was accepted, its advancement.
    pub fn rollback(
        &mut self,
        svm: &LiteSVM,
        tx: &VersionedTransaction,
        keys: &AccountKeys,
    ) -> Result<()> {
        let Some(fee) = self.fee.filter(|_| self.error.is_some()) else {
            return Ok(());
        };
        let payer = tx.message.static_account_keys()[0];
        let mut account = svm.get_account(&payer).context("missing charged payer")?;
        account.lamports = account
            .lamports
            .checked_sub(fee)
            .context("invalid fee charge")?;
        self.writes
            .insert(payer, (account.lamports > 0).then_some(account));
        if svm.get_blockhash_check() {
            // An expired hash can reach fee collection only through a
            // verified AdvanceNonceAccount at instruction zero.
            let index = tx
                .message
                .instructions()
                .first()
                .and_then(|ix| ix.accounts.first())
                .context("missing durable nonce instruction")?;
            let key = keys.get(*index as usize).context("missing nonce address")?;
            let account = svm
                .accounts_db()
                .get_account(key)
                .context("missing nonce account")?;
            let data =
                solana_nonce_account::verify_nonce_account(&account, tx.message.recent_blockhash())
                    .context("invalid accepted nonce")?;
            let state = State::new_initialized(
                &data.authority,
                DurableNonce::from_blockhash(&svm.latest_blockhash()),
                svm.get_fee_structure().lamports_per_signature,
            );
            let bytes = wincode::serialize(&Versions::new(state))?;
            let mut updated = Account::from(account);
            if key == &payer {
                updated.lamports -= fee;
            }
            updated.data = bytes;
            self.writes.insert(*key, Some(updated));
        }
        Ok(())
    }

    pub fn response(
        &self,
        config: &Config,
        fork: &Snapshot,
        keys: &AccountKeys,
        loaded: &LoadedAddresses,
    ) -> Result<Value> {
        let pre = View {
            fork: &fork.accounts,
            writes: &Accounts::new(),
        };
        let post = View {
            fork: &fork.accounts,
            writes: &self.writes,
        };
        let accounts = if let Some(a) = &config.accounts {
            Some(if self.error.is_some() {
                vec![Value::Null; a.addresses.len()]
            } else {
                post.encoded(
                    &a.addresses,
                    a.encoding.unwrap_or(UiAccountEncoding::Base64),
                    None,
                    Some(&self.capture.transient),
                )?
            })
        } else {
            None
        };
        let meta = &self.meta;
        let inner = (config.inner_instructions && self.capture.entered).then(|| {
            map_inner_instructions(meta.inner_instructions.clone())
                .map(|ix| match config.inner_instructions_encoding {
                    InnerEncoding::JsonParsed => parse_ui_inner_instructions(ix, keys),
                    InnerEncoding::Json => UiInnerInstructions::from(ix),
                })
                .collect::<Vec<_>>()
        });
        let returned = &meta.return_data;
        let balances = self.error != Some(TransactionError::SignatureFailure);
        Ok(json!({
            "context": fork.context,
            "value":{
                "err":self.error, "logs":meta.logs, "accounts":accounts,
                "unitsConsumed":meta.compute_units_consumed, "fee":self.fee,
                "loadedAccountsDataSize":meta.loaded_accounts_data_size,
                "innerInstructions":inner,
                "loadedAddresses":{
                    "writable":loaded.writable.iter().map(ToString::to_string).collect::<Vec<_>>(),
                    "readonly":loaded.readonly.iter().map(ToString::to_string).collect::<Vec<_>>()
                },
                "returnData":(!returned.data.is_empty()).then(|| json!({
                    "programId":returned.program_id.to_string(), "data":[BASE64.encode(&returned.data),"base64"]
                })),
                "replacementBlockhash":config.replace_recent_blockhash.then_some(&fork.latest),
                "preBalances":balances.then(|| pre.balances(keys)), "postBalances":balances.then(|| post.balances(keys)),
                "preTokenBalances":balances.then(|| pre.tokens(keys)), "postTokenBalances":balances.then(|| post.tokens(keys)),
            }
        }))
    }
}
