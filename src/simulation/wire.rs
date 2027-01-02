//! Solana wire formats. In particular, a wire transaction includes its signature
//! vector even when signature verification is disabled, and v1 has its own layout.
use anyhow::{bail, ensure, Context, Result};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use clap::ValueEnum;
use serde::{Deserialize, Serialize};
use serde_with::{serde_as, DisplayFromStr};
use solana_account::Account;
use solana_account_decoder::UiAccountEncoding;
use solana_address::Address;
use solana_fee_structure::FeeStructure;
use solana_message::{v1::MAX_TRANSACTION_SIZE, VersionedMessage};
use solana_runtime_transaction::{
    runtime_transaction::RuntimeTransaction, transaction_meta::TransactionMeta,
};
use solana_transaction::{
    sanitized::MessageHash,
    versioned::{sanitized::SanitizedVersionedTransaction, VersionedTransaction},
};
use solana_transaction_context::{MAX_ACCOUNTS_PER_INSTRUCTION, MAX_INSTRUCTION_TRACE_LENGTH};

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum Encoding {
    #[default]
    Base58,
    Base64,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, ValueEnum, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum Commitment {
    Processed,
    Confirmed,
    #[default]
    Finalized,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, ValueEnum, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    /// Result, account changes and failure context only.
    Summary,
    /// Include the invocation tree and observed return PCs.
    Calls,
    /// Include branches, calls, syscalls and returns with decompiled statements.
    #[default]
    Path,
    /// Every instruction, register file and memory access.
    Full,
}

#[serde_as]
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct TraceOptions {
    pub level: Level,
    pub max_steps: usize,
    pub offset: usize,
    pub tail: bool,
    #[serde_as(as = "Option<DisplayFromStr>")]
    pub program_id: Option<Address>,
    pub instruction_index: Option<usize>,
    pub frame: Option<usize>,
    pub pc: Option<usize>,
}

impl Default for TraceOptions {
    fn default() -> Self {
        Self {
            level: Level::Path,
            max_steps: 2_000,
            offset: 0,
            tail: false,
            program_id: None,
            instruction_index: None,
            frame: None,
            pc: None,
        }
    }
}

#[serde_as]
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReturnedAccounts {
    #[serde_as(as = "Vec<DisplayFromStr>")]
    pub addresses: Vec<Address>,
    pub encoding: Option<UiAccountEncoding>,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum InnerEncoding {
    Json,
    #[default]
    JsonParsed,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct Config {
    pub encoding: Encoding,
    pub commitment: Commitment,
    pub min_context_slot: u64,
    pub sig_verify: bool,
    pub replace_recent_blockhash: bool,
    pub inner_instructions: bool,
    pub inner_instructions_encoding: InnerEncoding,
    pub accounts: Option<ReturnedAccounts>,
    pub trace: Option<TraceOptions>,
}

impl Config {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            !self.sig_verify || !self.replace_recent_blockhash,
            "sigVerify and replaceRecentBlockhash cannot both be true"
        );
        if let Some(accounts) = &self.accounts {
            ensure!(
                !matches!(
                    accounts.encoding,
                    Some(UiAccountEncoding::Base58 | UiAccountEncoding::Binary)
                ),
                "base58 encoding is not supported for simulated accounts"
            );
            ensure!(
                accounts.addresses.len() <= 256,
                "too many requested accounts"
            );
        }
        if let Some(trace) = &self.trace {
            ensure!(
                !trace.tail || trace.offset == 0,
                "tail cannot be used with offset"
            );
            ensure!(
                (1..=20_000).contains(&trace.max_steps),
                "maxSteps must be between 1 and 20000, use offset for more"
            );
        }
        Ok(())
    }

    pub fn validate_for(&self, tx: &VersionedTransaction) -> Result<()> {
        self.validate()?;
        if let Some(accounts) = &self.accounts {
            let count = tx.message.static_account_keys().len()
                + tx.message
                    .address_table_lookups()
                    .unwrap_or_default()
                    .iter()
                    .map(|table| table.writable_indexes.len() + table.readonly_indexes.len())
                    .sum::<usize>();
            ensure!(
                accounts.addresses.len() <= count,
                "too many requested accounts, maximum {count}"
            );
        }
        Ok(())
    }
}

pub fn decode_transaction(encoded: &str, encoding: Encoding) -> Result<VersionedTransaction> {
    ensure!(
        encoded.len() <= MAX_TRANSACTION_SIZE * 2,
        "encoded transaction too large"
    );
    let bytes = match encoding {
        Encoding::Base64 => BASE64
            .decode(encoded)
            .context("invalid base64 transaction")?,
        Encoding::Base58 => bs58::decode(encoded)
            .into_vec()
            .context("invalid base58 transaction")?,
    };
    ensure!(
        bytes.len() <= MAX_TRANSACTION_SIZE,
        "transaction exceeds {MAX_TRANSACTION_SIZE} bytes"
    );
    let tx: VersionedTransaction = wincode::deserialize_exact(&bytes).context(
        "invalid serialized Solana transaction (expected a transaction, including signatures)",
    )?;
    if !matches!(tx.message, VersionedMessage::V1(_)) {
        ensure!(
            bytes.len() <= 1232,
            "legacy/v0 transaction exceeds 1232 bytes"
        );
    }
    // RPC resolves the static runtime transaction before signature checks.
    // Reject malformed compute budgets (including duplicate limits) as
    // invalid params instead of simulating them as program failures.
    check_message_limits(&tx.message)?;
    let sanitized = SanitizedVersionedTransaction::try_from(tx.clone())
        .context("invalid transaction layout")?;
    static_transaction(sanitized)?;
    Ok(tx)
}

fn check_message_limits(message: &VersionedMessage) -> Result<()> {
    let instructions = message.instructions();
    ensure!(
        instructions.len() <= MAX_INSTRUCTION_TRACE_LENGTH
            && instructions
                .iter()
                .all(|ix| ix.accounts.len() <= MAX_ACCOUNTS_PER_INSTRUCTION),
        "transaction exceeds instruction or account limits"
    );
    Ok(())
}

type StaticTransaction = RuntimeTransaction<SanitizedVersionedTransaction>;

fn static_transaction(sanitized: SanitizedVersionedTransaction) -> Result<StaticTransaction> {
    RuntimeTransaction::<SanitizedVersionedTransaction>::try_from(
        sanitized,
        MessageHash::Compute,
        None,
    )
    .map_err(|err| anyhow::anyhow!("invalid transaction: {err}"))
}

/// Fees depend on the static message, not balances or the contents of
/// address tables. Keep the message local even on a live fork.
pub fn decode_fee_message(encoded: &str) -> Result<SanitizedVersionedTransaction> {
    ensure!(
        encoded.len() <= MAX_TRANSACTION_SIZE * 2,
        "encoded message too large"
    );
    let bytes = BASE64.decode(encoded).context("invalid base64 message")?;
    ensure!(
        bytes.len() <= MAX_TRANSACTION_SIZE,
        "transaction message too large"
    );
    let message: VersionedMessage =
        wincode::deserialize_exact(&bytes).context("invalid transaction message")?;
    ensure!(
        matches!(message, VersionedMessage::V1(_)) || bytes.len() <= 1232,
        "legacy/v0 message too large"
    );
    check_message_limits(&message)?;
    let tx = VersionedTransaction {
        signatures: vec![Default::default(); message.header().num_required_signatures as usize],
        message,
    };
    SanitizedVersionedTransaction::try_from(tx).context("invalid transaction message")
}

pub fn message_fee(
    tx: SanitizedVersionedTransaction,
    features: &agave_feature_set::FeatureSet,
) -> Option<u64> {
    let tx = static_transaction(tx).ok()?;
    let config = tx.transaction_configuration(features).ok()?;
    // Agave counts signature-verification precompiles as well as signers.
    let signatures = tx.signature_details().total_signatures();
    Some(
        signatures
            .saturating_mul(FeeStructure::default().lamports_per_signature)
            .saturating_add(config.priority_fee_lamports),
    )
}

pub fn encode_transaction(tx: &VersionedTransaction) -> Result<String> {
    Ok(BASE64.encode(wincode::serialize(tx)?))
}

/// Also used in portable snapshots, so an absent account stays distinguishable
/// from a key that was never requested. All public keys are base58 strings.
#[serde_as]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UiAccount {
    pub lamports: u64,
    #[serde_as(as = "DisplayFromStr")]
    pub owner: Address,
    pub executable: bool,
    pub rent_epoch: u64,
    pub data: (String, String),
    pub space: Option<usize>,
}

impl TryFrom<UiAccount> for Account {
    type Error = anyhow::Error;

    fn try_from(value: UiAccount) -> Result<Self> {
        let (data, encoding) = value.data;
        if encoding != "base64" {
            bail!("expected base64 account data");
        }
        let data = BASE64.decode(data).context("invalid account data")?;
        ensure!(data.len() <= 10 * 1024 * 1024, "account exceeds 10 MiB");
        ensure!(
            value.space.is_none_or(|len| len == data.len()),
            "account data length mismatch"
        );
        Ok(Self {
            lamports: value.lamports,
            owner: value.owner,
            executable: value.executable,
            rent_epoch: value.rent_epoch,
            data,
        })
    }
}

impl From<Account> for UiAccount {
    fn from(value: Account) -> Self {
        Self {
            lamports: value.lamports,
            owner: value.owner,
            executable: value.executable,
            rent_epoch: value.rent_epoch,
            space: Some(value.data.len()),
            data: (BASE64.encode(value.data), "base64".into()),
        }
    }
}
