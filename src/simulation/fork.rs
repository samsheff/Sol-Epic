//! Discovery reads are disposable. The only account bytes handed to the VM
//! come from the final read, which must cover its own dependency closure.
use super::wire::{
    decode_transaction, encode_transaction, Commitment, Config, Encoding, UiAccount,
};
use crate::solana_rpc::SolanaRpc;
use agave_feature_set::FeatureSet;
use anyhow::{anyhow, bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use serde_with::{serde_as, DisplayFromStr, TryFromInto};
use solana_account::Account;
use solana_address::Address;
use solana_address_lookup_table_interface::{error::AddressLookupError, state::AddressLookupTable};
use solana_clock::{MAX_PROCESSING_AGE, MAX_TRANSACTION_FORWARDING_DELAY};
use solana_hash::Hash;
use solana_loader_v3_interface::state::UpgradeableLoaderState;
use solana_message::v0::LoadedAddresses;
use solana_sdk_ids::{address_lookup_table, bpf_loader_upgradeable, feature, sysvar};
#[allow(deprecated)]
use solana_sysvar::{
    clock::Clock, epoch_schedule::EpochSchedule, recent_blockhashes::RecentBlockhashes, rent::Rent,
    slot_hashes::SlotHashes,
};
use solana_transaction::versioned::VersionedTransaction;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::{BufReader, BufWriter, Write},
    path::Path,
    sync::Arc,
};
use tokio::sync::Mutex;

pub type Accounts = BTreeMap<Address, Option<Account>>;
pub(super) const SYSVARS: [Address; 9] = [
    sysvar::clock::ID,
    sysvar::rent::ID,
    sysvar::epoch_schedule::ID,
    sysvar::epoch_rewards::ID,
    sysvar::fees::ID,
    sysvar::last_restart_slot::ID,
    sysvar::recent_blockhashes::ID,
    sysvar::stake_history::ID,
    sysvar::slot_hashes::ID,
];
const BANK_LIMIT: usize = 96 * 1024 * 1024;
const SIMULATION_MAX_AGE: usize = MAX_PROCESSING_AGE - MAX_TRANSACTION_FORWARDING_DELAY;

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ContextSlot {
    pub slot: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub api_version: Option<String>,
}

#[derive(Deserialize)]
struct Response<T> {
    context: ContextSlot,
    value: T,
}

#[serde_as]
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Blockhash {
    #[serde_as(as = "DisplayFromStr")]
    pub blockhash: Hash,
    pub last_valid_block_height: u64,
}

#[serde_as]
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Features {
    pub slot: u64,
    #[serde(default)]
    pub known_only: bool,
    #[serde_as(as = "BTreeMap<DisplayFromStr, _>")]
    pub active: BTreeMap<Address, u64>,
}

impl Features {
    pub fn runtime(&self) -> FeatureSet {
        FeatureSet::new(
            self.active
                .iter()
                .map(|(&key, &slot)| (key, slot))
                .collect(),
            FeatureSet::default()
                .inactive()
                .iter()
                .filter(|k| !self.active.contains_key(*k))
                .copied()
                .collect(),
        )
    }
}

#[serde_as]
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Snapshot {
    pub version: u32,
    pub context: ContextSlot,
    pub commitment: Commitment,
    pub transaction: String,
    /// Landing slot from getTransaction. The bank used for replay is context.slot.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub original_transaction_slot: Option<u64>,
    pub config: Config,
    pub latest: Blockhash,
    pub features: Features,
    #[serde_as(as = "BTreeMap<DisplayFromStr, _>")]
    pub vote_stakes: BTreeMap<Address, u64>,
    #[serde_as(as = "BTreeMap<DisplayFromStr, Option<TryFromInto<UiAccount>>>")]
    pub accounts: Accounts,
}

impl Snapshot {
    pub fn read(path: &Path) -> Result<Self> {
        let file = File::open(path).with_context(|| format!("open {}", path.display()))?;
        ensure!(
            file.metadata()?.len() <= 2 * BANK_LIMIT as u64,
            "snapshot too large"
        );
        let snapshot: Self =
            serde_json::from_reader(BufReader::new(file)).context("invalid snapshot")?;
        ensure!(snapshot.version == 1, "unsupported snapshot schema");
        snapshot.check_bank()?;
        let tx = decode_transaction(&snapshot.transaction, Encoding::Base64)?;
        snapshot.config.validate_for(&tx)?;
        snapshot.validate_request(&tx, &snapshot.config)?;
        Ok(snapshot)
    }

    pub fn write(
        &self,
        path: &Path,
        tx: &VersionedTransaction,
        config: &Config,
        original_slot: Option<u64>,
    ) -> Result<()> {
        // A replay may use another transaction or different tracing options.
        let mut output = BufWriter::new(File::create(path)?);
        let mut doc = serde_json::to_value(self)?;
        doc["transaction"] = json!(encode_transaction(tx)?);
        if let Some(slot) = original_slot {
            doc["originalTransactionSlot"] = json!(slot);
        } else {
            doc.as_object_mut()
                .context("invalid snapshot")?
                .remove("originalTransactionSlot");
        }
        doc["config"] = serde_json::to_value(config)?;
        serde_json::to_writer(&mut output, &doc)?;
        output.flush()?;
        Ok(())
    }

    fn check_bank(&self) -> Result<()> {
        ensure!(
            self.accounts.len() <= 800 && data_size(&self.accounts) <= BANK_LIMIT,
            "snapshot exceeds fork limits"
        );
        let (clock, schedule) = bank_clock(&self.accounts, self.context.slot)?;
        ensure!(
            schedule.get_epoch(self.features.slot) == clock.epoch,
            "feature accounts came from another epoch"
        );
        ensure!(
            self.features
                .active
                .values()
                .all(|&s| s <= self.context.slot),
            "snapshot contains future feature activations"
        );
        ensure!(
            self.latest.blockhash == recent_hashes(&self.accounts)?[0],
            "snapshot blockhash disagrees with the bank sysvar"
        );
        Ok(())
    }

    pub fn validate_request(&self, tx: &VersionedTransaction, config: &Config) -> Result<()> {
        ensure!(
            self.context.slot >= config.min_context_slot,
            "minimum context slot not reached"
        );
        ensure!(
            self.commitment == config.commitment,
            "commitment differs from the recorded snapshot"
        );
        let keys = initial_keys(tx, config);
        let needed = dependencies(tx, &self.accounts, keys, self.context.slot)?;
        for key in needed {
            ensure!(
                self.accounts.contains_key(&key),
                "snapshot does not cover account {key}. Capture this transaction from RPC"
            );
        }
        Ok(())
    }

    pub fn contains_hash(&self, hash: &Hash) -> Result<bool> {
        // Agave simulation reserves forwarding time for the leader. The
        // inclusive age limit differs from normal bank processing.
        Ok(recent_hashes(&self.accounts)?
            .iter()
            .take(SIMULATION_MAX_AGE + 1)
            .any(|h| h == hash))
    }
}

fn data_size(accounts: &Accounts) -> usize {
    accounts
        .values()
        .flatten()
        .map(|account| account.data.len())
        .sum()
}

fn required<'a>(accounts: &'a Accounts, key: &Address) -> Result<&'a Account> {
    accounts
        .get(key)
        .and_then(Option::as_ref)
        .with_context(|| format!("missing sysvar {key}"))
}

pub fn rent(accounts: &Accounts) -> Result<Rent> {
    let account = required(accounts, &sysvar::rent::ID)?;
    ensure!(
        account.owner == sysvar::ID && !account.executable,
        "invalid Rent sysvar"
    );
    let rent: Rent = wincode::deserialize(&account.data).context("invalid Rent sysvar")?;
    ensure!(
        rent.try_minimum_balance(0).is_some(),
        "invalid rent parameters"
    );
    Ok(rent)
}

#[allow(deprecated)]
fn recent_hashes(accounts: &Accounts) -> Result<Vec<Hash>> {
    let hashes: RecentBlockhashes =
        wincode::deserialize(&required(accounts, &sysvar::recent_blockhashes::ID)?.data)?;
    ensure!(
        !hashes.is_empty() && hashes.len() <= 150,
        "invalid recent blockhashes sysvar"
    );
    Ok(hashes.iter().map(|entry| entry.blockhash).collect())
}

fn bank_clock(accounts: &Accounts, slot: u64) -> Result<(Clock, EpochSchedule)> {
    for key in SYSVARS {
        let account = required(accounts, &key)?;
        ensure!(
            account.owner == sysvar::ID && !account.executable,
            "invalid sysvar {key}"
        );
    }
    rent(accounts)?;
    let clock: Clock = wincode::deserialize(&required(accounts, &sysvar::clock::ID)?.data)?;
    let schedule: EpochSchedule =
        wincode::deserialize(&required(accounts, &sysvar::epoch_schedule::ID)?.data)?;
    ensure!(
        clock.slot == slot,
        "Clock slot {} disagrees with RPC slot {slot}",
        clock.slot
    );
    ensure!(
        (32..=1 << 62).contains(&schedule.slots_per_epoch)
            && schedule
                == EpochSchedule::custom(
                    schedule.slots_per_epoch,
                    schedule.leader_schedule_slot_offset,
                    schedule.warmup
                )
            && schedule.get_epoch(slot) == clock.epoch,
        "invalid epoch schedule or clock"
    );
    Ok((clock, schedule))
}

fn initial_keys(tx: &VersionedTransaction, config: &Config) -> BTreeSet<Address> {
    let mut keys: BTreeSet<_> = tx.message.static_account_keys().iter().copied().collect();
    keys.extend(SYSVARS);
    for table in tx.message.address_table_lookups().unwrap_or_default() {
        keys.insert(table.account_key);
    }
    if let Some(request) = &config.accounts {
        keys.extend(request.addresses.iter().copied());
    }
    keys
}

/// Resolve every table at the bank slot, using Solana's warmup and
/// deactivation rules. Never construct a partial set of message keys.
pub fn loaded_addresses(
    tx: &VersionedTransaction,
    accounts: &Accounts,
    slot: u64,
) -> Result<LoadedAddresses> {
    let mut loaded = LoadedAddresses::default();
    let lookups = tx.message.address_table_lookups().unwrap_or_default();
    if lookups.is_empty() {
        return Ok(loaded);
    }
    let hashes: SlotHashes =
        wincode::deserialize(&required(accounts, &sysvar::slot_hashes::ID)?.data)?;
    for lookup in lookups {
        let key = lookup.account_key;
        let resolve = || -> Result<LoadedAddresses, AddressLookupError> {
            let account = accounts
                .get(&key)
                .and_then(Option::as_ref)
                .ok_or(AddressLookupError::LookupTableAccountNotFound)?;
            if account.owner != address_lookup_table::ID {
                return Err(AddressLookupError::InvalidAccountOwner);
            }
            let table = AddressLookupTable::deserialize(&account.data)
                .map_err(|_| AddressLookupError::InvalidAccountData)?;
            Ok(LoadedAddresses {
                writable: table.lookup(slot, &lookup.writable_indexes, &hashes)?,
                readonly: table.lookup(slot, &lookup.readonly_indexes, &hashes)?,
            })
        };
        let addresses =
            resolve().with_context(|| format!("invalid transaction lookup table {key}"))?;
        loaded.writable.extend(addresses.writable);
        loaded.readonly.extend(addresses.readonly);
    }
    Ok(loaded)
}

fn dependencies(
    tx: &VersionedTransaction,
    accounts: &Accounts,
    mut keys: BTreeSet<Address>,
    slot: u64,
) -> Result<BTreeSet<Address>> {
    let loaded = loaded_addresses(tx, accounts, slot)?;
    keys.extend(loaded.writable);
    keys.extend(loaded.readonly);
    let mut extra = Vec::new();
    for key in &keys {
        let Some(Some(account)) = accounts.get(key) else {
            continue;
        };
        if account.owner == bpf_loader_upgradeable::ID {
            if let Ok(UpgradeableLoaderState::Program {
                programdata_address,
            }) = wincode::deserialize(&account.data)
            {
                extra.push(programdata_address);
            }
        }
        if let Some(mint) = super::balances::token_mint(account) {
            extra.push(mint);
        }
    }
    keys.extend(extra);
    Ok(keys)
}

#[derive(Clone)]
pub struct Upstream {
    rpc: SolanaRpc,
    features: Arc<Mutex<Option<(Commitment, Features)>>>,
}

impl Upstream {
    pub fn new(url: &str) -> Result<Self> {
        Ok(Self {
            rpc: SolanaRpc::new(url)?,
            features: Default::default(),
        })
    }

    pub async fn transaction(
        &self,
        signature: &str,
        commitment: Commitment,
    ) -> Result<(String, u64)> {
        ensure!(
            signature.len() <= 88 && bs58::decode(signature).into_vec()?.len() == 64,
            "invalid signature"
        );
        ensure!(
            commitment != Commitment::Processed,
            "getTransaction requires confirmed or finalized"
        );
        let result: Value = self
            .rpc
            .call(
                "getTransaction",
                json!([signature, {
                    "commitment":commitment,"encoding":"base64","maxSupportedTransactionVersion":1
                }]),
            )
            .await?;
        ensure!(
            result["transaction"][1] == "base64",
            "transaction was not found or is not base64"
        );
        let slot = result["slot"]
            .as_u64()
            .context("missing transaction slot")?;
        Ok((
            result["transaction"][0]
                .as_str()
                .context("invalid transaction response")?
                .to_owned(),
            slot,
        ))
    }

    pub async fn latest(
        &self,
        commitment: Commitment,
        min_slot: u64,
    ) -> Result<(ContextSlot, Blockhash)> {
        let result: Response<Blockhash> = self
            .rpc
            .call(
                "getLatestBlockhash",
                json!([{
                    "commitment":commitment, "minContextSlot":min_slot
                }]),
            )
            .await?;
        ensure!(
            result.context.slot >= min_slot,
            "upstream did not honor minContextSlot"
        );
        Ok((result.context, result.value))
    }

    pub(super) async fn batch(
        &self,
        keys: Vec<Address>,
        commitment: Commitment,
        min_slot: u64,
    ) -> Result<(ContextSlot, Accounts)> {
        let result: Response<Vec<Option<UiAccount>>> = self
            .rpc
            .call(
                "getMultipleAccounts",
                json!([
                    keys.iter().map(Address::to_string).collect::<Vec<_>>(),
                    {"encoding":"base64","commitment":commitment,"minContextSlot":min_slot}
                ]),
            )
            .await?;
        ensure!(
            result.context.slot >= min_slot,
            "upstream did not honor minContextSlot"
        );
        ensure!(
            result.value.len() == keys.len(),
            "incomplete getMultipleAccounts response"
        );
        let mut accounts = Accounts::new();
        for (key, value) in keys.into_iter().zip(result.value) {
            let account = value
                .map(Account::try_from)
                .transpose()
                .with_context(|| format!("invalid RPC account {key}"))?;
            accounts.insert(key, account);
        }
        Ok((result.context, accounts))
    }

    pub(super) async fn read_bank(
        &self,
        keys: &BTreeSet<Address>,
        commitment: Commitment,
        mut min_slot: u64,
    ) -> Result<(ContextSlot, Accounts)> {
        ensure!(keys.len() <= 800, "fork dependency set too large");
        let keys: Vec<_> = keys.iter().copied().collect();
        for _ in 0..4 {
            // The RPC caps each call at 100 keys. A minimum context slot alone
            // is *not* a pin. Refuse mixed batches even on fast-moving forks.
            let mut tasks = tokio::task::JoinSet::new();
            for chunk in keys.chunks(100) {
                let (client, chunk) = (self.clone(), chunk.to_vec());
                tasks.spawn(async move { client.batch(chunk, commitment, min_slot).await });
            }
            let mut accounts = Accounts::new();
            let mut context = None;
            let mut slots = BTreeSet::new();
            while let Some(batch) = tasks.join_next().await {
                let (bank, part) = batch??;
                slots.insert(bank.slot);
                context = Some(bank);
                accounts.extend(part);
                ensure!(
                    data_size(&accounts) <= BANK_LIMIT,
                    "fork account data exceeds 96 MiB"
                );
            }
            if slots.len() == 1 {
                return Ok((context.context("empty fork")?, accounts));
            }
            min_slot = *slots.last().context("empty fork")?;
        }
        bail!(
            "RPC could not supply all {} accounts at a single slot. Refusing a mixed fork",
            keys.len()
        )
    }

    pub async fn fee_context(&self, config: &Config) -> Result<(ContextSlot, FeatureSet)> {
        let (context, accounts) = self
            .batch(SYSVARS.to_vec(), config.commitment, config.min_context_slot)
            .await?;
        let (_, schedule) = bank_clock(&accounts, context.slot)?;
        let features = self
            .features(config.commitment, context.slot, &schedule)
            .await?;
        Ok((context, features.runtime()))
    }

    // Feature gates change at epoch boundaries. Cache only within one epoch,
    // and never activate gates newer than the selected bank.
    async fn features(
        &self,
        commitment: Commitment,
        slot: u64,
        schedule: &EpochSchedule,
    ) -> Result<Features> {
        #[derive(Deserialize)]
        struct Entry {
            pubkey: String,
            account: UiAccount,
        }
        let epoch = schedule.get_epoch(slot);
        let mut cache = self.features.lock().await;
        if let Some((_, features)) = cache.as_ref().filter(|(level, v)| {
            *level == commitment
                && schedule.get_epoch(v.slot) == epoch
                && v.active.values().all(|&activation| activation <= slot)
        }) {
            return Ok(features.clone());
        }
        let result = self
            .rpc
            .call::<Response<Vec<Entry>>>(
                "getProgramAccounts",
                json!([
                    feature::ID.to_string(), {"encoding":"base64", "withContext":true,
                     "commitment":commitment, "minContextSlot":slot}
                ]),
            )
            .await;
        let (context, accounts, known_only) = match result {
            Ok(response) => {
                let accounts = response
                    .value
                    .into_iter()
                    .map(|entry| {
                        Ok((
                            entry.pubkey.parse()?,
                            Some(Account::try_from(entry.account)?),
                        ))
                    })
                    .collect::<Result<Accounts>>()?;
                (response.context, accounts, false)
            }
            Err(error) => {
                // Some providers disable getProgramAccounts. Reading the
                // runtime's known feature addresses still covers every gate
                // this VM implements, without guessing a cluster preset.
                let keys = FeatureSet::default().inactive().iter().copied().collect();
                let (context, accounts) = self
                    .read_bank(&keys, commitment, slot)
                    .await
                    .with_context(|| format!("could not fetch feature accounts after {error:#}"))?;
                (context, accounts, true)
            }
        };
        ensure!(
            context.slot >= slot && schedule.get_epoch(context.slot) == epoch,
            "feature accounts are not from the fork epoch. Retry the simulation"
        );
        let mut active = BTreeMap::new();
        for (key, account) in accounts {
            let Some(account) = account else { continue };
            ensure!(
                account.owner == feature::ID && !account.executable,
                "invalid feature owner"
            );
            if let Ok(Some(activation)) = wincode::deserialize::<Option<u64>>(&account.data) {
                if activation <= slot {
                    active.insert(key, activation);
                }
            }
        }
        let features = Features {
            slot: context.slot,
            active,
            known_only,
        };
        *cache = Some((commitment, features.clone()));
        Ok(features)
    }

    async fn vote_stakes(&self, commitment: Commitment) -> Result<BTreeMap<Address, u64>> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Vote {
            vote_pubkey: String,
            activated_stake: u64,
        }
        #[derive(Deserialize)]
        struct Votes {
            current: Vec<Vote>,
            delinquent: Vec<Vote>,
        }
        let votes: Votes = self
            .rpc
            .call(
                "getVoteAccounts",
                json!([{
                    "commitment": commitment, "keepUnstakedDelinquents":false
                }]),
            )
            .await?;
        votes
            .current
            .into_iter()
            .chain(votes.delinquent)
            .map(|v| Ok((v.vote_pubkey.parse()?, v.activated_stake)))
            .collect()
    }

    pub async fn capture(&self, tx: &VersionedTransaction, config: &Config) -> Result<Snapshot> {
        Ok(self.capture_inner(tx, config, false).await?.0)
    }

    /// Explicit CLI opt-in only. The validator result is independent evidence
    /// and never supplies an account, instruction or execution result to the VM.
    pub async fn capture_verified(
        &self,
        tx: &VersionedTransaction,
        config: &Config,
    ) -> Result<(Snapshot, Value)> {
        let (bank, reference) = self.capture_inner(tx, config, true).await?;
        Ok((bank, reference.context("missing validator simulation")?))
    }

    async fn reference(
        &self,
        tx: &VersionedTransaction,
        config: &Config,
        slot: u64,
    ) -> Result<Value> {
        let mut options = serde_json::to_value(config)?;
        let object = options.as_object_mut().context("invalid configuration")?;
        object.remove("trace");
        object.retain(|_, v| !v.is_null());
        object.insert("encoding".into(), json!("base64"));
        object.insert("minContextSlot".into(), json!(slot));
        let response: Value = self
            .rpc
            .call(
                "simulateTransaction",
                json!([encode_transaction(tx)?, options]),
            )
            .await?;
        ensure!(
            response["context"]["slot"]
                .as_u64()
                .is_some_and(|s| s >= slot)
                && response["value"].is_object(),
            "invalid simulateTransaction response or slot"
        );
        Ok(response)
    }

    async fn capture_inner(
        &self,
        tx: &VersionedTransaction,
        config: &Config,
        verify: bool,
    ) -> Result<(Snapshot, Option<Value>)> {
        config.validate_for(tx)?;
        let commitment = config.commitment;
        let (mut bank, mut latest) = self.latest(commitment, config.min_context_slot).await?;
        let initial = initial_keys(tx, config);
        let mut keys = initial.clone();
        let mut discovered = false;
        let mut mismatched = None;
        for _ in 0..if verify { 12 } else { 6 } {
            let read = self.read_bank(&keys, commitment, bank.slot);
            let ((context, accounts), reference) = if verify && discovered {
                let (bank, reference) =
                    tokio::try_join!(read, self.reference(tx, config, bank.slot))?;
                (bank, Some(reference))
            } else {
                (read.await?, None)
            };
            let needed = dependencies(tx, &accounts, initial.clone(), context.slot)?;
            if needed != keys || (verify && !discovered) {
                discovered = needed == keys;
                keys = needed;
                bank = context;
                continue;
            }
            if let Some(reference) = &reference {
                let slot = reference["context"]["slot"]
                    .as_u64()
                    .context("missing reference slot")?;
                if context.slot != slot {
                    mismatched = Some((context.slot, slot));
                    bank.slot = context.slot.max(slot);
                    continue;
                }
            }
            let (_, schedule) = bank_clock(&accounts, context.slot)?;
            let hashes = recent_hashes(&accounts)?;
            // Derive the *bank's* blockhash and last valid height, even if it
            // advanced since getLatestBlockhash. Skipped slots do not count.
            let Some(distance) = hashes.iter().position(|h| *h == latest.blockhash) else {
                (bank, latest) = self.latest(commitment, context.slot).await?;
                continue;
            };
            latest.blockhash = hashes[0];
            latest.last_valid_block_height = latest
                .last_valid_block_height
                .checked_add(distance as u64)
                .context("invalid block height")?;
            let features = self.features(commitment, context.slot, &schedule).await?;
            let vote_stakes = if accounts.values().flatten().any(|a| {
                const SYMBOL: &[u8] = b"sol_get_epoch_stake";
                (a.executable || a.owner == bpf_loader_upgradeable::ID)
                    && a.data.windows(SYMBOL.len()).any(|s| s == SYMBOL)
            }) {
                let stakes = self.vote_stakes(commitment).await?;
                // getVoteAccounts has no context. Bracket the read with
                // same-epoch bank reads and record that limitation in trace.
                let (after, _) = self.latest(commitment, context.slot).await?;
                ensure!(
                    schedule.get_epoch(after.slot) == schedule.get_epoch(context.slot),
                    "epoch changed while loading vote stakes. Retry the simulation"
                );
                stakes
            } else {
                BTreeMap::new()
            };
            let fork = Snapshot {
                version: 1,
                context,
                commitment,
                latest,
                accounts,
                features,
                vote_stakes,
                transaction: encode_transaction(tx)?,
                original_transaction_slot: None,
                config: config.clone(),
            };
            fork.check_bank()?;
            return Ok((fork, reference));
        }
        if let Some((local, validator)) = mismatched {
            bail!("cannot compare different slots (accounts {local}, validator {validator}). Retry with a single, consistent RPC provider");
        }
        Err(anyhow!("unstable lookup tables, program data or blockhash. Could not capture a consistent fork"))
    }
}
