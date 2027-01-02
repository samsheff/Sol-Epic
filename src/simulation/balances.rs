use super::fork::Accounts;
use anyhow::{ensure, Context, Result};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use solana_account::Account;
use solana_account_decoder::{
    encode_ui_account,
    parse_account_data::{AccountAdditionalDataV3, SplTokenAdditionalDataV2},
    parse_token::{
        get_token_account_mint, is_known_spl_token_id, parse_token_v3, real_number_string_trimmed,
        token_amount_to_ui_amount_v3, TokenAccountType, UiTokenAccount,
    },
    UiAccountEncoding, UiDataSliceConfig, MAX_BASE58_BYTES,
};
use solana_address::Address;
use solana_message::AccountKeys;
use solana_sysvar::clock::Clock;
use spl_token_2022_interface::{
    extension::{
        interest_bearing_mint::InterestBearingConfig, scaled_ui_amount::ScaledUiAmountConfig,
        BaseStateWithExtensions, StateWithExtensions,
    },
    state::{Account as TokenAccount, Mint},
};

pub fn token_mint(account: &Account) -> Option<Address> {
    if is_known_spl_token_id(&account.owner) && !account.executable {
        get_token_account_mint(&account.data)
    } else {
        None
    }
}

/// Only writable accounts are returned by the VM. The fork supplies the rest,
/// including read-only mints that may not be explicit transaction accounts.
pub struct View<'a> {
    pub fork: &'a Accounts,
    pub writes: &'a Accounts,
}

impl View<'_> {
    pub fn get(&self, key: &Address) -> Option<&Account> {
        self.writes
            .get(key)
            .or_else(|| self.fork.get(key))?
            .as_ref()
    }

    pub fn balances(&self, keys: &AccountKeys) -> Vec<u64> {
        keys.iter()
            .map(|k| self.get(k).map_or(0, |a| a.lamports))
            .collect()
    }

    fn mint_info(&self, account: &Account) -> Option<SplTokenAdditionalDataV2> {
        let mint = self.get(&token_mint(account)?)?;
        if mint.owner != account.owner {
            return None;
        }
        self.mint_details(mint).map(|(_, info)| info)
    }

    fn mint_details(&self, mint: &Account) -> Option<(u64, SplTokenAdditionalDataV2)> {
        let mint = StateWithExtensions::<Mint>::unpack(&mint.data).ok()?;
        let clock = self.get(&solana_sdk_ids::sysvar::clock::ID)?;
        let now = wincode::deserialize::<Clock>(&clock.data)
            .ok()?
            .unix_timestamp;
        Some((
            mint.base.supply,
            SplTokenAdditionalDataV2 {
                decimals: mint.base.decimals,
                interest_bearing_config: mint
                    .get_extension::<InterestBearingConfig>()
                    .ok()
                    .map(|c| (*c, now)),
                scaled_ui_amount_config: mint
                    .get_extension::<ScaledUiAmountConfig>()
                    .ok()
                    .map(|c| (*c, now)),
            },
        ))
    }

    pub fn token_amount(&self, key: &Address, supply: bool) -> Result<Value> {
        let account = self.get(key).context("could not find account")?;
        ensure!(
            is_known_spl_token_id(&account.owner) && !account.executable,
            "invalid SPL Token owner"
        );
        let (amount, data) = if supply {
            self.mint_details(account).context("invalid token mint")?
        } else {
            let token = StateWithExtensions::<TokenAccount>::unpack(&account.data)
                .map_err(|_| anyhow::anyhow!("invalid token account"))?;
            let data = self
                .mint_info(account)
                .context("missing or invalid token mint")?;
            (token.base.amount, data)
        };
        Ok(json!(token_amount_to_ui_amount_v3(amount, &data)))
    }

    pub fn encoded(
        &self,
        keys: &[Address],
        encoding: UiAccountEncoding,
        slice: Option<UiDataSliceConfig>,
        transient: Option<&Accounts>,
    ) -> Result<Vec<Value>> {
        let get = |key: &Address| {
            transient
                .and_then(|map| map.get(key))
                .and_then(Option::as_ref)
                .or_else(|| self.get(key))
        };
        // Check the total before allocating, including repeated addresses.
        let mut bytes = 0;
        for key in keys {
            let Some(account) = get(key) else {
                continue;
            };
            let len = account.data.len();
            let sliced = slice.map_or(len, |s| s.length.min(len.saturating_sub(s.offset)));
            if matches!(
                encoding,
                UiAccountEncoding::Binary | UiAccountEncoding::Base58
            ) {
                ensure!(
                    sliced <= MAX_BASE58_BYTES,
                    "account data exceeds 128 bytes for base58, use base64"
                );
            }
            bytes += if encoding == UiAccountEncoding::JsonParsed {
                len
            } else {
                sliced
            };
            ensure!(
                bytes <= 64 * 1024 * 1024,
                "requested account data exceeds 64 MiB"
            );
        }
        Ok(keys
            .iter()
            .map(|key| {
                let Some(account) = get(key) else {
                    return Value::Null;
                };
                let additional =
                    (encoding == UiAccountEncoding::JsonParsed).then(|| AccountAdditionalDataV3 {
                        spl_token_additional_data: self.mint_info(account),
                    });
                json!(encode_ui_account(key, account, encoding, additional, slice))
            })
            .collect())
    }

    fn token(&self, account: &Account) -> Option<UiTokenAccount> {
        let mint = self.get(&token_mint(account)?)?;
        if mint.owner != account.owner {
            return None;
        }
        let mint = StateWithExtensions::<Mint>::unpack(&mint.data).ok()?;
        // Agave's transaction balances always use the raw token amount,
        // even for interest-bearing mints with adjusted UI display amounts.
        let info = SplTokenAdditionalDataV2::with_decimals(mint.base.decimals);
        let TokenAccountType::Account(token) = parse_token_v3(&account.data, Some(&info)).ok()?
        else {
            return None;
        };
        Some(token)
    }

    pub fn tokens(&self, keys: &AccountKeys) -> Vec<Value> {
        keys.iter()
            .enumerate()
            .filter_map(|(index, key)| {
                let account = self.get(key)?;
                let token = self.token(account)?;
                Some(json!({
                    "accountIndex":index, "mint":token.mint, "owner":token.owner,
                    "programId":account.owner.to_string(), "uiTokenAmount":token.token_amount
                }))
            })
            .collect()
    }

    pub fn changes_from(&self, baseline: &Accounts) -> Vec<Value> {
        let pre = View {
            fork: self.fork,
            writes: baseline,
        };
        self.writes.iter().filter_map(|(key, after)| {
            let before = pre.get(key);
            let after = after.as_ref();
            if before == after { return None }
            let old = before.map_or(&[][..], |a| &a.data[..]);
            let new = after.map_or(&[][..], |a| &a.data[..]);
            let first = old.iter().zip(new).position(|(a,b)| a != b)
                .or_else(|| (old.len() != new.len()).then_some(old.len().min(new.len())));
            let describe = |account: &Account| json!({
                "owner":account.owner.to_string(), "lamports":account.lamports,
                "executable":account.executable, "rentEpoch":account.rent_epoch,
                "dataLength":account.data.len(), "dataSha256":hex::encode(Sha256::digest(&account.data))
            });
            let delta = i128::from(after.map_or(0, |a| a.lamports))
                - i128::from(before.map_or(0, |a| a.lamports));
            let mut change = json!({
                "address":key.to_string(), "lamportDelta":delta.to_string(),
                "before":before.map(describe), "after":after.map(describe),
                "firstDataChange":first.map(|i| json!({
                    "offset":i,
                    "beforeHex":hex::encode(&old[i..old.len().min(i+32)]),
                    "afterHex":hex::encode(&new[i..new.len().min(i+32)])
                }))
            });
            let old_token = before.and_then(|a| pre.token(a));
            let new_token = after.and_then(|a| self.token(a));
            if old_token.is_some() || new_token.is_some() {
                change["token"] = json!({"before":old_token, "after":new_token});
                // A closed account may be reopened for another mint in a
                // single transaction. Never subtract quantities across mints.
                if let Some((amount, ui)) = token_delta(old_token.as_ref(), new_token.as_ref()) {
                    change["token"]["amountDelta"] = json!(amount.to_string());
                    change["token"]["uiAmountDelta"] = json!(ui);
                }
            }
            Some(change)
        }).collect()
    }
}

fn token_delta(
    before: Option<&UiTokenAccount>,
    after: Option<&UiTokenAccount>,
) -> Option<(i128, String)> {
    let decimals = before.or(after)?.token_amount.decimals;
    if let (Some(a), Some(b)) = (before, after) {
        if a.mint != b.mint || a.token_amount.decimals != b.token_amount.decimals {
            return None;
        }
    }
    let amount = |token: Option<&UiTokenAccount>| {
        token
            .map_or(Some(0), |t| t.token_amount.amount.parse::<u64>().ok())
            .map(i128::from)
    };
    let delta = amount(after)? - amount(before)?;
    let mut ui = real_number_string_trimmed(delta.unsigned_abs() as u64, decimals);
    if delta < 0 {
        ui.insert(0, '-');
    }
    Some((delta, ui))
}
