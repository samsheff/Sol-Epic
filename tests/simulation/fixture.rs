//! A small bank with a real loader-v3 program and no network dependencies.
//! Construct the public schema independently of the CLI snapshot writer.
use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use litesvm::LiteSVM;
use serde_json::{json, Value};
use solana_account::Account;
use solana_account_decoder::{encode_ui_account, UiAccountEncoding};
use solana_address::Address;
use solana_instruction::{AccountMeta, Instruction};
use solana_loader_v3_interface::state::UpgradeableLoaderState;
use solana_message::{Message, VersionedMessage};
use solana_sdk_ids::{system_program, sysvar};
use solana_sysvar::{clock::Clock, epoch_schedule::EpochSchedule};
use solana_transaction::versioned::VersionedTransaction;
use std::{fs, path::PathBuf, process::Command};
use tempfile::TempDir;

pub const PROGRAM: Address = Address::new_from_array([1; 32]);
pub const PAYER: Address = Address::new_from_array([2; 32]);
pub const DEST: Address = Address::new_from_array([3; 32]);
pub const FUNDS: u64 = 10_000_000;
pub const ELF: &[u8] =
    include_bytes!("../../test_cases/base_sbf_addition_checker/bytecodes/addition_checker.so");

pub fn cli() -> Command {
    Command::new(env!("CARGO_BIN_EXE_sol-azy"))
}

pub fn encoded(account: &Account, key: &Address) -> Value {
    json!(encode_ui_account(
        key,
        account,
        UiAccountEncoding::Base64,
        None,
        None
    ))
}

pub fn message(message: VersionedMessage) -> String {
    let tx = VersionedTransaction {
        signatures: vec![Default::default(); message.header().num_required_signatures as usize],
        message,
    };
    BASE64.encode(wincode::serialize(&tx).unwrap())
}

pub fn wire(ixs: &[Instruction]) -> String {
    message(VersionedMessage::Legacy(Message::new(ixs, Some(&PAYER))))
}

pub fn check(data: Vec<u8>) -> Instruction {
    Instruction::new_with_bytes(PROGRAM, &data, vec![])
}

pub fn sum(a: u32, b: u32) -> Instruction {
    check([a.to_le_bytes(), b.to_le_bytes()].concat())
}

pub fn transfer(amount: u64) -> Instruction {
    let mut data = 2u32.to_le_bytes().to_vec();
    data.extend(amount.to_le_bytes());
    Instruction::new_with_bytes(
        system_program::ID,
        &data,
        vec![AccountMeta::new(PAYER, true), AccountMeta::new(DEST, false)],
    )
}

pub struct Bank {
    pub dir: TempDir,
    pub file: PathBuf,
    pub data: Value,
    pub programdata: Address,
}

impl Bank {
    pub fn new() -> Self {
        let mut svm = LiteSVM::new();
        svm.add_program(PROGRAM, ELF).unwrap();
        let UpgradeableLoaderState::Program {
            programdata_address,
        } = wincode::deserialize(&svm.get_account(&PROGRAM).unwrap().data).unwrap()
        else {
            panic!()
        };
        // ProgramData becomes visible one slot after deployment.
        let mut clock: Clock = svm.get_sysvar();
        clock.slot += 1;
        clock.epoch = svm.get_sysvar::<EpochSchedule>().get_epoch(clock.slot);
        svm.set_sysvar(&clock);
        let mut accounts = json!({});
        for key in [
            sysvar::clock::ID,
            sysvar::rent::ID,
            sysvar::epoch_schedule::ID,
            sysvar::epoch_rewards::ID,
            sysvar::fees::ID,
            sysvar::last_restart_slot::ID,
            sysvar::recent_blockhashes::ID,
            sysvar::stake_history::ID,
            sysvar::slot_hashes::ID,
            system_program::ID,
            PROGRAM,
            programdata_address,
        ] {
            accounts[key.to_string()] = encoded(&svm.get_account(&key).unwrap(), &key);
        }
        let payer = Account {
            lamports: FUNDS,
            rent_epoch: u64::MAX,
            ..Account::default()
        };
        accounts[PAYER.to_string()] = encoded(&payer, &PAYER);
        accounts[DEST.to_string()] = Value::Null;
        let active = svm
            .get_feature_set_ref()
            .active()
            .iter()
            .map(|(key, slot)| (key.to_string(), *slot))
            .collect::<std::collections::BTreeMap<_, _>>();
        let data = json!({
            "version":1,
            "context":{"slot":clock.slot},
            "commitment":"finalized",
            "transaction":wire(&[sum(1330,7)]),
            "config":{"encoding":"base64","replaceRecentBlockhash":true,"innerInstructions":true},
            "latest":{"blockhash":svm.latest_blockhash().to_string(),"lastValidBlockHeight":9000},
            "features":{"slot":clock.slot,"active":active},
            "voteStakes":{}, "accounts":accounts
        });
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("snapshot.json");
        let bank = Self {
            dir,
            file,
            data,
            programdata: programdata_address,
        };
        bank.save();
        bank
    }

    pub fn save(&self) {
        fs::write(&self.file, serde_json::to_vec(&self.data).unwrap()).unwrap();
    }

    pub fn command(&self, cmd: &str) -> Command {
        let mut command = cli();
        command.arg(cmd).arg("--snapshot").arg(&self.file);
        command
    }

    pub fn simulate(&self, args: &[&str]) -> Value {
        let output = self
            .command("simulate")
            .arg("--json")
            .args(args)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice(&output.stdout).unwrap()
    }

    pub fn simulate_ixs(&self, ixs: &[Instruction]) -> Value {
        self.simulate(&["--transaction", &wire(ixs), "--replace-recent-blockhash"])
    }
}
