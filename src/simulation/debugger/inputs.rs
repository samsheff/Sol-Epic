//! Record the VM's ABI layout at entry, before the program can overwrite r1,
//! r2 or a serialized data length. Inspect values from the paused interpreter,
//! including any writes by earlier instructions and nested calls.
use super::Remote;
use anyhow::{ensure, Context, Result};
use solana_address::Address;
use solana_sbpf::ebpf::{MM_INPUT_START, MM_REGION_SIZE};
use solana_transaction_context::{MAX_ACCOUNT_DATA_GROWTH_PER_INSTRUCTION, MAX_ACCOUNT_DATA_LEN};

struct Account {
    key: Address,
    signer: bool,
    writable: bool,
    owner: u64,
    data: u64,
    original_len: u64,
    index: usize,
}

pub struct Inputs {
    data: u64,
    len: u64,
    accounts: Vec<Account>,
    positions: Vec<usize>,
}

fn word(bytes: &[u8]) -> Result<u64> {
    Ok(u64::from_le_bytes(bytes.try_into()?))
}

fn slice(remote: &mut Remote, base: u64, len: u64, offset: u64, size: Option<u64>) -> Result<()> {
    let available = len
        .checked_sub(offset)
        .context("offset exceeds data length")?;
    let size = size.unwrap_or(available.min(256));
    ensure!(
        size <= available && size <= 256,
        "read exceeds data length or 256 bytes"
    );
    if size > 0 {
        remote.dump(base + offset, size as usize)?;
    }
    Ok(())
}

impl Inputs {
    pub fn read(remote: &mut Remote, key: Address, regs: &[u64; 12], legacy: bool) -> Result<Self> {
        let data = regs[2];
        ensure!(
            regs[1] == MM_INPUT_START
                && (MM_INPUT_START + 16..MM_INPUT_START + MM_REGION_SIZE).contains(&data),
            "unexpected Solana entry registers"
        );
        let len = word(&remote.memory(data - 8, 8)?)?;
        ensure!(
            len <= 10_240 && remote.memory(data + len, 32)? == key.as_ref(),
            "unexpected instruction data layout"
        );
        let count = word(&remote.memory(MM_INPUT_START, 8)?)? as usize;
        ensure!(count <= 256, "invalid account count");
        let mut cursor = MM_INPUT_START + 8;
        let mut accounts = Vec::new();
        let mut positions = Vec::with_capacity(count);
        for index in 0..count {
            ensure!(cursor < data - 8, "incomplete account input");
            let marker = remote.memory(cursor, 1)?[0];
            if marker != u8::MAX {
                let position = *positions
                    .get(marker as usize)
                    .context("invalid duplicate account")?;
                positions.push(position);
                cursor += if legacy { 1 } else { 8 };
                continue;
            }
            let header_len = if legacy { 51 } else { 88 };
            ensure!(cursor + header_len <= data - 8, "invalid account header");
            let header = remote.memory(cursor, header_len as usize)?;
            let original_len = word(&header[header.len() - 8..])?;
            ensure!(
                original_len <= MAX_ACCOUNT_DATA_LEN,
                "invalid account length"
            );
            let addr = cursor + header_len;
            let start = if legacy { 3 } else { 8 };
            positions.push(accounts.len());
            accounts.push(Account {
                key: Address::try_from(&header[start..start + 32])?,
                signer: header[1] == 1,
                writable: header[2] == 1,
                owner: if legacy {
                    addr + original_len
                } else {
                    cursor + 40
                },
                data: addr,
                original_len,
                index,
            });
            cursor = if legacy {
                addr + original_len + 32 + 1 + 8
            } else {
                (addr + original_len + MAX_ACCOUNT_DATA_GROWTH_PER_INSTRUCTION as u64)
                    .next_multiple_of(8)
                    + 8
            };
        }
        ensure!(
            cursor == data - 8,
            "account boundaries disagree with instruction address"
        );
        Ok(Self {
            data,
            len,
            accounts,
            positions,
        })
    }

    pub fn instruction(&self, remote: &mut Remote, offset: u64, size: Option<u64>) -> Result<()> {
        eprintln!(
            "  Instruction data   {} bytes at {:#x}",
            self.len, self.data
        );
        slice(remote, self.data, self.len, offset, size)
    }

    pub fn show(
        &self,
        remote: &mut Remote,
        selected: Option<usize>,
        offset: u64,
        size: Option<u64>,
    ) -> Result<()> {
        if let Some(i) = selected {
            ensure!(
                i < self.positions.len(),
                "account index outside this invocation"
            );
        } else {
            eprintln!(
                "  {} instruction accounts (zero-based)",
                self.positions.len()
            );
        }
        for (index, &position) in self.positions.iter().enumerate() {
            if selected.is_some_and(|i| i != index) {
                continue;
            }
            let account = &self.accounts[position];
            if selected.is_none() && index != account.index {
                eprintln!("  [{index}] {}  same as [{}]", account.key, account.index);
                continue;
            }
            let header = remote.memory(account.data - 16, 16)?;
            let lamports = word(&header[..8])?;
            let len = word(&header[8..])?;
            let role = if account.writable { "write" } else { "read" };
            let signer = if account.signer { " signer" } else { "" };
            eprintln!(
                "  [{index}] {}  {role}{signer}  {lamports} lamports  {len} bytes at {:#x}",
                account.key, account.data
            );
            if selected.is_some() {
                let owner = Address::try_from(&remote.memory(account.owner, 32)?[..])?;
                eprintln!("      owner {owner}");
                // The program can change its serialized length before the
                // runtime checks realloc. Never assume extra bytes are mapped.
                if len > account.original_len {
                    eprintln!(
                        "      Reading only the original {} bytes after growth.",
                        account.original_len
                    );
                }
                slice(
                    remote,
                    account.data,
                    len.min(account.original_len),
                    offset,
                    size,
                )?;
            }
        }
        Ok(())
    }
}
