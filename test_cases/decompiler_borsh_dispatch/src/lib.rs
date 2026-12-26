//! Exercise compiler choices that separate a Borsh wire check from a match.
//! Only Init skips return data. Only Update multiplies its input.

use borsh::BorshDeserialize;
use solana_program::{
    account_info::AccountInfo, entrypoint, entrypoint::ProgramResult, program::set_return_data,
    program_error::ProgramError, pubkey::Pubkey,
};

entrypoint!(process);

#[derive(BorshDeserialize)]
enum Command {
    Init,
    #[cfg(not(feature = "unit"))]
    Update {
        amount: u64,
    },
    #[cfg(feature = "unit")]
    Update,
    Close,
    #[cfg(not(feature = "unit"))]
    Deposit {
        a: u32,
        b: u64,
    },
    #[cfg(feature = "unit")]
    Deposit,
}

#[cfg_attr(feature = "separate", inline(never))]
fn decode(input: &[u8]) -> Result<Command, ProgramError> {
    Command::try_from_slice(input).map_err(|_| ProgramError::InvalidInstructionData)
}

#[cfg_attr(feature = "separate", inline(never))]
fn process(_id: &Pubkey, accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    match decode(data)? {
        Command::Init => {
            #[cfg(not(feature = "no-logs"))]
            solana_program::msg!("Instruction: Init");
            if accounts.is_empty() {
                return Err(ProgramError::Custom(5));
            }
        }
        #[cfg(not(feature = "unit"))]
        Command::Update { amount } => {
            #[cfg(not(feature = "no-logs"))]
            solana_program::msg!("Instruction: Update");
            set_return_data(&(amount * 5 + 3).to_le_bytes());
        }
        #[cfg(feature = "unit")]
        Command::Update => {
            #[cfg(not(feature = "no-logs"))]
            solana_program::msg!("Instruction: Update");
            set_return_data(&(accounts.len() * 5 + 3).to_le_bytes());
        }
        Command::Close => {
            #[cfg(not(feature = "no-logs"))]
            solana_program::msg!("Instruction: Close");
            set_return_data(&[6]);
        }
        #[cfg(not(feature = "unit"))]
        Command::Deposit { a, b } => {
            #[cfg(not(feature = "no-logs"))]
            solana_program::msg!("Instruction: Deposit");
            set_return_data(&(a as u64 + b).to_le_bytes());
        }
        #[cfg(feature = "unit")]
        Command::Deposit => {
            #[cfg(not(feature = "no-logs"))]
            solana_program::msg!("Instruction: Deposit");
            set_return_data(&(accounts.len() + 247).to_le_bytes());
        }
    }
    Ok(())
}
