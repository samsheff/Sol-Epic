use anchor_lang::{prelude::*, system_program};
use anchor_spl::{
    associated_token::AssociatedToken,
    token_interface::{Mint, TokenAccount, TokenInterface},
};

declare_id!("5fdvcJ2tsUv4Ei2G49RPTA5ArV8cQ7babW85tDJX9Y2u");

#[program]
pub mod decompiler_anchor_corpus {
    use super::*;

    pub fn initialize(
        ctx: Context<Initialize>,
        bump: u8,
        label: String,
        values: Vec<u64>,
        optional_key: Option<Pubkey>,
    ) -> Result<()> {
        let state = &mut ctx.accounts.state;
        state.authority = ctx.accounts.authority.key();
        state.bump = bump;
        state.enabled = true;
        state.counter = 1;
        state.signed_counter = -1;
        state.small = 7;
        state.tiny = 3;
        state.label = label;
        state.values = values;
        state.optional_key = optional_key;
        Ok(())
    }

    pub fn validate(ctx: Context<Validate>, expected: u64) -> Result<()> {
        require!(ctx.accounts.state.enabled, CorpusError::Disabled);
        require_eq!(
            ctx.accounts.state.counter,
            expected,
            CorpusError::CounterMismatch
        );
        require_keys_eq!(
            ctx.accounts.state.authority,
            ctx.accounts.authority.key(),
            CorpusError::WrongAuthority
        );
        Ok(())
    }

    pub fn resize(ctx: Context<Resize>, label: String, values: Vec<u64>) -> Result<()> {
        ctx.accounts.state.label = label;
        ctx.accounts.state.values = values;
        Ok(())
    }

    pub fn initialize_associated_token(_ctx: Context<InitializeAssociatedToken>) -> Result<()> {
        Ok(())
    }

    pub fn transfer_from_pda(ctx: Context<TransferFromPda>, lamports: u64) -> Result<()> {
        let authority = ctx.accounts.authority.key();
        let bump = ctx.bumps.vault;
        let seeds = &[b"vault".as_ref(), authority.as_ref(), &[bump]];
        let signer = &[&seeds[..]];
        system_program::transfer(
            CpiContext::new_with_signer(
                ctx.accounts.system_program.to_account_info(),
                system_program::Transfer {
                    from: ctx.accounts.vault.to_account_info(),
                    to: ctx.accounts.recipient.to_account_info(),
                },
                signer,
            ),
            lamports,
        )
    }

    pub fn send_tokens(ctx: Context<SendTokens>, amount: u64) -> Result<()> {
        let accounts = anchor_spl::token::TransferChecked {
            from: ctx.accounts.source.to_account_info(),
            mint: ctx.accounts.mint.to_account_info(),
            to: ctx.accounts.destination.to_account_info(),
            authority: ctx.accounts.authority.to_account_info(),
        };
        anchor_spl::token::transfer_checked(
            CpiContext::new(ctx.accounts.token_program.to_account_info(), accounts),
            amount,
            ctx.accounts.mint.decimals,
        )
    }

    pub fn move_tokens(ctx: Context<SendTokens>, amount: u64) -> Result<()> {
        let accounts = anchor_spl::token::Transfer {
            from: ctx.accounts.source.to_account_info(),
            to: ctx.accounts.destination.to_account_info(),
            authority: ctx.accounts.authority.to_account_info(),
        };
        anchor_spl::token::transfer(
            CpiContext::new(ctx.accounts.token_program.to_account_info(), accounts),
            amount,
        )
    }

    pub fn read_zero_copy(ctx: Context<ReadZeroCopy>) -> Result<()> {
        let fast = ctx.accounts.fast.load()?;
        require!(fast.enabled != 0, CorpusError::Disabled);
        Ok(())
    }

    pub fn close(_ctx: Context<CloseState>) -> Result<()> {
        Ok(())
    }
}

#[derive(Accounts)]
#[instruction(bump: u8)]
pub struct Initialize<'info> {
    #[account(
        init,
        payer = authority,
        space = 8 + State::INIT_SPACE,
        seeds = [b"state", authority.key().as_ref()],
        bump
    )]
    pub state: Account<'info, State>,
    #[account(mut)]
    pub authority: Signer<'info>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct Validate<'info> {
    #[account(
        mut,
        has_one = authority,
        seeds = [b"state", authority.key().as_ref()],
        bump = state.bump,
        constraint = state.enabled @ CorpusError::Disabled
    )]
    pub state: Account<'info, State>,
    pub authority: Signer<'info>,
    #[account(owner = crate::ID)]
    pub program_owned: UncheckedAccount<'info>,
    #[account(address = system_program::ID, executable)]
    pub executable_program: UncheckedAccount<'info>,
}

#[derive(Accounts)]
#[instruction(label: String, values: Vec<u64>)]
pub struct Resize<'info> {
    #[account(
        mut,
        has_one = authority,
        realloc = State::space(label.len(), values.len()),
        realloc::payer = authority,
        realloc::zero = true
    )]
    pub state: Account<'info, State>,
    #[account(mut)]
    pub authority: Signer<'info>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct InitializeAssociatedToken<'info> {
    #[account(
        init_if_needed,
        payer = authority,
        associated_token::mint = mint,
        associated_token::authority = authority,
        associated_token::token_program = token_program
    )]
    pub token_account: InterfaceAccount<'info, TokenAccount>,
    #[account(mint::decimals = 6, mint::authority = authority)]
    pub mint: InterfaceAccount<'info, Mint>,
    #[account(mut)]
    pub authority: Signer<'info>,
    pub token_program: Interface<'info, TokenInterface>,
    pub associated_token_program: Program<'info, AssociatedToken>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct TransferFromPda<'info> {
    #[account(mut, seeds = [b"vault", authority.key().as_ref()], bump)]
    pub vault: SystemAccount<'info>,
    pub authority: Signer<'info>,
    #[account(mut)]
    pub recipient: SystemAccount<'info>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct SendTokens<'info> {
    #[account(mut, token::mint = mint, token::authority = authority)]
    pub source: Account<'info, anchor_spl::token::TokenAccount>,
    #[account(mut, token::mint = mint)]
    pub destination: Account<'info, anchor_spl::token::TokenAccount>,
    pub mint: Account<'info, anchor_spl::token::Mint>,
    pub authority: Signer<'info>,
    pub token_program: Program<'info, anchor_spl::token::Token>,
}

#[derive(Accounts)]
pub struct ReadZeroCopy<'info> {
    #[account(zero, rent_exempt = skip)]
    pub fast: AccountLoader<'info, FastState>,
}

#[derive(Accounts)]
pub struct CloseState<'info> {
    #[account(mut, close = authority, has_one = authority)]
    pub state: Account<'info, State>,
    #[account(mut)]
    pub authority: Signer<'info>,
}

#[account]
#[derive(InitSpace)]
pub struct State {
    pub authority: Pubkey,
    pub optional_key: Option<Pubkey>,
    pub counter: u64,
    pub signed_counter: i64,
    pub small: u32,
    pub tiny: u16,
    pub bump: u8,
    pub enabled: bool,
    #[max_len(8)]
    pub values: Vec<u64>,
    #[max_len(64)]
    pub label: String,
}

impl State {
    pub fn space(label_len: usize, value_count: usize) -> usize {
        8 + 32 + 33 + 8 + 8 + 4 + 2 + 1 + 1 + 4 + value_count * 8 + 4 + label_len
    }
}

#[account(zero_copy)]
pub struct FastState {
    pub authority: Pubkey,
    pub counter: u64,
    pub enabled: u8,
    pub padding: [u8; 7],
}

#[error_code]
pub enum CorpusError {
    #[msg("State is disabled")]
    Disabled,
    #[msg("Counter did not match")]
    CounterMismatch,
    #[msg("Authority did not match")]
    WrongAuthority,
}
