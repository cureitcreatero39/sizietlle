//! Fixture subject program: a minimal binary prediction market.
//!
//! This is *not* part of Sizietlle. It exists so the off-chain checker has a
//! real Solana program to execute: real bytecode, real signatures, real account
//! constraints and a real CPI (the payout is a `system_instruction::transfer`
//! signed by the market's vault PDA).
//!
//! Account layout (`Market`), 20 bytes, little-endian amounts:
//!
//! ```text
//!   0        tag           u8   = 7
//!   1        resolved      u8   0 = unresolved, 1 = resolved
//!   2        outcome       u8   0 = false, 1 = true
//!   3..11    payout_true   u64
//!   11..19   payout_false  u64
//!   19       claimed       u8
//! ```
//!
//! Instructions:
//!
//! ```text
//!   0  resolve(outcome)  accounts: market (writable), authority (signer)
//!   1  redeem            accounts: market (writable), vault (writable),
//!                                 winner (writable, signer), system program
//! ```
//!
//! The four financial outcomes the checker must tell apart are all reachable
//! from this program alone:
//!
//! * pays a positive amount        -> `redeem` transfers `payout`
//! * pays nothing                  -> `redeem` succeeds with `payout == 0`
//! * rejects the redemption        -> `AlreadyClaimed` / `NotResolved`
//! * funds temporarily unavailable -> `VaultUnderfunded`
//!
//! The `underpay` feature makes `redeem` pay half of the declared amount. It
//! exists only so the checker can be shown refuting a false claim.

use solana_program::{
    account_info::{next_account_info, AccountInfo},
    entrypoint,
    entrypoint::ProgramResult,
    instruction::{AccountMeta, Instruction},
    msg,
    program::invoke_signed,
    program_error::ProgramError,
    pubkey::Pubkey,
};

/// First byte of the market account, so a wrong account is detectable.
pub const MARKET_TAG: u8 = 7;
/// Serialised length of the market account.
pub const MARKET_LEN: usize = 20;
/// Byte offset of the `claimed` flag.
pub const CLAIMED_OFFSET: usize = 19;

const RESOLVED_OFFSET: usize = 1;
const OUTCOME_OFFSET: usize = 2;
const PAYOUT_TRUE_OFFSET: usize = 3;
const PAYOUT_FALSE_OFFSET: usize = 11;

const IX_RESOLVE: u8 = 0;
const IX_REDEEM: u8 = 1;

const VAULT_SEED: &[u8] = b"vault";

/// Program-specific failures. The numeric codes are part of the fixture's
/// contract with the checker: they are what `classify()` sees as
/// `InstructionError::Custom(code)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum MarketError {
    /// The event has not been resolved, there is nothing to redeem against.
    NotResolved = 1,
    /// This position has already been redeemed.
    AlreadyClaimed = 2,
    /// The vault cannot cover the payout right now.
    VaultUnderfunded = 3,
    /// The market account is not the one this program owns.
    WrongMarket = 4,
    /// The vault is not this market's PDA.
    WrongVault = 5,
}

impl From<MarketError> for ProgramError {
    fn from(e: MarketError) -> Self {
        ProgramError::Custom(e as u32)
    }
}

entrypoint!(process_instruction);

pub fn process_instruction(
    program_id: &Pubkey,
    accounts: &[AccountInfo],
    data: &[u8],
) -> ProgramResult {
    match data.first() {
        Some(&IX_RESOLVE) => resolve(program_id, accounts, data),
        Some(&IX_REDEEM) => redeem(program_id, accounts),
        _ => {
            msg!("prediction-market: unknown instruction");
            Err(ProgramError::InvalidInstructionData)
        }
    }
}

fn resolve(program_id: &Pubkey, accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    if data.len() != 2 || data[1] > 1 {
        return Err(ProgramError::InvalidInstructionData);
    }
    let outcome = data[1];

    let accounts_iter = &mut accounts.iter();
    let market = next_account_info(accounts_iter)?;
    let authority = next_account_info(accounts_iter)?;

    if !authority.is_signer {
        return Err(ProgramError::MissingRequiredSignature);
    }
    check_market_owner(program_id, market)?;

    {
        let mut market_data = market.data.borrow_mut();
        if market_data.len() != MARKET_LEN {
            return Err(ProgramError::InvalidAccountData);
        }
        market_data[RESOLVED_OFFSET] = 1;
        market_data[OUTCOME_OFFSET] = outcome;
    }
    msg!("prediction-market: resolved outcome={}", outcome);
    Ok(())
}

fn redeem(program_id: &Pubkey, accounts: &[AccountInfo]) -> ProgramResult {
    let accounts_iter = &mut accounts.iter();
    let market = next_account_info(accounts_iter)?;
    let vault = next_account_info(accounts_iter)?;
    let winner = next_account_info(accounts_iter)?;
    let system_program = next_account_info(accounts_iter)?;

    check_market_owner(program_id, market)?;
    if !winner.is_signer {
        return Err(ProgramError::MissingRequiredSignature);
    }

    let (resolved, outcome, payout_true, payout_false, claimed) = read_market(market)?;

    if claimed != 0 {
        msg!("prediction-market: position already redeemed");
        return Err(MarketError::AlreadyClaimed.into());
    }
    if resolved == 0 {
        msg!("prediction-market: market is not resolved");
        return Err(MarketError::NotResolved.into());
    }

    // Account constraint: the vault must be this market's own PDA, otherwise
    // the program would be signing for somebody else's lamports.
    let (expected_vault, vault_bump) =
        Pubkey::find_program_address(&[VAULT_SEED, market.key.as_ref()], program_id);
    if vault.key != &expected_vault {
        msg!(
            "prediction-market: vault {} is not the PDA {}",
            vault.key,
            expected_vault
        );
        return Err(MarketError::WrongVault.into());
    }

    let declared = if outcome == 1 {
        payout_true
    } else {
        payout_false
    };
    #[cfg(feature = "underpay")]
    let payout = declared / 2;
    #[cfg(not(feature = "underpay"))]
    let payout = declared;

    // Funds that are not in the vault are not a logic error: the position is
    // still valid, it simply cannot be settled right now.
    if vault.lamports() < payout {
        msg!(
            "prediction-market: vault holds {} lamports, payout is {}",
            vault.lamports(),
            payout
        );
        return Err(MarketError::VaultUnderfunded.into());
    }

    if payout > 0 {
        let transfer = system_transfer(vault.key, winner.key, payout);
        invoke_signed(
            &transfer,
            &[vault.clone(), winner.clone(), system_program.clone()],
            &[&[VAULT_SEED, market.key.as_ref(), &[vault_bump]]],
        )?;
    }

    {
        let mut market_data = market.data.borrow_mut();
        market_data[CLAIMED_OFFSET] = 1;
    }

    msg!(
        "prediction-market: redeemed outcome={} payout={} of declared={}",
        outcome,
        payout,
        declared
    );
    Ok(())
}

/// Address of the System Program, spelled out so the fixture does not depend on
/// a re-export whose path moved between solana-program releases.
pub const SYSTEM_PROGRAM_ID: Pubkey = Pubkey::new_from_array([0u8; 32]);

/// The System Program's `Transfer` instruction, built by hand for the same
/// reason.
///
/// Wire format: `u32` little-endian instruction index (2 = Transfer) followed
/// by the `u64` little-endian lamport amount.
fn system_transfer(from: &Pubkey, to: &Pubkey, lamports: u64) -> Instruction {
    let mut data = Vec::with_capacity(12);
    data.extend_from_slice(&2u32.to_le_bytes());
    data.extend_from_slice(&lamports.to_le_bytes());
    Instruction {
        program_id: SYSTEM_PROGRAM_ID,
        accounts: vec![
            AccountMeta::new(*from, true),
            AccountMeta::new(*to, false),
        ],
        data,
    }
}

fn check_market_owner(program_id: &Pubkey, market: &AccountInfo) -> ProgramResult {
    if market.owner != program_id {
        msg!("prediction-market: market account is not owned by this program");
        return Err(MarketError::WrongMarket.into());
    }
    Ok(())
}

/// Reads the market state, refusing anything that is not exactly the layout
/// this program writes.
fn read_market(market: &AccountInfo) -> Result<(u8, u8, u64, u64, u8), ProgramError> {
    let data = market.data.borrow();
    if data.len() != MARKET_LEN || data[0] != MARKET_TAG {
        msg!("prediction-market: market account has an unexpected layout");
        return Err(ProgramError::InvalidAccountData);
    }
    let u64_at = |offset: usize| {
        let mut buf = [0u8; 8];
        buf.copy_from_slice(&data[offset..offset + 8]);
        u64::from_le_bytes(buf)
    };
    Ok((
        data[RESOLVED_OFFSET],
        data[OUTCOME_OFFSET],
        u64_at(PAYOUT_TRUE_OFFSET),
        u64_at(PAYOUT_FALSE_OFFSET),
        data[CLAIMED_OFFSET],
    ))
}
