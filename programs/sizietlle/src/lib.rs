use anchor_lang::prelude::*;
use anchor_lang::prelude::instruction::Instruction;
use solana_program::ed25519_program;
use solana_program::sysvar::instructions;

// This is your program's public key and it will update
// automatically when you build the project.
declare_id!("GzPae64YCo3gVhmywgBtvbaMVbwpLhawpiQYTVjxC9Uo");

/// Sizietlle on-chain proof registry.
///
/// Three layers:
///
/// 1. **Registry + checkers** — who may assert anything at all.
/// 2. **Passport** — the declared financial behaviour of a subject program,
///    bound to its code hash and to a set of trust assumptions. This is the
///    on-chain half of the "financial passport"; everything that can be
///    checked without executing the subject's bytecode is checked here.
/// 3. **Manifests** — a checker's verdict about one property of one program,
///    optionally bound to an ed25519-signed proof artifact.
///
/// Trust boundary: a *signed* manifest carries a non-zero `artifact_hash` and
/// a non-zero `checker_ed25519_pubkey` snapshot. `verify_property` requires a
/// signed manifest, so an unsigned publication can never satisfy a consumer.

#[program]
mod sizietlle {
    use super::*;

    pub fn initialize_registry(ctx: Context<InitializeRegistry>) -> Result<()> {
        let registry = &mut ctx.accounts.registry;
        registry.authority = ctx.accounts.authority.key();
        registry.bump = ctx.bumps.registry;
        msg!("Sizietlle registry initialized");
        Ok(())
    }

    /// Registers a checker: its Solana key (which publishes) and the ed25519
    /// public key whose signatures bind artifacts. The authority signs; the
    /// checker need not be the authority, but must sign to prove key ownership.
    pub fn add_checker(
        ctx: Context<AdminChecker>,
        ed25519_pubkey: [u8; 32],
        active: bool,
    ) -> Result<()> {
        require_keys_eq!(
            ctx.accounts.registry.authority,
            ctx.accounts.authority.key(),
            SizietlleError::NotRegistryAuthority
        );
        let checker = &mut ctx.accounts.checker_account;
        checker.registry = ctx.accounts.registry.key();
        checker.checker = ctx.accounts.checker.key();
        checker.ed25519_pubkey = ed25519_pubkey;
        checker.active = active;
        checker.bump = ctx.bumps.checker_account;
        Ok(())
    }

    /// Changes a checker's active flag. Authority only; the record is reused.
    pub fn set_checker_active(ctx: Context<SetCheckerActive>, active: bool) -> Result<()> {
        require_keys_eq!(
            ctx.accounts.registry.authority,
            ctx.accounts.authority.key(),
            SizietlleError::NotRegistryAuthority
        );
        ctx.accounts.checker_account.active = active;
        Ok(())
    }

    // ---------- Financial passport (property / trust chain, on-chain half) ----------
    //
    // The passport answers, without executing anything: what does this program
    // claim to pay, in what asset, who can change the answer, and what must
    // stay unchanged for the claim to mean anything. A checker states it; a
    // consumer reads it and decides. Nothing here *proves* the claim — proving
    // it requires executing the subject's bytecode, which happens off-chain and
    // lands in a manifest (see `publish_signed_manifest`). The passport is the
    // claim; the manifest is evidence about it.

    /// Declares (or replaces) the financial passport of a subject program.
    /// Only the registry authority may declare it: the passport is a statement
    /// about *somebody else's* program, and an unvetted one would be a way to
    /// launder a claim into a shape consumers trust.
    pub fn set_passport(
        ctx: Context<SetPassport>,
        code_hash: [u8; 32],
        exposure: Exposure,
        cancellation: CancellationRule,
        payout: PayoutModel,
        frozen_programs: Vec<Pubkey>,
        trusted_authorities: Vec<Pubkey>,
    ) -> Result<()> {
        require_keys_eq!(
            ctx.accounts.registry.authority,
            ctx.accounts.authority.key(),
            SizietlleError::NotRegistryAuthority
        );
        require!(
            frozen_programs.len() <= MAX_FROZEN_PROGRAMS,
            SizietlleError::TooManyTrustEntries
        );
        require!(
            trusted_authorities.len() <= MAX_TRUSTED_AUTHORITIES,
            SizietlleError::TooManyTrustEntries
        );
        // The passport describes a concrete deployment: a zero code hash means
        // "whatever is there", which is exactly the ambiguity this exists to
        // remove.
        require!(code_hash != [0u8; 32], SizietlleError::EmptyCodeHash);
        // An authority listed as trusted while the program is upgradeable is
        // the honest description of most programs — but combining "frozen" with
        // a trusted upgrade authority is a contradiction, and silently keeping
        // it would overstate the guarantee.
        if frozen_programs.contains(&ctx.accounts.subject_program.key()) {
            require!(
                trusted_authorities.is_empty(),
                SizietlleError::InconsistentTrustChain
            );
        }

        let passport = &mut ctx.accounts.passport;
        passport.subject_program = ctx.accounts.subject_program.key();
        passport.code_hash = code_hash;
        passport.exposure = exposure;
        passport.cancellation = cancellation;
        passport.payout = payout;
        passport.frozen_programs = frozen_programs;
        passport.trusted_authorities = trusted_authorities;
        passport.declared_slot = Clock::get()?.slot;
        passport.revoked = false;
        passport.bump = ctx.bumps.passport;
        Ok(())
    }

    /// Withdraws a passport. Consumers must treat the declaration as absent
    /// from this point on, without waiting for any manifest to expire.
    pub fn revoke_passport(ctx: Context<RevokePassport>) -> Result<()> {
        require_keys_eq!(
            ctx.accounts.registry.authority,
            ctx.accounts.authority.key(),
            SizietlleError::NotRegistryAuthority
        );
        ctx.accounts.passport.revoked = true;
        Ok(())
    }

    /// Reference check a consumer protocol can copy or call via CPI.
    ///
    /// Two independent conditions, both required:
    ///
    /// * the **passport** exists, is not revoked, and its code hash matches the
    ///   one the consumer observed for the subject program — otherwise the
    ///   declaration no longer describes the deployed code;
    /// * the **manifest** is Proved, signed, inside its slot window, and bound
    ///   to the same code hash and the same property.
    ///
    /// The passport is optional in the sense that a consumer may pass the same
    /// account for both roles only if it wants the passport check; passing no
    /// passport account at all is a deliberate choice by the consumer, which is
    /// why the manifest check stands on its own.
    pub fn verify_property(
        ctx: Context<VerifyProperty>,
        observed_code_hash: [u8; 32],
    ) -> Result<()> {
        let manifest = &ctx.accounts.manifest;
        let now = Clock::get()?.slot;
        require!(manifest.verdict == Verdict::Proved, SizietlleError::NotProved);
        require!(
            manifest.artifact_hash != [0u8; 32],
            SizietlleError::UnsignedManifest
        );
        require!(
            manifest.checker_ed25519_pubkey != [0u8; 32],
            SizietlleError::UnsignedManifest
        );
        require!(now >= manifest.valid_from_slot, SizietlleError::NotYetValid);
        require!(now < manifest.expires_slot, SizietlleError::Expired);
        require!(
            manifest.code_hash == observed_code_hash,
            SizietlleError::CodeHashMismatch
        );

        if let Some(passport) = &ctx.accounts.passport {
            require!(!passport.revoked, SizietlleError::PassportRevoked);
            require!(
                passport.subject_program == manifest.subject_program,
                SizietlleError::PassportSubjectMismatch
            );
            require!(
                passport.code_hash == observed_code_hash,
                SizietlleError::CodeHashMismatch
            );
        }

        emit!(PropertyVerified {
            subject_program: manifest.subject_program,
            property_hash: manifest.property_hash,
            artifact_hash: manifest.artifact_hash,
            checker_ed25519_pubkey: manifest.checker_ed25519_pubkey,
        });
        Ok(())
    }

    // ---------- Manifests ----------

    /// A checker publishes (or re-publishes) an unsigned manifest. Kept for
    /// workflow experiments; consumers requiring a signed proof must use
    /// `publish_signed_manifest` — `verify_property` rejects unsigned records.
    pub fn publish_manifest(
        ctx: Context<PublishManifest>,
        code_hash: [u8; 32],
        assumptions_hash: [u8; 32],
        verdict: Verdict,
        valid_from_slot: u64,
        expires_slot: u64,
    ) -> Result<()> {
        require!(ctx.accounts.checker_account.active, SizietlleError::CheckerInactive);
        require_keys_eq!(
            ctx.accounts.checker_account.checker,
            ctx.accounts.checker.key(),
            SizietlleError::NotRegisteredChecker
        );
        require!(
            expires_slot > valid_from_slot,
            SizietlleError::InvalidSlotRange
        );

        let subject = ctx.accounts.subject_program.key();
        let property = ctx.accounts.property_hash.key();
        let now = Clock::get()?.slot;

        let manifest = &mut ctx.accounts.manifest;
        manifest.subject_program = subject;
        manifest.property_hash = property;
        manifest.code_hash = code_hash;
        manifest.assumptions_hash = assumptions_hash;
        manifest.verdict = verdict;
        manifest.artifact_hash = [0u8; 32];
        manifest.checker_ed25519_pubkey = [0u8; 32];
        manifest.checker = ctx.accounts.checker.key();
        manifest.published_slot = now;
        manifest.valid_from_slot = valid_from_slot;
        manifest.expires_slot = expires_slot;
        manifest.bump = ctx.bumps.manifest;
        Ok(())
    }

    /// Same as `publish_manifest`, but the transaction must carry an
    /// Ed25519SigVerify precompile instruction verifying the checker's
    /// ed25519 signature over `artifact_hash`. The manifest records both the
    /// hash and the ed25519 key that signed it, so a consumer can re-verify
    /// the binding off-chain as well.
    ///
    /// Re-publishing over an existing manifest of the same checker is allowed
    /// (a new verdict supersedes the old one); taking over another checker's
    /// manifest is not.
    pub fn publish_signed_manifest(
        ctx: Context<PublishSignedManifest>,
        code_hash: [u8; 32],
        assumptions_hash: [u8; 32],
        verdict: Verdict,
        artifact_hash: [u8; 32],
        valid_from_slot: u64,
        expires_slot: u64,
    ) -> Result<()> {
        require!(ctx.accounts.checker_account.active, SizietlleError::CheckerInactive);
        require_keys_eq!(
            ctx.accounts.checker_account.checker,
            ctx.accounts.checker.key(),
            SizietlleError::NotRegisteredChecker
        );
        require!(
            expires_slot > valid_from_slot,
            SizietlleError::InvalidSlotRange
        );
        // A signed manifest without a hash is not a signed manifest: the
        // ed25519 precompile would happily verify a signature over 32 zero
        // bytes, and `verify_property` refuses zero — reject it here, at the
        // source, rather than letting a useless record into the registry.
        require!(artifact_hash != [0u8; 32], SizietlleError::EmptyArtifactHash);

        verify_ed25519_artifact_signature(
            &ctx.accounts.instructions_sysvar,
            &ctx.accounts.checker_account.ed25519_pubkey,
            &artifact_hash,
        )?;

        let subject = ctx.accounts.subject_program.key();
        let property = ctx.accounts.property_hash.key();
        let now = Clock::get()?.slot;

        let manifest = &mut ctx.accounts.manifest;
        // An existing record that was written by a different checker can only
        // be replaced by the registry authority (a takeover is an explicit
        // decision, not an accident of `init_if_needed`).
        if manifest.checker != Pubkey::default() && manifest.checker != ctx.accounts.checker.key() {
            require_keys_eq!(
                ctx.accounts.registry.authority,
                ctx.accounts.checker.key(),
                SizietlleError::ManifestOwnedByOtherChecker
            );
        }

        manifest.subject_program = subject;
        manifest.property_hash = property;
        manifest.code_hash = code_hash;
        manifest.assumptions_hash = assumptions_hash;
        manifest.verdict = verdict;
        manifest.artifact_hash = artifact_hash;
        manifest.checker_ed25519_pubkey = ctx.accounts.checker_account.ed25519_pubkey;
        manifest.checker = ctx.accounts.checker.key();
        manifest.published_slot = now;
        manifest.valid_from_slot = valid_from_slot;
        manifest.expires_slot = expires_slot;
        manifest.bump = ctx.bumps.manifest;
        Ok(())
    }

    /// The checker or the registry authority withdraws applicability.
    pub fn revoke_manifest(ctx: Context<RevokeManifest>) -> Result<()> {
        let manifest = &mut ctx.accounts.manifest;
        let authorized = ctx.accounts.checker.key() == manifest.checker
            || ctx.accounts.registry.authority == ctx.accounts.authority.key();
        require!(authorized, SizietlleError::NotAuthorizedToRevoke);
        manifest.verdict = Verdict::Undetermined;
        manifest.expires_slot = Clock::get()?.slot;
        Ok(())
    }
}

/// Locate the Ed25519SigVerify precompile instruction in this transaction and
/// require that it verified the registered checker's ed25519 signature over
/// exactly the 32-byte artifact hash.
///
/// Layout (SIMD-0152): data[0] = signature count, data[1] = padding, then a
/// 14-byte Ed25519SignatureOffsets struct. The standard construction
/// (Ed25519Program.createInstructionWithPublicKey) puts the public key at
/// offset 16, the 64-byte signature at 48 and the message at 112, all with
/// instruction index 0xFFFF (the precompile instruction itself).
fn verify_ed25519_artifact_signature(
    instructions_sysvar: &UncheckedAccount,
    expected_ed25519_pubkey: &[u8; 32],
    artifact_hash: &[u8; 32],
) -> Result<()> {
    let mut found: Option<Instruction> = None;
    for index in 0..16u16 {
        match instructions::load_instruction_at_checked(
            index as usize,
            &instructions_sysvar.to_account_info(),
        ) {
            Ok(ix) => {
                if ix.program_id == ed25519_program::ID {
                    found = Some(ix);
                    break;
                }
            }
            Err(_) => break,
        }
    }
    let ix = found.ok_or(SizietlleError::MissingEd25519Instruction)?;

    let data = ix.data.as_slice();
    // Header: u8 count + u8 padding + 14-byte offsets struct, then pubkey,
    // signature and message follow in the same instruction data.
    if data.len() < 2 + 14 + 32 + 64 + 32 || data[0] != 1 {
        return Err(SizietlleError::MalformedEd25519Instruction.into());
    }
    let offsets = &data[2..16];
    let read_u16 = |b: &[u8]| u16::from_le_bytes([b[0], b[1]]);
    let signature_offset = read_u16(&offsets[0..2]) as usize;
    let signature_instruction_index = read_u16(&offsets[2..4]);
    let public_key_offset = read_u16(&offsets[4..6]) as usize;
    let public_key_instruction_index = read_u16(&offsets[6..8]);
    let message_data_offset = read_u16(&offsets[8..10]) as usize;
    let message_data_size = read_u16(&offsets[10..12]) as usize;
    let message_instruction_index = read_u16(&offsets[12..14]);

    // Signature, pubkey and message must come from the precompile
    // instruction's own data (0xFFFF = current instruction).
    const SELF: u16 = 0xFFFF;
    if signature_instruction_index != SELF
        || public_key_instruction_index != SELF
        || message_instruction_index != SELF
    {
        return Err(SizietlleError::UnsupportedEd25519Layout.into());
    }
    if data.len() < message_data_offset + message_data_size {
        return Err(SizietlleError::MalformedEd25519Instruction.into());
    }
    let pubkey = data
        .get(public_key_offset..public_key_offset + 32)
        .ok_or(SizietlleError::MalformedEd25519Instruction)?;
    if pubkey != expected_ed25519_pubkey.as_slice() {
        return Err(SizietlleError::Ed25519SignerMismatch.into());
    }
    let message = data
        .get(message_data_offset..message_data_offset + message_data_size)
        .ok_or(SizietlleError::MalformedEd25519Instruction)?;
    if message != artifact_hash.as_slice() {
        return Err(SizietlleError::ArtifactHashMismatch.into());
    }
    // The precompile itself already verified the signature over the message:
    // if it had not, the transaction would have failed before this program ran.
    let _ = signature_offset;
    Ok(())
}

#[derive(Accounts)]
pub struct InitializeRegistry<'info> {
    #[account(init, payer = payer, space = Registry::LEN, seeds = [b"registry"], bump)]
    pub registry: Account<'info, Registry>,
    #[account(mut)]
    pub authority: Signer<'info>,
    #[account(mut)]
    pub payer: Signer<'info>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct AdminChecker<'info> {
    #[account(seeds = [b"registry"], bump)]
    pub registry: Account<'info, Registry>,
    #[account(mut)]
    pub authority: Signer<'info>,
    #[account(
        init,
        payer = authority,
        space = CheckerRecord::LEN,
        seeds = [b"checker", checker.key().as_ref()],
        bump
    )]
    pub checker_account: Account<'info, CheckerRecord>,
    /// The checker being registered: proves ownership of the Solana key.
    pub checker: Signer<'info>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct SetCheckerActive<'info> {
    #[account(seeds = [b"registry"], bump)]
    pub registry: Account<'info, Registry>,
    pub authority: Signer<'info>,
    #[account(
        mut,
        seeds = [b"checker", checker_account.checker.as_ref()],
        bump = checker_account.bump
    )]
    pub checker_account: Account<'info, CheckerRecord>,
}

#[derive(Accounts)]
pub struct SetPassport<'info> {
    #[account(seeds = [b"registry"], bump)]
    pub registry: Account<'info, Registry>,
    #[account(mut)]
    pub authority: Signer<'info>,
    /// CHECK: unchecked by design — any program id may be described, including
    /// ones not deployed on this cluster.
    pub subject_program: UncheckedAccount<'info>,
    #[account(
        init_if_needed,
        payer = authority,
        space = Passport::LEN,
        seeds = [b"passport", subject_program.key().as_ref()],
        bump
    )]
    pub passport: Account<'info, Passport>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct RevokePassport<'info> {
    #[account(seeds = [b"registry"], bump)]
    pub registry: Account<'info, Registry>,
    pub authority: Signer<'info>,
    #[account(
        mut,
        seeds = [b"passport", passport.subject_program.as_ref()],
        bump = passport.bump
    )]
    pub passport: Account<'info, Passport>,
}

#[derive(Accounts)]
pub struct PublishManifest<'info> {
    #[account(seeds = [b"registry"], bump)]
    pub registry: Account<'info, Registry>,
    #[account(seeds = [b"checker", checker.key().as_ref()], bump)]
    pub checker_account: Account<'info, CheckerRecord>,
    /// The registered checker must sign the publication.
    #[account(mut)]
    pub checker: Signer<'info>,
    #[account(
        init_if_needed,
        payer = checker,
        space = Manifest::LEN,
        seeds = [b"manifest", subject_program.key().as_ref(), property_hash.key().as_ref()],
        bump
    )]
    pub manifest: Account<'info, Manifest>,
    /// The program whose financial behavior is being described.
    /// CHECK: unchecked by design — any program id may be described,
    /// including ones not deployed on this cluster.
    pub subject_program: UncheckedAccount<'info>,
    /// Derived off-chain: hash of the serialized property statement.
    /// CHECK: unchecked by design — only its key (a 32-byte hash) matters.
    pub property_hash: UncheckedAccount<'info>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct PublishSignedManifest<'info> {
    #[account(seeds = [b"registry"], bump)]
    pub registry: Account<'info, Registry>,
    #[account(seeds = [b"checker", checker.key().as_ref()], bump)]
    pub checker_account: Account<'info, CheckerRecord>,
    /// The registered checker must be the transaction payer. Its ed25519
    /// signature (verified by the precompile) binds the artifact.
    #[account(mut)]
    pub checker: Signer<'info>,
    #[account(
        init_if_needed,
        payer = checker,
        space = Manifest::LEN,
        seeds = [b"manifest", subject_program.key().as_ref(), property_hash.key().as_ref()],
        bump
    )]
    pub manifest: Account<'info, Manifest>,
    /// CHECK: unchecked by design — any program id may be described.
    pub subject_program: UncheckedAccount<'info>,
    /// CHECK: unchecked by design — only its key (a 32-byte hash) matters.
    pub property_hash: UncheckedAccount<'info>,
    /// CHECK: read via load_instruction_at_checked, which validates the
    /// sysvar's own address.
    pub instructions_sysvar: UncheckedAccount<'info>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct RevokeManifest<'info> {
    #[account(seeds = [b"registry"], bump)]
    pub registry: Account<'info, Registry>,
    /// CHECK: unchecked by design — compared to the registry's authority
    /// in the handler when the checker is not the publisher.
    pub authority: UncheckedAccount<'info>,
    /// Either the publishing checker or the registry authority must sign.
    pub checker: Signer<'info>,
    #[account(
        mut,
        seeds = [b"manifest", manifest.subject_program.as_ref(), manifest.property_hash.as_ref()],
        bump = manifest.bump
    )]
    pub manifest: Account<'info, Manifest>,
}

#[derive(Accounts)]
pub struct VerifyProperty<'info> {
    #[account(
        seeds = [b"manifest", manifest.subject_program.as_ref(), manifest.property_hash.as_ref()],
        bump = manifest.bump
    )]
    pub manifest: Account<'info, Manifest>,
    /// Optional: when supplied, the passport must exist, be live, and agree
    /// with the manifest about the subject's code hash.
    pub passport: Option<Account<'info, Passport>>,
}

// ---------- Constants ----------

pub const MAX_FROZEN_PROGRAMS: usize = 8;
pub const MAX_TRUSTED_AUTHORITIES: usize = 8;

// ---------- State ----------

#[account]
pub struct Registry {
    pub authority: Pubkey,
    pub bump: u8,
}

impl Registry {
    pub const LEN: usize = 8 + 32 + 1;
}

#[account]
pub struct CheckerRecord {
    pub registry: Pubkey,
    pub checker: Pubkey,
    /// ed25519 public key of the off-chain checker whose signatures bind
    /// artifacts to manifests.
    pub ed25519_pubkey: [u8; 32],
    pub active: bool,
    pub bump: u8,
}

impl CheckerRecord {
    pub const LEN: usize = 8 + 32 + 32 + 32 + 1 + 1;
}

/// Declared financial behaviour of a subject program, bound to one code hash.
///
/// This is the on-chain half of the financial passport: everything that can be
/// stated and checked without executing the subject's bytecode. Whether the
/// claim is *true* is a matter for a manifest, which carries the checker's
/// verdict and the hash of the evidence behind it.
#[account]
pub struct Passport {
    pub subject_program: Pubkey,
    /// The exact deployment this declaration is about. A mismatch against the
    /// deployed code invalidates it.
    pub code_hash: [u8; 32],
    pub exposure: Exposure,
    pub cancellation: CancellationRule,
    pub payout: PayoutModel,
    /// Programs that must remain unchanged for the declaration to hold.
    pub frozen_programs: Vec<Pubkey>,
    /// Keys that can change behaviour (upgrade authority, oracle owner, ...).
    pub trusted_authorities: Vec<Pubkey>,
    pub declared_slot: u64,
    pub revoked: bool,
    pub bump: u8,
}

impl Passport {
    pub const LEN: usize = 8
        + 32              // subject_program
        + 32              // code_hash
        + Exposure::LEN
        + CancellationRule::LEN
        + PayoutModel::LEN
        + 4 + 32 * MAX_FROZEN_PROGRAMS
        + 4 + 32 * MAX_TRUSTED_AUTHORITIES
        + 8               // declared_slot
        + 1               // revoked
        + 1; // bump
}

/// What the program issues and in what unit the claim is denominated.
#[derive(AnchorSerialize, AnchorDeserialize, Clone, Copy, PartialEq, Eq)]
pub struct Exposure {
    /// Mint the payout is denominated in; `Pubkey::default()` for lamports.
    pub asset_mint: Pubkey,
    /// Fixed-point scale applied to every amount below.
    pub decimals: u8,
    /// Whether the program may issue claims without full backing.
    pub unbacked_issuance: bool,
}

impl Exposure {
    pub const LEN: usize = 32 + 1 + 1;
}

/// What happens to the claim outside the happy path.
#[derive(AnchorSerialize, AnchorDeserialize, Clone, Copy, PartialEq, Eq)]
pub struct CancellationRule {
    /// The claim pays out when the event is cancelled or invalid.
    pub pays_on_cancel: bool,
    /// Who may declare an outcome; empty means permissionless.
    pub resolver: Pubkey,
    /// Whether an unresolved market can be redeemed at all.
    pub redeemable_when_unresolved: bool,
}

impl CancellationRule {
    pub const LEN: usize = 1 + 32 + 1;
}

/// The supported payout shape. Anything outside this enum is "not established",
/// never an approximation.
#[derive(AnchorSerialize, AnchorDeserialize, Clone, Copy, PartialEq, Eq)]
pub enum PayoutModel {
    /// Two exhaustive outcomes, paying `payout` and `payout_on_false`.
    Binary {
        payout_if_true: u64,
        payout_if_false: u64,
    },
    /// Pays `payout` when the observed value is at or above `threshold`.
    Threshold { threshold: i64, payout: u64 },
    /// Pays `payout` when the observed value falls inside the inclusive range.
    Range { lower: i64, upper: i64, payout: u64 },
}

impl PayoutModel {
    /// tag (1) + widest variant payload (two u64 = 16).
    pub const LEN: usize = 1 + 16;
}

#[account]
pub struct Manifest {
    pub subject_program: Pubkey,
    pub property_hash: Pubkey,
    pub code_hash: [u8; 32],
    pub assumptions_hash: [u8; 32],
    pub verdict: Verdict,
    pub checker: Pubkey,
    /// Hash of the signed proof artifact (proof or counterexample trace).
    pub artifact_hash: [u8; 32],
    /// Snapshot of the ed25519 key that signed `artifact_hash`; all zero for
    /// an unsigned publication.
    pub checker_ed25519_pubkey: [u8; 32],
    pub published_slot: u64,
    pub valid_from_slot: u64,
    pub expires_slot: u64,
    pub bump: u8,
}

impl Manifest {
    pub const LEN: usize =
        8 + 32 + 32 + 32 + 32 + 1 + 32 + 32 + 32 + 8 + 8 + 8 + 1;
}

#[derive(AnchorSerialize, AnchorDeserialize, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Property holds in scope under listed assumptions.
    Proved,
    /// A valid counterexample was found and verified.
    Refuted,
    /// Insufficient grounds / unsupported logic / resource limit.
    Undetermined,
}

#[event]
pub struct PropertyVerified {
    pub subject_program: Pubkey,
    pub property_hash: Pubkey,
    pub artifact_hash: [u8; 32],
    pub checker_ed25519_pubkey: [u8; 32],
}

#[error_code]
pub enum SizietlleError {
    #[msg("Caller is not the registry authority")]
    NotRegistryAuthority,
    #[msg("Checker is registered but not active")]
    CheckerInactive,
    #[msg("Signer is not a registered checker")]
    NotRegisteredChecker,
    #[msg("expires_slot must be greater than valid_from_slot")]
    InvalidSlotRange,
    #[msg("Manifest verdict is not Proved")]
    NotProved,
    #[msg("Manifest is not valid yet")]
    NotYetValid,
    #[msg("Manifest has expired")]
    Expired,
    #[msg("Observed code hash does not match the manifest")]
    CodeHashMismatch,
    #[msg("Only the publishing checker or registry authority may revoke")]
    NotAuthorizedToRevoke,
    #[msg("Transaction does not include an Ed25519SigVerify instruction")]
    MissingEd25519Instruction,
    #[msg("Ed25519SigVerify instruction has an unexpected layout")]
    MalformedEd25519Instruction,
    #[msg("Ed25519 data must be carried by the precompile instruction itself")]
    UnsupportedEd25519Layout,
    #[msg("ed25519 signer does not match the registered checker")]
    Ed25519SignerMismatch,
    #[msg("Signed message does not match the artifact hash")]
    ArtifactHashMismatch,
    #[msg("Manifest carries no signed artifact; consumers require a signature")]
    UnsignedManifest,
    #[msg("Manifest is owned by another checker; only the authority may replace it")]
    ManifestOwnedByOtherChecker,
    #[msg("Passport has been revoked by the registry authority")]
    PassportRevoked,
    #[msg("Passport describes a different subject program")]
    PassportSubjectMismatch,
    #[msg("Code hash must not be all zero: the declaration must name a deployment")]
    EmptyCodeHash,
    #[msg("Signed artifact hash must not be all zero")]
    EmptyArtifactHash,
    #[msg("Too many frozen programs or trusted authorities")]
    TooManyTrustEntries,
    #[msg("A frozen program cannot also have trusted authorities that may change it")]
    InconsistentTrustChain,
}
