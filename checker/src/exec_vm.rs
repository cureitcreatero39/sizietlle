//! LiteSVM backend for [`crate::exec`]. Compiled only with the
//! `litesvm-backend` feature.
//!
//! Every scenario runs in a fresh VM: the subject `.so` is loaded at its declared
//! program id, the planned accounts are installed with their declared lamports,
//! owner and data, the fee payer is a real keypair funded from the VM's airdrop
//! account, and the planned instruction is signed by every account the plan marks
//! as a signer. Balances before/after, the runtime error, the program logs and
//! the invocation trace are read back out of the VM.
//!
//! Nothing is inferred. A scenario whose setup cannot even be built (unparsable
//! owner, unencodable data, a required signer the plan gives no seed for)
//! becomes an `undetermined` execution carrying the sanitised reason, so a broken
//! plan can never look like a passing test.

use std::str::FromStr;

use anyhow::{bail, Context, Result};
use litesvm::LiteSVM;
use solana_account::Account;
use solana_address::Address;
use solana_instruction::{error::InstructionError, AccountMeta, Instruction};
use solana_keypair::Keypair;
use solana_message::inner_instruction::InnerInstruction;
use solana_message::Message;
use solana_signer::Signer;
use solana_transaction::Transaction;
use solana_transaction_error::TransactionError;

use crate::artifact::detail_token;
use crate::classify::{classify, BalanceDelta, CpiFrame, Evidence, Failure, FailureKind};
use crate::evaluate::ExecutionOutcome;
use crate::property::{encode_data, AccountPlan, ScenarioPlan};

use super::{ExecutionReport, ScenarioExecution, Subject};

/// Address the runtime uses for the system program.
const SYSTEM_PROGRAM: &str = "11111111111111111111111111111111";

/// Lamports airdropped to the fee payer: enough for a long scenario run, and the
/// same number on every run so the evidence is reproducible.
const PAYER_LAMPORTS: u64 = 100_000_000_000;

/// Log bytes the VM keeps per scenario. The program's own logs are evidence, so
/// the limit is generous rather than tight.
const LOG_BYTES_LIMIT: usize = 1_000_000;

/// An account from the plan with its address resolved to a real pubkey, plus the
/// keypair when the checker derived it and may therefore sign for it.
struct ResolvedAccount {
    name: String,
    address: Address,
    keypair: Option<Keypair>,
    plan: AccountPlan,
}

fn resolve_accounts(plan: &ScenarioPlan) -> Result<Vec<ResolvedAccount>> {
    let mut resolved = Vec::with_capacity(plan.accounts.len());
    for account in &plan.accounts {
        let (address, keypair) = match (&account.address, &account.seed) {
            (Some(text), _) => (
                Address::from_str(text).with_context(|| {
                    format!("scenario {}: account {text:?} is not base58", plan.id)
                })?,
                None,
            ),
            (None, Some(seed)) => {
                let seed = crate::schema::hex32(seed, "seed")
                    .with_context(|| format!("scenario {}: account seed", plan.id))?;
                let keypair = Keypair::new_from_array(seed);
                (keypair.pubkey(), Some(keypair))
            }
            (None, None) => bail!(
                "scenario {}: account {:?} needs either address or seed",
                plan.id,
                account.name
            ),
        };
        resolved.push(ResolvedAccount {
            name: account.name.clone(),
            address,
            keypair,
            plan: account.clone(),
        });
    }
    Ok(resolved)
}

fn find<'a>(accounts: &'a [ResolvedAccount], name: &str) -> Option<&'a ResolvedAccount> {
    accounts.iter().find(|account| account.name == name)
}

/// Deterministic 32-byte seed for the fee payer, so two runs of the same
/// scenario produce identical evidence.
fn deterministic_seed(label: &str) -> [u8; 32] {
    crate::schema::sha256(format!("sizietlle-checker/payer/{label}").as_bytes())
}

/// Runs every planned scenario within the scenario budget taken from the
/// assumptions. Each scenario gets a clean VM, so state never leaks between them
/// and every balance delta is attributable to that one transaction.
pub fn execute(
    bundle: &crate::property::Bundle,
    subject: &Subject,
    scenario_budget: u64,
    max_compute_units: u64,
) -> Result<ExecutionReport> {
    let branches = bundle.branches()?;
    let mut executions = Vec::new();
    let mut truncated = false;
    let mut compute_units_used = 0u64;
    let mut compute_budget_exceeded = false;

    for plan in &bundle.scenarios {
        if executions.len() as u64 >= scenario_budget {
            truncated = true;
            break;
        }
        let declared_payout = branches
            .iter()
            .find(|branch| branch.id == plan.branch)
            .map(|branch| branch.declared_payout)
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "scenario {:?}: branch {:?} is not part of the declared payout model",
                    plan.id,
                    plan.branch
                )
            })?;

        let execution = execute_scenario(plan, subject, declared_payout);
        compute_units_used = compute_units_used.saturating_add(execution.outcome.compute_units);
        if execution.outcome.compute_units > max_compute_units {
            compute_budget_exceeded = true;
        }
        executions.push(execution);
    }

    // Only scenarios that actually reached the runtime count as executed: a plan
    // that failed to build is reported, but it is not coverage.
    let scenarios_executed = executions
        .iter()
        .filter(|execution| execution.evidence.attempted)
        .count() as u32;

    Ok(ExecutionReport {
        scenarios_executed,
        truncated,
        compute_budget_exceeded,
        compute_units_used,
        executions,
    })
}

/// Executes one scenario, turning any failure to even attempt it into an
/// explicit `Undetermined` result instead of propagating an error.
pub fn execute_scenario(
    plan: &ScenarioPlan,
    subject: &Subject,
    declared_payout: u64,
) -> ScenarioExecution {
    match run_scenario(plan, subject, declared_payout) {
        Ok(execution) => execution,
        Err(error) => {
            let reason = format!("setup_failed={}", detail_token(&format!("{error:#}")));
            let evidence = Evidence {
                scenario_id: plan.id.clone(),
                attempted: false,
                unsupported: Some(reason.clone()),
                failure: None,
                payout_source: plan.payout_source.clone(),
                payout_sink: plan.payout_sink.clone(),
                declared_payout,
                balances: Vec::new(),
                compute_units: 0,
                cpi: Vec::new(),
                logs: Vec::new(),
            };
            let classification = classify(&evidence);
            ScenarioExecution {
                evidence,
                outcome: ExecutionOutcome {
                    scenario_id: plan.id.clone(),
                    branch: plan.branch.clone(),
                    declared_payout,
                    observed_payout: 0,
                    classification,
                    logs: Vec::new(),
                    cpi: Vec::new(),
                    balances: Vec::new(),
                    compute_units: 0,
                    error: Some(reason),
                },
            }
        }
    }
}
fn run_scenario(
    plan: &ScenarioPlan,
    subject: &Subject,
    declared_payout: u64,
) -> Result<ScenarioExecution> {
    let accounts = resolve_accounts(plan)?;
    let program_id = Address::from_str(&subject.program_id)
        .with_context(|| format!("subjectProgram {:?} is not base58", subject.program_id))?;

    let mut svm = LiteSVM::new().with_log_bytes_limit(Some(LOG_BYTES_LIMIT));
    svm.add_program_from_file(program_id, &subject.so_path)
        .map_err(|e| anyhow::anyhow!("cannot load {}: {e:?}", subject.so_path.display()))?;

    // Accounts exactly as the plan declares them: lamports, owner, data.
    for account in &accounts {
        let data = encode_data(&account.plan.data)
            .with_context(|| format!("account {:?}: declared data", account.name))?;
        let owner = Address::from_str(&account.plan.owner)
            .with_context(|| format!("account {:?}: owner is not base58", account.name))?;
        svm.set_account(
            account.address,
            Account {
                lamports: account.plan.lamports,
                data,
                owner,
                executable: account.plan.executable,
                rent_epoch: 0,
            },
        )
        .map_err(|e| anyhow::anyhow!("cannot install account {:?}: {e:?}", account.name))?;
    }

    // Fee payer: a real keypair, funded from the VM's own airdrop account and
    // kept separate from the payout sink, so the sink's delta is the payout and
    // not the payout minus a fee.
    let payer = match &plan.payer_seed {
        Some(seed) => {
            let seed = crate::schema::hex32(seed, "payerSeed")?;
            Keypair::new_from_array(seed)
        }
        None => Keypair::new_from_array(deterministic_seed(&plan.id)),
    };
    svm.airdrop(&payer.pubkey(), PAYER_LAMPORTS)
        .map_err(|failed| anyhow::anyhow!("cannot fund the fee payer: {:?}", failed.err))?;

    // Balances are read for every planned account plus the payer, which is the
    // only other account this checker touches.
    let mut observed: Vec<(String, Address)> = accounts
        .iter()
        .map(|account| (account.name.clone(), account.address))
        .collect();
    if !observed.iter().any(|(name, _)| name == "payer") {
        observed.push(("payer".to_string(), payer.pubkey()));
    }
    let before: Vec<u64> = observed
        .iter()
        .map(|(_, address)| svm.get_account(address).map(|a| a.lamports).unwrap_or(0))
        .collect();

    // The instruction, with the account constraints exactly as declared.
    let mut metas = Vec::with_capacity(plan.instruction.accounts.len());
    for meta in &plan.instruction.accounts {
        let address = if meta.account == "system_program" {
            Address::from_str(SYSTEM_PROGRAM).expect("system program id is a constant")
        } else {
            find(&accounts, &meta.account)
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "scenario {}: instruction references unknown account {:?}",
                        plan.id,
                        meta.account
                    )
                })?
                .address
        };
        metas.push(AccountMeta {
            pubkey: address,
            is_signer: meta.signer,
            is_writable: meta.writable,
        });
    }
    let instruction = Instruction {
        program_id,
        accounts: metas,
        data: encode_data(&plan.instruction.data)
            .with_context(|| format!("scenario {}: instruction data", plan.id))?,
    };

    // Signers: the payer plus every account the plan marks as a signer, which we
    // can only sign for when we hold its seed.
    let mut signers: Vec<&dyn Signer> = vec![&payer];
    let mut seen: Vec<Address> = vec![payer.pubkey()];
    for meta in &plan.instruction.accounts {
        if !meta.signer {
            continue;
        }
        let account = find(&accounts, &meta.account).ok_or_else(|| {
            anyhow::anyhow!(
                "scenario {}: signer {:?} is not a planned account",
                plan.id,
                meta.account
            )
        })?;
        if seen.contains(&account.address) {
            continue;
        }
        match &account.keypair {
            Some(keypair) => {
                signers.push(keypair);
                seen.push(account.address);
            }
            None => bail!(
                "scenario {}: {:?} must be a signer but the plan gives no seed for it",
                plan.id,
                meta.account
            ),
        }
    }

    let blockhash = svm.latest_blockhash();
    let message = Message::new_with_blockhash(&[instruction], Some(&payer.pubkey()), &blockhash);
    let account_keys = message.account_keys.clone();
    let transaction = Transaction::new(&signers, message, blockhash);

    // Real execution: the VM runs the subject's bytecode.
    let result = svm.send_transaction(transaction);
    let (failure, logs, compute_units, inner, error_text) = match result {
        Ok(meta) => (
            None,
            meta.logs,
            meta.compute_units_consumed,
            meta.inner_instructions,
            None,
        ),
        Err(failed) => {
            let error = failed.err;
            let meta = failed.meta;
            let kind = failure_kind(&error);
            let text = format!("{error:?}");
            (
                Some(Failure {
                    error: text.clone(),
                    kind,
                    logs: meta.logs.clone(),
                }),
                meta.logs,
                meta.compute_units_consumed,
                meta.inner_instructions,
                Some(text),
            )
        }
    };
    // Balances read back out of the VM, not inferred from the logs.
    let mut balances = Vec::with_capacity(observed.len());
    for (index, (name, address)) in observed.iter().enumerate() {
        let after = svm.get_account(address).map(|a| a.lamports).unwrap_or(0);
        let before_lamports = before[index];
        balances.push(BalanceDelta {
            account: name.clone(),
            address: address.to_string(),
            before: before_lamports,
            after,
            delta: after as i64 - before_lamports as i64,
        });
    }

    let cpi = cpi_frames(&inner, &account_keys, program_id);
    let observed_payout = balances
        .iter()
        .find(|balance| balance.account == plan.payout_sink)
        .map(|balance| {
            if balance.delta > 0 {
                balance.delta as u64
            } else {
                0
            }
        })
        .unwrap_or(0);

    let evidence = Evidence {
        scenario_id: plan.id.clone(),
        attempted: true,
        unsupported: None,
        failure,
        payout_source: plan.payout_source.clone(),
        payout_sink: plan.payout_sink.clone(),
        declared_payout,
        balances: balances.clone(),
        compute_units,
        cpi: cpi.clone(),
        logs: logs.clone(),
    };
    let classification = classify(&evidence);

    Ok(ScenarioExecution {
        evidence,
        outcome: ExecutionOutcome {
            scenario_id: plan.id.clone(),
            branch: plan.branch.clone(),
            declared_payout,
            observed_payout,
            classification,
            logs,
            cpi,
            balances,
            compute_units,
            error: error_text,
        },
    })
}

/// Maps the runtime error onto the three failure categories the rules use.
///
/// Only two instruction errors are named explicitly; everything else is
/// `Structural`, because a failure this checker did not predict cannot be
/// attributed to the subject's logic with any confidence.
fn failure_kind(error: &TransactionError) -> FailureKind {
    match error {
        TransactionError::InstructionError(_, instruction_error) => match instruction_error {
            InstructionError::Custom(code) => FailureKind::ProgramDecision { code: *code },
            InstructionError::ComputationalBudgetExceeded => FailureKind::Runtime {
                detail: "computational_budget_exceeded".to_string(),
            },
            other => FailureKind::Structural {
                detail: sanitise(&format!("{other:?}")),
            },
        },
        other => FailureKind::Runtime {
            detail: sanitise(&format!("{other:?}")),
        },
    }
}

/// Turns the VM's invocation trace into `(from, to)` frames.
///
/// `stack_height` 1 is the instruction the checker sent, so the caller of a
/// frame is whatever program was running one level up.
fn cpi_frames(
    inner: &[Vec<InnerInstruction>],
    account_keys: &[Address],
    subject: Address,
) -> Vec<CpiFrame> {
    let mut frames = Vec::new();
    let mut at_depth: std::collections::BTreeMap<u8, Address> = std::collections::BTreeMap::new();
    at_depth.insert(1, subject);
    for group in inner {
        for entry in group {
            let caller = entry
                .stack_height
                .checked_sub(1)
                .and_then(|depth| at_depth.get(&depth).copied())
                .unwrap_or(subject);
            let callee = account_keys
                .get(entry.instruction.program_id_index as usize)
                .copied()
                .unwrap_or_default();
            at_depth.insert(entry.stack_height, callee);
            frames.push(CpiFrame {
                depth: entry.stack_height,
                from: caller.to_string(),
                to: callee.to_string(),
            });
        }
    }
    frames
}

/// Detail strings end up inside a hashed artifact, so they carry no whitespace
/// and no punctuation that would make the key/value grammar ambiguous.
fn sanitise(text: &str) -> String {
    text.trim()
        .chars()
        .map(|c| match c {
            'a'..='z' | 'A'..='Z' | '0'..='9' | '.' | '_' | '-' | '/' | ':' | '=' => c,
            _ => '_',
        })
        .collect()
}
