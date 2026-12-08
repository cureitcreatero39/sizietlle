//! Executing scenario plans against the subject's real bytecode.
//!
//! The VM backend is LiteSVM: every scenario gets a fresh `LiteSVM::new()`, the
//! subject `.so` loaded at its declared program id, the planned accounts written
//! in their declared state, and one transaction signed by the accounts whose
//! metas say `signer`. Nothing about the result is simulated: balances after the
//! transaction are read back out of the VM, the error is what the runtime
//! returned, the logs are the program's own, and the CPI frames come from the
//! VM's invocation trace.
//!
//! A scenario that cannot be executed at all (unloadable program, unparsable
//! address, unsupported account layout) produces
//! [`crate::classify::Classification::Undetermined`] with the reason attached —
//! never a guessed result.
//!
//! ## Why the VM backend is behind a feature
//!
//! `litesvm` pulls the agave 4.x runtime, which offline can only be resolved
//! from whatever happens to be in the crate cache. That cache cannot produce a
//! coherent graph:
//!
//! * `litesvm 0.15` needs `agave-feature-set 4.1.2`, which needs
//!   `solana-pubkey 4.3.0` → `solana-address 2.7.0`, built against
//!   `wincode 0.6.1`;
//! * the only cached `solana-message 4.3.0` is built against `wincode 0.5.5` and
//!   enables `solana-instruction/wincode`, so `solana-instruction 3.4.0` derives
//!   `AccountMeta { pubkey: Pubkey }` with the 0.5 traits while `Pubkey`
//!   implements the 0.6 ones: eight `E0277`s, and the build stops inside
//!   `solana-instruction` before this module is ever compiled.
//!
//! A coherent set exists upstream (`solana-message ≥ 4.4` together with
//! `solana-instruction 3.5` and `solana-hash 4.6`), but the message crate is not
//! in the cache, and `solana-pubkey` cannot be pinned back to 4.2.0 because
//! `agave-feature-set` requires `^4.3`. Verified with
//! `cargo tree -i wincode@0.6.1`; with network access the backend is built by
//! updating that generation and running `cargo build --features
//! litesvm-backend`.
//!
//! So the backend is opt-in. Without it the checker still loads subjects, hashes
//! them, evaluates evidence and produces signed artifacts, but `run` refuses to
//! pretend it executed anything.


use std::path::{Path, PathBuf};

use anyhow::Result;

use crate::classify::Evidence;
use crate::evaluate::ExecutionOutcome;
use crate::property::Bundle;
use crate::schema::sha256;

#[cfg(feature = "litesvm-backend")]
#[path = "exec_vm.rs"]
mod vm;

/// The program under test, loaded from a real `.so`.
#[derive(Debug, Clone)]
pub struct Subject {
    /// Base58 program id the subject is declared at.
    pub program_id: String,
    pub so_path: PathBuf,
    /// `sha256` of the deployed programdata payload, i.e. of the `.so` bytes.
    pub code_hash: [u8; 32],
    pub code_hash_hex: String,
    pub size: usize,
}

impl Subject {
    /// Reads the `.so` and hashes it. `PropertyStatement.codeHash` is defined as
    /// sha256 of the deployed programdata payload, so this *is* the code hash the
    /// statement has to name.
    pub fn load(program_id: &str, so_path: &Path) -> Result<Self> {
        if program_id.is_empty() {
            anyhow::bail!("subjectProgram is empty: the statement must name a deployment");
        }
        let bytes = std::fs::read(so_path).map_err(|e| {
            anyhow::anyhow!("cannot read subject program {}: {e}", so_path.display())
        })?;
        if bytes.is_empty() {
            anyhow::bail!("subject program {} is empty", so_path.display());
        }
        if !bytes.starts_with(b"\x7fELF") {
            anyhow::bail!(
                "subject program {} is not an ELF (.so) — build it with `cargo build-sbf` first",
                so_path.display()
            );
        }
        let code_hash = sha256(&bytes);
        Ok(Subject {
            program_id: program_id.to_string(),
            so_path: so_path.to_path_buf(),
            code_hash_hex: crate::schema::hex_encode(&code_hash),
            code_hash,
            size: bytes.len(),
        })
    }
}

/// One executed scenario: the evidence that was collected and the record used
/// for the verdict.
#[derive(Debug, Clone)]
pub struct ScenarioExecution {
    pub evidence: Evidence,
    pub outcome: ExecutionOutcome,
}

/// Everything one run produced.
#[derive(Debug, Clone)]
pub struct ExecutionReport {
    pub executions: Vec<ScenarioExecution>,
    /// The scenario budget stopped the run before every planned scenario ran.
    pub truncated: bool,
    /// A scenario consumed more compute than the assumptions allowed.
    pub compute_budget_exceeded: bool,
    pub compute_units_used: u64,
    pub scenarios_executed: u32,
}

impl ExecutionReport {
    /// An empty report, for when nothing could be executed.
    pub fn empty() -> Self {
        ExecutionReport {
            executions: Vec::new(),
            truncated: false,
            compute_budget_exceeded: false,
            compute_units_used: 0,
            scenarios_executed: 0,
        }
    }

    pub fn outcomes(&self) -> Vec<ExecutionOutcome> {
        self.executions
            .iter()
            .map(|execution| execution.outcome.clone())
            .collect()
    }

    /// True when the run did not see everything the claim and assumptions
    /// allowed it to see.
    pub fn incomplete(&self) -> bool {
        self.truncated || self.compute_budget_exceeded
    }
}



/// A pseudo-execution standing in for a scenario the build could not run at all.
/// It classifies as `Undetermined`, so it can never contribute to a proof.
pub fn unsupported_execution(reason: &str) -> ScenarioExecution {
    let evidence = Evidence {
        scenario_id: "execution".to_string(),
        attempted: false,
        unsupported: Some(crate::artifact::detail_token(reason)),
        failure: None,
        payout_source: None,
        payout_sink: String::new(),
        declared_payout: 0,
        balances: Vec::new(),
        compute_units: 0,
        cpi: Vec::new(),
        logs: Vec::new(),
    };
    let classification = crate::classify::classify(&evidence);
    ScenarioExecution {
        evidence,
        outcome: ExecutionOutcome {
            scenario_id: "execution".to_string(),
            branch: "single".to_string(),
            declared_payout: 0,
            observed_payout: 0,
            classification,
            logs: Vec::new(),
            cpi: Vec::new(),
            balances: Vec::new(),
            compute_units: 0,
            error: Some(reason.to_string()),
        },
    }
}

/// Runs every planned scenario within the scenario budget taken from the
/// assumptions. Each scenario gets a clean VM, so state never leaks between them
/// and every balance delta is attributable to that one transaction.
#[cfg(feature = "litesvm-backend")]
pub fn execute(
    bundle: &Bundle,
    subject: &Subject,
    scenario_budget: u64,
    max_compute_units: u64,
) -> Result<ExecutionReport> {
    vm::execute(bundle, subject, scenario_budget, max_compute_units)
}

/// Built without the VM backend: refuse, do not guess.
#[cfg(not(feature = "litesvm-backend"))]
pub fn execute(
    _bundle: &Bundle,
    _subject: &Subject,
    _scenario_budget: u64,
    _max_compute_units: u64,
) -> Result<ExecutionReport> {
    anyhow::bail!(
        "no_vm_backend: rebuild with --features litesvm-backend to run the subject's bytecode \
         (src/exec.rs explains why the backend is optional)"
    )
}
