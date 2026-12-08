//! Minimal off-chain checker for Sizietlle.
//!
//! It does four things and refuses to do a fifth:
//!
//! 1. **classify** — turn one executed scenario into one of four financial
//!    outcomes (paid, zero payout, rejected, unavailable) or `undetermined`.
//! 2. **execute** — run the subject's real bytecode in LiteSVM, with real
//!    signatures, account constraints and CPI, and collect logs, the
//!    instruction error, the CPI trace and the final balances.
//! 3. **evaluate** — decide `proved` / `refuted` / `undetermined` from those
//!    outcomes through a [`PropertyCheck`], with coverage checked *before* the
//!    absence of a counterexample is mistaken for a proof.
//! 4. **package** — write the artifact, its hash and a detached ed25519
//!    signature exactly as `artifact-schema.ts` defines them, ready for
//!    `publish_signed_manifest`, and verify them independently.
//!
//! The fifth thing it will not do: guess. A scenario it cannot execute, a
//! property shape it does not implement and a state space it did not cover all
//! end in `undetermined`, never in an approximate match.

pub mod artifact;
pub mod classify;
pub mod ed25519;
pub mod evaluate;
pub mod exec;
pub mod property;
pub mod schema;
pub mod verify;

use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};

pub use classify::{Classification, OutcomeKind};
pub use ed25519::CheckerKey;
pub use evaluate::{Evaluation, EvaluationInput, ExecutionOutcome, PropertyCheck};
pub use property::{Assumptions, Bundle, PayoutModel, PropertyStatement};
pub use schema::{ProofArtifact, Verdict};

use artifact::{build_artifact, uninstrumented_artifact, write_outputs, RunOutput, WrittenFiles};
use exec::{execute, ExecutionReport, Subject};

/// What a `run` needs.
pub struct RunRequest<'a> {
    pub property: &'a Path,
    pub subject: &'a Path,
    pub out: &'a Path,
    pub key: CheckerKey,
    /// Overrides `assumptions.scenarioBudget`. Changes `assumptions_hash`,
    /// which is the point: fewer scenarios is weaker evidence.
    pub scenario_budget: Option<u64>,
    /// Optional standalone assumptions file, overriding the bundle's block.
    pub assumptions: Option<&'a Path>,
}

pub struct RunResult {
    pub subject: Subject,
    pub bundle: Bundle,
    pub report: ExecutionReport,
    pub output: RunOutput,
    pub files: WrittenFiles,
}

/// Full pipeline: load, execute, evaluate, package.
pub fn run(request: &RunRequest<'_>) -> Result<RunResult> {
    let mut bundle = Bundle::load(request.property)?;

    if let Some(assumptions_path) = request.assumptions {
        let text = std::fs::read_to_string(assumptions_path)
            .with_context(|| format!("cannot read {}", assumptions_path.display()))?;
        bundle.assumptions = Assumptions::parse(&text)
            .with_context(|| format!("in {}", assumptions_path.display()))?;
    }
    if let Some(budget) = request.scenario_budget {
        bundle.assumptions = bundle.assumptions.with_scenario_budget(budget);
    }

    let subject = Subject::load(bundle.statement.subject_program(), request.subject)?;

    // The passport names one deployment; the `.so` must be that deployment.
    let declared = bundle.statement.code_hash()?;
    if declared != subject.code_hash {
        bail!(
            "codeHash mismatch: the statement declares {}, but {} hashes to {}. \
             The claim is about a different deployment.",
            crate::schema::hex_encode(&declared),
            request.subject.display(),
            subject.code_hash_hex
        );
    }

    let checker_pubkey = request.key.public_hex();

    // Properties this checker does not implement are reported, not approximated.
    if let Err(error) = bundle.statement.payout_model() {
        let output = uninstrumented_artifact(&bundle, &subject, &checker_pubkey, &format!("{error:#}"));
        let report = ExecutionReport {
            executions: Vec::new(),
            truncated: false,
            compute_budget_exceeded: false,
            compute_units_used: 0,
            scenarios_executed: 0,
        };
        let files = write_outputs(request.out, &bundle, &subject, &report, &output, &request.key)?;
        return Ok(RunResult {
            subject,
            bundle,
            report,
            output,
            files,
        });
    }

    if bundle.scenarios.is_empty() {
        bail!(
            "{} carries no scenarios: attach an executable bundle, otherwise the claim cannot be decided",
            request.property.display()
        );
    }

    let report = match execute(
        &bundle,
        &subject,
        bundle.assumptions.scenario_budget(),
        bundle.assumptions.max_compute_units(),
    ) {
        Ok(report) => report,
        // A build without the VM backend cannot execute anything. That is not a
        // failure of the claim, so it becomes one honest `undetermined`
        // observation rather than an invented verdict.
        Err(error) => ExecutionReport {
            executions: vec![exec::unsupported_execution(&format!("{error:#}"))],
            truncated: false,
            compute_budget_exceeded: false,
            compute_units_used: 0,
            scenarios_executed: 0,
        },
    };
    let output = build_artifact(&bundle, &subject, &report, &checker_pubkey)?;
    let files = write_outputs(request.out, &bundle, &subject, &report, &output, &request.key)?;

    Ok(RunResult {
        subject,
        bundle,
        report,
        output,
        files,
    })
}

/// Convenience for the CLI: resolves the artifact file inside a directory.
pub fn artifact_path_in(path: &Path) -> PathBuf {
    if path.is_dir() {
        path.join("artifact.json")
    } else {
        path.to_path_buf()
    }
}
