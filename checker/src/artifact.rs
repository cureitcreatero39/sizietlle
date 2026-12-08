//! Assembling, signing and writing the proof artifact.
//!
//! The artifact is built field-by-field in the schema's order, hashed as
//! canonical JSON, and signed over those 32 bytes. The output directory holds
//! exactly the things a publisher needs, plus the evidence behind them:
//!
//! ```text
//!   artifact.json          canonical JSON of the ProofArtifact
//!   artifact.hash          hex sha256(canonical JSON)  — signed and published
//!   artifact.sig           hex ed25519 signature over those 32 bytes
//!   artifact.borsh         same artifact, borsh-encoded (binary transports)
//!   artifact.borsh.hash    hex sha256(borsh)           — NOT the on-chain hash
//!   evidence.json          per-scenario logs, CPI frames and balance deltas
//!   statement.json         the statement as hashed (property_hash)
//!   assumptions.json       the assumption set as hashed (assumptions_hash)
//!   manifest-request.json  the exact arguments publish_signed_manifest takes
//! ```

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde_json::json;

use crate::ed25519::CheckerKey;
use crate::evaluate::{EvaluationInput, ExecutionOutcome};
use crate::exec::{ExecutionReport, Subject};
use crate::property::Bundle;
use crate::schema::{Limits, ProofArtifact, SCHEMA_VERSION};

/// Result of turning one execution report into a signed artifact.
#[derive(Debug, Clone)]
pub struct RunOutput {
    pub artifact: ProofArtifact,
    /// Which check decided, and why. Recorded in `evidence.json`, not hashed.
    pub reason: String,
    pub check_id: String,
    pub required_scenarios: Vec<String>,
}

/// Builds the artifact from real execution results.
pub fn build_artifact(
    bundle: &Bundle,
    subject: &Subject,
    report: &ExecutionReport,
    checker_pubkey_hex: &str,
) -> Result<RunOutput> {
    let check = bundle.check()?;
    let outcomes: Vec<ExecutionOutcome> = report.outcomes();
    let required_scenarios = bundle.required_scenarios()?;
    let truncated = report.incomplete();

    let input = EvaluationInput {
        outcomes: &outcomes,
        required_scenarios: &required_scenarios,
        truncated,
    };
    // `check` is a trait object, so the shared arithmetic is called directly.
    let evaluation = crate::evaluate::evaluate_generic(check.as_ref(), &input);
    let observations = outcomes
        .iter()
        .map(|outcome| check.observation(outcome))
        .collect();

    let artifact = ProofArtifact {
        schema_version: SCHEMA_VERSION,
        verdict: evaluation.verdict,
        property_hash: bundle.statement.hash_hex(),
        code_hash: subject.code_hash_hex.clone(),
        assumptions_hash: bundle.assumptions.hash_hex(),
        checker_ed25519_pubkey: checker_pubkey_hex.to_string(),
        observations,
        counterexample: evaluation.counterexample,
        limits: Limits {
            compute_units_used: report.compute_units_used,
            scenarios_executed: report.scenarios_executed,
            truncated,
        },
    };

    Ok(RunOutput {
        artifact,
        reason: evaluation.reason,
        check_id: check.id().to_string(),
        required_scenarios,
    })
}

/// An artifact built without executing anything, because the property itself is
/// outside what this checker can decide. Recorded honestly as `Undetermined`
/// with the reason in the observation's detail.
pub fn uninstrumented_artifact(
    bundle: &Bundle,
    subject: &Subject,
    checker_pubkey_hex: &str,
    reason: &str,
) -> RunOutput {
    let detail = format!("undetermined:unsupported={}", detail_token(reason));
    RunOutput {
        artifact: ProofArtifact {
            schema_version: SCHEMA_VERSION,
            verdict: crate::schema::Verdict::Undetermined,
            property_hash: bundle.statement.hash_hex(),
            code_hash: subject.code_hash_hex.clone(),
            assumptions_hash: bundle.assumptions.hash_hex(),
            checker_ed25519_pubkey: checker_pubkey_hex.to_string(),
            observations: vec![crate::schema::ScenarioObservation {
                scenario_id: "property".to_string(),
                outcome: crate::schema::ScenarioOutcome::Undetermined,
                detail,
            }],
            counterexample: None,
            limits: Limits {
                compute_units_used: 0,
                scenarios_executed: 0,
                truncated: false,
            },
        },
        reason: reason.to_string(),
        check_id: "none".to_string(),
        required_scenarios: Vec::new(),
    }
}

/// Detail strings live inside a hashed artifact: keep them free of whitespace.
pub fn detail_token(text: &str) -> String {
    text.chars()
        .map(|c| match c {
            'a'..='z' | 'A'..='Z' | '0'..='9' | '.' | '_' | '-' | '/' => c,
            _ => '_',
        })
        .collect()
}


/// The files written for one run.
#[derive(Debug, Clone)]
pub struct WrittenFiles {
    pub artifact: PathBuf,
    pub hash: PathBuf,
    pub signature: PathBuf,
    pub borsh: PathBuf,
    pub borsh_hash: PathBuf,
    pub evidence: PathBuf,
    pub statement: PathBuf,
    pub assumptions: PathBuf,
    pub manifest_request: PathBuf,
}

/// Writes everything a publisher needs into `out_dir` (created if missing).
pub fn write_outputs(
    out_dir: &Path,
    bundle: &Bundle,
    subject: &Subject,
    report: &ExecutionReport,
    output: &RunOutput,
    key: &CheckerKey,
) -> Result<WrittenFiles> {
    std::fs::create_dir_all(out_dir)
        .with_context(|| format!("cannot create output directory {}", out_dir.display()))?;

    let artifact_json = output.artifact.canonical_json();
    let artifact_hash = output.artifact.canonical_hash();
    let signature = key.sign(&artifact_hash);

    let files = WrittenFiles {
        artifact: out_dir.join("artifact.json"),
        hash: out_dir.join("artifact.hash"),
        signature: out_dir.join("artifact.sig"),
        borsh: out_dir.join("artifact.borsh"),
        borsh_hash: out_dir.join("artifact.borsh.hash"),
        evidence: out_dir.join("evidence.json"),
        statement: out_dir.join("statement.json"),
        assumptions: out_dir.join("assumptions.json"),
        manifest_request: out_dir.join("manifest-request.json"),
    };

    std::fs::write(&files.artifact, &artifact_json)?;
    std::fs::write(
        &files.hash,
        format!("{}\n", crate::schema::hex_encode(&artifact_hash)),
    )?;
    std::fs::write(
        &files.signature,
        format!("{}\n", crate::schema::hex_encode(&signature)),
    )?;
    std::fs::write(&files.borsh, output.artifact.borsh_bytes()?)?;
    std::fs::write(
        &files.borsh_hash,
        format!(
            "{}\n",
            crate::schema::hex_encode(&output.artifact.borsh_hash()?)
        ),
    )?;

    std::fs::write(&files.statement, bundle.statement.canonical_json())?;
    std::fs::write(&files.assumptions, bundle.assumptions.canonical_json())?;

    let scenarios: Vec<serde_json::Value> = report
        .executions
        .iter()
        .map(|execution| serde_json::to_value(&execution.evidence).unwrap_or(json!(null)))
        .collect();
    let evidence = json!({
        "subjectProgram": subject.program_id.to_string(),
        "subjectPath": subject.so_path.display().to_string(),
        "codeHash": subject.code_hash_hex,
        "programSize": subject.size,
        "check": output.check_id,
        "evaluation": output.reason,
        "requiredScenarios": output.required_scenarios,
        "scenarioBudget": bundle.assumptions.scenario_budget(),
        "maxComputeUnits": bundle.assumptions.max_compute_units(),
        "truncated": report.truncated,
        "computeBudgetExceeded": report.compute_budget_exceeded,
        "scenarios": scenarios,
    });
    std::fs::write(
        &files.evidence,
        serde_json::to_string_pretty(&evidence)? + "\n",
    )?;

    // Exactly the arguments the on-chain instruction takes, so publishing is a
    // mechanical step rather than a transcription exercise.
    let manifest_request = json!({
        "instruction": "publish_signed_manifest",
        "program": "sizietlle",
        "subjectProgram": subject.program_id.to_string(),
        "propertyHash": bundle.statement.hash_hex(),
        "codeHash": output.artifact.code_hash,
        "assumptionsHash": output.artifact.assumptions_hash,
        "verdict": output.artifact.verdict.as_str(),
        "artifactHash": crate::schema::hex_encode(&artifact_hash),
        "checkerEd25519Pubkey": output.artifact.checker_ed25519_pubkey,
        "artifactSignature": crate::schema::hex_encode(&signature),
        "note": "artifactHash is sha256 of artifact.json's canonical JSON; artifact.borsh.hash is a different value and is not the on-chain binding",
    });
    std::fs::write(
        &files.manifest_request,
        serde_json::to_string_pretty(&manifest_request)? + "\n",
    )?;

    Ok(files)
}
