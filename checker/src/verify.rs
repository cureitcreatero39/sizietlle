//! Independent verification of an artifact — requirement 5's `verify` mode.
//!
//! Verification touches nothing but the files it is given: no RPC, no project
//! server, no trust in the checker that produced them. It answers four
//! questions, in this order, and reports *every* failure instead of the first:
//!
//! 1. Is the artifact structurally valid per the schema?
//! 2. Does `sha256(canonical JSON)` still equal the hash in `artifact.hash`?
//! 3. Does `artifact.sig` verify under `checkerEd25519Pubkey` over those bytes?
//! 4. If a manifest snapshot is supplied, does it bind exactly this hash, this
//!    property, this code hash, this assumption set and this public key?
//!
//! A manifest is a *witness*, not a passport: verification confirms that the
//! statement was checked, not that the statement is a good idea.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde_json::Value;

use crate::schema::{hex32, is_hex32, ProofArtifact};

#[derive(Debug, Clone)]
pub struct VerifyReport {
    pub artifact_path: PathBuf,
    pub artifact: ProofArtifact,
    /// Recomputed from the artifact's own bytes, never read from a file.
    pub recomputed_hash: String,
    pub recorded_hash: Option<String>,
    pub borsh_hash: Option<String>,
    pub signature_verified: bool,
    pub manifest_checked: bool,
    pub problems: Vec<String>,
}

impl VerifyReport {
    pub fn ok(&self) -> bool {
        self.problems.is_empty()
    }
}

fn read_trimmed(path: &Path) -> Option<String> {
    std::fs::read_to_string(path)
        .ok()
        .map(|text| text.trim().to_string())
}

/// Verifies `<dir>/artifact.json` together with its siblings, and optionally a
/// manifest snapshot given by `manifest`.
pub fn verify_artifact(artifact_path: &Path, manifest: Option<&Path>) -> Result<VerifyReport> {
    let text = std::fs::read_to_string(artifact_path)
        .with_context(|| format!("cannot read artifact {}", artifact_path.display()))?;
    let artifact = ProofArtifact::from_json(&text)
        .with_context(|| format!("{} is not a valid ProofArtifact", artifact_path.display()))?;

    let mut problems = Vec::new();

    // 1. Structural validity.
    problems.extend(artifact.violations());

    // 2. Hash.
    let recomputed_hash = artifact.canonical_hash_hex();
    let hash_path = artifact_path.with_file_name("artifact.hash");
    let recorded_hash = read_trimmed(&hash_path);
    match &recorded_hash {
        Some(recorded) => {
            if recorded != &recomputed_hash {
                problems.push(format!(
                    "artifact.hash says {recorded}, but the artifact hashes to {recomputed_hash}"
                ));
            }
        }
        None => problems.push(format!(
            "no artifact.hash next to {}; the published hash cannot be checked",
            artifact_path.display()
        )),
    }

    // Binary encoding is reported for reference; it is not the signed value.
    let borsh_hash = artifact
        .borsh_hash()
        .ok()
        .map(|hash| crate::schema::hex_encode(&hash));

    // 3. Signature over the recomputed hash.
    let signature_path = artifact_path.with_file_name("artifact.sig");
    let mut signature_verified = false;
    match read_trimmed(&signature_path) {
        Some(signature) => {
            let raw_hash = hex32(&recomputed_hash, "artifact hash")?;
            match crate::ed25519::verify_hex(
                &artifact.checker_ed25519_pubkey,
                &raw_hash,
                &signature,
            ) {
                Ok(()) => signature_verified = true,
                Err(error) => problems.push(format!("signature check failed: {error:#}")),
            }
        }
        None => problems.push(format!(
            "no artifact.sig next to {}; an unsigned artifact cannot be published",
            artifact_path.display()
        )),
    }

    // 4. Manifest binding.
    let mut manifest_checked = false;
    if let Some(manifest_path) = manifest {
        let manifest_text = std::fs::read_to_string(manifest_path)
            .with_context(|| format!("cannot read manifest {}", manifest_path.display()))?;
        let manifest: Value = serde_json::from_str(&manifest_text)
            .with_context(|| format!("{} is not valid JSON", manifest_path.display()))?;
        manifest_checked = true;
        problems.extend(check_manifest(&artifact, &recomputed_hash, &manifest));
    }

    Ok(VerifyReport {
        artifact_path: artifact_path.to_path_buf(),
        artifact,
        recomputed_hash,
        recorded_hash,
        borsh_hash,
        signature_verified,
        manifest_checked,
        problems,
    })
}


/// Compares a manifest snapshot against the artifact, field by field. Every
/// rung of the trust chain is checked; a match on one field never excuses
/// another.
fn check_manifest(artifact: &ProofArtifact, artifact_hash: &str, manifest: &Value) -> Vec<String> {
    let mut problems = Vec::new();
    let field = |name: &str| -> Option<&str> { manifest.get(name).and_then(Value::as_str) };

    let expected: [(&str, &str); 5] = [
        ("artifactHash", artifact_hash),
        ("propertyHash", &artifact.property_hash),
        ("codeHash", &artifact.code_hash),
        ("assumptionsHash", &artifact.assumptions_hash),
        ("checkerEd25519Pubkey", &artifact.checker_ed25519_pubkey),
    ];
    for (name, want) in expected {
        match field(name) {
            Some(have) if have == want => {}
            Some(have) => problems.push(format!("manifest {name} is {have}, artifact says {want}")),
            None => problems.push(format!("manifest is missing {name}")),
        }
    }

    match field("verdict") {
        Some(have) if have == artifact.verdict.as_str() => {}
        Some(have) => problems.push(format!(
            "manifest verdict is {have}, artifact says {}",
            artifact.verdict.as_str()
        )),
        None => problems.push("manifest is missing verdict".to_string()),
    }

    let zero = "0".repeat(64);
    if field("artifactHash") == Some(zero.as_str()) {
        problems
            .push("manifest carries a zero artifactHash: it is not a signed publication".into());
    }
    if field("propertyHash")
        .map(|value| !is_hex32(value))
        .unwrap_or(false)
    {
        problems.push("manifest propertyHash is not 32-byte hex".into());
    }
    problems
}
