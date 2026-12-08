//! The Rust side of `artifact-schema.ts`.
//!
//! Field names, field order and the three verdicts are taken from the
//! TypeScript file verbatim; only the serialisation is implemented twice:
//!
//! * **canonical JSON** — `sha256(canonicalJson(artifact))`, which is what
//!   `artifactHashBytes()` in `artifact-schema.ts` computes and therefore the
//!   only hash that `publish_signed_manifest` can be bound to. Sorted keys, no
//!   whitespace, absent optional fields dropped.
//! * **borsh** — a deterministic binary encoding of the same fields in the same
//!   order, emitted alongside for transports that want bytes instead of text.
//!
//! Both hashes are written out, clearly labelled, because they are *different
//! values for the same artifact*. The signed one is the canonical JSON hash:
//! signing anything else would produce a signature no consumer in this repo can
//! reproduce.

use anyhow::{bail, Result};
use borsh::BorshSerialize;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

/// `SCHEMA_VERSION` from the schema file.
pub const SCHEMA_VERSION: u64 = 1;

// ---------------------------------------------------------------------------
// Primitives
// ---------------------------------------------------------------------------

pub fn sha256(bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hasher.finalize().into()
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    out
}

pub fn hex_decode(text: &str) -> Result<Vec<u8>> {
    let trimmed = text.trim();
    if trimmed.len() % 2 != 0 {
        bail!("hex string has an odd length: {trimmed:?}");
    }
    let raw = trimmed.as_bytes();
    let mut out = Vec::with_capacity(raw.len() / 2);
    for pair in raw.chunks(2) {
        let hi = (pair[0] as char)
            .to_digit(16)
            .ok_or_else(|| anyhow::anyhow!("invalid hex digit {:?}", pair[0] as char))?;
        let lo = (pair[1] as char)
            .to_digit(16)
            .ok_or_else(|| anyhow::anyhow!("invalid hex digit {:?}", pair[1] as char))?;
        out.push((hi * 16 + lo) as u8);
    }
    Ok(out)
}

/// Decodes a hex string that must be exactly 32 bytes long.
pub fn hex32(text: &str, what: &str) -> Result<[u8; 32]> {
    let bytes = hex_decode(text).map_err(|e| anyhow::anyhow!("{what}: {e}"))?;
    if bytes.len() != 32 {
        bail!("{what} must be 32 bytes, got {}", bytes.len());
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

pub fn is_hex32(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Canonical JSON, byte-for-byte identical to `canonicalJson()`:
/// keys sorted lexicographically, no insignificant whitespace.
///
/// `serde_json::Value` stores objects in a `BTreeMap`, so serialising a parsed
/// or constructed `Value` sorts the keys for free. Every hash in this crate
/// goes through this function and never through a struct's derived ordering.
pub fn canonical_json(value: &Value) -> String {
    // `to_string` on a Value cannot fail: every Value is representable.
    serde_json::to_string(value).expect("Value is always serialisable")
}


// ---------------------------------------------------------------------------
// Artifact types
// ---------------------------------------------------------------------------

/// The only three answers Sizietlle gives.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, BorshSerialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// Property holds in scope under the listed assumptions.
    Proved,
    /// A valid counterexample was found and verified.
    Refuted,
    /// Insufficient grounds: unsupported logic, coverage not complete.
    Undetermined,
}

impl Verdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Verdict::Proved => "proved",
            Verdict::Refuted => "refuted",
            Verdict::Undetermined => "undetermined",
        }
    }
}

/// `ScenarioOutcome` from the schema. The four values are fixed there (they are
/// hashed), which is why the finer-grained execution classification lives in
/// [`crate::classify`] and is carried by `detail`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, BorshSerialize)]
#[serde(rename_all = "snake_case")]
pub enum ScenarioOutcome {
    RedeemedAsDeclared,
    RedeemedDifferently,
    RejectedByProgram,
    Undetermined,
}

impl ScenarioOutcome {
    pub fn as_str(self) -> &'static str {
        match self {
            ScenarioOutcome::RedeemedAsDeclared => "redeemed_as_declared",
            ScenarioOutcome::RedeemedDifferently => "redeemed_differently",
            ScenarioOutcome::RejectedByProgram => "rejected_by_program",
            ScenarioOutcome::Undetermined => "undetermined",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, BorshSerialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ScenarioObservation {
    pub scenario_id: String,
    pub outcome: ScenarioOutcome,
    /// Machine-readable detail, never prose a consumer has to interpret.
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, BorshSerialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Counterexample {
    pub scenario_id: String,
    /// Payout per the declaration, as a decimal string.
    pub expected: String,
    /// Payout actually observed, as a decimal string.
    pub observed: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, BorshSerialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Limits {
    pub compute_units_used: u64,
    pub scenarios_executed: u32,
    /// True when the budget ran out before the space was covered.
    pub truncated: bool,
}

/// The signed evidence a checker publishes. Field order and names mirror
/// `ProofArtifact` in the schema file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, BorshSerialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProofArtifact {
    pub schema_version: u64,
    pub verdict: Verdict,
    /// Hex sha256 of the PropertyStatement this artifact is about.
    pub property_hash: String,
    /// Hex code hash the artifact was produced against.
    pub code_hash: String,
    /// Hex sha256 of the Assumptions.
    pub assumptions_hash: String,
    /// Hex ed25519 public key of the checker that signed the artifact.
    pub checker_ed25519_pubkey: String,
    pub observations: Vec<ScenarioObservation>,
    /// Present iff verdict == "refuted".
    #[serde(skip_serializing_if = "Option::is_none")]
    pub counterexample: Option<Counterexample>,
    pub limits: Limits,
}


impl ProofArtifact {
    /// Canonical JSON text of this artifact — the exact bytes that are hashed
    /// and signed. Also the content of `artifact.json`.
    pub fn canonical_json(&self) -> String {
        canonical_json(&self.to_value())
    }

    /// `serde_json::Value` in canonical form: object keys are sorted by
    /// `serde_json`'s `BTreeMap`, so `to_string` of the result is canonical.
    pub fn to_value(&self) -> Value {
        serde_json::to_value(self).expect("artifact is serialisable")
    }

    /// `sha256(canonical JSON)` — the hash that is signed and published.
    pub fn canonical_hash(&self) -> [u8; 32] {
        sha256(self.canonical_json().as_bytes())
    }

    pub fn canonical_hash_hex(&self) -> String {
        hex_encode(&self.canonical_hash())
    }

    /// Deterministic borsh encoding of the same fields, in schema order.
    pub fn borsh_bytes(&self) -> Result<Vec<u8>> {
        borsh::to_vec(self).map_err(|e| anyhow::anyhow!("borsh serialisation failed: {e}"))
    }

    /// `sha256(borsh bytes)`. Kept separate and never signed: see the module
    /// docs for why the canonical JSON hash is the on-chain one.
    pub fn borsh_hash(&self) -> Result<[u8; 32]> {
        Ok(sha256(&self.borsh_bytes()?))
    }

    /// Parses an artifact from JSON. Unknown fields are rejected so that a file
    /// cannot carry data the hash would silently ignore.
    pub fn from_json(text: &str) -> Result<Self> {
        serde_json::from_str(text).map_err(|e| anyhow::anyhow!("artifact JSON is invalid: {e}"))
    }

    /// Structural sanity, mirroring `artifactViolations()` in the schema file.
    /// Returns every violation instead of the first so a CLI can print them all.
    pub fn violations(&self) -> Vec<String> {
        let mut problems = Vec::new();
        let zero = "0".repeat(64);
        if self.schema_version != SCHEMA_VERSION {
            problems.push(format!("schemaVersion must be {SCHEMA_VERSION}"));
        }
        if !is_hex32(&self.property_hash) {
            problems.push("propertyHash must be 32-byte lowercase hex".into());
        }
        if !is_hex32(&self.code_hash) {
            problems.push("codeHash must be 32-byte lowercase hex".into());
        }
        if !is_hex32(&self.assumptions_hash) {
            problems.push("assumptionsHash must be 32-byte lowercase hex".into());
        }
        if !is_hex32(&self.checker_ed25519_pubkey) {
            problems.push("checkerEd25519Pubkey must be 32-byte lowercase hex".into());
        }
        if self.property_hash == zero {
            problems.push("propertyHash must not be zero".into());
        }
        if self.code_hash == zero {
            problems.push("codeHash must not be zero".into());
        }
        match self.verdict {
            Verdict::Proved => {
                if self.counterexample.is_some() {
                    problems.push("proved artifact must not carry a counterexample".into());
                }
                if self.observations.is_empty() {
                    problems.push("proved artifact needs at least one observation".into());
                }
                if self
                    .observations
                    .iter()
                    .any(|o| o.outcome == ScenarioOutcome::RedeemedDifferently)
                {
                    problems.push("proved artifact contains a contradicting observation".into());
                }
                if self
                    .observations
                    .iter()
                    .any(|o| o.outcome == ScenarioOutcome::Undetermined)
                {
                    problems.push("proved artifact contains an undetermined observation".into());
                }
                if self.limits.truncated {
                    problems
                        .push("proved artifact cannot be truncated: coverage was incomplete".into());
                }
            }
            Verdict::Refuted => {
                if self.counterexample.is_none() {
                    problems.push("refuted artifact must carry the counterexample".into());
                }
            }
            Verdict::Undetermined => {
                if self.counterexample.is_some() {
                    problems.push("undetermined artifact must not claim a counterexample".into());
                }
            }
        }
        problems
    }
}

