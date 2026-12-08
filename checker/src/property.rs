//! Property statements, assumption sets and the scenario plans that go with
//! them.
//!
//! A property file is either a bare `PropertyStatement` (exactly the object the
//! schema hashes) or a bundle that adds the two things the checker needs in
//! order to *execute* something:
//!
//! ```json
//! {
//!   "statement":  { "schemaVersion": 1, "subjectProgram": "...", "codeHash": "...", "property": {...} },
//!   "assumptions": { "schemaVersion": 1, "frozenPrograms": [], "trustedAuthorities": [], "scenarioBudget": 8, "maxComputeUnits": 200000 },
//!   "check": { "kind": "payout_floor" },
//!   "scenarios": [ ... ]
//! }
//! ```
//!
//! The statement is hashed exactly as it appears (`property_hash`), the
//! assumptions likewise (`assumptions_hash`), and the scenarios are *not* hashed:
//! they are how the checker looked, and they are recorded separately in
//! `evidence.json`. Mixing the two would let a checker change its evidence and
//! keep the same property hash.

use anyhow::{bail, Context, Result};
use serde::Deserialize;
use serde_json::Value;

use crate::evaluate::{PayoutExact, PayoutFloor, PropertyCheck};
use crate::schema::{canonical_json, hex32, is_hex32, sha256, SCHEMA_VERSION};

/// A claim about one deployment of one program, kept in its canonical form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PropertyStatement {
    value: Value,
}

/// What the checker was allowed to rely on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Assumptions {
    value: Value,
}

/// The payout shapes the verifier understands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PayoutModel {
    Binary {
        payout_if_true: u64,
        payout_if_false: u64,
    },
    Threshold {
        threshold: i64,
        payout: u64,
    },
    Range {
        lower: i64,
        upper: i64,
        payout: u64,
    },
}

/// One outcome the model distinguishes, and what the declaration says it pays.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Branch {
    pub id: String,
    pub declared_payout: u64,
}

impl PayoutModel {
    /// The branches that have to be executed for coverage to be complete.
    pub fn branches(&self) -> Vec<Branch> {
        match *self {
            PayoutModel::Binary {
                payout_if_true,
                payout_if_false,
            } => vec![
                Branch {
                    id: "true".to_string(),
                    declared_payout: payout_if_true,
                },
                Branch {
                    id: "false".to_string(),
                    declared_payout: payout_if_false,
                },
            ],
            PayoutModel::Threshold { payout, .. } => vec![Branch {
                id: "single".to_string(),
                declared_payout: payout,
            }],
            PayoutModel::Range { payout, .. } => vec![Branch {
                id: "single".to_string(),
                declared_payout: payout,
            }],
        }
    }

    pub fn payouts(&self) -> Vec<u64> {
        self.branches().into_iter().map(|b| b.declared_payout).collect()
    }

    pub fn kind(&self) -> &'static str {
        match self {
            PayoutModel::Binary { .. } => "binary",
            PayoutModel::Threshold { .. } => "threshold",
            PayoutModel::Range { .. } => "range",
        }
    }
}

/// Everything a run needs, parsed from one property file.
#[derive(Debug, Clone)]
pub struct Bundle {
    pub statement: PropertyStatement,
    pub assumptions: Assumptions,
    pub check: CheckSpec,
    pub scenarios: Vec<ScenarioPlan>,
    /// True when the file only carried the statement (no executable scenarios).
    pub statement_only: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CheckSpec {
    pub kind: String,
    /// Explicit floor, decimal string. Omitted: derived from the statement.
    #[serde(default)]
    pub floor: Option<String>,
}

/// Wire form of a bundle file. `notes` is accepted and ignored so fixture files
/// can explain themselves without failing validation.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct BundleFile {
    statement: Value,
    #[serde(default)]
    assumptions: Option<Value>,
    #[serde(default)]
    check: Option<CheckSpec>,
    #[serde(default)]
    scenarios: Vec<ScenarioPlan>,
    #[serde(default)]
    #[allow(dead_code)] // free-form documentation in the file, deliberately not interpreted
    notes: Option<Value>,
}

// ---------------------------------------------------------------------------
// Scenario plans: how the checker is told what to execute
// ---------------------------------------------------------------------------

/// One executable scenario: named accounts to create, one instruction to send,
/// and which account's lamports measure the payout.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ScenarioPlan {
    /// Stable identifier, carried into the artifact.
    pub id: String,
    /// Model branch this scenario exercises ("true"/"false"/"single").
    pub branch: String,
    /// Optional 32-byte hex seed for the fee payer. Fixed seeds keep runs
    /// reproducible; a random payer is used when omitted.
    #[serde(default)]
    pub payer_seed: Option<String>,
    pub accounts: Vec<AccountPlan>,
    pub instruction: InstructionPlan,
    /// Account whose outflow is the payout (usually the program's vault).
    #[serde(default)]
    pub payout_source: Option<String>,
    /// Account whose inflow is the payout (usually the redeemer).
    pub payout_sink: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AccountPlan {
    /// Local name used by `instruction.accounts`.
    pub name: String,
    /// Base58 address, required unless `seed` names a keypair we hold.
    #[serde(default)]
    pub address: Option<String>,
    /// 32-byte hex seed: the address is derived from it and the checker signs
    /// for it.
    #[serde(default)]
    pub seed: Option<String>,
    #[serde(default)]
    pub lamports: u64,
    /// Base58 owner program.
    pub owner: String,
    #[serde(default)]
    pub data: Vec<DataChunk>,
    #[serde(default)]
    pub executable: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct InstructionPlan {
    pub accounts: Vec<MetaPlan>,
    #[serde(default)]
    pub data: Vec<DataChunk>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MetaPlan {
    /// Account name, or the reserved name `system_program`.
    pub account: String,
    #[serde(default)]
    pub writable: bool,
    #[serde(default)]
    pub signer: bool,
}

/// Account data built from explicit, typed chunks, so a scenario file does not
/// have to carry an opaque blob nobody can audit.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DataChunk {
    U8(Vec<u8>),
    U16le(Vec<u16>),
    U32le(Vec<u32>),
    U64le(Vec<u64>),
    I64le(Vec<i64>),
    /// Raw bytes, hex.
    Bytes(String),
}

/// Concatenates chunks in order.
pub fn encode_data(chunks: &[DataChunk]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    for chunk in chunks {
        match chunk {
            DataChunk::U8(values) => out.extend_from_slice(values),
            DataChunk::U16le(values) => {
                for value in values {
                    out.extend_from_slice(&value.to_le_bytes());
                }
            }
            DataChunk::U32le(values) => {
                for value in values {
                    out.extend_from_slice(&value.to_le_bytes());
                }
            }
            DataChunk::U64le(values) => {
                for value in values {
                    out.extend_from_slice(&value.to_le_bytes());
                }
            }
            DataChunk::I64le(values) => {
                for value in values {
                    out.extend_from_slice(&value.to_le_bytes());
                }
            }
            DataChunk::Bytes(text) => {
                out.extend_from_slice(&crate::schema::hex_decode(text)?);
            }
        }
    }
    Ok(out)
}


// ---------------------------------------------------------------------------
// Loading and validating
// ---------------------------------------------------------------------------

impl PropertyStatement {
    pub fn parse(text: &str) -> Result<Self> {
        let value: Value =
            serde_json::from_str(text).context("property statement is not valid JSON")?;
        Self::from_value(value)
    }

    /// Validates the fields the hash is formed over. Anything missing or
    /// mistyped is rejected here rather than becoming a hash of nonsense.
    pub fn from_value(value: Value) -> Result<Self> {
        if !value.is_object() {
            bail!("property statement must be a JSON object");
        }
        let schema_version = value
            .get("schemaVersion")
            .and_then(Value::as_u64)
            .ok_or_else(|| anyhow::anyhow!("property statement needs an integer schemaVersion"))?;
        if schema_version != SCHEMA_VERSION {
            bail!("property statement schemaVersion must be {SCHEMA_VERSION}, got {schema_version}");
        }
        let subject = value
            .get("subjectProgram")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow::anyhow!("property statement needs subjectProgram"))?;
        if subject.is_empty() {
            bail!("subjectProgram must not be empty");
        }
        let code_hash = value
            .get("codeHash")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow::anyhow!("property statement needs codeHash"))?;
        if !is_hex32(code_hash) {
            bail!("codeHash must be 32-byte lowercase hex, got {code_hash:?}");
        }
        if !value.get("property").map(Value::is_object).unwrap_or(false) {
            bail!("property statement needs a property object");
        }
        Ok(PropertyStatement { value })
    }

    pub fn value(&self) -> &Value {
        &self.value
    }

    pub fn canonical_json(&self) -> String {
        canonical_json(&self.value)
    }

    /// `property_hash` = sha256(canonical JSON), byte-for-byte the value
    /// `propertyHashBytes()` produces in TypeScript.
    pub fn hash(&self) -> [u8; 32] {
        sha256(self.canonical_json().as_bytes())
    }

    pub fn hash_hex(&self) -> String {
        crate::schema::hex_encode(&self.hash())
    }

    pub fn subject_program(&self) -> &str {
        self.value
            .get("subjectProgram")
            .and_then(Value::as_str)
            .unwrap_or_default()
    }

    pub fn code_hash(&self) -> Result<[u8; 32]> {
        let text = self
            .value
            .get("codeHash")
            .and_then(Value::as_str)
            .unwrap_or_default();
        hex32(text, "codeHash")
    }

    /// `payout_model` | `cancellation_rule` | `exposure` | `unresolved_redemption`
    pub fn property_kind(&self) -> Result<&str> {
        self.value
            .get("property")
            .and_then(|p| p.get("kind"))
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow::anyhow!("property.kind is missing"))
    }

    /// The declared payout shape, or an error naming the kind this checker does
    /// not implement. Unsupported shapes are reported, never approximated.
    pub fn payout_model(&self) -> Result<PayoutModel> {
        let kind = self.property_kind()?;
        if kind != "payout_model" {
            bail!("unsupported property kind {kind:?}: this checker decides payout_model claims");
        }
        let model = self
            .value
            .get("property")
            .and_then(|p| p.get("model"))
            .ok_or_else(|| anyhow::anyhow!("property.model is missing"))?;
        let model_kind = model
            .get("kind")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow::anyhow!("property.model.kind is missing"))?;
        match model_kind {
            "binary" => Ok(PayoutModel::Binary {
                payout_if_true: decimal_u64(model, "payoutIfTrue")?,
                payout_if_false: decimal_u64(model, "payoutIfFalse")?,
            }),
            "threshold" => Ok(PayoutModel::Threshold {
                threshold: decimal_i64(model, "threshold")?,
                payout: decimal_u64(model, "payout")?,
            }),
            "range" => Ok(PayoutModel::Range {
                lower: decimal_i64(model, "lower")?,
                upper: decimal_i64(model, "upper")?,
                payout: decimal_u64(model, "payout")?,
            }),
            other => bail!("unsupported payout model {other:?}"),
        }
    }
}

/// Amounts are decimal strings in the schema, but a hand-written file may also
/// carry a JSON number. Both are accepted; anything else is an error.
fn decimal_u64(object: &Value, field: &str) -> Result<u64> {
    match object.get(field) {
        Some(Value::String(text)) => text
            .trim()
            .parse::<u64>()
            .map_err(|e| anyhow::anyhow!("{field} must be a decimal u64: {e}")),
        Some(Value::Number(number)) => number
            .as_u64()
            .ok_or_else(|| anyhow::anyhow!("{field} must be a non-negative integer")),
        _ => bail!("{field} is missing"),
    }
}

fn decimal_i64(object: &Value, field: &str) -> Result<i64> {
    match object.get(field) {
        Some(Value::String(text)) => text
            .trim()
            .parse::<i64>()
            .map_err(|e| anyhow::anyhow!("{field} must be a decimal i64: {e}")),
        Some(Value::Number(number)) => number
            .as_i64()
            .ok_or_else(|| anyhow::anyhow!("{field} must be an integer")),
        _ => bail!("{field} is missing"),
    }
}


impl Assumptions {
    pub fn parse(text: &str) -> Result<Self> {
        let value: Value = serde_json::from_str(text).context("assumptions are not valid JSON")?;
        Self::from_value(value)
    }

    pub fn from_value(value: Value) -> Result<Self> {
        if !value.is_object() {
            bail!("assumptions must be a JSON object");
        }
        let schema_version = value
            .get("schemaVersion")
            .and_then(Value::as_u64)
            .ok_or_else(|| anyhow::anyhow!("assumptions need an integer schemaVersion"))?;
        if schema_version != SCHEMA_VERSION {
            bail!("assumptions schemaVersion must be {SCHEMA_VERSION}, got {schema_version}");
        }
        for field in ["frozenPrograms", "trustedAuthorities"] {
            if !value.get(field).map(Value::is_array).unwrap_or(false) {
                bail!("assumptions need a {field} array");
            }
        }
        if value.get("scenarioBudget").and_then(Value::as_u64).is_none() {
            bail!("assumptions need an integer scenarioBudget");
        }
        if value.get("maxComputeUnits").and_then(Value::as_u64).is_none() {
            bail!("assumptions need an integer maxComputeUnits");
        }
        Ok(Assumptions { value })
    }

    pub fn value(&self) -> &Value {
        &self.value
    }

    pub fn canonical_json(&self) -> String {
        canonical_json(&self.value)
    }

    /// `assumptions_hash` = sha256(canonical JSON).
    pub fn hash(&self) -> [u8; 32] {
        sha256(self.canonical_json().as_bytes())
    }

    pub fn hash_hex(&self) -> String {
        crate::schema::hex_encode(&self.hash())
    }

    pub fn scenario_budget(&self) -> u64 {
        self.value
            .get("scenarioBudget")
            .and_then(Value::as_u64)
            .unwrap_or(0)
    }

    pub fn max_compute_units(&self) -> u64 {
        self.value
            .get("maxComputeUnits")
            .and_then(Value::as_u64)
            .unwrap_or(200_000)
    }

    /// Overrides `scenarioBudget`, keeping every other field (and therefore the
    /// meaning of the file) intact. Changing this **changes
    /// `assumptions_hash`**, which is the honest outcome: a run that allowed
    /// itself fewer scenarios was made under weaker assumptions.
    pub fn with_scenario_budget(&self, budget: u64) -> Self {
        let mut value = self.value.clone();
        if let Value::Object(map) = &mut value {
            map.insert("scenarioBudget".into(), Value::from(budget));
        }
        Assumptions { value }
    }
}

/// The default assumption set: nothing trusted, nothing frozen, a small budget.
/// Fixed here so that a bundle without an `assumptions` block still hashes to a
/// stable, inspectable value instead of an implicit one.
pub fn default_assumptions() -> Assumptions {
    Assumptions {
        value: serde_json::json!({
            "schemaVersion": SCHEMA_VERSION,
            "frozenPrograms": [],
            "trustedAuthorities": [],
            "scenarioBudget": 32,
            "maxComputeUnits": 200_000,
        }),
    }
}

impl Default for CheckSpec {
    fn default() -> Self {
        CheckSpec {
            kind: "payout_floor".to_string(),
            floor: None,
        }
    }
}

impl Bundle {
    pub fn load(path: &std::path::Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("cannot read property file {}", path.display()))?;
        let value: Value = serde_json::from_str(&text)
            .with_context(|| format!("{} is not valid JSON", path.display()))?;
        Self::from_value(value).with_context(|| format!("in {}", path.display()))
    }

    /// Accepts a bare `PropertyStatement` or a full bundle.
    pub fn from_value(value: Value) -> Result<Self> {
        if value.get("statement").is_none() {
            let statement = PropertyStatement::from_value(value)?;
            return Ok(Bundle {
                statement,
                assumptions: default_assumptions(),
                check: CheckSpec::default(),
                scenarios: Vec::new(),
                statement_only: true,
            });
        }
        let file: BundleFile = serde_json::from_value(value).context("bundle is malformed")?;
        let statement = PropertyStatement::from_value(file.statement)?;
        let assumptions = match file.assumptions {
            Some(value) => Assumptions::from_value(value)?,
            None => default_assumptions(),
        };
        Ok(Bundle {
            statement,
            assumptions,
            check: file.check.unwrap_or_default(),
            scenarios: file.scenarios,
            statement_only: false,
        })
    }

    pub fn model(&self) -> Result<PayoutModel> {
        self.statement.payout_model()
    }

    pub fn branches(&self) -> Result<Vec<Branch>> {
        Ok(self.model()?.branches())
    }

    /// Builds the check the bundle asks for. The kernel only knows the trait:
    /// adding a claim means adding an implementation, not editing the runner.
    pub fn check(&self) -> Result<Box<dyn PropertyCheck>> {
        match self.check.kind.as_str() {
            "payout_floor" => {
                let floor = match &self.check.floor {
                    Some(text) => text
                        .trim()
                        .parse::<u64>()
                        .with_context(|| format!("check.floor must be a decimal u64: {text:?}"))?,
                    // Derived from the statement, so the bound travels inside
                    // `property_hash`.
                    None => PayoutFloor::from_payouts(self.model()?.payouts()).floor,
                };
                Ok(Box::new(PayoutFloor::new(floor)))
            }
            "payout_exact" => Ok(Box::new(PayoutExact)),
            other => bail!(
                "unsupported check kind {other:?}: this checker implements payout_floor and payout_exact"
            ),
        }
    }

    /// Scenario ids that must appear in the evidence for the space to count as
    /// covered. A branch with no scenario contributes a `missing:<branch>` id,
    /// which can never be matched, so coverage fails loudly instead of silently.
    pub fn required_scenarios(&self) -> Result<Vec<String>> {
        let mut required = Vec::new();
        for branch in self.branches()? {
            let ids: Vec<String> = self
                .scenarios
                .iter()
                .filter(|plan| plan.branch == branch.id)
                .map(|plan| plan.id.clone())
                .collect();
            if ids.is_empty() {
                required.push(format!("missing:{}", branch.id));
            } else {
                required.extend(ids);
            }
        }
        Ok(required)
    }

    pub fn plan(&self, scenario_id: &str) -> Option<&ScenarioPlan> {
        self.scenarios.iter().find(|plan| plan.id == scenario_id)
    }
}

