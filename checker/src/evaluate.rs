//! Property checks and the verdict arithmetic.
//!
//! A check is *data plus a predicate*: it knows what a branch owes and whether
//! one completed redemption honours it. Everything else — coverage, the meaning
//! of a refusal, the "no counterexample is not a proof" rule — is implemented
//! once, by [`evaluate_generic`], and shared by every check through the default
//! body of [`PropertyCheck::evaluate`]. The kernel has no knowledge of any
//! particular payout shape.

use crate::classify::{BalanceDelta, Classification, CpiFrame, OutcomeKind};
use crate::schema::{Counterexample, ScenarioObservation, ScenarioOutcome, Verdict};

/// One executed scenario, with everything it produced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutionOutcome {
    pub scenario_id: String,
    /// Model branch this scenario belongs to ("true"/"false"/"single").
    pub branch: String,
    /// Payout the property declares for this branch.
    pub declared_payout: u64,
    pub classification: Classification,
    /// Lamports that actually reached the payout sink.
    pub observed_payout: u64,
    pub logs: Vec<String>,
    pub cpi: Vec<CpiFrame>,
    pub balances: Vec<BalanceDelta>,
    pub compute_units: u64,
    /// Verbatim runtime error, when the transaction failed.
    pub error: Option<String>,
}

impl ExecutionOutcome {
    pub fn kind(&self) -> OutcomeKind {
        self.classification.kind()
    }

    /// True when the redemption completed, so its payout is real evidence.
    pub fn is_settled(&self) -> bool {
        self.classification.is_settled()
    }
}

/// What the check is allowed to assume about coverage.
pub struct EvaluationInput<'a> {
    pub outcomes: &'a [ExecutionOutcome],
    /// The scenario ids the property requires. A check that did not even look
    /// at every required scenario has not covered the space.
    pub required_scenarios: &'a [String],
    /// The scenario budget ran out before the space was covered.
    pub truncated: bool,
}

/// Verdict plus the machine-readable reason behind it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Evaluation {
    pub verdict: Verdict,
    pub reason: String,
    pub counterexample: Option<Counterexample>,
}

impl Evaluation {
    fn proved(reason: impl Into<String>) -> Self {
        Evaluation {
            verdict: Verdict::Proved,
            reason: reason.into(),
            counterexample: None,
        }
    }

    fn undetermined(reason: impl Into<String>) -> Self {
        Evaluation {
            verdict: Verdict::Undetermined,
            reason: reason.into(),
            counterexample: None,
        }
    }

    fn refuted(outcome: &ExecutionOutcome, expected: u64) -> Self {
        Evaluation {
            verdict: Verdict::Refuted,
            reason: format!(
                "counterexample={}:observed={}<expected={}",
                outcome.scenario_id, outcome.observed_payout, expected
            ),
            counterexample: Some(Counterexample {
                scenario_id: outcome.scenario_id.clone(),
                expected: expected.to_string(),
                observed: outcome.observed_payout.to_string(),
            }),
        }
    }
}

/// A claim about redemption payouts, decidable from executed scenarios.
///
/// Implementors supply only the arithmetic of their claim — what a branch owes
/// and whether an observed payout honours it. Coverage and the meaning of a
/// refusal are shared, so a new claim cannot accidentally invent its own idea
/// of "proved".
pub trait PropertyCheck {
    /// Stable identifier, recorded in the evidence file.
    fn id(&self) -> &'static str;

    /// Payout this check requires for the given scenario.
    fn expected(&self, outcome: &ExecutionOutcome) -> u64;

    /// Does one completed redemption honour the claim?
    fn accepts(&self, outcome: &ExecutionOutcome) -> bool;

    /// Map one execution onto the artifact's coarse observation value.
    fn observation(&self, outcome: &ExecutionOutcome) -> ScenarioObservation {
        let value = match outcome.classification.kind() {
            OutcomeKind::Paid | OutcomeKind::ZeroPayout => {
                if self.accepts(outcome) {
                    ScenarioOutcome::RedeemedAsDeclared
                } else {
                    ScenarioOutcome::RedeemedDifferently
                }
            }
            OutcomeKind::Rejected => ScenarioOutcome::RejectedByProgram,
            OutcomeKind::Unavailable | OutcomeKind::Undetermined => ScenarioOutcome::Undetermined,
        };
        ScenarioObservation {
            scenario_id: outcome.scenario_id.clone(),
            outcome: value,
            detail: outcome.classification.detail(),
        }
    }

    /// Default verdict arithmetic; see [`evaluate_generic`]. Overriding this is
    /// how a check would add a claim-specific rule, and it is the only place
    /// where that would be allowed to happen.
    ///
    /// `Self: Sized` keeps the trait object-safe for callers that hold a
    /// `&dyn PropertyCheck`; those call [`evaluate_generic`] directly.
    fn evaluate(&self, input: &EvaluationInput<'_>) -> Evaluation
    where
        Self: Sized,
    {
        evaluate_generic(self, input)
    }
}


/// Verdict arithmetic shared by every check.
///
/// The order matters, and it is the whole point of the module:
///
/// 1. **A completed redemption that does not honour the claim refutes it.** Only
///    settled scenarios count: a refusal or an unavailable settlement has no
///    payout to compare.
/// 2. **A scenario that could not be decided is reported first**, because it is
///    the reason the run has nothing to say (a missing VM backend looks like
///    missing coverage otherwise).
/// 3. **Coverage is checked before "no counterexample was found".** A missing
///    required scenario, or a budget that ran out, is `Undetermined` — never
///    `Proved`.
/// 4. **Any scenario that did not settle keeps the verdict open.** A rejected or
///    unavailable redemption is not a payout that matched the declaration, so it
///    cannot support `Proved`; the claim stays unproven rather than becoming
///    approximately true.
/// 5. Only when every required scenario settled *and* every settled redemption
///    was accepted is the claim `Proved`.
pub fn evaluate_generic(check: &dyn PropertyCheck, input: &EvaluationInput<'_>) -> Evaluation {
    // 1. Counterexample.
    for outcome in input.outcomes {
        if outcome.is_settled() && !check.accepts(outcome) {
            return Evaluation::refuted(outcome, check.expected(outcome));
        }
    }

    // 1b. A scenario the checker could not decide (no VM backend, setup failure,
    // structural error) is named before coverage is reported, because it is the
    // real reason the run has nothing to say. Either way the verdict stays open.
    for outcome in input.outcomes {
        if outcome.classification.kind() == OutcomeKind::Undetermined {
            return Evaluation::undetermined(format!(
                "scenario={}:{}",
                outcome.scenario_id,
                outcome.classification.detail()
            ));
        }
    }

    // 2. Coverage.
    let missing: Vec<&str> = input
        .required_scenarios
        .iter()
        .filter(|id| !input.outcomes.iter().any(|o| &o.scenario_id == *id))
        .map(String::as_str)
        .collect();
    if !missing.is_empty() {
        return Evaluation::undetermined(format!("coverage_missing={}", missing.join(",")));
    }
    if input.truncated {
        return Evaluation::undetermined("truncated=scenario_budget_exhausted");
    }

    // 3. Unsettled scenarios leave the claim open.
    for outcome in input.outcomes {
        let label = match outcome.classification.kind() {
            OutcomeKind::Paid | OutcomeKind::ZeroPayout => continue,
            OutcomeKind::Rejected => "rejected",
            OutcomeKind::Unavailable => "unavailable",
            OutcomeKind::Undetermined => "undetermined",
        };
        return Evaluation::undetermined(format!(
            "scenario={}:outcome={}:{}",
            outcome.scenario_id,
            label,
            outcome.classification.detail()
        ));
    }

    if input.outcomes.is_empty() {
        return Evaluation::undetermined("no_scenarios_executed");
    }

    // 4. Everything settled and accepted.
    Evaluation::proved(format!(
        "all={}_scenarios_settled_and_accepted",
        input.outcomes.len()
    ))
}

/// "A redemption pays at least `floor` on every admissible outcome."
///
/// Branches the declaration itself prices at zero are not payout outcomes: a
/// losing position that pays nothing is fulfilling the declaration, not
/// violating it. Every branch that *does* declare a positive payout must pay at
/// least the floor.
pub struct PayoutFloor {
    pub floor: u64,
}

impl PayoutFloor {
    /// The floor a declaration implies: the smallest payout it promises on a
    /// branch that promises anything. Deriving it from the statement keeps the
    /// bound inside `property_hash`, so a checker cannot quietly lower it.
    pub fn from_payouts(payouts: impl IntoIterator<Item = u64>) -> Self {
        let floor = payouts
            .into_iter()
            .filter(|payout| *payout > 0)
            .min()
            .unwrap_or(0);
        PayoutFloor { floor }
    }

    pub fn new(floor: u64) -> Self {
        PayoutFloor { floor }
    }

    fn is_payout_branch(declared: u64) -> bool {
        declared > 0
    }
}

impl PropertyCheck for PayoutFloor {
    fn id(&self) -> &'static str {
        "payout_floor"
    }

    fn expected(&self, outcome: &ExecutionOutcome) -> u64 {
        if Self::is_payout_branch(outcome.declared_payout) {
            self.floor
        } else {
            0
        }
    }

    fn accepts(&self, outcome: &ExecutionOutcome) -> bool {
        if Self::is_payout_branch(outcome.declared_payout) {
            outcome.observed_payout >= self.floor
        } else {
            outcome.observed_payout == 0
        }
    }
}

/// "A redemption pays exactly what the declaration says." Stronger than the
/// floor; exists to show that the verdict arithmetic really is shared and the
/// checks really are pluggable.
pub struct PayoutExact;

impl PropertyCheck for PayoutExact {
    fn id(&self) -> &'static str {
        "payout_exact"
    }

    fn expected(&self, outcome: &ExecutionOutcome) -> u64 {
        outcome.declared_payout
    }

    fn accepts(&self, outcome: &ExecutionOutcome) -> bool {
        outcome.observed_payout == outcome.declared_payout
    }
}

