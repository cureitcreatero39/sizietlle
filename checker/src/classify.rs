//! Turning one executed scenario into a financial outcome.
//!
//! Five states, not two. Collapsing "the instruction errored" into one bucket
//! is how a checker starts lying, because the four *financial* outcomes answer
//! different questions:
//!
//! | outcome | what the chain actually said |
//! |---------|------------------------------|
//! | [`Classification::Paid`] | the redemption happened and moved money |
//! | [`Classification::ZeroPayout`] | the redemption happened and owed nothing |
//! | [`Classification::Rejected`] | the program refused the redemption |
//! | [`Classification::Unavailable`] | the program could not settle yet: not a logic error |
//! | [`Classification::Undetermined`] | the attempt itself was not evidence |
//!
//! The same balance change appears under different outcomes on purpose: a
//! rejected redemption and a zero payout both leave the winner's lamports
//! untouched, yet one is a refusal and the other is a fulfilled obligation with
//! nothing due. That is exactly why balances alone are never the whole rule —
//! the error code and the program's own logs decide, and the balances confirm.
//!
//! The rules are listed once, in [`classify`], and each branch names the fact it
//! relies on.

use serde::Serialize;

/// Final, machine-readable result of a single executed scenario.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Classification {
    /// Transaction succeeded and moved a positive amount to the sink.
    Paid { payout: u64 },
    /// Transaction succeeded and moved nothing.
    ZeroPayout,
    /// The program itself refused (anchored/custom error code).
    Rejected { code: u32, reason: String },
    /// Not a logic error: the funds to settle were not there, or the runtime
    /// refused for a resource reason.
    Unavailable { reason: String },
    /// Could not execute or could not interpret the attempt; never evidence.
    Undetermined { reason: String },
}

/// Coarse outcome kind, for coverage and verdict arithmetic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OutcomeKind {
    Paid,
    ZeroPayout,
    Rejected,
    Unavailable,
    Undetermined,
}

impl Classification {
    pub fn kind(&self) -> OutcomeKind {
        match self {
            Classification::Paid { .. } => OutcomeKind::Paid,
            Classification::ZeroPayout => OutcomeKind::ZeroPayout,
            Classification::Rejected { .. } => OutcomeKind::Rejected,
            Classification::Unavailable { .. } => OutcomeKind::Unavailable,
            Classification::Undetermined { .. } => OutcomeKind::Undetermined,
        }
    }

    /// True when the redemption actually completed, so its payout is evidence
    /// about the claim rather than about the attempt.
    pub fn is_settled(&self) -> bool {
        matches!(self.kind(), OutcomeKind::Paid | OutcomeKind::ZeroPayout)
    }

    /// Machine-readable detail string carried into the artifact.
    pub fn detail(&self) -> String {
        match self {
            Classification::Paid { payout } => format!("paid:payout={payout}"),
            Classification::ZeroPayout => "zero_payout:payout=0".to_string(),
            Classification::Rejected { code, reason } => {
                format!("rejected:custom={code}:{reason}")
            }
            Classification::Unavailable { reason } => format!("unavailable:{reason}"),
            Classification::Undetermined { reason } => format!("undetermined:{reason}"),
        }
    }
}


/// How an instruction failed, in the categories the rules care about.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FailureKind {
    /// The subject program returned an error code of its own.
    ProgramDecision { code: u32 },
    /// Runtime/resource failure: compute budget, program abort, missing fee
    /// payer funds, unknown account. Nothing to do with the claim's logic.
    Runtime { detail: String },
    /// The attempt was structurally refused (bad instruction data, missing
    /// signature, bad seeds): evidence cannot separate our mistake from a
    /// refusal of the claim, so it proves nothing either way.
    Structural { detail: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Failure {
    /// Verbatim runtime error, e.g. `InstructionError(0, Custom(2))`.
    pub error: String,
    pub kind: FailureKind,
    /// Program logs, kept for the evidence file.
    pub logs: Vec<String>,
}

/// Lamports of one account before and after the scenario transaction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BalanceDelta {
    /// Name the scenario plan gave this account (`payer` for the fee payer).
    pub account: String,
    /// Base58 address it resolved to.
    pub address: String,
    pub before: u64,
    pub after: u64,
    /// `after - before`, signed because payers lose lamports.
    pub delta: i64,
}

/// One cross-program invocation observed while executing the scenario.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CpiFrame {
    /// Invocation depth: 1 is the transaction instruction itself.
    pub depth: u8,
    /// Program that made the call.
    pub from: String,
    /// Program that was called.
    pub to: String,
}

/// Everything the rules may look at for one scenario. Nothing outside this
/// struct is consulted, so a classification is reproducible from the evidence
/// file that is written next to the artifact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Evidence {
    pub scenario_id: String,
    /// False when the transaction was never sent (setup failure, unsupported).
    pub attempted: bool,
    /// Why the attempt could not be made at all.
    pub unsupported: Option<String>,
    pub failure: Option<Failure>,
    /// Account whose outflow is the payout.
    pub payout_source: Option<String>,
    /// Account whose inflow is the payout.
    pub payout_sink: String,
    /// Payout the property declares for this branch.
    pub declared_payout: u64,
    pub balances: Vec<BalanceDelta>,
    pub compute_units: u64,
    pub cpi: Vec<CpiFrame>,
    /// The program's own logs, exactly as the runtime captured them.
    pub logs: Vec<String>,
}

impl Evidence {
    fn balance(&self, account: &str) -> Option<&BalanceDelta> {
        self.balances.iter().find(|b| b.account == account)
    }

    /// Lamports that actually arrived at the payout sink.
    fn observed_payout(&self) -> u64 {
        match self.balance(&self.payout_sink) {
            Some(b) if b.delta > 0 => b.delta as u64,
            _ => 0,
        }
    }

    /// Lamports the payout source held *before* the attempt: the amount that
    /// was available to settle it.
    fn available_funds(&self) -> Option<u64> {
        let source = self.payout_source.as_ref()?;
        self.balance(source).map(|b| b.before)
    }
}


/// Classifies one scenario from its evidence.
///
/// The rules, in the order they are applied:
///
/// 1. **Nothing was executed** (`unsupported` set, or no attempt made) →
///    `Undetermined`. An unexecuted scenario is neither a counterexample nor a
///    proof.
/// 2. **The transaction succeeded** → the payout decides: a positive inflow at
///    the sink is `Paid`, an inflow of exactly zero is `ZeroPayout`. (A success
///    that *removes* lamports from the sink is reported as `ZeroPayout` with the
///    outflow recorded in the balances: lamports leaving is not a payout.)
/// 3. **The transaction failed.** The failure class decides:
///    * `ProgramDecision { code }` — the subject program returned an error code
///      of its own. If the payout source did not hold the declared payout before
///      the attempt, the funds were unavailable and the refusal says nothing
///      about the claim → `Unavailable`. Otherwise the program denied a
///      redemption it could have honoured → `Rejected`.
///    * `Runtime { .. }` — compute budget, aborted program, missing payer funds.
///      The claim was never adjudicated → `Unavailable`.
///    * `Structural { .. }` — malformed instruction data, missing signature, bad
///      seeds. The scenario is at fault, so the result is `Undetermined`: it can
///      neither prove nor refute anything.
pub fn classify(evidence: &Evidence) -> Classification {
    if let Some(reason) = &evidence.unsupported {
        return Classification::Undetermined {
            reason: format!("unsupported={reason}"),
        };
    }
    if !evidence.attempted {
        return Classification::Undetermined {
            reason: "not_attempted".to_string(),
        };
    }

    let observed = evidence.observed_payout();

    match &evidence.failure {
        // Rule 2: the redemption completed.
        None => {
            if observed > 0 {
                Classification::Paid { payout: observed }
            } else {
                Classification::ZeroPayout
            }
        }
        // Rule 3.
        Some(failure) => match &failure.kind {
            FailureKind::Runtime { detail } => Classification::Unavailable {
                reason: format!("runtime={detail}"),
            },
            FailureKind::Structural { detail } => Classification::Undetermined {
                reason: format!("structural={detail}"),
            },
            FailureKind::ProgramDecision { code } => {
                let declared = evidence.declared_payout;
                match evidence.available_funds() {
                    Some(available) if available < declared => Classification::Unavailable {
                        reason: format!(
                            "insufficient_payout_source={available}<declared={declared}"
                        ),
                    },
                    _ => Classification::Rejected {
                        code: *code,
                        reason: program_log_reason(&failure.logs)
                            .unwrap_or_else(|| format!("custom_{code}")),
                    },
                }
            }
        },
    }
}

/// Pulls the subject's own explanation out of its logs, e.g.
/// `Program log: prediction-market: vault holds 900000 lamports, payout is ...`.
fn program_log_reason(logs: &[String]) -> Option<String> {
    logs.iter()
        .rev()
        .find_map(|line| line.strip_prefix("Program log: "))
        .map(sanitise)
}

/// Detail strings end up in a hashed artifact: no whitespace, no colons that
/// would make the key/value grammar ambiguous.
fn sanitise(text: &str) -> String {
    text.trim()
        .chars()
        .map(|c| match c {
            'a'..='z' | 'A'..='Z' | '0'..='9' | '.' | '_' | '-' | '/' => c,
            _ => '_',
        })
        .collect()
}
