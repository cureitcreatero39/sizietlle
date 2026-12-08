//! The classification and verdict rules, exercised without touching a VM.
//!
//! These tests are the specification of requirements 1 and 3: the four
//! financial outcomes must be distinguished by explicit evidence, and a check
//! must not return `proved` when the state space was not covered.

use sizietlle_checker::classify::{
    classify, BalanceDelta, Classification, Evidence, Failure, FailureKind, OutcomeKind,
};
use sizietlle_checker::evaluate::{
    evaluate_generic, EvaluationInput, ExecutionOutcome, PayoutExact, PayoutFloor, PropertyCheck,
};
use sizietlle_checker::schema::Verdict;

fn delta(account: &str, before: u64, after: u64) -> BalanceDelta {
    BalanceDelta {
        account: account.to_string(),
        address: format!("addr-{account}"),
        before,
        after,
        delta: after as i64 - before as i64,
    }
}

struct Scenario {
    failure: Option<FailureKind>,
    sink_after: u64,
    source_before: u64,
    declared: u64,
    logs: Vec<String>,
}

impl Default for Scenario {
    fn default() -> Self {
        Scenario {
            failure: None,
            sink_after: 2_000_000,
            source_before: 10_000_000,
            declared: 1_000_000,
            logs: Vec::new(),
        }
    }
}

fn evidence(scenario: Scenario) -> Evidence {
    Evidence {
        scenario_id: "payout/true".to_string(),
        attempted: true,
        unsupported: None,
        failure: scenario.failure.map(|kind| Failure {
            error: "InstructionError(0, Custom(2))".to_string(),
            kind,
            logs: scenario.logs.clone(),
        }),
        payout_source: Some("vault".to_string()),
        payout_sink: "winner".to_string(),
        declared_payout: scenario.declared,
        balances: vec![
            delta("vault", scenario.source_before, scenario.source_before),
            delta("winner", 1_000_000, scenario.sink_after),
        ],
        compute_units: 5_000,
        cpi: Vec::new(),
        logs: scenario.logs,
    }
}

#[test]
fn success_with_positive_payout_is_paid() {
    let classification = classify(&evidence(Scenario::default()));
    assert_eq!(classification, Classification::Paid { payout: 1_000_000 });
    assert_eq!(classification.detail(), "paid:payout=1000000");
}

#[test]
fn success_without_payout_is_zero_payout() {
    let classification = classify(&evidence(Scenario {
        sink_after: 1_000_000,
        declared: 0,
        ..Scenario::default()
    }));
    assert_eq!(classification, Classification::ZeroPayout);
    assert!(
        classification.is_settled(),
        "a zero payout is still a completed redemption"
    );
}

#[test]
fn custom_error_while_funded_is_rejected() {
    let classification = classify(&evidence(Scenario {
        failure: Some(FailureKind::ProgramDecision { code: 2 }),
        sink_after: 1_000_000,
        source_before: 10_000_000,
        logs: vec!["Program log: prediction-market: position already redeemed".to_string()],
        ..Scenario::default()
    }));
    match classification {
        Classification::Rejected { code, reason } => {
            assert_eq!(code, 2);
            assert!(reason.contains("already_redeemed"), "reason was {reason}");
        }
        other => panic!("expected Rejected, got {other:?}"),
    }
}

#[test]
fn custom_error_while_underfunded_is_unavailable_not_rejected() {
    let classification = classify(&evidence(Scenario {
        failure: Some(FailureKind::ProgramDecision { code: 3 }),
        sink_after: 1_000_000,
        source_before: 900_000,
        ..Scenario::default()
    }));
    match classification {
        Classification::Unavailable { ref reason } => {
            assert!(
                reason.starts_with("insufficient_payout_source="),
                "reason was {reason}"
            );
        }
        other => panic!("expected Unavailable, got {other:?}"),
    }
    // The balance change is identical to the rejection case above; only the
    // financial meaning differs, which is exactly why both are kept apart.
    assert_eq!(classification.kind(), OutcomeKind::Unavailable);
}


#[test]
fn runtime_error_is_unavailable() {
    let classification = classify(&evidence(Scenario {
        failure: Some(FailureKind::Runtime {
            detail: "computational_budget_exceeded".to_string(),
        }),
        ..Scenario::default()
    }));
    assert_eq!(classification.kind(), OutcomeKind::Unavailable);
}

#[test]
fn structural_error_is_undetermined() {
    let classification = classify(&evidence(Scenario {
        failure: Some(FailureKind::Structural {
            detail: "InvalidInstructionData".to_string(),
        }),
        ..Scenario::default()
    }));
    assert_eq!(classification.kind(), OutcomeKind::Undetermined);
}

#[test]
fn unexecuted_scenario_is_undetermined() {
    let mut not_attempted = evidence(Scenario::default());
    not_attempted.attempted = false;
    assert_eq!(
        classify(&not_attempted).kind(),
        OutcomeKind::Undetermined,
        "a scenario that never ran proves nothing"
    );

    let mut unsupported = evidence(Scenario::default());
    unsupported.unsupported = Some("setup_failed=cannot_load".to_string());
    match classify(&unsupported) {
        Classification::Undetermined { reason } => assert!(reason.contains("unsupported=")),
        other => panic!("expected Undetermined, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// Verdict arithmetic
// ---------------------------------------------------------------------------

fn outcome(id: &str, declared: u64, observed: u64) -> ExecutionOutcome {
    let classification = if observed > 0 {
        Classification::Paid { payout: observed }
    } else {
        Classification::ZeroPayout
    };
    ExecutionOutcome {
        scenario_id: id.to_string(),
        branch: id.to_string(),
        declared_payout: declared,
        classification,
        observed_payout: observed,
        logs: Vec::new(),
        cpi: Vec::new(),
        balances: Vec::new(),
        compute_units: 1_000,
        error: None,
    }
}

fn unsettled(id: &str, declared: u64, classification: Classification) -> ExecutionOutcome {
    ExecutionOutcome {
        scenario_id: id.to_string(),
        branch: id.to_string(),
        declared_payout: declared,
        classification,
        observed_payout: 0,
        logs: Vec::new(),
        cpi: Vec::new(),
        balances: Vec::new(),
        compute_units: 1_000,
        error: None,
    }
}

#[test]
fn floor_proves_when_every_branch_pays_at_least_the_floor() {
    let check = PayoutFloor::from_payouts([1_000_000, 0]);
    assert_eq!(
        check.floor, 1_000_000,
        "the floor comes from the branches that promise a payout"
    );
    let outcomes = vec![outcome("true", 1_000_000, 1_000_000), outcome("false", 0, 0)];
    let required = vec!["true".to_string(), "false".to_string()];
    let evaluation = check.evaluate(&EvaluationInput {
        outcomes: &outcomes,
        required_scenarios: &required,
        truncated: false,
    });
    assert_eq!(evaluation.verdict, Verdict::Proved, "{}", evaluation.reason);
    assert!(evaluation.counterexample.is_none());
}

#[test]
fn floor_refutes_an_underpayment_with_a_counterexample() {
    let check = PayoutFloor::from_payouts([1_000_000, 0]);
    let outcomes = vec![outcome("true", 1_000_000, 500_000), outcome("false", 0, 0)];
    let required = vec!["true".to_string(), "false".to_string()];
    let evaluation = check.evaluate(&EvaluationInput {
        outcomes: &outcomes,
        required_scenarios: &required,
        truncated: false,
    });
    assert_eq!(evaluation.verdict, Verdict::Refuted);
    let counterexample = evaluation.counterexample.expect("counterexample");
    assert_eq!(counterexample.scenario_id, "true");
    assert_eq!(counterexample.expected, "1000000");
    assert_eq!(counterexample.observed, "500000");
}

#[test]
fn exact_check_refutes_a_partial_payment() {
    let outcomes = vec![outcome("true", 1_000_000, 999_999)];
    let required = vec!["true".to_string()];
    let evaluation = PayoutExact.evaluate(&EvaluationInput {
        outcomes: &outcomes,
        required_scenarios: &required,
        truncated: false,
    });
    assert_eq!(evaluation.verdict, Verdict::Refuted);
}

#[test]
fn missing_coverage_is_undetermined_not_proved() {
    let check = PayoutFloor::from_payouts([1_000_000, 0]);
    let outcomes = vec![outcome("true", 1_000_000, 1_000_000)];
    let required = vec!["true".to_string(), "false".to_string()];
    let evaluation = check.evaluate(&EvaluationInput {
        outcomes: &outcomes,
        required_scenarios: &required,
        truncated: false,
    });
    assert_eq!(evaluation.verdict, Verdict::Undetermined);
    assert!(
        evaluation.reason.contains("coverage_missing=false"),
        "{}",
        evaluation.reason
    );
}

#[test]
fn truncation_is_undetermined_even_without_a_counterexample() {
    let check = PayoutFloor::from_payouts([1_000_000]);
    let outcomes = vec![outcome("true", 1_000_000, 1_000_000)];
    let required = vec!["true".to_string()];
    let evaluation = check.evaluate(&EvaluationInput {
        outcomes: &outcomes,
        required_scenarios: &required,
        truncated: true,
    });
    assert_eq!(evaluation.verdict, Verdict::Undetermined);
    assert!(evaluation.reason.contains("truncated="));
}

#[test]
fn a_rejected_redemption_keeps_the_claim_unproven() {
    let check = PayoutFloor::from_payouts([1_000_000, 0]);
    let outcomes = vec![
        outcome("true", 1_000_000, 1_000_000),
        unsettled(
            "false",
            0,
            Classification::Rejected {
                code: 2,
                reason: "already_redeemed".to_string(),
            },
        ),
    ];
    let required = vec!["true".to_string(), "false".to_string()];
    let evaluation = check.evaluate(&EvaluationInput {
        outcomes: &outcomes,
        required_scenarios: &required,
        truncated: false,
    });
    assert_eq!(evaluation.verdict, Verdict::Undetermined);
    assert!(
        evaluation.reason.contains("outcome=rejected"),
        "{}",
        evaluation.reason
    );
}

#[test]
fn default_evaluate_is_the_shared_arithmetic() {
    let check = PayoutFloor::new(10);
    let outcomes = vec![outcome("true", 10, 9)];
    let required = vec!["true".to_string()];
    let input = EvaluationInput {
        outcomes: &outcomes,
        required_scenarios: &required,
        truncated: false,
    };
    assert_eq!(check.evaluate(&input), evaluate_generic(&check, &input));
}
