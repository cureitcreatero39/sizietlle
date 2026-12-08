//! Artifact encoding, hashing, signing and independent verification.

use std::path::PathBuf;

use serde_json::json;
use sizietlle_checker::schema::{
    canonical_json, hex32, hex_decode, hex_encode, Counterexample, Limits, ProofArtifact,
    ScenarioObservation, ScenarioOutcome, Verdict, SCHEMA_VERSION,
};
use sizietlle_checker::{verify, CheckerKey};

fn sample(verdict: Verdict) -> ProofArtifact {
    ProofArtifact {
        schema_version: SCHEMA_VERSION,
        verdict,
        property_hash: hex_encode(&[1u8; 32]),
        code_hash: hex_encode(&[2u8; 32]),
        assumptions_hash: hex_encode(&[3u8; 32]),
        checker_ed25519_pubkey: hex_encode(&[4u8; 32]),
        observations: vec![ScenarioObservation {
            scenario_id: "payout/true".to_string(),
            outcome: ScenarioOutcome::RedeemedAsDeclared,
            detail: "paid:payout=1000000".to_string(),
        }],
        counterexample: None,
        limits: Limits {
            compute_units_used: 12_345,
            scenarios_executed: 1,
            truncated: false,
        },
    }
}

#[test]
fn canonical_json_sorts_keys_and_drops_whitespace() {
    let value = json!({ "b": 2, "a": 1, "nested": { "z": false, "y": [3, 2, 1] } });
    assert_eq!(
        canonical_json(&value),
        r#"{"a":1,"b":2,"nested":{"y":[3,2,1],"z":false}}"#
    );
}

#[test]
fn artifact_hash_is_stable_across_a_json_round_trip() {
    let artifact = sample(Verdict::Proved);
    let text = artifact.canonical_json();
    let reparsed = ProofArtifact::from_json(&text).expect("round trip");
    assert_eq!(reparsed, artifact);
    assert_eq!(reparsed.canonical_hash(), artifact.canonical_hash());
    // Key order in the file is canonical: hash == hash of its own text.
    assert_eq!(
        artifact.canonical_hash(),
        sizietlle_checker::schema::sha256(text.as_bytes())
    );
}

#[test]
fn absent_counterexample_is_not_serialised() {
    let text = sample(Verdict::Proved).canonical_json();
    assert!(
        !text.contains("counterexample"),
        "an absent optional field must not appear in canonical JSON: {text}"
    );
}

#[test]
fn borsh_encoding_is_deterministic_and_distinct_from_canonical_json() {
    let artifact = sample(Verdict::Refuted);
    let first = artifact.borsh_bytes().expect("borsh");
    let second = artifact.borsh_bytes().expect("borsh");
    assert_eq!(first, second);
    assert_ne!(
        artifact.borsh_hash().expect("borsh hash"),
        artifact.canonical_hash(),
        "borsh and canonical JSON are different encodings of the same artifact"
    );
    assert!(
        first.len() < artifact.canonical_json().len(),
        "borsh should be the compact form"
    );
}

#[test]
fn violations_mirror_the_schema_invariants() {
    let mut proved = sample(Verdict::Proved);
    proved.counterexample = Some(Counterexample {
        scenario_id: "payout/true".to_string(),
        expected: "1000000".to_string(),
        observed: "500000".to_string(),
    });
    let problems = proved.violations();
    assert!(problems
        .iter()
        .any(|problem| problem.contains("must not carry a counterexample")));

    let mut truncated = sample(Verdict::Proved);
    truncated.limits.truncated = true;
    assert!(truncated
        .violations()
        .iter()
        .any(|problem| problem.contains("cannot be truncated")));

    let refuted_without_case = sample(Verdict::Refuted);
    assert!(refuted_without_case
        .violations()
        .iter()
        .any(|problem| problem.contains("must carry the counterexample")));

    let undetermined_with_case = ProofArtifact {
        counterexample: Some(Counterexample {
            scenario_id: "x".to_string(),
            expected: "1".to_string(),
            observed: "0".to_string(),
        }),
        ..sample(Verdict::Undetermined)
    };
    assert!(undetermined_with_case
        .violations()
        .iter()
        .any(|problem| problem.contains("must not claim a counterexample")));

    assert!(sample(Verdict::Proved).violations().is_empty());
}

#[test]
fn hex_helpers_round_trip() {
    let bytes = [0u8, 15, 16, 255];
    assert_eq!(hex_encode(&bytes), "000f10ff");
    assert_eq!(hex_decode("000f10ff").expect("decode"), bytes);
    assert!(hex_decode("abc").is_err());
    assert!(hex32(&hex_encode(&bytes), "x").is_err());
}

#[test]
fn ed25519_signatures_verify_and_tampering_is_detected() {
    let key = CheckerKey::from_seed(&[7u8; 32]);
    let message = [9u8; 32];
    let signature = key.sign(&message);
    assert!(sizietlle_checker::ed25519::verify(&key.public_bytes(), &message, &signature).is_ok());

    let mut tampered = message;
    tampered[0] ^= 0xff;
    assert!(
        sizietlle_checker::ed25519::verify(&key.public_bytes(), &tampered, &signature).is_err(),
        "a signature over a different message must not verify"
    );

    let other = CheckerKey::from_seed(&[8u8; 32]);
    assert!(sizietlle_checker::ed25519::verify(&other.public_bytes(), &message, &signature).is_err());
}


/// Creates a throw-away directory for one test.
fn temp_dir(label: &str) -> PathBuf {
    let mut path = std::env::temp_dir();
    path.push(format!(
        "sizietlle-checker-test-{label}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&path);
    std::fs::create_dir_all(&path).expect("temp dir");
    path
}

/// Writes artifact.json / artifact.hash / artifact.sig the way `run` does.
fn write_signed(dir: &std::path::Path, artifact: &ProofArtifact, key: &CheckerKey) {
    let hash = artifact.canonical_hash();
    std::fs::write(dir.join("artifact.json"), artifact.canonical_json()).expect("artifact");
    std::fs::write(dir.join("artifact.hash"), hex_encode(&hash)).expect("hash");
    std::fs::write(dir.join("artifact.sig"), hex_encode(&key.sign(&hash))).expect("sig");
}

#[test]
fn verification_accepts_a_faithful_artifact() {
    let dir = temp_dir("ok");
    let key = CheckerKey::from_seed(&[5u8; 32]);
    let artifact = ProofArtifact {
        checker_ed25519_pubkey: key.public_hex(),
        ..sample(Verdict::Proved)
    };
    write_signed(&dir, &artifact, &key);

    let report = verify::verify_artifact(&dir.join("artifact.json"), None).expect("verify");
    assert_eq!(report.problems, Vec::<String>::new());
    assert!(report.ok());
    assert!(report.signature_verified);
    assert_eq!(report.recomputed_hash, artifact.canonical_hash_hex());
}

#[test]
fn verification_catches_a_modified_artifact() {
    let dir = temp_dir("tampered");
    let key = CheckerKey::from_seed(&[6u8; 32]);
    let artifact = ProofArtifact {
        checker_ed25519_pubkey: key.public_hex(),
        ..sample(Verdict::Proved)
    };
    write_signed(&dir, &artifact, &key);

    // Flip the verdict without touching the hash or the signature.
    let text = artifact
        .canonical_json()
        .replace("\"proved\"", "\"undetermined\"");
    std::fs::write(dir.join("artifact.json"), text).expect("tampered artifact");

    let report = verify::verify_artifact(&dir.join("artifact.json"), None).expect("verify");
    assert!(!report.ok());
    assert!(
        report
            .problems
            .iter()
            .any(|problem| problem.contains("artifact hashes to")),
        "{:?}",
        report.problems
    );
    assert!(!report.signature_verified);
}

#[test]
fn verification_requires_a_signature() {
    let dir = temp_dir("unsigned");
    let key = CheckerKey::from_seed(&[9u8; 32]);
    let artifact = ProofArtifact {
        checker_ed25519_pubkey: key.public_hex(),
        ..sample(Verdict::Proved)
    };
    write_signed(&dir, &artifact, &key);
    std::fs::remove_file(dir.join("artifact.sig")).expect("remove signature");

    let report = verify::verify_artifact(&dir.join("artifact.json"), None).expect("verify");
    assert!(report
        .problems
        .iter()
        .any(|problem| problem.contains("no artifact.sig")));
}

#[test]
fn verification_binds_the_manifest_to_the_artifact() {
    let dir = temp_dir("manifest");
    let key = CheckerKey::from_seed(&[10u8; 32]);
    let artifact = ProofArtifact {
        checker_ed25519_pubkey: key.public_hex(),
        ..sample(Verdict::Proved)
    };
    write_signed(&dir, &artifact, &key);

    let matching = json!({
        "artifactHash": artifact.canonical_hash_hex(),
        "propertyHash": artifact.property_hash,
        "codeHash": artifact.code_hash,
        "assumptionsHash": artifact.assumptions_hash,
        "checkerEd25519Pubkey": artifact.checker_ed25519_pubkey,
        "verdict": "proved",
    });
    let manifest_path = dir.join("manifest.json");
    std::fs::write(&manifest_path, matching.to_string()).expect("manifest");

    let report =
        verify::verify_artifact(&dir.join("artifact.json"), Some(&manifest_path)).expect("verify");
    assert!(report.ok(), "{:?}", report.problems);
    assert!(report.manifest_checked);

    // A manifest that binds a different artifact must be rejected.
    let mut wrong = matching.clone();
    wrong["artifactHash"] = json!(hex_encode(&[0xabu8; 32]));
    std::fs::write(&manifest_path, wrong.to_string()).expect("manifest");
    let report =
        verify::verify_artifact(&dir.join("artifact.json"), Some(&manifest_path)).expect("verify");
    assert!(!report.ok());
    assert!(report
        .problems
        .iter()
        .any(|problem| problem.contains("manifest artifactHash is")));

    // As must one that silently omits a field.
    let mut incomplete = matching;
    incomplete.as_object_mut().expect("object").remove("codeHash");
    std::fs::write(&manifest_path, incomplete.to_string()).expect("manifest");
    let report =
        verify::verify_artifact(&dir.join("artifact.json"), Some(&manifest_path)).expect("verify");
    assert!(!report.ok());
    assert!(report
        .problems
        .iter()
        .any(|problem| problem.contains("manifest is missing codeHash")));
}
