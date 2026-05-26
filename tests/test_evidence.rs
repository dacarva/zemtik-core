use zemtik::evidence::{build_evidence_pack, evidence_summary};
use zemtik::types::EvidencePack;

fn make_ev(hash: Option<String>) -> EvidencePack {
    let (human_summary, checks_performed) =
        evidence_summary("fast_lane", "portfolio_holdings", "SUM", 10);
    build_evidence_pack(
        "test-receipt-id",
        "fast_lane",
        1000,
        10,
        None,
        Some("attestation-hex".to_owned()),
        "key-id",
        "schema-hash",
        "2026-01-01T00:00:00Z",
        Some(0.95),
        hash,
        None,
        human_summary,
        checks_performed,
        "openai".to_owned(),
    )
}

#[test]
fn test_build_evidence_pack_has_outgoing_hash() {
    let ev = make_ev(Some("sha256:abc123".to_owned()));
    assert_eq!(ev.outgoing_prompt_hash, Some("sha256:abc123".to_owned()));
    assert_eq!(ev.data_exfiltrated, 0);
    assert_eq!(ev.engine_used, "fast_lane");
}

#[test]
fn test_build_evidence_pack_no_hash() {
    let ev = make_ev(None);
    assert_eq!(ev.outgoing_prompt_hash, None);
}

#[test]
fn test_fast_lane_human_summary_non_empty() {
    let ev = make_ev(None);
    assert!(
        ev.human_summary.contains("portfolio_holdings"),
        "human_summary should contain table name, got: {:?}",
        ev.human_summary
    );
    assert!(
        ev.human_summary.contains("10 rows"),
        "human_summary should contain row count, got: {:?}",
        ev.human_summary
    );
    assert!(
        ev.human_summary.contains("SUM"),
        "human_summary should embed agg_fn, got: {:?}",
        ev.human_summary
    );
    assert_eq!(
        ev.row_count, 10,
        "row_count in pack should match evidence_summary row_count"
    );
    // v0.25.0: checks_performed uses ed25519_attestation (BabyJubJub removed)
    assert_eq!(
        ev.checks_performed,
        vec![
            "intent_classification",
            "schema_sensitivity_check",
            "aggregate_only_enforcement",
            "ed25519_attestation",
        ],
        "checks_performed mismatch for fast_lane"
    );
}

/// ZkSlowLane was removed in v0.25.0 — evidence_summary only accepts "fast_lane".
/// This test confirms the fast_lane variant produces Ed25519 checks (not BabyJubJub).
#[test]
fn test_evidence_version_is_3() {
    let ev = make_ev(None);
    assert_eq!(ev.evidence_version, 3, "v0.25.0 packs must use evidence_version=3 (Ed25519)");
}

#[test]
fn test_fast_lane_checks_performed_ed25519() {
    let (_, checks) = evidence_summary("fast_lane", "aws_spend", "COUNT", 5);
    assert_eq!(checks.len(), 4, "FastLane must have exactly 4 checks");
    assert_eq!(checks[0], "intent_classification");
    assert_eq!(checks[1], "schema_sensitivity_check");
    assert_eq!(checks[2], "aggregate_only_enforcement");
    assert_eq!(checks[3], "ed25519_attestation", "v0.25.0: Ed25519, not BabyJubJub");
}

/// Old EvidencePack JSON without evidence_version field must deserialize as version 2.
/// Guards the serde default path for legacy DB receipts written by v0.7–v0.24.
#[test]
fn test_evidence_version_backward_compat_default() {
    let json = r#"{
        "receipt_id": "test-id",
        "engine_used": "fast_lane",
        "aggregate": 1000,
        "row_count": 10,
        "attestation_hash": null,
        "proof_hash": null,
        "key_id": "abc",
        "schema_config_hash": "def",
        "timestamp": "2025-01-01T00:00:00Z",
        "zemtik_confidence": null,
        "outgoing_prompt_hash": null,
        "data_exfiltrated": 0,
        "privacy_model": "architectural_isolation",
        "human_summary": "old receipt",
        "checks_performed": ["intent_classification"],
        "llm_provider": "openai"
    }"#;
    let pack: EvidencePack = serde_json::from_str(json).expect("deserialize legacy pack");
    assert_eq!(
        pack.evidence_version, 2,
        "legacy pack without evidence_version field must default to 2"
    );
}
