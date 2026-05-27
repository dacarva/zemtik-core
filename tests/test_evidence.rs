use zemtik::evidence::{build_evidence_pack, evidence_summary};
use zemtik::types::{ComplianceExtras, ControllerIdentity, EvidencePack, PiiCategoryEntry};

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
        ComplianceExtras::default(),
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
/// v0.26.0 bumped evidence_version to 4 for compliance extras (EvidencePack v4).
#[test]
fn test_evidence_version_is_4() {
    let ev = make_ev(None);
    assert_eq!(ev.evidence_version, 4, "v0.26.0 packs must use evidence_version=4 (compliance extras)");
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

// ── G11: v3 JSON (no compliance extras) deserializes with all new fields defaulting ──

#[test]
fn test_v3_json_deserializes_with_compliance_defaults() {
    let json = r#"{
        "receipt_id": "v3-id",
        "engine_used": "fast_lane",
        "aggregate": 500,
        "row_count": 5,
        "attestation_hash": "abc",
        "proof_hash": null,
        "key_id": "k",
        "schema_config_hash": "s",
        "timestamp": "2026-01-01T00:00:00Z",
        "zemtik_confidence": null,
        "outgoing_prompt_hash": null,
        "data_exfiltrated": 0,
        "privacy_model": "architectural_isolation",
        "human_summary": "v3 receipt",
        "checks_performed": ["ed25519_attestation"],
        "llm_provider": "openai",
        "evidence_version": 3
    }"#;
    let pack: EvidencePack = serde_json::from_str(json).expect("deserialize v3 pack");
    assert_eq!(pack.evidence_version, 3);
    assert!(pack.pii_category_breakdown.is_none(), "pii_category_breakdown must default to None");
    assert!(pack.controller_identity.is_none(), "controller_identity must default to None");
    assert!(pack.law_references.is_empty(), "law_references must default to empty vec");
    assert!(pack.session_id.is_none(), "session_id must default to None");
    assert!(pack.session_content_hash.is_none(), "session_content_hash must default to None");
}

// ── G19: ComplianceExtras with all fields populated flows through build_evidence_pack ──

#[test]
fn test_compliance_extras_populated_fields_in_evidence_pack() {
    let (human_summary, checks_performed) =
        evidence_summary("fast_lane", "transactions", "SUM", 50);
    let extras = ComplianceExtras {
        pii_category_breakdown: Some(vec![
            PiiCategoryEntry { category: "PERSON".to_owned(), count: 2 },
            PiiCategoryEntry { category: "CO_NIT".to_owned(), count: 1 },
        ]),
        controller_identity: Some(ControllerIdentity {
            name: "Acme Corp".to_owned(),
            tax_id: "900-123-456-1".to_owned(),
            country: "CO".to_owned(),
        }),
        law_references: vec!["Ley 1581 de 2012".to_owned(), "Decreto 1074 de 2015".to_owned()],
        session_id: Some("ses-test-001".to_owned()),
        session_content_hash: Some("deadbeef".to_owned()),
    };
    let ev = build_evidence_pack(
        "extras-test-id", "fast_lane", 9999, 50, None,
        Some("attest-hex".to_owned()), "key-id", "schema-hash",
        "2026-01-01T00:00:00Z", Some(0.90), None, None,
        human_summary, checks_performed, "openai".to_owned(), extras,
    );
    assert_eq!(ev.evidence_version, 4);
    let breakdown = ev.pii_category_breakdown.as_ref().expect("pii_category_breakdown must be Some");
    assert_eq!(breakdown.len(), 2);
    assert_eq!(breakdown[0].category, "PERSON");
    assert_eq!(breakdown[0].count, 2);
    let ci = ev.controller_identity.as_ref().expect("controller_identity must be Some");
    assert_eq!(ci.name, "Acme Corp");
    assert_eq!(ci.country, "CO");
    assert_eq!(ev.law_references, vec!["Ley 1581 de 2012", "Decreto 1074 de 2015"]);
    assert_eq!(ev.session_id.as_deref(), Some("ses-test-001"));
    assert_eq!(ev.session_content_hash.as_deref(), Some("deadbeef"));
}

// ── G20: evidence_version=4 serializes/deserializes correctly in JSON ─────────

#[test]
fn test_evidence_pack_v4_json_round_trip() {
    let ev = make_ev(None);
    let json = serde_json::to_string(&ev).expect("serialize must not fail");
    assert!(json.contains("\"evidence_version\":4"), "serialized JSON must contain evidence_version:4");
    let back: EvidencePack = serde_json::from_str(&json).expect("deserialize must not fail");
    assert_eq!(back.evidence_version, 4);
    assert!(back.pii_category_breakdown.is_none());
    assert!(back.controller_identity.is_none());
    assert!(back.law_references.is_empty());
}

// ── G12: EvidencePack implements Clone + Debug ────────────────────────────────

#[test]
fn test_evidence_pack_clone_and_debug() {
    let ev = make_ev(Some("sha256:deadbeef".to_owned()));
    let cloned = ev.clone();
    assert_eq!(ev.receipt_id, cloned.receipt_id, "clone must preserve receipt_id");
    assert_eq!(ev.evidence_version, cloned.evidence_version, "clone must preserve evidence_version");
    // Debug format must not panic
    let debug_str = format!("{:?}", ev);
    assert!(debug_str.contains("EvidencePack"), "Debug output must mention struct name");
}
