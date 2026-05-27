use crate::types::{ComplianceExtras, EvidencePack};

const CHECK_INTENT: &str = "intent_classification";
const CHECK_SCHEMA_SENS: &str = "schema_sensitivity_check";
const CHECK_AGG_ONLY: &str = "aggregate_only_enforcement";
const CHECK_ED25519_ATTEST: &str = "ed25519_attestation";

/// Generate a human-readable compliance summary and ordered check list for
/// a given engine path. Called by each call site before `build_evidence_pack`.
///
/// FastLane: 4 checks (intent → schema → agg-only → Ed25519 attestation).
/// ZK SlowLane was removed in v0.25.0; all routes use FastLane.
///
/// # Panics
/// Panics via `unreachable!` if `engine` is not `"fast_lane"`.
/// This is intentional — callers are internal and use string literals; an unknown
/// engine indicates a programming error, not a runtime condition.
pub fn evidence_summary(
    engine: &str,
    table: &str,
    agg_fn: &str,
    row_count: usize,
) -> (String, Vec<String>) {
    match engine {
        "fast_lane" => (
            format!(
                "Aggregated {} rows from '{}' into a single {} attested by Zemtik \
                 (Ed25519, RFC 8032). No individual records left the institution's infrastructure.",
                row_count, table, agg_fn
            ),
            vec![
                CHECK_INTENT.into(),
                CHECK_SCHEMA_SENS.into(),
                CHECK_AGG_ONLY.into(),
                CHECK_ED25519_ATTEST.into(),
            ],
        ),
        _ => unreachable!("evidence_summary: unknown engine '{}'", engine),
    }
}

/// Build an EvidencePack from either engine's output.
///
/// FastLane path: `attestation_hash` is set, `proof_hash` is always None (v0.25.0+).
/// `proof_hash` retained in schema for DB compat with legacy ZK SlowLane rows.
/// `outgoing_prompt_hash`: SHA-256 of the JSON payload sent to the LLM (Rust-layer commitment).
/// `human_summary` and `checks_performed`: call `evidence_summary` first and pass the results.
/// `extras`: compliance fields (v4+). Pass `ComplianceExtras::default()` for CLI pipeline.
#[allow(clippy::too_many_arguments)]
pub fn build_evidence_pack(
    receipt_id: &str,
    engine_used: &str,
    aggregate: i64,
    row_count: usize,
    proof_hash: Option<String>,
    attestation_hash: Option<String>,
    key_id: &str,
    schema_config_hash: &str,
    timestamp: &str,
    zemtik_confidence: Option<f32>,
    outgoing_prompt_hash: Option<String>,
    actual_row_count: Option<usize>,
    human_summary: String,
    checks_performed: Vec<String>,
    llm_provider: String,
    extras: ComplianceExtras,
) -> EvidencePack {
    EvidencePack {
        engine_used: engine_used.to_owned(),
        proof_hash,
        attestation_hash,
        data_exfiltrated: 0,
        privacy_model: "architectural_isolation".to_owned(),
        key_id: key_id.to_owned(),
        schema_config_hash: schema_config_hash.to_owned(),
        timestamp: timestamp.to_owned(),
        aggregate,
        row_count,
        receipt_id: receipt_id.to_owned(),
        zemtik_confidence,
        outgoing_prompt_hash,
        actual_row_count,
        human_summary,
        checks_performed,
        llm_provider,
        evidence_version: 4,
        pii_category_breakdown: extras.pii_category_breakdown,
        controller_identity: extras.controller_identity,
        law_references: extras.law_references,
        session_id: extras.session_id,
        session_content_hash: extras.session_content_hash,
    }
}
