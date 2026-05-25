use zemtik::config::{AggFn, TableConfig};
use zemtik::db::init_ledger_sqlite;
use zemtik::engine_fast::{attest_fast_lane, run_fast_lane};
use zemtik::keys::{derive_manifest_signing_keypair, load_or_generate_key};
use zemtik::types::EngineResult;

/// Helper: derive a test SigningKey from a temp dir seed.
fn test_signing_key(dir: &std::path::Path) -> ed25519_dalek::SigningKey {
    let seed = load_or_generate_key(dir).unwrap();
    let (sk, _) = derive_manifest_signing_keypair(&seed).unwrap();
    sk
}

/// Helper: build a TableConfig that matches the in-memory SQLite ledger schema.
fn default_aws_table_config() -> TableConfig {
    TableConfig {
        sensitivity: "low".to_owned(),
        value_column: "amount".to_owned(),
        timestamp_column: "timestamp".to_owned(),
        category_column: Some("category_name".to_owned()),
        agg_fn: AggFn::Sum,
        metric_label: "total_spend_usd".to_owned(),
        ..Default::default()
    }
}

/// Zero-row results now return Ok(FastLaneResult) — not EmptyResult.
/// The attestation must be signed even when no rows matched.
#[test]
fn fast_lane_zero_result_has_signed_attestation() {
    let conn = init_ledger_sqlite().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let key = test_signing_key(dir.path());

    // "nonexistent_category" has no rows in the ledger DB.
    let result = run_fast_lane(
        &conn, &key, 123, "nonexistent_category", default_aws_table_config(),
        "nonexistent_category", 1704067200, 1711929599,
    );
    match result {
        EngineResult::Ok(fl) => {
            assert_eq!(fl.row_count, 0, "expected zero rows");
            assert_eq!(fl.aggregate, 0, "expected zero aggregate");
            assert!(!fl.key_id.is_empty(), "zero-result receipt must have a signed key_id");
            assert!(!fl.attestation_hash.is_empty(), "zero-result receipt must have an attestation_hash");
        }
        _ => panic!("expected Ok(fl), got unexpected variant"),
    }
}

/// Ed25519 signatures are deterministic for a given key + message.
/// Regression: BN254 field overflow caused ~25% nondeterministic SignError in BabyJubJub path.
/// Ed25519 has no field order constraint — this test confirms zero SignErrors across 20 runs.
#[test]
fn fast_lane_sign_never_fails() {
    let conn = init_ledger_sqlite().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let key = test_signing_key(dir.path());

    for _ in 0..20 {
        let result = run_fast_lane(
            &conn, &key, 123, "aws_spend", default_aws_table_config(),
            "aws_spend", 1704067200, 1711929599,
        );
        assert!(
            !matches!(result, EngineResult::SignError(_)),
            "FastLane sign failed with SignError"
        );
        assert!(
            matches!(result, EngineResult::Ok(_)),
            "Expected Ok result from FastLane"
        );
    }
}

/// Attestation hashes must differ across categories.
#[test]
fn fast_lane_attestation_differs_by_category() {
    let conn = init_ledger_sqlite().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let key = test_signing_key(dir.path());

    let r1 = run_fast_lane(&conn, &key, 123, "aws_spend", default_aws_table_config(), "aws_spend", 1704067200, 1711929599);
    let r2 = run_fast_lane(&conn, &key, 123, "payroll",   default_aws_table_config(), "payroll",            1704067200, 1711929599);

    match (r1, r2) {
        (EngineResult::Ok(fl1), EngineResult::Ok(fl2)) => {
            assert_ne!(
                fl1.attestation_hash, fl2.attestation_hash,
                "attestation_hash must differ when category differs"
            );
        }
        _ => panic!("expected Ok for both categories"),
    }
}

/// COUNT aggregation returns count value in the aggregate field.
#[test]
fn run_fast_lane_count_agg_returns_count_in_aggregate_field() {
    let conn = init_ledger_sqlite().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let key = test_signing_key(dir.path());

    let count_config = TableConfig {
        sensitivity: "low".to_owned(),
        value_column: "amount".to_owned(),
        timestamp_column: "timestamp".to_owned(),
        category_column: Some("category_name".to_owned()),
        agg_fn: AggFn::Count,
        metric_label: "row_count".to_owned(),
        ..Default::default()
    };

    let result = run_fast_lane(
        &conn, &key, 123, "aws_spend", count_config,
        "aws_spend", 1704067200, 1711929599,
    );
    match result {
        EngineResult::Ok(fl) => {
            assert!(fl.aggregate > 0, "COUNT should return a positive value for seeded data");
            assert_eq!(fl.aggregate, fl.row_count as i64, "COUNT aggregate == row_count");
        }
        _ => panic!("expected Ok"),
    }
}

/// Same data, different descriptor (agg_fn or value_column) → different attestation hash.
/// Uses fixed now_unix for determinism.
#[test]
fn attest_fast_lane_different_descriptor_produces_different_hash() {
    let dir = tempfile::tempdir().unwrap();
    let key = test_signing_key(dir.path());

    let config_sum = TableConfig {
        sensitivity: "low".to_owned(),
        value_column: "amount".to_owned(),
        timestamp_column: "timestamp".to_owned(),
        category_column: Some("category_name".to_owned()),
        agg_fn: AggFn::Sum,
        metric_label: "total_spend_usd".to_owned(),
        ..Default::default()
    };
    let config_count = TableConfig {
        agg_fn: AggFn::Count,
        ..config_sum.clone()
    };

    let r1 = attest_fast_lane(&key, 123, "aws_spend", &config_sum,   "aws", 500, 5, 0, 999, 1_000_000);
    let r2 = attest_fast_lane(&key, 123, "aws_spend", &config_count, "aws", 500, 5, 0, 999, 1_000_000);

    match (r1, r2) {
        (EngineResult::Ok(fl1), EngineResult::Ok(fl2)) => {
            assert_ne!(
                fl1.attestation_hash, fl2.attestation_hash,
                "different agg_fn must produce different attestation hash"
            );
        }
        _ => panic!("expected Ok for both"),
    }
}

/// Same config, same data, different client_id → different attestation hash.
#[test]
fn attest_fast_lane_different_client_id_produces_different_hash() {
    let dir = tempfile::tempdir().unwrap();
    let key = test_signing_key(dir.path());

    let config = default_aws_table_config();

    let r1 = attest_fast_lane(&key, 123, "aws_spend", &config, "aws", 500, 5, 0, 999, 1_000_000);
    let r2 = attest_fast_lane(&key, 456, "aws_spend", &config, "aws", 500, 5, 0, 999, 1_000_000);

    match (r1, r2) {
        (EngineResult::Ok(fl1), EngineResult::Ok(fl2)) => {
            assert_ne!(
                fl1.attestation_hash, fl2.attestation_hash,
                "different client_id must produce different attestation hash"
            );
        }
        _ => panic!("expected Ok for both"),
    }
}

/// Ed25519 signatures are deterministic: same key + same payload → same attestation_hash.
#[test]
fn attest_fast_lane_ed25519_deterministic() {
    let dir = tempfile::tempdir().unwrap();
    let key = test_signing_key(dir.path());

    let config = default_aws_table_config();
    let r1 = attest_fast_lane(&key, 123, "aws_spend", &config, "aws", 500, 5, 0, 999, 1_000_000);
    let r2 = attest_fast_lane(&key, 123, "aws_spend", &config, "aws", 500, 5, 0, 999, 1_000_000);

    match (r1, r2) {
        (EngineResult::Ok(fl1), EngineResult::Ok(fl2)) => {
            assert_eq!(
                fl1.attestation_hash, fl2.attestation_hash,
                "Ed25519 attestation must be deterministic for the same inputs"
            );
            assert_eq!(fl1.key_id, fl2.key_id, "key_id must be stable");
        }
        _ => panic!("expected Ok for both"),
    }
}

/// key_id is SHA-256 of the Ed25519 verifying key bytes — must be 64 hex chars.
#[test]
fn attest_fast_lane_key_id_is_64_hex_chars() {
    let dir = tempfile::tempdir().unwrap();
    let key = test_signing_key(dir.path());

    let config = default_aws_table_config();
    let result = attest_fast_lane(&key, 1, "aws_spend", &config, "aws", 100, 1, 0, 999, 0);
    match result {
        EngineResult::Ok(fl) => {
            assert_eq!(fl.key_id.len(), 64, "key_id must be 64 hex chars (SHA-256)");
            assert!(fl.key_id.chars().all(|c| c.is_ascii_hexdigit()), "key_id must be hex");
        }
        _ => panic!("expected Ok"),
    }
}

/// When category_column is None, run_fast_lane completes without error.
/// The payload note about non-category-based filtering is added in proxy.rs, not here.
#[test]
fn fast_lane_category_col_none_succeeds() {
    let conn = init_ledger_sqlite().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let key = test_signing_key(dir.path());

    let config_no_cat = TableConfig {
        sensitivity: "low".to_owned(),
        value_column: "amount".to_owned(),
        timestamp_column: "timestamp".to_owned(),
        category_column: None, // no category filtering
        agg_fn: AggFn::Sum,
        metric_label: "total_spend_usd".to_owned(),
        ..Default::default()
    };

    let result = run_fast_lane(
        &conn, &key, 123, "aws_spend", config_no_cat,
        "aws_spend", 1704067200, 1711929599,
    );
    assert!(
        matches!(result, EngineResult::Ok(_)),
        "category_col=None should succeed, got: {:?}",
        result,
    );
}
