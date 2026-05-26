use chrono::Utc;
use ed25519_dalek::{Signer, SigningKey};
use rusqlite::Connection;
use sha2::{Digest, Sha256};

use crate::config::TableConfig;
use crate::db::aggregate_table;
use crate::types::{EngineResult, FastLaneResult};

/// Sign an aggregate result and return a `FastLaneResult` with full query-descriptor attestation.
///
/// `now_unix` is injectable for deterministic tests; pass `Utc::now().timestamp()` in production.
///
/// Signing version 3 (Ed25519 / RFC 8032): payload includes the query descriptor
/// (physical_table, value_column, timestamp_column, category_column, agg_fn, metric_label)
/// and the effective client_id (`0` when `skip_client_id_filter=true`, signalling a
/// non-tenant-scoped query). Replaces BabyJubJub (v2) to eliminate GPL-3.0 transitive dep.
#[allow(clippy::too_many_arguments)]
pub fn attest_fast_lane(
    signing_key: &SigningKey,
    client_id: i64,
    table_key: &str,
    table_config: &TableConfig,
    category_name: &str,
    aggregate: i64,
    row_count: usize,
    start_unix_secs: i64,
    end_unix_secs: i64,
    now_unix: i64,
) -> EngineResult {
    let timestamp_unix = now_unix;

    // Effective client_id: sentinel 0 when skip_client_id_filter=true (all-tenants query).
    let attested_client_id: i64 = if table_config.skip_client_id_filter { 0 } else { client_id };

    // Attestation payload: query descriptor + result + timestamp.
    let mut h = Sha256::new();
    h.update(category_name.as_bytes());
    h.update(start_unix_secs.to_le_bytes());
    h.update(end_unix_secs.to_le_bytes());
    h.update(aggregate.to_le_bytes());
    h.update((row_count as u64).to_le_bytes());
    h.update(timestamp_unix.to_le_bytes());
    // Descriptor fields
    h.update(table_config.resolved_table(table_key).as_bytes());
    h.update(table_config.value_column.as_bytes());
    h.update(table_config.timestamp_column.as_bytes());
    h.update(
        table_config
            .category_column
            .as_deref()
            .unwrap_or("")
            .as_bytes(),
    );
    h.update(table_config.agg_fn.as_str().as_bytes());
    h.update(table_config.metric_label.as_bytes());
    h.update(attested_client_id.to_le_bytes());
    let payload_bytes: [u8; 32] = h.finalize().into();

    // Ed25519 sign (RFC 8032) — no field reduction needed, arbitrary byte strings are valid.
    let sig = signing_key.sign(&payload_bytes);

    // attestation_hash = SHA-256(Ed25519 signature bytes)
    let attestation_hash = hex::encode(Sha256::digest(sig.to_bytes()));

    // key_id = SHA-256(Ed25519 verifying-key bytes)
    let key_id = hex::encode(Sha256::digest(signing_key.verifying_key().as_bytes()));

    EngineResult::Ok(FastLaneResult {
        aggregate,
        row_count,
        attestation_hash,
        key_id,
        timestamp_unix,
    })
}

/// Run the FastLane engine on the SQLite path: DB aggregate → sign → return result.
///
/// Always returns `EngineResult::Ok` (even for row_count == 0) so that
/// zero-result receipts are cryptographically bound to a specific installation key.
/// Does NOT acquire `pipeline_lock` — FastLane is fully concurrent.
#[allow(clippy::too_many_arguments)]
pub fn run_fast_lane(
    db_conn: &Connection,
    signing_key: &SigningKey,
    client_id: i64,
    table_key: &str,
    table_config: TableConfig,
    category_name: &str,
    start_unix_secs: i64,
    end_unix_secs: i64,
) -> EngineResult {
    let (agg, row_count) = match aggregate_table(
        db_conn,
        "transactions", // SQLite ledger always uses 'transactions'
        &table_config.value_column,
        &table_config.timestamp_column,
        table_config.category_column.as_deref(),
        category_name,
        &table_config.agg_fn,
        client_id,
        table_config.skip_client_id_filter,
        start_unix_secs,
        end_unix_secs,
    ) {
        Ok(v) => v,
        Err(e) => return EngineResult::DbError(e.to_string()),
    };
    attest_fast_lane(
        signing_key,
        client_id,
        table_key,
        &table_config,
        category_name,
        agg,
        row_count,
        start_unix_secs,
        end_unix_secs,
        Utc::now().timestamp(),
    )
}
