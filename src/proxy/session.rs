//! Session-scoped Merkle receipt recording.
//!
//! Every request through any proxy lane (FastLane, ZK, General, passthrough) calls
//! `record_leaf` after the response is assembled. `close_and_sign` serialises the
//! accumulated leaves into a Merkle root and signs it with the ed25519 manifest key.
//!
//! # Single global session
//! The standard proxy runs one session keyed by `"__global__"` for unauthenticated
//! deployments. Per-client sessions (keyed by ZEMTIK_PROXY_API_KEY bearer token) store
//! data in the same `session_receipts` / `session_leaves` tables but are only accessible
//! via the CLI verifier — `/receipt/status` and `/receipt/latest` always return the
//! `"__global__"` session.
//!
//! # Contention note
//! Each leaf append acquires the inner `TokioMutex<Session>`. At pilot scale (< 50
//! concurrent requests) this is fine. Channel-based lockless recording is deferred.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use chrono::Utc;
use ed25519_dalek::{Signer, SigningKey};
use rusqlite::Connection;
use tokio::sync::Mutex as TokioMutex;
use uuid::Uuid;

use crate::merkle::{merkle_root, session_leaf};

// ---------------------------------------------------------------------------
// Session
// ---------------------------------------------------------------------------

/// Idle timeout before a session is auto-closed (30 minutes).
pub(crate) const IDLE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30 * 60);
/// Maximum session age before forced close (4 hours).
pub(crate) const MAX_AGE: std::time::Duration = std::time::Duration::from_secs(4 * 60 * 60);

/// A single active Merkle session.
pub struct Session {
    /// External identifier returned to callers — UUID, never the API key.
    pub session_id: String,
    /// Accumulated leaf hashes in insertion order.
    pub leaves: Vec<[u8; 32]>,
    /// Count of Anthropic-provider leaves.
    pub anthropic_count: u64,
    /// Count of OpenAI-provider leaves.
    pub openai_count: u64,
    /// When this session was created.
    pub started_at: chrono::DateTime<Utc>,
    /// When the last leaf was recorded (for idle timeout).
    pub last_leaf_at: chrono::DateTime<Utc>,
    /// Accumulated anonymized token set for session_content_hash computation.
    /// Tokens are [[Z:xxxx:n]] strings from the PII anonymizer vault.
    /// Drained at close_and_sign — not persisted across restarts.
    pub token_set: HashSet<String>,
}

impl Default for Session {
    fn default() -> Self {
        Self::new()
    }
}

impl Session {
    pub fn new() -> Self {
        let now = Utc::now();
        Session {
            session_id: Uuid::new_v4().to_string(),
            leaves: Vec::new(),
            anthropic_count: 0,
            openai_count: 0,
            started_at: now,
            last_leaf_at: now,
            token_set: HashSet::new(),
        }
    }

    pub fn age(&self) -> std::time::Duration {
        let secs = (Utc::now() - self.started_at).num_seconds().max(0) as u64;
        std::time::Duration::from_secs(secs)
    }

    pub fn idle_duration(&self) -> std::time::Duration {
        let secs = (Utc::now() - self.last_leaf_at).num_seconds().max(0) as u64;
        std::time::Duration::from_secs(secs)
    }
}

// ---------------------------------------------------------------------------
// SessionStore
// ---------------------------------------------------------------------------

/// Outer Mutex guards the HashMap; inner TokioMutex guards each Session.
/// Never hold both locks simultaneously.
pub type SessionStore =
    Arc<TokioMutex<HashMap<String, Arc<TokioMutex<Session>>>>>;

pub fn new_session_store() -> SessionStore {
    Arc::new(TokioMutex::new(HashMap::new()))
}

// ---------------------------------------------------------------------------
// record_leaf
// ---------------------------------------------------------------------------

/// Record one leaf into the active session for `store_key`.
///
/// Failure behaviour: if the SQLite write fails, the HTTP response still goes to
/// the client — the leaf is skipped and the error is logged. Never fail a client
/// request due to receipt recording.
///
/// `store_key`: API key bearer token, or `"__global__"` for unauthenticated requests.
/// `provider`: `"anthropic"` or `"openai"`.
/// `lane`: `"fast"`, `"zk"`, `"general"`, or `"passthrough"`.
/// `tokens`: anonymized PII tokens from the anonymizer vault for this request.
///           Pass `Some(tokens)` from general_lane when anonymizer is active,
///           `None` for fast_lane and passthrough (no anonymized tokens).
#[allow(clippy::too_many_arguments)] // all 8 params are required; a builder struct would be over-engineered for this internal helper
pub async fn record_leaf(
    store: &SessionStore,
    db: &std::sync::Mutex<Connection>,
    store_key: &str,
    req_hash: &[u8; 32],
    resp_hash: &[u8; 32],
    provider: &str,
    lane: &str,
    tokens: Option<Vec<String>>,
) -> Option<(u64, String)> /* returns (leaf_index, session_id) on success */ {
    // Insert if absent AND clone the Arc in a single lock scope — prevents a
    // TOCTOU window where close_and_sign could remove the entry between the
    // two separate lock scopes that were here before.
    let session_arc = {
        let mut map = store.lock().await;
        map.entry(store_key.to_owned())
            .or_insert_with(|| Arc::new(TokioMutex::new(Session::new())))
            .clone()
    };

    let mut session = session_arc.lock().await;

    let leaf_hash = session_leaf(req_hash, resp_hash);
    let leaf_index = session.leaves.len() as u64;

    session.leaves.push(leaf_hash);
    session.last_leaf_at = Utc::now();
    match provider {
        "anthropic" => session.anthropic_count += 1,
        _ => session.openai_count += 1,
    }
    // Accumulate anonymized tokens for session_content_hash computation.
    if let Some(toks) = tokens {
        session.token_set.extend(toks);
    }

    let req_hex = hex::encode(req_hash);
    let resp_hex = hex::encode(resp_hash);
    let leaf_hex = hex::encode(leaf_hash);
    let session_id = session.session_id.clone();
    let now = Utc::now().to_rfc3339();
    let provider_owned = provider.to_owned();
    let lane_owned = lane.to_owned();

    // Write to DB (std::sync::Mutex — must not hold across .await).
    let write_result = {
        let conn = db.lock().unwrap_or_else(|e| e.into_inner());
        write_session_leaf(
            &conn,
            &session_id,
            leaf_index,
            &leaf_hex,
            &req_hex,
            &resp_hex,
            &lane_owned,
            &provider_owned,
            &now,
        )
    };

    if let Err(e) = write_result {
        eprintln!("[SESSION] WARN: leaf write failed (session={}, idx={}): {}", session_id, leaf_index, e);
        return None;
    }

    Some((leaf_index, session_id))
}

// ---------------------------------------------------------------------------
// close_and_sign
// ---------------------------------------------------------------------------

/// Close and sign the session identified by `store_key`.
///
/// Builds the Merkle root from accumulated leaves, signs the canonical payload
/// with the ed25519 manifest key, and writes the session receipt to the DB.
///
/// No-op if session has 0 leaves — returns None without writing to DB.
/// No-op if session does not exist in the store.
pub async fn close_and_sign(
    store: &SessionStore,
    db: &std::sync::Mutex<Connection>,
    store_key: &str,
    signing_key: &SigningKey,
    signing_key_id: &str,
    signing_key_host: &str,
    signing_key_generated_at: &str,
) -> Option<String> /* returns session_id if written */ {
    // Remove session from store (prevents double-close).
    let session_arc = {
        let mut map = store.lock().await;
        map.remove(store_key)
    }?;

    let session = session_arc.lock().await;

    if session.leaves.is_empty() {
        return None;
    }

    let root = merkle_root(&session.leaves);
    let root_hex = hex::encode(root);
    let session_id = session.session_id.clone();
    let leaf_count = session.leaves.len() as u64;
    let anthropic_count = session.anthropic_count;
    let openai_count = session.openai_count;
    let started_at = session.started_at.to_rfc3339();
    let closed_at = Utc::now().to_rfc3339();

    // Compute session_content_hash: SHA-256(sorted_tokens.join("\n")).
    // Only populated when at least one request accumulated anonymized tokens.
    // Binds the set of anonymized PII tokens into the Ed25519 signature.
    let session_content_hash: Option<String> = if session.token_set.is_empty() {
        None
    } else {
        use sha2::{Digest, Sha256};
        let mut sorted_tokens: Vec<&str> = session.token_set.iter().map(|s| s.as_str()).collect();
        sorted_tokens.sort_unstable();
        let payload = sorted_tokens.join("\n");
        let hash = Sha256::digest(payload.as_bytes());
        Some(hex::encode(hash))
    };
    let schema_version = if session_content_hash.is_some() { "v2" } else { "v1" };

    // Canonical signature payload (v0.21 / schema_version v1 format):
    // merkle_root (32 bytes)
    // || session_id (UTF-8)
    // || leaf_count (u64 LE)
    // || "anthropic:" (10 bytes)
    // || anthropic_count (u64 LE)
    // || "openai:" (7 bytes)
    // || openai_count (u64 LE)
    // [schema_version v2 addition:]
    // || session_content_hash bytes (32 bytes, SHA-256 raw, only when Some)
    let mut sig_payload = Vec::new();
    sig_payload.extend_from_slice(&root);
    sig_payload.extend_from_slice(session_id.as_bytes());
    sig_payload.extend_from_slice(&leaf_count.to_le_bytes());
    sig_payload.extend_from_slice(b"anthropic:");
    sig_payload.extend_from_slice(&anthropic_count.to_le_bytes());
    sig_payload.extend_from_slice(b"openai:");
    sig_payload.extend_from_slice(&openai_count.to_le_bytes());
    if let Some(ref hash_hex) = session_content_hash {
        // Append raw SHA-256 bytes (decode from hex we just computed).
        if let Ok(hash_bytes) = hex::decode(hash_hex) {
            sig_payload.extend_from_slice(&hash_bytes);
        }
    }

    let signature = signing_key.sign(&sig_payload);
    let sig_hex = hex::encode(signature.to_bytes());

    let conn = db.lock().unwrap_or_else(|e| e.into_inner());
    let result = write_session_receipt(
        &conn,
        &session_id,
        &started_at,
        &closed_at,
        leaf_count,
        &root_hex,
        anthropic_count,
        openai_count,
        signing_key_id,
        signing_key_host,
        signing_key_generated_at,
        &sig_hex,
        session_content_hash.as_deref(),
        schema_version,
    );

    match result {
        Ok(()) => {
            eprintln!("[SESSION] Closed session {} ({} leaves, root {}...)", session_id, leaf_count, &root_hex[..16]);
            Some(session_id)
        }
        Err(e) => {
            eprintln!("[SESSION] WARN: failed to write session receipt (session={}): {}", session_id, e);
            None
        }
    }
}

// ---------------------------------------------------------------------------
// DB write helpers (called with std::sync::Mutex<Connection> guard)
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
fn write_session_leaf(
    conn: &Connection,
    session_id: &str,
    leaf_index: u64,
    leaf_hash: &str,
    req_hash: &str,
    resp_hash: &str,
    lane: &str,
    provider: &str,
    created_at: &str,
) -> anyhow::Result<()> {
    // Note: FK enforcement must be OFF on this connection.
    // session_leaves rows are written BEFORE the session_receipts row exists
    // (session_receipts is only inserted on close_and_sign). SQLite default
    // is FK OFF, and receipts.rs never sets PRAGMA foreign_keys = ON.
    conn.execute(
        "INSERT INTO session_leaves
            (session_id, leaf_index, leaf_hash, req_hash, resp_hash, lane, provider, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
         ON CONFLICT (session_id, leaf_index) DO NOTHING",
        rusqlite::params![session_id, leaf_index, leaf_hash, req_hash, resp_hash, lane, provider, created_at],
    )
    .map_err(|e| anyhow::anyhow!("write_session_leaf: {}", e))?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn write_session_receipt(
    conn: &Connection,
    session_id: &str,
    started_at: &str,
    closed_at: &str,
    leaf_count: u64,
    merkle_root_hex: &str,
    anthropic_count: u64,
    openai_count: u64,
    signing_key_id: &str,
    signing_key_host: &str,
    signing_key_generated_at: &str,
    signature: &str,
    session_content_hash: Option<&str>,
    schema_version: &str,
) -> anyhow::Result<()> {
    conn.execute(
        "INSERT INTO session_receipts
            (id, started_at, closed_at, leaf_count, merkle_root,
             anthropic_count, openai_count, signing_key_id,
             signing_key_host, signing_key_generated_at, signature,
             schema_version, session_content_hash)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
        rusqlite::params![
            session_id, started_at, closed_at, leaf_count, merkle_root_hex,
            anthropic_count, openai_count, signing_key_id,
            signing_key_host, signing_key_generated_at, signature,
            schema_version, session_content_hash,
        ],
    )
    .map_err(|e| anyhow::anyhow!("write_session_receipt: {}", e))?;
    Ok(())
}

// ---------------------------------------------------------------------------
// DB read helpers
// ---------------------------------------------------------------------------

pub struct SessionReceiptRow {
    pub session_id: String,
    pub started_at: String,
    pub closed_at: String,
    pub leaf_count: u64,
    pub merkle_root: String,
    pub anthropic_count: u64,
    pub openai_count: u64,
    pub signing_key_id: String,
    pub signature: String,
    /// Schema version: "v1" = no token set, "v2" = session_content_hash committed.
    /// Required by external verifiers to reconstruct the correct sig_payload.
    pub schema_version: String,
    /// SHA-256(sorted anonymized tokens) committed into the v2 Ed25519 sig payload.
    /// None for v1 sessions (anonymizer off or FastLane-only session).
    pub session_content_hash: Option<String>,
}

pub fn get_latest_session_receipt(conn: &Connection) -> anyhow::Result<Option<SessionReceiptRow>> {
    let mut stmt = conn.prepare(
        "SELECT id, started_at, closed_at, leaf_count, merkle_root,
                anthropic_count, openai_count, signing_key_id, signature,
                COALESCE(schema_version, 'v1'), session_content_hash
         FROM session_receipts
         ORDER BY closed_at DESC
         LIMIT 1"
    )?;
    let mut rows = stmt.query([])?;
    if let Some(row) = rows.next()? {
        Ok(Some(SessionReceiptRow {
            session_id: row.get(0)?,
            started_at: row.get(1)?,
            closed_at: row.get(2)?,
            leaf_count: row.get::<_, i64>(3)? as u64,
            merkle_root: row.get(4)?,
            anthropic_count: row.get::<_, i64>(5)? as u64,
            openai_count: row.get::<_, i64>(6)? as u64,
            signing_key_id: row.get(7)?,
            signature: row.get(8)?,
            schema_version: row.get(9)?,
            session_content_hash: row.get(10)?,
        }))
    } else {
        Ok(None)
    }
}

pub fn list_session_receipts(conn: &Connection, limit: usize) -> anyhow::Result<Vec<SessionReceiptRow>> {
    let mut stmt = conn.prepare(
        "SELECT id, started_at, closed_at, leaf_count, merkle_root,
                anthropic_count, openai_count, signing_key_id, signature,
                COALESCE(schema_version, 'v1'), session_content_hash
         FROM session_receipts
         ORDER BY closed_at DESC
         LIMIT ?1"
    )?;
    let mut rows = stmt.query(rusqlite::params![limit as i64])?;
    let mut results = Vec::new();
    while let Some(row) = rows.next()? {
        results.push(SessionReceiptRow {
            session_id: row.get(0)?,
            started_at: row.get(1)?,
            closed_at: row.get(2)?,
            leaf_count: row.get::<_, i64>(3)? as u64,
            merkle_root: row.get(4)?,
            anthropic_count: row.get::<_, i64>(5)? as u64,
            openai_count: row.get::<_, i64>(6)? as u64,
            signing_key_id: row.get(7)?,
            signature: row.get(8)?,
            schema_version: row.get(9)?,
            session_content_hash: row.get(10)?,
        });
    }
    Ok(results)
}

/// A single session leaf row: (leaf_index, leaf_hash, req_hash, resp_hash, provider, lane).
pub type SessionLeafRow = (u64, String, String, String, String, String);

pub fn get_session_leaves(conn: &Connection, session_id: &str) -> anyhow::Result<Vec<SessionLeafRow>> {
    // Returns: (leaf_index, leaf_hash, req_hash, resp_hash, provider, lane)
    let mut stmt = conn.prepare(
        "SELECT leaf_index, leaf_hash, req_hash, resp_hash, provider, lane
         FROM session_leaves
         WHERE session_id = ?1
         ORDER BY leaf_index ASC"
    )?;
    let mut rows = stmt.query(rusqlite::params![session_id])?;
    let mut leaves = Vec::new();
    while let Some(row) = rows.next()? {
        leaves.push((
            row.get::<_, i64>(0)? as u64,
            row.get(1)?,
            row.get(2)?,
            row.get(3)?,
            row.get(4)?,
            row.get(5)?,
        ));
    }
    Ok(leaves)
}

pub fn get_session_receipt_by_id(conn: &Connection, session_id: &str) -> anyhow::Result<Option<SessionReceiptRow>> {
    let mut stmt = conn.prepare(
        "SELECT id, started_at, closed_at, leaf_count, merkle_root,
                anthropic_count, openai_count, signing_key_id, signature,
                COALESCE(schema_version, 'v1'), session_content_hash
         FROM session_receipts
         WHERE id = ?1"
    )?;
    let mut rows = stmt.query(rusqlite::params![session_id])?;
    if let Some(row) = rows.next()? {
        Ok(Some(SessionReceiptRow {
            session_id: row.get(0)?,
            started_at: row.get(1)?,
            closed_at: row.get(2)?,
            leaf_count: row.get::<_, i64>(3)? as u64,
            merkle_root: row.get(4)?,
            anthropic_count: row.get::<_, i64>(5)? as u64,
            openai_count: row.get::<_, i64>(6)? as u64,
            signing_key_id: row.get(7)?,
            signature: row.get(8)?,
            schema_version: row.get(9)?,
            session_content_hash: row.get(10)?,
        }))
    } else {
        Ok(None)
    }
}

// ---------------------------------------------------------------------------
// Axum route handlers (Phase 3 — wired to ProxyState)
// ---------------------------------------------------------------------------

use super::state::ProxyState;

/// GET /receipt/status
///
/// Always returns the `__global__` session status.
/// Per-client sessions are DB-only — this endpoint serves the single global session.
pub async fn handle_receipt_status(
    State(state): State<Arc<ProxyState>>,
) -> Response {
    let uptime_secs = state.proxy_started_at.elapsed().as_secs();

    // Check if __global__ session exists in the store (active/waiting).
    // Clone the Arc while holding the map lock, then drop the map lock before
    // awaiting the inner session mutex — avoids holding both locks simultaneously.
    let session_info = {
        let sess_arc = state.session_store.lock().await.get("__global__").cloned();
        if let Some(arc) = sess_arc {
            let sess = arc.lock().await;
            Some((
                sess.session_id.clone(),
                sess.leaves.len() as u64,
                sess.started_at.to_rfc3339(),
                sess.age().as_secs(),
            ))
        } else {
            None
        }
    };

    let body = if let Some((session_id, leaves, started_at, age_secs)) = session_info {
        if leaves == 0 {
            serde_json::json!({
                "status": "waiting",
                "proxy_uptime_secs": uptime_secs,
                "session_id": session_id,
                "leaves": 0,
                "started_at": started_at,
                "age_secs": age_secs,
            })
        } else {
            serde_json::json!({
                "status": "active",
                "proxy_uptime_secs": uptime_secs,
                "session_id": session_id,
                "leaves": leaves,
                "started_at": started_at,
                "age_secs": age_secs,
            })
        }
    } else {
        serde_json::json!({
            "status": "none",
            "proxy_uptime_secs": uptime_secs,
        })
    };

    Json(body).into_response()
}

/// GET /receipt/latest
///
/// Returns the most recently closed session receipt (after `close_and_sign`).
/// Returns 404 if no session has been closed yet.
pub async fn handle_receipt_latest(
    State(state): State<Arc<ProxyState>>,
) -> Response {
    let row = {
        let conn = state.session_db.lock().unwrap_or_else(|e| e.into_inner());
        get_latest_session_receipt(&conn)
    };

    match row {
        Ok(Some(r)) => {
            Json(serde_json::json!({
                "session_id": r.session_id,
                "merkle_root": r.merkle_root,
                "signature": r.signature,
                "leaf_count": r.leaf_count,
                "anthropic_count": r.anthropic_count,
                "openai_count": r.openai_count,
                "signed_at": r.closed_at,
                "signing_key_id": r.signing_key_id,
            })).into_response()
        }
        Ok(None) => (StatusCode::NOT_FOUND, Json(serde_json::json!({
            "error": "no completed session found"
        }))).into_response(),
        Err(e) => {
            eprintln!("[SESSION] WARN: get_latest_session_receipt failed: {}", e);
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}
