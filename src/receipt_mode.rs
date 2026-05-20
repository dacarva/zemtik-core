//! Receipt mode — HTTP proxy that intercepts LLM API calls from any client
//! (Anthropic /v1/messages, OpenAI /v1/chat/completions), hashes them, and
//! generates RFC6962 Merkle session receipts sealed with Ed25519.
//!
//! ```text
//! Claude Desktop ──► POST /v1/messages ──► tee_and_record(Anthropic) ──► api.anthropic.com
//!                                                   │
//! Cursor / Windsurf ─► POST /v1/chat/completions ──► tee_and_record(OpenAi) ─► api.openai.com
//!                                                   │
//!                                             Merkle leaf (shared tree)
//!                                             └── Session receipt (Ed25519-signed)
//! ```

use std::path::PathBuf;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Instant;

use anyhow::Context;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, post};
use axum::{Json, Router};
use bytes::Bytes;
use chrono::{DateTime, Utc};
use ed25519_dalek::{Signer, SigningKey};
use futures_util::StreamExt;
use rusqlite::Connection;
use rusqlite::OptionalExtension;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::sync::Mutex as TokioMutex;
use tokio_stream::wrappers::ReceiverStream;
use uuid::Uuid;

use crate::config::AppConfig;
use crate::keys::{derive_manifest_signing_keypair, load_or_generate_key};

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

const IDLE_TIMEOUT_SECS: u64 = 30 * 60;
const SESSION_MAX_AGE_SECS: u64 = 4 * 3600;
const EXPIRY_CHECK_INTERVAL_SECS: u64 = 60;

// Response headers that must NOT be forwarded as-is when the body is buffered.
// content-length would mismatch after reqwest decompresses gzip/brotli.
// transfer-encoding is invalid for a non-chunked buffered response.
const STRIP_RESPONSE_HEADERS: &[&str] =
    &["content-length", "transfer-encoding", "content-encoding"];

// Hop-by-hop headers that must never be forwarded to an upstream.
// Forwarding `host` causes upstream 400 (Host: localhost:4000 → api.openai.com).
const HOP_BY_HOP: &[&str] = &[
    "host",
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

// Paths that belong to the OpenAI upstream. Everything else → Anthropic upstream.
const OPENAI_PATHS: &[&str] = &[
    "/v1/chat",
    "/v1/models",
    "/v1/embeddings",
    "/v1/completions",
];

// ---------------------------------------------------------------------------
// Internal types
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug)]
enum ProviderKind {
    Anthropic,
    OpenAi,
}

impl ProviderKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Anthropic => "anthropic",
            Self::OpenAi => "openai",
        }
    }
}

#[derive(Clone, Debug)]
struct Leaf {
    req_hash: [u8; 32],
    resp_hash: [u8; 32],
    leaf_hash: [u8; 32],
    created_at: DateTime<Utc>,
    provider: ProviderKind,
}

struct Session {
    id: String,
    started_at: DateTime<Utc>,
    last_activity: Instant,
    leaves: Vec<Leaf>,
}

struct ReceiptState {
    #[allow(dead_code)] // retained for future operator-key auth checks
    config: Arc<AppConfig>,
    http_client: reqwest::Client,
    session: Arc<TokioMutex<Option<Session>>>,
    signing_key: SigningKey,
    signing_key_id: String,
    signing_key_host: String,
    signing_key_generated_at: String,
    anthropic_base_url: String,
    openai_base_url: String,
    db_conn: Arc<StdMutex<Connection>>,
}

// ---------------------------------------------------------------------------
// Merkle tree (RFC6962)
// ---------------------------------------------------------------------------

fn merkle_leaf(req_hash: &[u8; 32], resp_hash: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update([0x00]);
    hasher.update(req_hash);
    hasher.update(resp_hash);
    hasher.finalize().into()
}

fn merkle_root(leaves: &[[u8; 32]]) -> [u8; 32] {
    if leaves.is_empty() {
        // RFC6962 §2.1: empty-tree hash = SHA-256(b"")
        return Sha256::digest(b"").into();
    }
    if leaves.len() == 1 {
        return leaves[0];
    }
    let mid = leaves.len().next_power_of_two() / 2;
    let left = merkle_root(&leaves[..mid]);
    let right = if mid < leaves.len() {
        merkle_root(&leaves[mid..])
    } else {
        left
    };
    let mut hasher = Sha256::new();
    hasher.update([0x01]);
    hasher.update(left);
    hasher.update(right);
    hasher.finalize().into()
}

// ---------------------------------------------------------------------------
// DB helpers
// ---------------------------------------------------------------------------

fn open_session_receipts_db(db_path: &std::path::Path) -> anyhow::Result<Connection> {
    if let Some(dir) = db_path.parent() {
        std::fs::create_dir_all(dir)
            .with_context(|| format!("create directory {}", dir.display()))?;
    }
    let conn = Connection::open(db_path)
        .with_context(|| format!("open session_receipts DB at {}", db_path.display()))?;

    // Restrict DB file to owner-only (600) so hash metadata isn't world-readable.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(db_path, std::fs::Permissions::from_mode(0o600))
            .with_context(|| format!("set 600 permissions on {}", db_path.display()))?;
    }

    conn.execute_batch("PRAGMA journal_mode=WAL;")
        .context("enable WAL mode")?;

    // Harden WAL sidecars too (created after PRAGMA journal_mode=WAL).
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = std::fs::Permissions::from_mode(0o600);
        for suffix in &["-wal", "-shm"] {
            let sidecar = {
                let mut p = db_path.to_path_buf();
                let name = p
                    .file_name()
                    .unwrap_or_default()
                    .to_string_lossy()
                    .into_owned();
                p.set_file_name(format!("{}{}", name, suffix));
                p
            };
            if sidecar.exists() {
                std::fs::set_permissions(&sidecar, perms.clone())
                    .with_context(|| format!("set 600 permissions on {}", sidecar.display()))?;
            }
        }
    }
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS session_receipts (
            id TEXT PRIMARY KEY,
            started_at TEXT NOT NULL,
            closed_at TEXT NOT NULL,
            leaf_count INTEGER NOT NULL,
            merkle_root TEXT NOT NULL,
            signing_key_id TEXT NOT NULL,
            signing_key_host TEXT NOT NULL,
            signing_key_generated_at TEXT NOT NULL,
            signature TEXT NOT NULL,
            injection_risk_score REAL
        );
        CREATE TABLE IF NOT EXISTS session_leaves (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            session_id TEXT NOT NULL,
            leaf_index INTEGER NOT NULL,
            leaf_hash TEXT NOT NULL,
            req_hash TEXT NOT NULL,
            resp_hash TEXT NOT NULL,
            created_at TEXT NOT NULL,
            UNIQUE(session_id, leaf_index)
        );",
    )
    .context("create session_receipts tables")?;

    // DB migration v0.21.0: add `provider` column if absent.
    // Ignore "duplicate column name" so two processes starting simultaneously
    // don't race: whichever loses the ALTER TABLE sees this error and continues.
    match conn.execute_batch(
        "ALTER TABLE session_leaves ADD COLUMN provider TEXT NOT NULL DEFAULT 'anthropic';",
    ) {
        Ok(_) => {}
        Err(e) if e.to_string().contains("duplicate column name") => {}
        Err(e) => return Err(e).context("add provider column to session_leaves")?,
    }

    Ok(conn)
}

/// Grouped parameters for a session DB write (avoids the 11-arg clippy limit).
struct SessionWriteParams<'a> {
    session_id: &'a str,
    started_at: &'a str,
    closed_at: &'a str,
    leaf_count: usize,
    root_hex: &'a str,
    signing_key_id: &'a str,
    signing_key_host: &'a str,
    signing_key_generated_at: &'a str,
    signature_hex: &'a str,
    leaves: &'a [Leaf],
}

fn write_session_to_db(conn: &Connection, p: &SessionWriteParams<'_>) -> anyhow::Result<()> {
    // RAII transaction: any early return (?) automatically rolls back, leaving
    // the connection in a clean state for future sessions.
    let tx = conn.unchecked_transaction().context("begin transaction")?;

    tx.execute(
        "INSERT OR REPLACE INTO session_receipts
         (id, started_at, closed_at, leaf_count, merkle_root, signing_key_id,
          signing_key_host, signing_key_generated_at, signature, injection_risk_score)
         VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,NULL)",
        rusqlite::params![
            p.session_id,
            p.started_at,
            p.closed_at,
            p.leaf_count as i64,
            p.root_hex,
            p.signing_key_id,
            p.signing_key_host,
            p.signing_key_generated_at,
            p.signature_hex,
        ],
    )
    .context("insert session_receipt")?;

    for (i, leaf) in p.leaves.iter().enumerate() {
        // OR IGNORE: if close_session is called twice (expiry + shutdown race),
        // the UNIQUE(session_id, leaf_index) constraint prevents duplicate rows.
        tx.execute(
            "INSERT OR IGNORE INTO session_leaves
             (session_id, leaf_index, leaf_hash, req_hash, resp_hash, created_at, provider)
             VALUES (?1,?2,?3,?4,?5,?6,?7)",
            rusqlite::params![
                p.session_id,
                i as i64,
                hex::encode(leaf.leaf_hash),
                hex::encode(leaf.req_hash),
                hex::encode(leaf.resp_hash),
                leaf.created_at.to_rfc3339(),
                leaf.provider.as_str(),
            ],
        )
        .context("insert session_leaf")?;
    }

    tx.commit().context("commit transaction")?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Session close logic
// ---------------------------------------------------------------------------

async fn close_session(state: &Arc<ReceiptState>) {
    let mut guard = state.session.lock().await;
    let session = match guard.take() {
        Some(s) => s,
        None => return,
    };

    if session.leaves.is_empty() {
        return;
    }

    let leaf_hashes: Vec<[u8; 32]> = session.leaves.iter().map(|l| l.leaf_hash).collect();
    let root = merkle_root(&leaf_hashes);
    let root_hex = hex::encode(root);

    let closed_at = Utc::now();

    let db = Arc::clone(&state.db_conn);
    let session_id = session.id.clone();
    let started_at_str = session.started_at.to_rfc3339();
    let closed_at_str = closed_at.to_rfc3339();
    let leaf_count = session.leaves.len();
    let leaves = session.leaves.clone();

    // Canonical signature payload (Amendment A):
    // merkle_root (32 bytes)
    // || session_id (UTF-8)
    // || leaf_count (u64 LE)
    // || "anthropic:" (9 bytes)
    // || anthropic_count (u64 LE)
    // || "openai:" (7 bytes)
    // || openai_count (u64 LE)
    //
    // Binding session_id, leaf_count, and per-provider counts prevents a
    // fraudulent receipt with the same root but different session metadata.
    let anthropic_count = leaves
        .iter()
        .filter(|l| matches!(l.provider, ProviderKind::Anthropic))
        .count();
    let openai_count = leaves
        .iter()
        .filter(|l| matches!(l.provider, ProviderKind::OpenAi))
        .count();

    let mut sig_payload = root.to_vec();
    sig_payload.extend_from_slice(session_id.as_bytes());
    sig_payload.extend_from_slice(&(leaf_count as u64).to_le_bytes());
    sig_payload.extend_from_slice(b"anthropic:");
    sig_payload.extend_from_slice(&(anthropic_count as u64).to_le_bytes());
    sig_payload.extend_from_slice(b"openai:");
    sig_payload.extend_from_slice(&(openai_count as u64).to_le_bytes());

    let sig = state.signing_key.sign(&sig_payload);
    let sig_hex = hex::encode(sig.to_bytes());
    let signing_key_id = state.signing_key_id.clone();
    let signing_key_host = state.signing_key_host.clone();
    let signing_key_generated_at = state.signing_key_generated_at.clone();

    tokio::task::spawn_blocking(move || {
        // Recover from poisoned mutex: if a prior write panicked, the guard is
        // still usable — SQLite's in-process state is consistent because rusqlite
        // wraps every statement in its own error boundary.
        let conn = db.lock().unwrap_or_else(|p| p.into_inner());
        let params = SessionWriteParams {
            session_id: &session_id,
            started_at: &started_at_str,
            closed_at: &closed_at_str,
            leaf_count,
            root_hex: &root_hex,
            signing_key_id: &signing_key_id,
            signing_key_host: &signing_key_host,
            signing_key_generated_at: &signing_key_generated_at,
            signature_hex: &sig_hex,
            leaves: &leaves,
        };
        if let Err(e) = write_session_to_db(&conn, &params) {
            eprintln!("[receipt] DB write failed: {}", e);
        } else {
            eprintln!(
                "[receipt] Session {} closed: {} leaves (anthropic={} openai={}), root={}...",
                &session_id[..8],
                leaf_count,
                anthropic_count,
                openai_count,
                &root_hex[..16]
            );
        }
    })
    .await
    .ok();
}

// ---------------------------------------------------------------------------
// Axum handlers
// ---------------------------------------------------------------------------

async fn handle_health() -> impl IntoResponse {
    Json(json!({"status": "ok", "mode": "receipt"}))
}

async fn handle_receipt_status(State(state): State<Arc<ReceiptState>>) -> impl IntoResponse {
    let guard = state.session.lock().await;
    match &*guard {
        None => Json(json!({
            "session": null,
            "leaves": 0,
            "anthropic_leaves": 0,
            "openai_leaves": 0,
            "status": "no_session"
        })),
        Some(s) => {
            let anthropic_leaves = s
                .leaves
                .iter()
                .filter(|l| matches!(l.provider, ProviderKind::Anthropic))
                .count();
            let openai_leaves = s
                .leaves
                .iter()
                .filter(|l| matches!(l.provider, ProviderKind::OpenAi))
                .count();
            Json(json!({
                "session_id": s.id,
                "started_at": s.started_at.to_rfc3339(),
                "leaves": s.leaves.len(),
                "anthropic_leaves": anthropic_leaves,
                "openai_leaves": openai_leaves,
                "status": "active"
            }))
        }
    }
}

async fn handle_receipt_latest(
    State(state): State<Arc<ReceiptState>>,
) -> impl IntoResponse {
    let db_conn = Arc::clone(&state.db_conn);
    let task_result = tokio::task::spawn_blocking(move || {
        let conn = match db_conn.lock() {
            Ok(g) => g,
            Err(e) => {
                eprintln!("[receipt/latest] db_conn lock poisoned: {e}");
                return Err(None);
            }
        };
        conn.query_row(
            "SELECT merkle_root, leaf_count, id, started_at, closed_at \
             FROM session_receipts \
             ORDER BY closed_at DESC \
             LIMIT 1",
            [],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                ))
            },
        )
        .map_err(Some)
    })
    .await;

    match task_result {
        Ok(Ok((merkle_root, leaf_count, session_id, started_at, closed_at))) => (
            StatusCode::OK,
            Json(json!({
                "merkle_root": merkle_root,
                "leaf_count": leaf_count,
                "session_id": session_id,
                "started_at": started_at,
                "closed_at": closed_at,
            })),
        )
            .into_response(),
        Ok(Err(Some(rusqlite::Error::QueryReturnedNoRows))) => (
            StatusCode::NOT_FOUND,
            Json(json!({"error": "no closed session receipt found"})),
        )
            .into_response(),
        Ok(Err(Some(e))) => {
            eprintln!("[receipt/latest] DB query failed: {e}");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": "internal server error"})),
            )
                .into_response()
        }
        Ok(Err(None)) | Err(_) => {
            eprintln!("[receipt/latest] lock poisoned or task panicked");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": "internal server error"})),
            )
                .into_response()
        }
    }
}

async fn handle_public_key(State(state): State<Arc<ReceiptState>>) -> impl IntoResponse {
    let vk = state.signing_key.verifying_key();
    Json(json!({
        "ed25519_pub_hex": hex::encode(vk.as_bytes()),
        "key_id": state.signing_key_id,
        "host": state.signing_key_host,
        "generated_at": state.signing_key_generated_at,
    }))
}

fn filter_anthropic_headers(headers: &HeaderMap) -> reqwest::header::HeaderMap {
    let mut out = reqwest::header::HeaderMap::new();
    let allowed = ["x-api-key", "anthropic-version", "anthropic-beta", "content-type"];
    for name in &allowed {
        if let Some(val) = headers.get(*name) {
            if let Ok(v) = reqwest::header::HeaderValue::from_bytes(val.as_bytes()) {
                if let Ok(n) = reqwest::header::HeaderName::from_bytes(name.as_bytes()) {
                    out.insert(n, v);
                }
            }
        }
    }
    out
}

fn filter_openai_headers(headers: &HeaderMap) -> reqwest::header::HeaderMap {
    let mut out = reqwest::header::HeaderMap::new();
    let allowed = ["authorization", "content-type", "openai-organization"];
    for name in &allowed {
        if let Some(val) = headers.get(*name) {
            if let Ok(v) = reqwest::header::HeaderValue::from_bytes(val.as_bytes()) {
                if let Ok(n) = reqwest::header::HeaderName::from_bytes(name.as_bytes()) {
                    out.insert(n, v);
                }
            }
        }
    }
    out
}

/// Copy all headers except RFC 2616 hop-by-hop ones.
/// Used by handle_passthrough so that OPTIONS preflights and other non-data
/// requests reach the correct upstream without forwarding `Host: localhost:4000`.
fn forward_all_headers(headers: &HeaderMap) -> reqwest::header::HeaderMap {
    let mut out = reqwest::header::HeaderMap::new();
    for (k, v) in headers.iter() {
        if HOP_BY_HOP.contains(&k.as_str()) {
            continue;
        }
        if let (Ok(name), Ok(val)) = (
            reqwest::header::HeaderName::from_bytes(k.as_str().as_bytes()),
            reqwest::header::HeaderValue::from_bytes(v.as_bytes()),
        ) {
            out.append(name, val);
        }
    }
    out
}

/// Stream `upstream` to the client while hashing the body and recording a Merkle leaf.
///
/// Called by both `handle_messages` and `handle_chat_completions`. The session
/// is created on the first call if it doesn't exist yet. All upstream status
/// codes (including 4xx/5xx) produce a leaf — chain-of-custody invariant.
async fn tee_and_record(
    state: Arc<ReceiptState>,
    req_hash: [u8; 32],
    upstream: reqwest::Response,
    provider: ProviderKind,
) -> Response {
    let status = upstream.status();
    let resp_headers = upstream.headers().clone();

    // Streaming tee: forward SSE/JSON chunks in real time while simultaneously
    // accumulating a SHA-256 hash of the full response body.
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<Bytes, std::io::Error>>(32);

    {
        let state_tee = Arc::clone(&state);
        let mut stream = upstream.bytes_stream();
        tokio::spawn(async move {
            let mut hasher = Sha256::new();

            loop {
                match stream.next().await {
                    Some(Ok(chunk)) => {
                        hasher.update(&chunk);
                        if tx.send(Ok(chunk)).await.is_err() {
                            // Client disconnected — drain remaining chunks so the hash
                            // covers the full response body, then fall through to record
                            // the leaf. Dropping the leaf here would silently create an
                            // incomplete Merkle receipt (adversarial finding #1).
                            while let Some(Ok(remaining)) = stream.next().await {
                                hasher.update(&remaining);
                            }
                            break;
                        }
                    }
                    Some(Err(e)) => {
                        // Upstream connection error mid-stream: response body is
                        // incomplete so hashing it would be non-deterministic. Return
                        // without recording a leaf — the 502 path in handle_* never
                        // reaches tee_and_record, so this branch is a network tear.
                        let _ = tx.send(Err(std::io::Error::other(e))).await;
                        return;
                    }
                    None => break, // stream ended cleanly
                }
            }

            // All chunks forwarded — finalize hash and record Merkle leaf.
            let resp_hash: [u8; 32] = hasher.finalize().into();
            let lhash = merkle_leaf(&req_hash, &resp_hash);
            let leaf = Leaf {
                req_hash,
                resp_hash,
                leaf_hash: lhash,
                created_at: Utc::now(),
                provider,
            };

            let mut guard = state_tee.session.lock().await;
            if guard.is_none() {
                *guard = Some(Session {
                    id: Uuid::new_v4().to_string(),
                    started_at: Utc::now(),
                    last_activity: Instant::now(),
                    leaves: vec![],
                });
            }
            if let Some(ref mut s) = *guard {
                s.last_activity = Instant::now();
                s.leaves.push(leaf);
            }
        });
    }

    let axum_status = axum::http::StatusCode::from_u16(status.as_u16())
        .unwrap_or(axum::http::StatusCode::INTERNAL_SERVER_ERROR);

    let mut resp_builder = axum::response::Response::builder().status(axum_status);
    for (k, v) in &resp_headers {
        if STRIP_RESPONSE_HEADERS.contains(&k.as_str()) {
            continue;
        }
        if let (Ok(name), Ok(val)) = (
            axum::http::HeaderName::from_bytes(k.as_str().as_bytes()),
            axum::http::HeaderValue::from_bytes(v.as_bytes()),
        ) {
            resp_builder = resp_builder.header(name, val);
        }
    }

    resp_builder
        .body(axum::body::Body::from_stream(ReceiverStream::new(rx)))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

async fn handle_messages(
    State(state): State<Arc<ReceiptState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let req_hash: [u8; 32] = Sha256::digest(&body).into();

    let upstream_result = state
        .http_client
        .post(format!("{}/v1/messages", state.anthropic_base_url))
        .headers(filter_anthropic_headers(&headers))
        .body(body.to_vec())
        .send()
        .await;

    let upstream = match upstream_result {
        Ok(r) => r,
        Err(e) => {
            eprintln!("[receipt] upstream error (anthropic): {}", e);
            return (
                StatusCode::BAD_GATEWAY,
                Json(json!({"error": format!("upstream error: {}", e)})),
            )
                .into_response();
        }
    };

    tee_and_record(state, req_hash, upstream, ProviderKind::Anthropic).await
}

async fn handle_chat_completions(
    State(state): State<Arc<ReceiptState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let req_hash: [u8; 32] = Sha256::digest(&body).into();

    let upstream_result = state
        .http_client
        .post(format!("{}/v1/chat/completions", state.openai_base_url))
        .headers(filter_openai_headers(&headers))
        .body(body.to_vec())
        .send()
        .await;

    let upstream = match upstream_result {
        Ok(r) => r,
        Err(e) => {
            eprintln!("[receipt] upstream error (openai): {}", e);
            return (
                StatusCode::BAD_GATEWAY,
                Json(json!({"error": format!("upstream error: {}", e)})),
            )
                .into_response();
        }
    };

    tee_and_record(state, req_hash, upstream, ProviderKind::OpenAi).await
}

async fn handle_passthrough(
    State(state): State<Arc<ReceiptState>>,
    axum::extract::OriginalUri(uri): axum::extract::OriginalUri,
    method: axum::http::Method,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let path = uri.path();
    let is_openai_path = OPENAI_PATHS.iter().any(|p| path.starts_with(p));
    let base_url = if is_openai_path {
        &state.openai_base_url
    } else {
        &state.anthropic_base_url
    };

    let url = format!(
        "{}{}",
        base_url,
        uri.path_and_query().map(|pq| pq.as_str()).unwrap_or("")
    );

    let req = state
        .http_client
        .request(
            reqwest::Method::from_bytes(method.as_str().as_bytes())
                .unwrap_or(reqwest::Method::GET),
            &url,
        )
        .headers(forward_all_headers(&headers))
        .body(body.to_vec())
        .send()
        .await;

    match req {
        Ok(r) => {
            let status = r.status();
            let resp_headers = r.headers().clone();
            let bytes = match r.bytes().await {
                Ok(b) => b,
                Err(e) => {
                    eprintln!("[receipt] passthrough body read error: {}", e);
                    return (
                        StatusCode::BAD_GATEWAY,
                        Json(json!({"error": format!("upstream read error: {}", e)})),
                    )
                        .into_response();
                }
            };
            let axum_status = axum::http::StatusCode::from_u16(status.as_u16())
                .unwrap_or(axum::http::StatusCode::INTERNAL_SERVER_ERROR);
            let mut builder = axum::response::Response::builder().status(axum_status);
            for (k, v) in &resp_headers {
                if STRIP_RESPONSE_HEADERS.contains(&k.as_str()) {
                    continue;
                }
                if let (Ok(name), Ok(val)) = (
                    axum::http::HeaderName::from_bytes(k.as_str().as_bytes()),
                    axum::http::HeaderValue::from_bytes(v.as_bytes()),
                ) {
                    builder = builder.header(name, val);
                }
            }
            builder
                .body(axum::body::Body::from(bytes))
                .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
        }
        Err(e) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({"error": format!("passthrough error: {}", e)})),
        )
            .into_response(),
    }
}

// ---------------------------------------------------------------------------
// Key loading helper
// ---------------------------------------------------------------------------

fn load_receipt_signing_key(
    config: &AppConfig,
) -> anyhow::Result<(SigningKey, String, String, String)> {
    let bank_key = load_or_generate_key(&config.keys_dir)
        .context("load or generate bank signing key")?;

    // bank_key.key.to_vec() gives the 32-byte seed (same as proxy/mod.rs pattern)
    let seed_vec: Vec<u8> = bank_key.key.to_vec();
    let seed: [u8; 32] = seed_vec
        .as_slice()
        .try_into()
        .context("bank_sk must be exactly 32 bytes")?;

    let (signing_key, verifying_key) =
        derive_manifest_signing_keypair(&seed).context("derive manifest signing keypair")?;

    let key_id = hex::encode(Sha256::digest(verifying_key.as_bytes()));

    let host = std::process::Command::new("hostname")
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
        .unwrap_or_else(|_| "unknown".to_owned());

    let key_path = config.keys_dir.join("bank_sk");
    let generated_at = std::fs::metadata(&key_path)
        .and_then(|m| m.modified())
        .map(|t| {
            let dt: DateTime<Utc> = t.into();
            dt.to_rfc3339()
        })
        .unwrap_or_else(|_| Utc::now().to_rfc3339());

    Ok((signing_key, key_id, host, generated_at))
}

// ---------------------------------------------------------------------------
// Router builder (public for integration tests)
// ---------------------------------------------------------------------------

/// Build the receipt-mode Axum router from an already-constructed `ReceiptState`.
/// Private — only called by `build_receipt_router` and `run_receipt_proxy` within
/// this module. Keeping it module-private avoids the `private_interfaces` warning
/// (Rust requires parameter types to be at least as visible as the function itself).
fn receipt_router(state: Arc<ReceiptState>) -> Router {
    Router::new()
        .route("/v1/messages", post(handle_messages))
        .route("/v1/chat/completions", post(handle_chat_completions))
        .route("/health", get(handle_health))
        .route("/receipt/status", get(handle_receipt_status))
        .route("/receipt/latest", get(handle_receipt_latest))
        .route("/public-key", get(handle_public_key))
        .fallback(any(handle_passthrough))
        .with_state(state)
}

/// Build a receipt-mode Router for integration tests.
///
/// Uses an in-memory SQLite database and a freshly generated Ed25519 signing key.
/// `anthropic_base_url` and `openai_base_url` should point to mock HTTP servers.
/// `ReceiptState` is private, so this function is the only integration-test entry
/// point into the receipt proxy without going through the full CLI path.
pub async fn build_receipt_router(
    anthropic_base_url: String,
    openai_base_url: String,
) -> anyhow::Result<Router> {
    use ed25519_dalek::SigningKey as Ed25519SigningKey;
    use rand::RngCore;

    let mut seed = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut seed);
    let signing_key = Ed25519SigningKey::from_bytes(&seed);
    let verifying_key = signing_key.verifying_key();
    let signing_key_id = hex::encode(Sha256::digest(verifying_key.as_bytes()));

    let conn = Connection::open_in_memory().context("open in-memory receipt DB")?;
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS session_receipts (
             id TEXT PRIMARY KEY,
             started_at TEXT NOT NULL,
             closed_at TEXT NOT NULL,
             leaf_count INTEGER NOT NULL,
             merkle_root TEXT NOT NULL,
             signing_key_id TEXT NOT NULL,
             signing_key_host TEXT NOT NULL,
             signing_key_generated_at TEXT NOT NULL,
             signature TEXT NOT NULL,
             injection_risk_score REAL
         );
         CREATE TABLE IF NOT EXISTS session_leaves (
             id INTEGER PRIMARY KEY AUTOINCREMENT,
             session_id TEXT NOT NULL,
             leaf_index INTEGER NOT NULL,
             leaf_hash TEXT NOT NULL,
             req_hash TEXT NOT NULL,
             resp_hash TEXT NOT NULL,
             created_at TEXT NOT NULL,
             provider TEXT NOT NULL DEFAULT 'anthropic',
             UNIQUE(session_id, leaf_index)
         );",
    )
    .context("create receipt tables")?;

    let state = Arc::new(ReceiptState {
        config: Arc::new(AppConfig::default()),
        http_client: reqwest::Client::new(),
        session: Arc::new(TokioMutex::new(None)),
        signing_key,
        signing_key_id,
        signing_key_host: "test-host".to_owned(),
        signing_key_generated_at: Utc::now().to_rfc3339(),
        anthropic_base_url,
        openai_base_url,
        db_conn: Arc::new(StdMutex::new(conn)),
    });

    Ok(receipt_router(state))
}

// ---------------------------------------------------------------------------
// Public entry points
// ---------------------------------------------------------------------------

/// Start the receipt proxy on the configured bind address (`config.bind_addr`).
pub async fn run_receipt_proxy(config: AppConfig) -> anyhow::Result<()> {
    let (signing_key, key_id, host, generated_at) = load_receipt_signing_key(&config)
        .context("hard-fail: cannot load signing key for receipt mode")?;

    let anthropic_base_url = std::env::var("ANTHROPIC_BASE_URL")
        .unwrap_or_else(|_| "https://api.anthropic.com".to_owned());

    let openai_base_url = std::env::var("OPENAI_BASE_URL")
        .unwrap_or_else(|_| "https://api.openai.com".to_owned());

    let db_conn = open_session_receipts_db(&config.session_receipts_db_path)
        .context("open session_receipts DB")?;

    let session = Arc::new(TokioMutex::new(None::<Session>));
    let db_conn = Arc::new(StdMutex::new(db_conn));

    let state = Arc::new(ReceiptState {
        config: Arc::new(config.clone()),
        http_client: reqwest::Client::new(),
        session: Arc::clone(&session),
        signing_key,
        signing_key_id: key_id.clone(),
        signing_key_host: host.clone(),
        signing_key_generated_at: generated_at.clone(),
        anthropic_base_url: anthropic_base_url.clone(),
        openai_base_url: openai_base_url.clone(),
        db_conn,
    });

    // Background session expiry task
    {
        let state_bg = Arc::clone(&state);
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(
                EXPIRY_CHECK_INTERVAL_SECS,
            ));
            loop {
                interval.tick().await;
                let should_close = {
                    let guard = state_bg.session.lock().await;
                    match &*guard {
                        None => false,
                        Some(s) => {
                            let idle = s.last_activity.elapsed().as_secs();
                            let session_age_secs = Utc::now()
                                .signed_duration_since(s.started_at)
                                .num_seconds() as u64;
                            idle > IDLE_TIMEOUT_SECS || session_age_secs > SESSION_MAX_AGE_SECS
                        }
                    }
                };
                if should_close {
                    eprintln!("[receipt] Session expired — closing");
                    close_session(&state_bg).await;
                }
            }
        });
    }

    let app = receipt_router(Arc::clone(&state));

    let bind_addr = config.bind_addr.clone();
    eprintln!("[receipt] ZemtiK receipt proxy listening on http://{}", bind_addr);
    eprintln!("[receipt] Anthropic upstream: {}", anthropic_base_url);
    eprintln!("[receipt] OpenAI upstream: {}", openai_base_url);
    eprintln!("[receipt] Signing key: {}...", &key_id[..16]);

    let listener = tokio::net::TcpListener::bind(&bind_addr)
        .await
        .with_context(|| format!("bind to {}", bind_addr))?;

    let shutdown = async {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{signal, SignalKind};
            let mut sigterm =
                signal(SignalKind::terminate()).expect("register SIGTERM handler");
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {},
                _ = sigterm.recv() => {},
            }
        }
        #[cfg(not(unix))]
        {
            let _ = tokio::signal::ctrl_c().await;
        }
        eprintln!("\n[receipt] Shutting down — closing current session...");
    };

    let state_shutdown = Arc::clone(&state);
    // close_session is called AFTER serve().await returns (i.e., after all
    // in-flight connections have drained), not inside the shutdown hook.
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown)
        .await
        .context("axum serve")?;

    close_session(&state_shutdown).await;

    Ok(())
}

/// Configure Claude Desktop to use ZemtiK proxy (macOS LaunchAgent).
pub fn run_receipt_setup(dry_run: bool) -> anyhow::Result<()> {
    let home = dirs::home_dir().context("could not resolve home directory")?;
    let plist_path = home.join("Library/LaunchAgents/com.zemtik.receipt.plist");

    let plist_content = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.zemtik.receipt</string>
    <key>ProgramArguments</key>
    <array>
        <string>/bin/launchctl</string>
        <string>setenv</string>
        <string>ANTHROPIC_BASE_URL</string>
        <string>http://localhost:4000</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
</dict>
</plist>
"#;

    if dry_run {
        println!("[dry-run] Would write plist to: {}", plist_path.display());
        if plist_path.exists() {
            println!("[dry-run] Would unload existing plist first");
        }
        println!("[dry-run] Would load plist with launchctl");
        println!("[dry-run] Plist content:\n{}", plist_content);
        return Ok(());
    }

    if plist_path.exists() {
        println!("Unloading existing plist...");
        match std::process::Command::new("launchctl")
            .args(["unload", &plist_path.to_string_lossy()])
            .status()
        {
            Ok(s) if !s.success() => {
                eprintln!("Warning: launchctl unload exited with {}; continuing anyway", s);
            }
            Err(e) => {
                eprintln!("Warning: launchctl unload failed: {}; continuing anyway", e);
            }
            _ => {}
        }
    }

    if let Some(dir) = plist_path.parent() {
        std::fs::create_dir_all(dir).context("create LaunchAgents directory")?;
    }
    std::fs::write(&plist_path, plist_content)
        .with_context(|| format!("write plist to {}", plist_path.display()))?;

    let load_status = std::process::Command::new("launchctl")
        .args(["load", &plist_path.to_string_lossy()])
        .status()
        .context("run launchctl load")?;

    if !load_status.success() {
        anyhow::bail!("launchctl load failed with status {}", load_status);
    }

    println!("Configuration applied. Restart Claude Desktop to activate.");
    Ok(())
}

/// Show a completed session receipt.
pub fn run_receipt_show(config: AppConfig, session_spec: &str) -> anyhow::Result<()> {
    anyhow::ensure!(
        session_spec == "last",
        "Only 'last' is supported in v0; got {:?}",
        session_spec
    );

    let conn = open_session_receipts_db(&config.session_receipts_db_path)
        .context("open session_receipts DB")?;

    type SessionRow = (String, String, String, i64, String, String, String, String, String);
    let result: Option<SessionRow> = conn
        .query_row(
            "SELECT id, started_at, closed_at, leaf_count, merkle_root,
                    signing_key_id, signing_key_host, signing_key_generated_at, signature
             FROM session_receipts ORDER BY closed_at DESC LIMIT 1",
            [],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, String>(5)?,
                    row.get::<_, String>(6)?,
                    row.get::<_, String>(7)?,
                    row.get::<_, String>(8)?,
                ))
            },
        )
        .optional()
        .context("query last session")?;

    let (id, started_at, closed_at, leaf_count, root, key_id, key_host, key_gen_at, signature): SessionRow =
        match result {
            Some(r) => r,
            None => {
                println!("No completed session receipts found.");
                println!("Run `ZEMTIK_MODE=receipt zemtik proxy` and make some API calls first.");
                return Ok(());
            }
        };

    let key_id_short = if key_id.len() >= 8 { &key_id[..8] } else { &key_id };

    println!("╔══════════════════════════════════════════════════════╗");
    println!("║  ZemtiK Session Receipt — Audit Receipt v0           ║");
    println!("╠══════════════════════════════════════════════════════╣");
    println!("║  Status:     COMPLETE                                ║");
    println!("║  Session:    {} -> {}  ║", &started_at[..10], &closed_at[..10]);
    println!("║  Requests:   {} API calls recorded                ║", leaf_count);
    println!("║  Content:    Not stored (hash-only, NO_PLAINTEXT)    ║");
    println!(
        "║  Signed by:  Key {}... (generated on {}  ║",
        key_id_short,
        &key_host[..key_host.len().min(16)]
    );
    println!("║              at {})                       ║", &key_gen_at[..19]);
    println!("║  Trust model: Honest operator + key custody          ║");
    println!("║              (see docs/RECEIPT_QUICKSTART.md)        ║");
    println!("╚══════════════════════════════════════════════════════╝");
    println!();
    println!(
        "injection_risk_score: null (not evaluated in v0 — see docs/RECEIPT_QUICKSTART.md)"
    );
    println!("Verify: https://github.com/dacarva/zemtik-core/blob/main/docs/RECEIPT_QUICKSTART.md#verify");
    println!();

    // Fetch leaves (Amendment B: include provider field)
    let mut stmt = conn.prepare(
        "SELECT leaf_index, leaf_hash, req_hash, resp_hash, created_at, provider
         FROM session_leaves WHERE session_id = ?1 ORDER BY leaf_index",
    )?;
    let leaves: Vec<Value> = stmt
        .query_map([&id], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, String>(5)?,
            ))
        })?
        .filter_map(|r| r.ok())
        .map(|(idx, lhash, rh, resph, ca, provider)| {
            json!({
                "leaf_index": idx,
                "leaf_hash": lhash,
                "req_hash": rh,
                "resp_hash": resph,
                "created_at": ca,
                "provider": provider,
            })
        })
        .collect();

    let receipt_json = json!({
        "receipt_label": "Audit Receipt v0 — Merkle hash",
        "session_id": id,
        "started_at": started_at,
        "closed_at": closed_at,
        "leaf_count": leaf_count,
        "merkle_root": root,
        "signing_key_id": key_id,
        "signing_key_host": key_host,
        "signing_key_generated_at": key_gen_at,
        "signature": signature,
        "injection_risk_score": null,
        "leaves": leaves,
    });

    println!("{}", serde_json::to_string_pretty(&receipt_json)?);
    Ok(())
}

/// Check proxy health at http://127.0.0.1:4000/receipt/status.
pub fn run_status(_config: AppConfig) -> anyhow::Result<()> {
    let home = dirs::home_dir().unwrap_or_else(|| PathBuf::from("/tmp"));
    let plist_path = home.join("Library/LaunchAgents/com.zemtik.receipt.plist");
    let plist_status = if plist_path.exists() {
        "installed"
    } else {
        "not installed (run: zemtik receipt setup)"
    };

    println!("LaunchAgent: {}", plist_status);

    let client = reqwest::blocking::Client::builder()
        .timeout(std::time::Duration::from_secs(1))
        .build()
        .context("build reqwest blocking client")?;

    // reqwest::blocking panics if called from within a Tokio runtime.
    // run_status is invoked from #[tokio::main], so use block_in_place to
    // yield the thread to Tokio while the blocking call runs.
    let send_result = tokio::task::block_in_place(|| {
        client.get("http://127.0.0.1:4000/receipt/status").send()
    });
    match send_result {
        Ok(resp) => {
            let status_json: Value = resp.json::<Value>().unwrap_or_else(|_| json!({}));
            println!("Proxy: running");
            let leaves: i64 = status_json
                .get("leaves")
                .and_then(|v: &Value| v.as_i64())
                .unwrap_or(0);
            let anthropic_leaves: i64 = status_json
                .get("anthropic_leaves")
                .and_then(|v: &Value| v.as_i64())
                .unwrap_or(0);
            let openai_leaves: i64 = status_json
                .get("openai_leaves")
                .and_then(|v: &Value| v.as_i64())
                .unwrap_or(0);
            let session_status: &str = status_json
                .get("status")
                .and_then(|v: &Value| v.as_str())
                .unwrap_or("unknown");

            println!("┌──────────────────────────────────┐");
            println!("│  Receipt Proxy Status            │");
            println!("├──────────────────────────────────┤");
            println!("│  Status:    {:<21} │", session_status);
            if let Some(sid) = status_json.get("session_id").and_then(|v: &Value| v.as_str()) {
                let display = &sid[..sid.len().min(21)];
                println!("│  Session:   {:<21} │", display);
            }
            if let Some(started) = status_json
                .get("started_at")
                .and_then(|v: &Value| v.as_str())
            {
                let display = &started[..started.len().min(21)];
                println!("│  Started:   {:<21} │", display);
            }
            println!("│  Leaves:    {:<21} │", leaves);
            println!("│  Anthropic: {:<21} │", anthropic_leaves);
            println!("│  OpenAI:    {:<21} │", openai_leaves);
            println!("└──────────────────────────────────┘");

            if leaves == 0 && session_status != "no_session" {
                println!();
                println!("Hint: No API calls recorded yet.");
                println!("  Claude Desktop: run `zemtik receipt setup`");
                println!("  Cursor/Windsurf: Settings → Features → OpenAI → Override base URL → http://localhost:4000");
            }
        }
        Err(ref e) if e.is_connect() => {
            println!("Proxy: not running");
            println!();
            println!("Start the proxy with:");
            println!("  ZEMTIK_MODE=receipt zemtik proxy");
            println!();
            println!("Then configure your client:");
            println!("  Claude Desktop:   zemtik receipt setup");
            println!("  Cursor/Windsurf:  Settings → Features → OpenAI → Override base URL → http://localhost:4000");
        }
        Err(e) => {
            println!("Proxy: error — {}", e);
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    // ── merkle_leaf ──────────────────────────────────────────────────────────

    #[test]
    fn merkle_leaf_is_sha256_0x00_req_resp() {
        let req = [1u8; 32];
        let resp = [2u8; 32];
        let got = merkle_leaf(&req, &resp);

        let mut h = Sha256::new();
        h.update([0x00u8]);
        h.update(req);
        h.update(resp);
        let expected: [u8; 32] = h.finalize().into();
        assert_eq!(got, expected);
    }

    // ── merkle_root boundary cases ───────────────────────────────────────────

    #[test]
    fn merkle_root_zero_leaves_is_rfc6962_empty_hash() {
        // RFC6962 §2.1: empty-tree hash = SHA-256(b"")
        // e3b0c442...b855 (not 32 zero bytes)
        let expected: [u8; 32] = Sha256::digest(b"").into();
        assert_eq!(merkle_root(&[]), expected);
    }

    #[test]
    fn merkle_root_one_leaf_is_leaf_itself() {
        let leaf = [0xABu8; 32];
        assert_eq!(merkle_root(&[leaf]), leaf);
    }

    #[test]
    fn merkle_root_two_leaves_is_interior_node() {
        let l0 = [1u8; 32];
        let l1 = [2u8; 32];
        let got = merkle_root(&[l0, l1]);

        // RFC6962 interior node: SHA-256(0x01 || left || right)
        let mut h = Sha256::new();
        h.update([0x01u8]);
        h.update(l0);
        h.update(l1);
        let expected: [u8; 32] = h.finalize().into();
        assert_eq!(got, expected);
    }

    #[test]
    fn merkle_root_three_leaves_splits_at_next_power_of_two_over_two() {
        // next_power_of_two(3) = 4, mid = 4/2 = 2
        // left  = merkle_root([l0, l1])
        // right = merkle_root([l2])  = l2  (single leaf case)
        let l0 = [10u8; 32];
        let l1 = [20u8; 32];
        let l2 = [30u8; 32];

        let left = {
            let mut h = Sha256::new();
            h.update([0x01u8]);
            h.update(l0);
            h.update(l1);
            let r: [u8; 32] = h.finalize().into();
            r
        };
        let right = l2; // single leaf

        let mut h = Sha256::new();
        h.update([0x01u8]);
        h.update(left);
        h.update(right);
        let expected: [u8; 32] = h.finalize().into();

        assert_eq!(merkle_root(&[l0, l1, l2]), expected);
    }

    #[test]
    fn merkle_root_four_leaves_balanced() {
        // next_power_of_two(4) = 4, mid = 2: perfectly balanced
        let l = |b: u8| [b; 32];
        let interior = |a: [u8; 32], b: [u8; 32]| -> [u8; 32] {
            let mut h = Sha256::new();
            h.update([0x01u8]);
            h.update(a);
            h.update(b);
            h.finalize().into()
        };
        let left = interior(l(1), l(2));
        let right = interior(l(3), l(4));
        let expected = interior(left, right);
        assert_eq!(merkle_root(&[l(1), l(2), l(3), l(4)]), expected);
    }

    #[test]
    fn merkle_root_five_leaves_splits_at_four() {
        // next_power_of_two(5) = 8, mid = 4
        // left  = merkle_root([l0..l3]) — 4-leaf balanced tree
        // right = merkle_root([l4])     = l4
        let l = |b: u8| [b; 32];
        let interior = |a: [u8; 32], b: [u8; 32]| -> [u8; 32] {
            let mut h = Sha256::new();
            h.update([0x01u8]);
            h.update(a);
            h.update(b);
            h.finalize().into()
        };
        let left_half = interior(interior(l(1), l(2)), interior(l(3), l(4)));
        let expected = interior(left_half, l(5));
        assert_eq!(merkle_root(&[l(1), l(2), l(3), l(4), l(5)]), expected);
    }

    // ── signed payload encoding ──────────────────────────────────────────────

    #[test]
    fn signed_payload_includes_provider_counts() {
        // Verify the canonical payload format (Amendment A) so that third-party
        // verifiers can reproduce the exact bytes passed to Ed25519.
        let root = [0xFFu8; 32];
        let session_id = "test-session-id";
        let leaf_count: u64 = 3;
        let anthropic_count: u64 = 1;
        let openai_count: u64 = 2;

        let mut payload = root.to_vec();
        payload.extend_from_slice(session_id.as_bytes());
        payload.extend_from_slice(&leaf_count.to_le_bytes());
        payload.extend_from_slice(b"anthropic:");
        payload.extend_from_slice(&anthropic_count.to_le_bytes());
        payload.extend_from_slice(b"openai:");
        payload.extend_from_slice(&openai_count.to_le_bytes());

        // 32 + len("test-session-id") + 8 + 10 + 8 + 7 + 8 = 32+15+8+10+8+7+8 = 88
        let expected_len = 32 + session_id.len() + 8 + 10 + 8 + 7 + 8;
        assert_eq!(payload.len(), expected_len);
        assert_eq!(&payload[..32], &root);
        assert_eq!(&payload[32..32 + session_id.len()], session_id.as_bytes());
        let off = 32 + session_id.len();
        assert_eq!(&payload[off..off + 8], &3u64.to_le_bytes());
        assert_eq!(&payload[off + 8..off + 18], b"anthropic:");
        assert_eq!(&payload[off + 18..off + 26], &1u64.to_le_bytes());
        assert_eq!(&payload[off + 26..off + 33], b"openai:");
        assert_eq!(&payload[off + 33..off + 41], &2u64.to_le_bytes());
    }

    // ── merkle_root determinism ──────────────────────────────────────────────

    #[test]
    fn merkle_root_is_deterministic() {
        let leaves: Vec<[u8; 32]> = (0..7u8).map(|b| [b; 32]).collect();
        let r1 = merkle_root(&leaves);
        let r2 = merkle_root(&leaves);
        assert_eq!(r1, r2);
    }

    // ── ProviderKind ─────────────────────────────────────────────────────────

    #[test]
    fn provider_kind_as_str() {
        assert_eq!(ProviderKind::Anthropic.as_str(), "anthropic");
        assert_eq!(ProviderKind::OpenAi.as_str(), "openai");
    }

    // ── forward_all_headers strips hop-by-hop ────────────────────────────────

    #[test]
    fn forward_all_headers_strips_hop_by_hop() {
        let mut axum_headers = HeaderMap::new();
        axum_headers.insert("host", "localhost:4000".parse().unwrap());
        axum_headers.insert("connection", "keep-alive".parse().unwrap());
        axum_headers.insert("authorization", "Bearer sk-test".parse().unwrap());
        axum_headers.insert("content-type", "application/json".parse().unwrap());

        let out = forward_all_headers(&axum_headers);
        assert!(!out.contains_key("host"), "host must be stripped");
        assert!(!out.contains_key("connection"), "connection must be stripped");
        assert!(out.contains_key("authorization"), "authorization must pass");
        assert!(out.contains_key("content-type"), "content-type must pass");
    }
}
