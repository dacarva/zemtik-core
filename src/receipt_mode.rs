//! Receipt mode — HTTP proxy that intercepts Claude Desktop's Anthropic API calls,
//! hashes them, and generates RFC6962 Merkle session receipts sealed with Ed25519.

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

// ---------------------------------------------------------------------------
// Internal types
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct Leaf {
    req_hash: [u8; 32],
    resp_hash: [u8; 32],
    leaf_hash: [u8; 32],
    created_at: DateTime<Utc>,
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
             (session_id, leaf_index, leaf_hash, req_hash, resp_hash, created_at)
             VALUES (?1,?2,?3,?4,?5,?6)",
            rusqlite::params![
                p.session_id,
                i as i64,
                hex::encode(leaf.leaf_hash),
                hex::encode(leaf.req_hash),
                hex::encode(leaf.resp_hash),
                leaf.created_at.to_rfc3339(),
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

    // Sign canonical payload: merkle_root (32 bytes) || session_id (UTF-8)
    // || leaf_count (u64 LE). Binding session_id and leaf_count prevents a
    // fraudulent receipt with the same root but a different session_id or count.
    let mut sig_payload = root.to_vec();
    sig_payload.extend_from_slice(session_id.as_bytes());
    sig_payload.extend_from_slice(&(leaf_count as u64).to_le_bytes());
    let sig = state.signing_key.sign(&sig_payload);
    let sig_hex = hex::encode(sig.to_bytes());
    let signing_key_id = state.signing_key_id.clone();
    let signing_key_host = state.signing_key_host.clone();
    let signing_key_generated_at = state.signing_key_generated_at.clone();
    let leaves = session.leaves.clone();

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
                "[receipt] Session {} closed: {} leaves, root={}...",
                &session_id[..8],
                leaf_count,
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
            "status": "no_session"
        })),
        Some(s) => Json(json!({
            "session_id": s.id,
            "started_at": s.started_at.to_rfc3339(),
            "leaves": s.leaves.len(),
            "status": "active"
        })),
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

fn filter_headers(headers: &HeaderMap) -> reqwest::header::HeaderMap {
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

async fn handle_messages(
    State(state): State<Arc<ReceiptState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let req_hash: [u8; 32] = Sha256::digest(&body).into();

    let upstream_result = state
        .http_client
        .post(format!("{}/v1/messages", state.anthropic_base_url))
        .headers(filter_headers(&headers))
        .body(body.to_vec())
        .send()
        .await;

    let upstream = match upstream_result {
        Ok(r) => r,
        Err(e) => {
            eprintln!("[receipt] upstream error: {}", e);
            return (
                StatusCode::BAD_GATEWAY,
                Json(json!({"error": format!("upstream error: {}", e)})),
            )
                .into_response();
        }
    };

    let status = upstream.status();
    let resp_headers = upstream.headers().clone();

    // Streaming tee: forward SSE chunks to Claude Desktop in real time while
    // simultaneously accumulating a SHA-256 hash of the full response body.
    // This removes the 10–30s frozen spinner that buffering (.bytes().await)
    // caused for all streaming (SSE) Claude Desktop responses.
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<Bytes, std::io::Error>>(32);

    {
        let state_tee = Arc::clone(&state);
        tokio::spawn(async move {
            let mut hasher = Sha256::new();
            let mut stream = upstream.bytes_stream();

            loop {
                match stream.next().await {
                    Some(Ok(chunk)) => {
                        hasher.update(&chunk);
                        // If the receiver dropped (client disconnected), stop forwarding.
                        if tx.send(Ok(chunk)).await.is_err() {
                            return;
                        }
                    }
                    Some(Err(e)) => {
                        // Forward the error so the client sees a broken stream.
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
        // Strip content-length (body is now chunked/streaming) and
        // content-encoding (reqwest decompresses automatically).
        // transfer-encoding is also stripped; axum sets its own for streaming.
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

async fn handle_passthrough(
    State(state): State<Arc<ReceiptState>>,
    axum::extract::OriginalUri(uri): axum::extract::OriginalUri,
    method: axum::http::Method,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let url = format!("{}{}", state.anthropic_base_url, uri.path_and_query().map(|pq| pq.as_str()).unwrap_or(""));

    let req = state
        .http_client
        .request(
            reqwest::Method::from_bytes(method.as_str().as_bytes()).unwrap_or(reqwest::Method::GET),
            &url,
        )
        .headers(filter_headers(&headers))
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

fn load_receipt_signing_key(config: &AppConfig) -> anyhow::Result<(SigningKey, String, String, String)> {
    let bank_key = load_or_generate_key(&config.keys_dir)
        .context("load or generate bank signing key")?;

    // bank_key.key.to_vec() gives the 32-byte seed (same as proxy/mod.rs pattern)
    let seed_vec: Vec<u8> = bank_key.key.to_vec();
    let seed: [u8; 32] = seed_vec.as_slice().try_into()
        .context("bank_sk must be exactly 32 bytes")?;

    let (signing_key, verifying_key) = derive_manifest_signing_keypair(&seed)
        .context("derive manifest signing keypair")?;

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
// Public entry points
// ---------------------------------------------------------------------------

/// Start the receipt proxy on :4000.
pub async fn run_receipt_proxy(config: AppConfig) -> anyhow::Result<()> {
    let (signing_key, key_id, host, generated_at) = load_receipt_signing_key(&config)
        .context("hard-fail: cannot load signing key for receipt mode")?;

    let anthropic_base_url = std::env::var("ANTHROPIC_BASE_URL")
        .unwrap_or_else(|_| "https://api.anthropic.com".to_owned());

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
        db_conn,
    });

    // Background session expiry task
    {
        let state_bg = Arc::clone(&state);
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(
                std::time::Duration::from_secs(EXPIRY_CHECK_INTERVAL_SECS),
            );
            loop {
                interval.tick().await;
                let should_close = {
                    let guard = state_bg.session.lock().await;
                    match &*guard {
                        None => false,
                        Some(s) => {
                            let idle = s.last_activity.elapsed().as_secs();
                            let session_age_secs = Utc::now().signed_duration_since(s.started_at).num_seconds() as u64;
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

    let app = Router::new()
        .route("/v1/messages", post(handle_messages))
        .route("/health", get(handle_health))
        .route("/receipt/status", get(handle_receipt_status))
        .route("/public-key", get(handle_public_key))
        .fallback(any(handle_passthrough))
        .with_state(Arc::clone(&state));

    let bind_addr = format!("127.0.0.1:{}", config.proxy_port);
    eprintln!("[receipt] ZemtiK receipt proxy listening on http://{}", bind_addr);
    eprintln!("[receipt] Upstream: {}", anthropic_base_url);
    eprintln!("[receipt] Signing key: {}...", &key_id[..16]);

    let listener = tokio::net::TcpListener::bind(&bind_addr)
        .await
        .with_context(|| format!("bind to {}", bind_addr))?;

    let shutdown = async {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{signal, SignalKind};
            let mut sigterm = signal(SignalKind::terminate())
                .expect("register SIGTERM handler");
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
    // If close_session runs inside the hook, handle_messages may still be
    // streaming a response and appending a leaf — that leaf would land in a
    // new in-memory session that never gets flushed.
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
    let result: Option<SessionRow> =
        conn.query_row(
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
    println!("║  Signed by:  Key {}... (generated on {}  ║", key_id_short, &key_host[..key_host.len().min(16)]);
    println!("║              at {})                       ║", &key_gen_at[..19]);
    println!("║  Trust model: Honest operator + key custody          ║");
    println!("║              (see docs/RECEIPT_QUICKSTART.md)        ║");
    println!("╚══════════════════════════════════════════════════════╝");
    println!();
    println!("injection_risk_score: null (not evaluated in v0 — see docs/RECEIPT_QUICKSTART.md)");
    println!("Verify: https://github.com/dacarva/zemtik-core/blob/main/docs/RECEIPT_QUICKSTART.md#verify");
    println!();

    // Fetch leaves
    let mut stmt = conn.prepare(
        "SELECT leaf_index, leaf_hash, req_hash, resp_hash, created_at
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
            ))
        })?
        .filter_map(|r| r.ok())
        .map(|(idx, lhash, rh, resph, ca)| {
            json!({
                "leaf_index": idx,
                "leaf_hash": lhash,
                "req_hash": rh,
                "resp_hash": resph,
                "created_at": ca,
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
            let leaves: i64 = status_json.get("leaves").and_then(|v: &Value| v.as_i64()).unwrap_or(0);
            let session_status: &str = status_json.get("status").and_then(|v: &Value| v.as_str()).unwrap_or("unknown");

            println!("┌──────────────────────────────────┐");
            println!("│  Receipt Proxy Status            │");
            println!("├──────────────────────────────────┤");
            println!("│  Status:   {:<22} │", session_status);
            if let Some(sid) = status_json.get("session_id").and_then(|v: &Value| v.as_str()) {
                let display = &sid[..sid.len().min(22)];
                println!("│  Session:  {:<22} │", display);
            }
            if let Some(started) = status_json.get("started_at").and_then(|v: &Value| v.as_str()) {
                let display = &started[..started.len().min(22)];
                println!("│  Started:  {:<22} │", display);
            }
            println!("│  Leaves:   {:<22} │", leaves);
            println!("└──────────────────────────────────┘");

            if leaves == 0 && session_status != "no_session" {
                println!();
                println!("Hint: No API calls recorded yet. Ensure ANTHROPIC_BASE_URL=http://localhost:4000");
                println!("      is set in Claude Desktop's environment (run: zemtik receipt setup).");
            }
        }
        Err(ref e) if e.is_connect() => {
            println!("Proxy: not running");
            println!();
            println!("Start the proxy with:");
            println!("  ZEMTIK_MODE=receipt zemtik proxy");
            println!();
            println!("Then configure Claude Desktop:");
            println!("  zemtik receipt setup");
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
    fn signed_payload_is_root_plus_session_id_plus_leaf_count_le_u64() {
        // Verify the canonical payload format so that third-party verifiers
        // can reproduce the exact bytes passed to Ed25519.
        let root = [0xFFu8; 32];
        let session_id = "test-session-id";
        let leaf_count: u64 = 42;

        let mut payload = root.to_vec();
        payload.extend_from_slice(session_id.as_bytes());
        payload.extend_from_slice(&leaf_count.to_le_bytes());

        // Expected: 32 bytes root || 15 bytes session_id || 8 bytes LE u64
        assert_eq!(payload.len(), 32 + session_id.len() + 8);
        assert_eq!(&payload[..32], &root);
        assert_eq!(&payload[32..32 + session_id.len()], session_id.as_bytes());
        assert_eq!(&payload[32 + session_id.len()..], &42u64.to_le_bytes());
    }

    // ── merkle_root determinism ──────────────────────────────────────────────

    #[test]
    fn merkle_root_is_deterministic() {
        let leaves: Vec<[u8; 32]> = (0..7u8).map(|b| [b; 32]).collect();
        let r1 = merkle_root(&leaves);
        let r2 = merkle_root(&leaves);
        assert_eq!(r1, r2);
    }
}
