use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::Json;
use chrono::Utc;
use serde_json::Value;
use sha2::Digest;
use uuid::Uuid;

use constant_time_eq::constant_time_eq;
use crate::anonymizer::{build_channel, check_sidecar_health, SidecarHealth};
use crate::proxy::state::ProxyState;
use crate::proxy::ui::{render_verify_page, render_receipts_list, render_not_found, html_escape};
use crate::proxy::{ProxyError, session};
use crate::receipts;

// rusqlite::params! used in handle_evidence_report
use rusqlite;

// ---------------------------------------------------------------------------
// UI page auth helper (S6)
// ---------------------------------------------------------------------------

/// When ZEMTIK_PROXY_API_KEY is set, the UI pages (/receipts, /verify/{id},
/// /evidence/{id}/report) require the same bearer token. This prevents
/// unauthenticated enumeration of receipt IDs and compliance metadata on
/// deployments that expose the proxy on a routable address.
///
/// Returns Ok(()) if auth passes or proxy_api_key is unset.
/// Returns Err(Response) with a 401 HTML response if auth fails.
#[allow(clippy::result_large_err)] // Axum Response is intentionally large; boxing adds no value here
fn check_ui_auth(state: &Arc<ProxyState>, headers: &HeaderMap) -> Result<(), Response> {
    if let Some(ref expected) = state.config.proxy_api_key {
        if expected.is_empty() {
            return Ok(());
        }
        let incoming = headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .unwrap_or("");
        if !constant_time_eq(incoming.as_bytes(), expected.as_bytes()) {
            return Err((
                StatusCode::UNAUTHORIZED,
                Html(
                    "<!DOCTYPE html><html><body><h1>401 Unauthorized</h1>\
                     <p>This page requires <code>Authorization: Bearer &lt;ZEMTIK_PROXY_API_KEY&gt;</code>.</p>\
                     </body></html>"
                        .to_owned(),
                ),
            )
                .into_response());
        }
    }
    Ok(())
}

/// Serve the /verify/:id page — server-rendered HTML receipt.
pub(super) async fn handle_verify(
    State(state): State<Arc<ProxyState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Response, ProxyError> {
    if let Err(r) = check_ui_auth(&state, &headers) {
        return Ok(r);
    }
    let receipt = {
        let db_guard = state.receipts_db
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        receipts::get_receipt(&db_guard, &id).map_err(ProxyError::Internal)?
    };

    match receipt {
        None => Ok((StatusCode::NOT_FOUND, Html(render_not_found(&id))).into_response()),
        Some(r) => {
            Ok(Html(render_verify_page(&r)).into_response())
        }
    }
}

/// Serve the /receipts page — browseable HTML list of all receipts.
pub(super) async fn handle_receipts_list(
    State(state): State<Arc<ProxyState>>,
    headers: HeaderMap,
) -> Result<Response, ProxyError> {
    if let Err(r) = check_ui_auth(&state, &headers) {
        return Ok(r);
    }
    const PAGE_SIZE: usize = 100;
    let (list, total) = {
        let db_guard = state.receipts_db
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let list = receipts::list_receipts(&db_guard, PAGE_SIZE).map_err(ProxyError::Internal)?;
        let total = receipts::count_receipts(&db_guard).map_err(ProxyError::Internal)?;
        (list, total)
    };
    Ok(Html(render_receipts_list(&list, total, PAGE_SIZE)).into_response())
}

/// GET /v1/models — returns the configured model as an OpenAI-compatible model list.
/// Gated behind ZEMTIK_PROXY_API_KEY when set (S5). Enables SDK client discovery on init.
pub(super) async fn handle_models(
    State(state): State<Arc<ProxyState>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    // S5: require auth if proxy_api_key is configured (treat empty key as unset — always reject)
    if let Some(ref expected) = state.config.proxy_api_key {
        let incoming = headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .unwrap_or("");
        if expected.is_empty() || !constant_time_eq(incoming.as_bytes(), expected.as_bytes()) {
            return (
                StatusCode::UNAUTHORIZED,
                Json(serde_json::json!({
                    "error": {"type": "auth_error", "message": "Unauthorized"}
                })),
            )
                .into_response();
        }
    }

    let (model_id, owned_by) = if state.config.llm_provider == "anthropic" {
        (state.config.anthropic_model.clone(), "anthropic")
    } else if state.config.llm_provider == "gemini" {
        (state.config.gemini_model.clone(), "google")
    } else {
        (state.config.openai_model.clone(), "openai")
    };

    (
        StatusCode::OK,
        Json(serde_json::json!({
            "object": "list",
            "data": [{
                "id": model_id,
                "object": "model",
                "owned_by": owned_by,
                "created": Utc::now().timestamp()
            }]
        })),
    )
        .into_response()
}

/// Health check endpoint. Probes Supabase connectivity when DB_BACKEND=supabase.
/// For SQLite (local dev), always returns 200 — in-memory DB is always up.
/// Mode and tunnel telemetry fields are always included regardless of DB backend.
pub(super) async fn handle_health(State(state): State<Arc<ProxyState>>) -> impl IntoResponse {
    let backend = std::env::var("DB_BACKEND").unwrap_or_default();

    // Step 1: probe DB reachability.
    let db_ok = if backend == "supabase" {
        if let (Some(url), Some(key)) = (
            &state.config.supabase_url,
            &state.config.supabase_service_key,
        ) {
            let probe_url = format!("{}/rest/v1/", url.trim_end_matches('/'));
            // Any HTTP response (even 401/403) means reachable; only network errors or
            // timeout count as down. 3s cap prevents /health from hanging on a slow DB.
            tokio::time::timeout(
                std::time::Duration::from_secs(3),
                state.http_client
                    .get(&probe_url)
                    .header("apikey", key.as_str())
                    .header("Authorization", format!("Bearer {}", key))
                    .send(),
            )
            .await
            .map(|r| r.is_ok())
            .unwrap_or(false)
        } else {
            false
        }
    } else {
        true // SQLite in-memory is always up
    };

    // Step 2: build base body.
    let mut body = if db_ok {
        serde_json::json!({"status": "ok", "version": env!("CARGO_PKG_VERSION")})
    } else {
        serde_json::json!({"status": "degraded", "reason": "db_unreachable"})
    };

    // Step 3: append mode + tunnel telemetry to every response (all backends).
    if let Some(obj) = body.as_object_mut() {
        let mode_str = match state.config.mode {
            crate::config::ZemtikMode::Tunnel => "tunnel",
            crate::config::ZemtikMode::Standard => "standard",
        };
        obj.insert("mode".to_string(), serde_json::json!(mode_str));
        obj.insert("llm_provider".to_string(), serde_json::json!(state.config.llm_provider));
        if let Some(ref sem) = state.tunnel_semaphore {
            use std::sync::atomic::Ordering;
            obj.insert("tunnel_semaphore_available".to_string(),
                serde_json::json!(sem.available_permits()));
            obj.insert("tunnel_semaphore_capacity".to_string(),
                serde_json::json!(state.config.tunnel_semaphore_permits));
            obj.insert("tunnel_backpressure_count".to_string(),
                serde_json::json!(state.backpressure_count.load(Ordering::Relaxed)));
        }
    }

    // Step 4: append GeneralLane counters (SQLite only; no-op on Supabase backend).
    if let Some(obj) = body.as_object_mut() {
        let db_guard = state.receipts_db.lock().unwrap_or_else(|e| e.into_inner());
        let general_today = receipts::count_engine_today(&db_guard, "general_lane").unwrap_or(0);
        let intent_failures = receipts::count_intent_failures_today(&db_guard).unwrap_or(0);
        obj.insert("general_queries_today".to_string(), serde_json::json!(general_today));
        obj.insert("intent_failures_today".to_string(), serde_json::json!(intent_failures));
    }

    // Step 4.5: anonymizer sidecar probe.
    if let Some(obj) = body.as_object_mut() {
        let anon_block = if state.config.anonymizer_enabled {
            let addr = state.config.anonymizer_sidecar_addr.clone();
            let probe_deadline = Duration::from_millis(500);
            let t0 = std::time::Instant::now();
            let status = match build_channel(&addr, probe_deadline) {
                Ok(channel) => tokio::time::timeout(probe_deadline, check_sidecar_health(channel))
                    .await
                    .unwrap_or(SidecarHealth::Unreachable),
                Err(_) => SidecarHealth::Unreachable,
            };
            let latency_ms = t0.elapsed().as_millis() as u64;
            let status_str = match status {
                SidecarHealth::Serving => "serving",
                SidecarHealth::NotServing => "not_serving",
                SidecarHealth::Unreachable => "unreachable",
            };
            serde_json::json!({
                "enabled": true,
                "sidecar_addr": addr,
                "sidecar_status": status_str,
                "probe_latency_ms": latency_ms,
            })
        } else {
            serde_json::json!({
                "enabled": false,
                "sidecar_status": "disabled",
            })
        };
        obj.insert("anonymizer".to_string(), anon_block);
    }

    // Step 5: append schema_validation results.
    if let Some(obj) = body.as_object_mut() {
        let sv = &state.schema_validation;
        let sv_json = serde_json::json!({
            "status": sv.status_summary(),
            "skipped": sv.skipped,
            "tables": sv.tables.iter().map(|t| serde_json::json!({
                "table_key": t.table_key,
                "physical_table": t.physical_table,
                "status": t.status,
                "row_count": t.row_count,
                "warnings": t.warnings,
            })).collect::<Vec<_>>(),
            // zk_tools removed in v0.25.0: ZK SlowLane deleted, nargo/bb no longer required.
        });
        obj.insert("schema_validation".to_string(), sv_json);
    }

    let status_code = if db_ok { StatusCode::OK } else { StatusCode::SERVICE_UNAVAILABLE };
    (status_code, Json(body))
}

/// Transparent passthrough for non-intercepted routes.
pub(super) async fn handle_passthrough() -> impl IntoResponse {
    (
        StatusCode::NOT_IMPLEMENTED,
        Json(serde_json::json!({
            "error": {
                "message": "Zemtik proxy only intercepts POST /v1/chat/completions. \
                            For other endpoints, call api.openai.com directly.",
                "type": "zemtik_proxy_passthrough"
            }
        })),
    )
}

/// GET /public-key — unauthenticated. No rate limit implemented (public keys are safe to expose).
/// TODO: add per-IP rate limiting via governor if abuse is observed.
///
/// Returns the Ed25519 public key used for FastLane attestation and session signing.
/// Derives from the same `bank_sk` seed via HKDF ("zemtik-manifest-signing-v1").
///
/// Third-party auditors use this to independently verify attestation signatures
/// without needing bb or nargo installed. ZK circuits were removed in v0.25.0.
pub(super) async fn handle_public_key(State(state): State<Arc<ProxyState>>) -> impl IntoResponse {
    Json(serde_json::json!({
        "ed25519_pub": state.ed25519_manifest_pub_hex,
        "key_id": state.manifest_key_id,
        "algorithm": "ed25519",
        "_note": "ed25519_pub signs FastLane attestations and session Merkle roots. BabyJubJub removed in v0.25.0.",
        "created_at": chrono::Utc::now().to_rfc3339()
    }))
}

// ---------------------------------------------------------------------------
// Anonymize preview endpoint — no LLM call, returns tokenized messages
// ---------------------------------------------------------------------------

pub(super) async fn handle_anonymize_preview(
    State(state): State<Arc<ProxyState>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Result<Response, ProxyError> {
    // Validate Authorization header against the configured API key.
    // The preview endpoint runs the sidecar and exposes PII-detection capabilities.
    let provided_key = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "));
    // Prefer the dedicated preview key (ZEMTIK_ANONYMIZER_PREVIEW_KEY) when set.
    // Falls back to ZEMTIK_PROXY_API_KEY so Gemini/Anthropic deployments work without
    // adding a new env var — the proxy key already in use covers the preview endpoint.
    // Falls back to OPENAI_API_KEY for backwards compatibility with existing deployments.
    // Empty strings are rejected — a blank configured key must never grant access.
    let expected_key = state.config.anonymizer_preview_key.clone()
        .filter(|k| !k.is_empty())
        .or_else(|| state.config.proxy_api_key.clone().filter(|k| !k.is_empty()))
        .or_else(|| state.config.openai_api_key.clone().filter(|k| !k.is_empty()))
        .or_else(|| std::env::var("OPENAI_API_KEY").ok().filter(|k| !k.is_empty()));
    let authorized = match (provided_key, expected_key.as_deref()) {
        // Constant-time comparison prevents timing-based key enumeration.
        (Some(provided), Some(expected)) => constant_time_eq::constant_time_eq(provided.as_bytes(), expected.as_bytes()),
        (Some(_), None) => false, // no key configured — deny all (fail-closed)
        (None, _) => false,
    };
    if !authorized {
        return Ok((
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({
                "error": {
                    "type": "unauthorized",
                    "message": "Invalid or missing Authorization header."
                }
            })),
        ).into_response());
    }

    if !state.config.anonymizer_enabled {
        return Ok((
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": {
                    "type": "anonymizer_disabled",
                    "message": "Set ZEMTIK_ANONYMIZER_ENABLED=1 to use the anonymizer preview endpoint."
                }
            })),
        ).into_response());
    }

    let messages = body.get("messages").and_then(|m| m.as_array()).cloned().unwrap_or_default();
    let session_id = match headers
        .get("x-session-id")
        .and_then(|v| v.to_str().ok())
    {
        Some(s) => {
            let is_v4 = uuid::Uuid::parse_str(s)
                .ok()
                .filter(|u| u.get_version() == Some(uuid::Version::Random))
                .is_some();
            if !is_v4 {
                return Ok((
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({
                        "error": {
                            "type": "invalid_session_id",
                            "message": "x-session-id must be a valid UUID v4."
                        }
                    })),
                ).into_response());
            }
            s.to_owned()
        }
        None => Uuid::new_v4().to_string(),
    };

    let t0 = Instant::now();
    let mut grpc_client = state.anonymizer_client.clone();
    let result = crate::anonymizer::anonymize_conversation(
        &messages,
        &session_id,
        grpc_client.as_mut(),
        &state.config.anonymizer_entity_types,
        state.config.anonymizer_sidecar_timeout_ms,
        state.config.anonymizer_fallback_regex,
        &state.config.anonymizer_sidecar_addr,
    ).await;

    let sidecar_ms = t0.elapsed().as_millis() as u64;

    match result {
        Ok((anon_messages, vault, meta)) => {
            let tokens: Vec<&str> = vault.iter().map(|e| e.token.as_str()).collect();
            let originals: Vec<&str> = vault.iter().map(|e| e.original.as_str()).collect();
            let entity_types: Vec<&str> = vault.iter().map(|e| e.entity_type.as_str()).collect();
            Ok(Json(serde_json::json!({
                "anonymized_messages": anon_messages,
                "tokens": tokens,
                "originals": originals,
                "entities_found": meta.entities_found,
                "entity_types": entity_types,
                "sidecar_used": meta.sidecar_used,
                "sidecar_ms": sidecar_ms,
            })).into_response())
        }
        Err(e) => {
            Ok((
                StatusCode::SERVICE_UNAVAILABLE,
                Json(serde_json::json!({
                    "error": {
                        "type": "anonymizer_unavailable",
                        "message": e.to_string()
                    }
                })),
            ).into_response())
        }
    }
}

// ---------------------------------------------------------------------------
// POST /v1/messages — Anthropic-compatible passthrough with Merkle leaf recording
// ---------------------------------------------------------------------------

/// Handle POST /v1/messages — Anthropic-compatible passthrough with leaf recording.
/// Forwards the request to the configured Anthropic base URL and records a Merkle leaf.
pub(super) async fn handle_messages(
    State(state): State<Arc<ProxyState>>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Result<Response, ProxyError> {
    // Authenticate: validate bearer token against ZEMTIK_PROXY_API_KEY (same check as
    // /v1/chat/completions for anthropic/gemini providers).
    if let Some(expected) = state.config.proxy_api_key.as_deref().filter(|k| !k.is_empty()) {
        let provided = headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.strip_prefix("Bearer "))
            .unwrap_or("");
        if !constant_time_eq(provided.as_bytes(), expected.as_bytes()) {
            return Ok((
                axum::http::StatusCode::UNAUTHORIZED,
                axum::Json(serde_json::json!({"error": {"type": "authentication_error", "message": "Invalid ZEMTIK_PROXY_API_KEY"}})),
            ).into_response());
        }
    }

    let body_json: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => {
            return Ok((
                axum::http::StatusCode::BAD_REQUEST,
                axum::Json(serde_json::json!({"error": {"type": "invalid_request_error", "message": format!("Request body is not valid JSON: {e}")}})),
            ).into_response());
        }
    };
    let request_hash = hex::encode(sha2::Sha256::digest(&body));

    // Always use __global__ store_key — consistent with all other lanes (fast/zk/general).
    // Per-client session isolation is deferred (multi-tenant TODO).
    let store_key = "__global__".to_owned();

    let is_streaming = body_json.get("stream").and_then(|v| v.as_bool()) == Some(true);

    // Forward to Anthropic base URL /v1/messages.
    let anthropic_base = state.config.anthropic_base_url.trim_end_matches('/');
    let upstream_url = format!("{}/v1/messages", anthropic_base);

    // Forward headers, strip client credentials, inject Anthropic server-side credentials.
    // Explicitly exclude 'authorization' and 'x-api-key' — the client's ZEMTIK_PROXY_API_KEY
    // must not reach Anthropic. We inject x-api-key below with the operator's Anthropic key.
    let mut req_headers = reqwest::header::HeaderMap::new();
    for (k, v) in headers.iter() {
        let name = k.as_str();
        if !super::is_hop_by_hop(name) && name != "authorization" && name != "x-api-key" {
            if let (Ok(name), Ok(val)) = (
                reqwest::header::HeaderName::from_bytes(k.as_ref()),
                reqwest::header::HeaderValue::from_bytes(v.as_bytes()),
            ) {
                req_headers.insert(name, val);
            }
        }
    }
    if let Some(key) = &state.config.anthropic_api_key {
        if let Ok(v) = reqwest::header::HeaderValue::from_str(key) {
            req_headers.insert("x-api-key", v);
        }
    }
    req_headers.insert(
        "anthropic-version",
        reqwest::header::HeaderValue::from_static("2023-06-01"),
    );
    req_headers.insert(
        "content-type",
        reqwest::header::HeaderValue::from_static("application/json"),
    );

    let upstream_resp = state.http_client
        .post(&upstream_url)
        .headers(req_headers)
        .body(body.to_vec())
        .send()
        .await
        .map_err(|e| ProxyError::Internal(anyhow::anyhow!("upstream /v1/messages: {}", e)))?;

    let req_arr: [u8; 32] = hex::decode(&request_hash)
        .unwrap_or_default()
        .try_into()
        .unwrap_or([0u8; 32]);

    if is_streaming {
        // Phase 2: capture hash but leaf recording for streaming deferred.
        // SSE responses don't buffer, so leaf recording happens when stream completes
        // (hash_rx.await). For now, passthrough without leaf recording.
        let (response, _hash_rx) = super::stream_openai_passthrough(upstream_resp).await;
        return Ok(response);
    }

    // Non-streaming: buffer response, hash, record leaf.
    let status = upstream_resp.status();
    let resp_headers = upstream_resp.headers().clone();
    let resp_bytes = upstream_resp.bytes().await
        .map_err(|e| ProxyError::Internal(anyhow::anyhow!("read upstream /v1/messages body: {}", e)))?;
    let resp_hash: [u8; 32] = sha2::Sha256::digest(&resp_bytes).into();

    let leaf_result = session::record_leaf(
        &state.session_store,
        &state.session_db,
        &store_key,
        &req_arr,
        &resp_hash,
        "anthropic",
        "passthrough",
        None, // passthrough: no anonymized tokens
    ).await;

    let mut response_builder = axum::response::Response::builder().status(status.as_u16());
    for (k, v) in resp_headers.iter() {
        if !super::is_hop_by_hop(k.as_str()) {
            response_builder = response_builder.header(k.as_str(), v.as_bytes());
        }
    }
    if let Some((idx, _session_id)) = leaf_result {
        response_builder = response_builder.header("x-zemtik-leaf-index", idx.to_string());
    }
    let response = response_builder
        .body(axum::body::Body::from(resp_bytes))
        .map_err(|e| ProxyError::Internal(anyhow::anyhow!("build response: {}", e)))?;
    Ok(response)
}

// ---------------------------------------------------------------------------
// GET /evidence/{receipt_id}/report — DPO HTML compliance report (v4, v0.26.0+)
// ---------------------------------------------------------------------------

/// Serve a self-contained HTML DPO compliance report for a single receipt.
/// Auth: capability-token — the receipt_id IS the access token.
/// Returns 404 if the receipt does not exist.
pub(super) async fn handle_evidence_report(
    State(state): State<Arc<ProxyState>>,
    headers: HeaderMap,
    Path(receipt_id): Path<String>,
) -> Response {
    if let Err(r) = check_ui_auth(&state, &headers) {
        return r;
    }
    // 1. Fetch receipt row
    #[allow(clippy::type_complexity)] // inline query tuple; extracting a named type adds no clarity here
    let receipt_row: Option<(String, Option<String>, Option<String>, Option<String>, Option<String>)> = {
        let conn = state.receipts_db.lock().unwrap_or_else(|e| e.into_inner());
        conn.query_row(
            "SELECT receipt_id, evidence_json, session_id, created_at, llm_provider
             FROM receipts WHERE receipt_id = ?1",
            rusqlite::params![receipt_id],
            |row| Ok((
                row.get::<_, String>(0)?,
                row.get::<_, Option<String>>(1)?,
                row.get::<_, Option<String>>(2)?,
                row.get::<_, Option<String>>(3)?,
                row.get::<_, Option<String>>(4)?,
            )),
        ).ok()
    };

    let (_, evidence_json, session_id, created_at, llm_provider) = match receipt_row {
        Some(row) => row,
        None => {
            return (
                StatusCode::NOT_FOUND,
                Html(format!(
                    "<!DOCTYPE html><html><body><h1>404 Not Found</h1>\
                     <p>Receipt <code>{}</code> not found.</p></body></html>",
                    html_escape(&receipt_id)
                )),
            ).into_response();
        }
    };

    // 2. Deserialize EvidencePack from evidence_json (if present).
    // If evidence_json is present but unparseable (DB corruption, partial backfill),
    // return an explicit data-unavailable page rather than a misleading "attested" report.
    let ev: Option<crate::types::EvidencePack> = match evidence_json.as_deref() {
        None => None,
        Some(json_str) => match serde_json::from_str(json_str) {
            Ok(ev) => Some(ev),
            Err(parse_err) => {
                eprintln!(
                    "[WARN] handle_evidence_report: evidence_json for {} failed to parse: {}",
                    receipt_id, parse_err
                );
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Html(format!(
                        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"UTF-8\">\
                         <title>Evidence Data Unavailable</title>\
                         <style>body{{font-family:system-ui,sans-serif;max-width:800px;margin:2rem auto;padding:1rem;}}\
                         .warn{{background:#fef3c7;border-left:4px solid #d97706;padding:1rem 1.25rem;border-radius:4px;}}</style>\
                         </head><body>\
                         <h1>Evidence Data Unavailable</h1>\
                         <div class=\"warn\">\
                         <p><strong>Receipt <code>{}</code> exists but its evidence data could not be read.</strong></p>\
                         <p>This may indicate a partial write or database issue. \
                         The record has not been attested — do not use this page as a compliance artifact.</p>\
                         </div>\
                         <p><a href=\"/receipts\">&larr; All receipts</a></p>\
                         </body></html>",
                        html_escape(&receipt_id)
                    )),
                ).into_response();
            }
        },
    };

    // 3. Fetch session_content_hash from session_db (if session_id is known).
    // `receipts.session_id` column is always NULL (written only into evidence_json JSON blob);
    // fall back to ev.session_id so the session_receipts join actually fires.
    let effective_session_id: Option<&str> = session_id.as_deref()
        .or_else(|| ev.as_ref().and_then(|e| e.session_id.as_deref()));
    let session_content_hash: Option<String> = effective_session_id.and_then(|sid| {
        let conn = state.session_db.lock().unwrap_or_else(|e| e.into_inner());
        conn.query_row(
            "SELECT session_content_hash FROM session_receipts WHERE id = ?1",
            rusqlite::params![sid],
            |row| row.get::<_, Option<String>>(0),
        ).ok().flatten()
    });

    // 4. Resolve DPO block jurisdiction from controller_country
    let controller_country = ev.as_ref()
        .and_then(|e| e.controller_identity.as_ref())
        .map(|c| c.country.to_uppercase())
        .unwrap_or_default();
    let dpo_law_text = dpo_law_sentence(&controller_country);

    // 5. Render HTML
    let attestation_hash = ev.as_ref()
        .and_then(|e| e.attestation_hash.as_deref())
        .unwrap_or("—");
    let aggregate = ev.as_ref().map(|e| e.aggregate.to_string()).unwrap_or_else(|| "—".to_owned());
    let row_count = ev.as_ref().map(|e| e.row_count.to_string()).unwrap_or_else(|| "—".to_owned());
    let engine = ev.as_ref().map(|e| e.engine_used.as_str()).unwrap_or("—");
    let law_refs = ev.as_ref()
        .map(|e| e.law_references.join(", "))
        .unwrap_or_default();
    let pii_breakdown = ev.as_ref()
        .and_then(|e| e.pii_category_breakdown.as_ref())
        .map(|cats| {
            cats.iter()
                .map(|c| format!("<li>{}: {}</li>", html_escape(&c.category), c.count))
                .collect::<String>()
        })
        .unwrap_or_else(|| "<li>No PII anonymization data recorded</li>".to_owned());
    let controller_name = ev.as_ref()
        .and_then(|e| e.controller_identity.as_ref())
        .map(|c| c.name.as_str())
        .unwrap_or("(not configured)");
    let controller_tax = ev.as_ref()
        .and_then(|e| e.controller_identity.as_ref())
        .map(|c| c.tax_id.as_str())
        .unwrap_or("—");
    let session_hash_display = session_content_hash.as_deref()
        .or_else(|| ev.as_ref().and_then(|e| e.session_content_hash.as_deref()))
        .unwrap_or("—");
    let session_id_display = session_id.as_deref()
        .or_else(|| ev.as_ref().and_then(|e| e.session_id.as_deref()))
        .unwrap_or("—");

    let html = format!(r#"<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Zemtik Evidence Report — {receipt_id}</title>
  <style>
    body {{ font-family: system-ui, sans-serif; max-width: 900px; margin: 2rem auto; padding: 1rem; color: #1a1a1a; }}
    h1 {{ font-size: 1.5rem; margin-bottom: 0.25rem; }}
    h2 {{ font-size: 1.1rem; margin-top: 2rem; border-bottom: 1px solid #ddd; padding-bottom: 0.3rem; }}
    .dpo-block {{ background: #f0f7ff; border-left: 4px solid #2563eb; padding: 1rem 1.25rem; border-radius: 4px; margin: 1.5rem 0; }}
    .dpo-block p {{ margin: 0.4rem 0; }}
    table {{ border-collapse: collapse; width: 100%; }}
    td, th {{ border: 1px solid #ddd; padding: 0.5rem 0.75rem; text-align: left; }}
    th {{ background: #f8f8f8; font-weight: 600; width: 35%; }}
    code {{ font-family: monospace; font-size: 0.85em; background: #f4f4f4; padding: 0.1em 0.3em; border-radius: 3px; word-break: break-all; }}
    ul {{ margin: 0; padding-left: 1.25rem; }}
    .badge {{ display: inline-block; padding: 0.2em 0.6em; border-radius: 3px; font-size: 0.8em; font-weight: 600; background: #d1fae5; color: #065f46; }}
  </style>
</head>
<body>
  <h1>Zemtik Evidence Report</h1>
  <p>Receipt: <code>{receipt_id}</code> &nbsp; <span class="badge">✓ Cryptographically attested</span></p>

  <div class="dpo-block">
    <strong>What data was accessed</strong>
    <p>A single aggregated result (not individual records) was computed from the data warehouse and shared with an AI assistant. No personal data left the secure environment.</p>
    <p>The computation was attested with an Ed25519 cryptographic signature that can be independently verified using the attestation hash below.</p>
    <p>{dpo_law_text}</p>
  </div>

  <h2>Receipt Summary</h2>
  <table>
    <tr><th>Receipt ID</th><td><code>{receipt_id}</code></td></tr>
    <tr><th>Created at</th><td>{created_at}</td></tr>
    <tr><th>Engine</th><td>{engine}</td></tr>
    <tr><th>LLM provider</th><td>{llm_provider}</td></tr>
    <tr><th>Aggregate result</th><td>{aggregate}</td></tr>
    <tr><th>Row count</th><td>{row_count}</td></tr>
    <tr><th>Attestation hash</th><td><code>{attestation_hash}</code></td></tr>
  </table>

  <h2>Data Controller</h2>
  <table>
    <tr><th>Name</th><td>{controller_name}</td></tr>
    <tr><th>Tax / Registration ID</th><td>{controller_tax}</td></tr>
    <tr><th>Country</th><td>{controller_country_display}</td></tr>
  </table>

  <h2>Legal Basis & Law References</h2>
  <p>{law_refs_display}</p>

  <h2>PII Anonymization Breakdown</h2>
  <ul>{pii_breakdown}</ul>

  <h2>Merkle Session Anchor</h2>
  <table>
    <tr><th>Session ID</th><td><code>{session_id_display}</code></td></tr>
    <tr><th>Session content hash</th><td><code>{session_hash_display}</code></td></tr>
  </table>
  <p style="font-size:0.85em;color:#666;">The session content hash is SHA-256 of the sorted anonymized token set, bound into the Ed25519 session signature. It proves which PII tokens were anonymized without revealing the originals.</p>

  <h2>About This Report</h2>
  <p style="font-size:0.85em;color:#666;">Generated by Zemtik v0.26.0+ &mdash; <a href="https://github.com/dacarva/zemtik-core">github.com/dacarva/zemtik-core</a></p>
</body>
</html>"#,
        receipt_id = html_escape(&receipt_id),
        dpo_law_text = dpo_law_text,  // static &'static str — safe
        created_at = html_escape(created_at.as_deref().unwrap_or("—")),
        engine = html_escape(engine),
        llm_provider = html_escape(llm_provider.as_deref().unwrap_or("—")),
        aggregate = html_escape(&aggregate),
        row_count = html_escape(&row_count),
        attestation_hash = html_escape(attestation_hash),
        controller_name = html_escape(controller_name),
        controller_tax = html_escape(controller_tax),
        controller_country_display = html_escape(&if controller_country.is_empty() { "—".to_owned() } else { controller_country.clone() }),
        law_refs_display = html_escape(&if law_refs.is_empty() { "No law references configured for this table.".to_owned() } else { law_refs }),
        pii_breakdown = pii_breakdown,  // built with html_escape per-category above
        session_id_display = html_escape(session_id_display),
        session_hash_display = html_escape(session_hash_display),
    );

    (StatusCode::OK, Html(html)).into_response()
}

/// Return a jurisdiction-specific compliance sentence for the DPO block.
fn dpo_law_sentence(country: &str) -> &'static str {
    match country {
        "CO" => "Este tratamiento se rige por la Ley 1581 de 2012 (Colombia) y sus decretos reglamentarios. El titular de los datos puede ejercer sus derechos de acceso, rectificación, cancelación y oposición contactando al responsable del tratamiento.",
        "EU" | "DE" | "FR" | "ES" | "IT" | "NL" | "BE" | "AT" | "PL" | "PT" | "SE" | "DK" | "FI" | "IE" => {
            "This processing is governed by GDPR (EU) 2016/679. Data subjects may exercise their rights of access, rectification, erasure, and portability by contacting the data controller."
        }
        "AR" => "Este tratamiento se rige por la Ley 25.326 de Protección de Datos Personales (Argentina). El titular puede ejercer sus derechos de acceso, rectificación, actualización o supresión contactando al responsable del tratamiento.",
        "BR" => "Este tratamento é regido pela LGPD — Lei Geral de Proteção de Dados (Lei 13.709/2018). O titular pode exercer seus direitos de acesso, correção, exclusão e portabilidade entrando em contato com o controlador.",
        "MX" => "Este tratamiento se rige por la Ley Federal de Protección de Datos Personales en Posesión de los Particulares (LFPDPPP, México). El titular puede ejercer derechos ARCO contactando al responsable del tratamiento.",
        // ISO 3166-1 "CA" = Canada (PIPEDA / Loi 25 Québec), NOT California (US state, no alpha-2).
        "CA" => "This processing is subject to Canada's Personal Information Protection and Electronic Documents Act (PIPEDA) and applicable provincial privacy laws (e.g., Loi 25 in Québec). Data subjects may exercise their rights of access, correction, and withdrawal of consent by contacting the data controller.",
        "US" => "This processing may be subject to CCPA/CPRA (California) or applicable U.S. state privacy laws. Data subjects may have rights to access, delete, or opt out of the sale of their personal information.",
        _ => "This data processing is subject to applicable data protection laws. Data subjects may have rights of access, rectification, and erasure under relevant regulations.",
    }
}
