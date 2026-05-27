use serde::{Deserialize, Serialize};

// ---------------------------------------------------------------------------
// OpenAI message content normalization
// ---------------------------------------------------------------------------

/// OpenAI `content` field — either a plain string or an array of content parts
/// (as sent by modern SDKs such as openai-python v1.x).
#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub enum MessageContent {
    Text(String),
    Parts(Vec<ContentPart>),
}

#[derive(Debug, Deserialize)]
pub struct ContentPart {
    #[serde(rename = "type")]
    pub kind: String,
    pub text: Option<String>,
}

impl MessageContent {
    /// Extract all text parts, joined without separator.
    /// Non-text parts (images, tool_calls, etc.) are dropped with a warning.
    pub fn to_text(&self) -> String {
        match self {
            MessageContent::Text(s) => s.clone(),
            MessageContent::Parts(parts) => {
                let mut result = String::new();
                for part in parts {
                    if part.kind == "text" {
                        if let Some(ref t) = part.text {
                            result.push_str(t);
                        }
                    } else {
                        eprintln!(
                            "[WARN] Dropping non-text content part of type '{}' from prompt extraction",
                            part.kind
                        );
                    }
                }
                result
            }
        }
    }
}

/// A single row from the bank's ledger (private circuit witness).
#[derive(Debug, Clone)]
pub struct Transaction {
    pub id: i64,
    pub client_id: i64,
    pub amount: u64,
    pub category: u64,
    /// Schema-config table key (e.g. "aws_spend"). Stored as-is from DB;
    /// category: u64 stays for DB INSERTs.
    pub category_name: String,
    pub timestamp: u64,
}


// ---------------------------------------------------------------------------
// Routing engine types
// ---------------------------------------------------------------------------

/// How a failing query was resolved by the rewriter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RewriteMethod {
    /// Prior conversation context resolved table+time deterministically (no LLM call).
    Deterministic,
    /// LLM rewrote the query to include explicit table and time range.
    #[serde(rename = "llm")]
    LlmRewrite,
}

impl std::fmt::Display for RewriteMethod {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Deterministic => write!(f, "deterministic"),
            Self::LlmRewrite => write!(f, "llm"),
        }
    }
}

/// Resolved intent extracted from a user prompt.
#[derive(Clone)]
pub struct IntentResult {
    pub table: String,
    pub category_name: String,
    pub start_unix_secs: i64,
    pub end_unix_secs: i64,
    /// Cosine similarity score from embedding match (1.0 for regex backend).
    pub confidence: f32,
    /// Self-contained query produced by the rewriter (canonical form used for audit).
    /// None for direct intent extraction.
    pub rewritten_query: Option<String>,
    /// How the rewriter resolved this intent. None for direct intent extraction.
    pub rewrite_method: Option<RewriteMethod>,
}

/// Routing decision: FastLane attestation vs. general passthrough.
/// ZkSlowLane was removed in v0.25.0; all routes now use FastLane (Ed25519 attestation).
pub enum Route {
    FastLane,
    GeneralLane,
}

/// Client-requested routing mode from the `zemtik_mode` request-body field.
///
/// - `Document` — skip intent matching entirely; force general_lane.
///   Requires `ZEMTIK_GENERAL_PASSTHROUGH=1`.
/// - `Data` — explicit standard routing (same as default behavior).
/// - `Unspecified` — field absent; follow normal routing pipeline.
#[derive(Debug, PartialEq, Eq)]
pub enum RequestedMode {
    Document,
    Data,
    Unspecified,
}

/// Result of the FastLane engine.
#[derive(Debug)]
pub struct FastLaneResult {
    pub aggregate: i64,
    pub row_count: usize,
    /// SHA-256(sig_bytes) hex
    pub attestation_hash: String,
    /// SHA-256(pub_key_x_bytes || pub_key_y_bytes) hex
    pub key_id: String,
    #[allow(dead_code)]
    pub timestamp_unix: i64,
}

/// Outcome returned by `engine_fast::run_fast_lane`.
///
/// `EmptyResult` has been removed: zero-row results now return `Ok(FastLaneResult)`
/// with `row_count == 0` so the receipt is cryptographically signed.
/// `SignError` has been removed: Ed25519 signing (v0.25.0+) is infallible.
#[derive(Debug)]
pub enum EngineResult {
    Ok(FastLaneResult),
    DbError(String),
}

fn default_llm_provider() -> String {
    "openai".to_owned()
}

// ---------------------------------------------------------------------------
// Compliance types (v4, v0.26.0+)
// ---------------------------------------------------------------------------

/// One row in the PII category breakdown — how many tokens of a given entity
/// type were anonymized in this request.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct PiiCategoryEntry {
    /// Entity type label (e.g. "PERSON", "ORG", "CO_NIT"). Machine-stable.
    pub category: String,
    /// Number of distinct anonymized tokens of this type.
    pub count: usize,
}

/// Data controller identity — populated from ZEMTIK_CONTROLLER_* env vars.
/// Required for GDPR Art. 13/14 disclosures.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ControllerIdentity {
    pub name: String,
    pub tax_id: String,
    pub country: String,
}

/// Compliance-grade extras bundled into EvidencePack v4.
/// Wraps all 5 new fields to avoid expanding build_evidence_pack beyond 16 args.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ComplianceExtras {
    /// Per-entity-type anonymization counts for this request.
    /// None when anonymizer is disabled or general_lane without anonymizer.
    pub pii_category_breakdown: Option<Vec<PiiCategoryEntry>>,
    /// Data controller identity from ZEMTIK_CONTROLLER_* env vars.
    /// None when env vars are not configured.
    pub controller_identity: Option<ControllerIdentity>,
    /// Applicable law references for the queried table (from schema_config.json).
    /// E.g. ["GDPR Art.5", "CCPA §1798.100"]. Empty for unconfigured tables.
    pub law_references: Vec<String>,
    /// Merkle session UUID — links this receipt to a signed session receipt.
    /// None for pre-v4 receipts or FastLane requests before close_and_sign.
    pub session_id: Option<String>,
    /// SHA-256(sorted anonymized tokens) committed into the Merkle session sig.
    /// None when no tokens were accumulated for this session (anonymizer off).
    pub session_content_hash: Option<String>,
}

/// Evidence pack produced by both engines — serialized into the LLM response.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvidencePack {
    pub engine_used: String,
    /// Legacy field — always None since v0.25.0 (ZK SlowLane removed); retained for DB compat.
    pub proof_hash: Option<String>,
    /// FastLane path: SHA-256(sig_bytes)
    pub attestation_hash: Option<String>,
    /// Always 0 — no raw data transmitted
    pub data_exfiltrated: u8,
    /// Always "architectural_isolation"
    pub privacy_model: String,
    pub key_id: String,
    pub schema_config_hash: String,
    pub timestamp: String,
    pub aggregate: i64,
    pub row_count: usize,
    pub receipt_id: String,
    /// Intent matching confidence score (None for legacy/CLI pipeline rows).
    pub zemtik_confidence: Option<f32>,
    /// SHA-256 of the JSON payload sent to the LLM (Rust-layer commitment).
    /// None for legacy rows (pre-v3) or CLI pipeline rows.
    #[serde(default)]
    pub outgoing_prompt_hash: Option<String>,
    /// Number of real (non-padding) transactions included in the ZK proof.
    /// None for FastLane path or legacy rows.
    #[serde(default)]
    pub actual_row_count: Option<usize>,
    /// Human-readable compliance narrative auto-generated by the engine.
    /// Describes what computation ran, what data stayed local, and how to verify.
    /// Empty string for pre-v3 packs deserialized from historical JSON.
    #[serde(default)]
    pub human_summary: String,
    /// Ordered list of cryptographic and policy checks performed.
    /// Each entry is a machine-stable identifier (e.g. "intent_classification").
    /// Empty vec for pre-v3 packs deserialized from historical JSON.
    #[serde(default)]
    pub checks_performed: Vec<String>,
    /// LLM provider used for this request. "openai", "anthropic", or "gemini".
    /// Defaults to "openai" for legacy rows deserialized from historical JSON.
    #[serde(default = "default_llm_provider")]
    pub llm_provider: String,
    /// Evidence pack schema version.
    /// 1 = legacy pre-structured packs, 2 = BabyJubJub attestation (v0.7–v0.24),
    /// 3 = Ed25519 attestation (v0.25.0+), 4 = compliance extras + DPO report (v0.26.0+).
    /// Defaults to 2 for old JSON without this field.
    #[serde(default = "default_evidence_version")]
    pub evidence_version: u8,
    // ---- v4 compliance fields (all serde(default) for backward compat) ----
    /// Per-entity-type anonymization counts (v4+). None for pre-v4 or unanonymized rows.
    #[serde(default)]
    pub pii_category_breakdown: Option<Vec<PiiCategoryEntry>>,
    /// Data controller identity (v4+). None when ZEMTIK_CONTROLLER_* not configured.
    #[serde(default)]
    pub controller_identity: Option<ControllerIdentity>,
    /// Applicable law references for the queried table (v4+). Empty for pre-v4 rows.
    #[serde(default)]
    pub law_references: Vec<String>,
    /// Merkle session UUID — links this receipt to session_receipts (v4+).
    #[serde(default)]
    pub session_id: Option<String>,
    /// SHA-256(sorted anonymized tokens) from the Merkle session (v4+).
    #[serde(default)]
    pub session_content_hash: Option<String>,
}

fn default_evidence_version() -> u8 {
    2
}

// ---------------------------------------------------------------------------
// Structured error types (v0.9.1+)
// ---------------------------------------------------------------------------

/// Typed error codes for all zemtik proxy errors.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "PascalCase")]
pub enum ZemtikErrorCode {
    NoTableIdentified,
    StreamingNotSupported,
    InvalidRequest,
    QueryFailed,
    RewritingFailed,
    GeneralLaneBudgetExceeded,
}

impl std::fmt::Display for ZemtikErrorCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoTableIdentified => write!(f, "NoTableIdentified"),
            Self::StreamingNotSupported => write!(f, "StreamingNotSupported"),
            Self::InvalidRequest => write!(f, "InvalidRequest"),
            Self::QueryFailed => write!(f, "QueryFailed"),
            Self::RewritingFailed => write!(f, "RewritingFailed"),
            Self::GeneralLaneBudgetExceeded => write!(f, "GeneralLaneBudgetExceeded"),
        }
    }
}

// ---------------------------------------------------------------------------
// Schema validation types (v0.9.1+)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
pub struct ZkToolsStatus {
    pub nargo: bool,
    pub bb: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct TableValidationResult {
    pub table_key: String,
    pub physical_table: String,
    pub status: String,
    pub row_count: Option<i64>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SchemaValidationResult {
    pub tables: Vec<TableValidationResult>,
    pub zk_tools: ZkToolsStatus,
    pub skipped: bool,
}

impl SchemaValidationResult {
    pub fn skipped() -> Self {
        Self {
            tables: vec![],
            zk_tools: ZkToolsStatus { nargo: false, bb: false },
            skipped: true,
        }
    }

    pub fn status_summary(&self) -> &'static str {
        if self.skipped {
            "skipped"
        } else if self.tables.iter().any(|t| !t.warnings.is_empty()) {
            // zk_tools removed from warning condition in v0.25.0 (nargo/bb no longer required).
            "warnings"
        } else {
            "ok"
        }
    }
}

// ---------------------------------------------------------------------------
// Tunnel mode types
// ---------------------------------------------------------------------------

/// Status of FORK 2 (background verification pipeline) for a tunnel request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TunnelMatchStatus {
    /// Intent matched + engine ran + zemtik value agrees with OpenAI response (diff within tolerance).
    Matched,
    /// Intent matched + engine ran + zemtik value diverges from OpenAI response (diff outside tolerance).
    Diverged,
    /// Intent extraction failed (no table identified / ambiguous).
    Unmatched,
    /// Engine error or zemtik OpenAI call failed.
    Error,
    /// FORK 2 exceeded ZEMTIK_TUNNEL_TIMEOUT_SECS.
    Timeout,
    /// Semaphore full — FORK 2 was skipped entirely.
    Backpressure,
}

impl TunnelMatchStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Matched => "matched",
            Self::Diverged => "diverged",
            Self::Unmatched => "unmatched",
            Self::Error => "error",
            Self::Timeout => "timeout",
            Self::Backpressure => "backpressure",
        }
    }
}

/// Audit record stored in tunnel_audit.db for each tunnel request.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TunnelAuditRecord {
    pub id: String,
    pub receipt_id: Option<String>,
    pub created_at: String,
    pub match_status: String,          // TunnelMatchStatus::as_str()
    pub matched_table: Option<String>,
    pub matched_agg_fn: Option<String>,
    pub original_status_code: u16,
    pub original_response_body_hash: String,
    pub original_latency_ms: u64,
    pub zemtik_aggregate: Option<i64>,
    pub zemtik_row_count: Option<usize>,
    pub zemtik_engine: Option<String>,
    pub zemtik_latency_ms: Option<u64>,
    pub diff_detected: bool,
    pub diff_summary: Option<String>,
    pub diff_details: Option<String>,
    pub original_response_preview: Option<String>,
    pub zemtik_response_preview: Option<String>,
    pub error_message: Option<String>,
    pub request_hash: String,
    pub prompt_hash: String,
    pub intent_confidence: Option<f32>,
    pub tunnel_model: Option<String>,
}

/// Payload sent from FORK 1 to FORK 2 via oneshot channel.
/// FORK 1 sends Some(data) on success OR None on error.
/// FORK 2 treats None as "original request failed" → match_status=Error, no diff.
#[derive(Debug, Clone)]
pub struct OriginalResponseData {
    pub status_code: u16,
    pub response_body: String,
    pub response_body_hash: String,
    pub latency_ms: u64,
}

// ---------------------------------------------------------------------------
// MCP attestation types (v0.10.0+)
// ---------------------------------------------------------------------------

/// MCP server operating mode.
#[derive(Debug, Clone, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum McpMode {
    /// Observe silently: FORK 1 returns tool result, FORK 2 attests in background.
    #[default]
    Tunnel,
    /// Return attestation sidecar in every tool response.
    Governed,
}

impl McpMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            McpMode::Tunnel => "tunnel",
            McpMode::Governed => "governed",
        }
    }
}

/// One signed audit record written to mcp_audit.db for each MCP tool call.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct McpAuditRecord {
    /// UUID v4 for this call.
    pub receipt_id: String,
    /// ISO 8601 UTC timestamp.
    pub ts: String,
    /// Tool name ("zemtik_read_file", "zemtik_fetch", etc.).
    pub tool_name: String,
    /// SHA-256("sha256:" + hex) of the JSON-serialized tool arguments.
    pub input_hash: String,
    /// SHA-256("sha256:" + hex) of the JSON-serialized tool result.
    pub output_hash: String,
    /// First 500 chars of JSON-serialized input arguments.
    pub preview_input: String,
    /// First 500 chars of JSON-serialized tool result.
    pub preview_output: String,
    /// Ed25519 signature over (tool_name||input_hash||output_hash||ts) as hex (v0.25.0+).
    /// Legacy rows (pre-v0.25.0) contain a BabyJubJub signature in this field; distinguish
    /// by comparing the `ts` timestamp against the v0.25.0 release date (2026-05-26).
    pub attestation_sig: String,
    /// Ed25519 verifying key hex (v0.25.0+); BabyJubJub key hex for legacy rows (pre-v0.25.0).
    pub public_key_hex: String,
    /// FORK 1 execution time in milliseconds.
    pub duration_ms: u64,
    /// "tunnel" or "governed".
    pub mode: String,
    /// Detected file format for zemtik_read_file calls ("pdf", "docx", "text"). None for other tools.
    pub file_format: Option<String>,
}

/// Dynamic tool definition loaded from mcp_tools.json.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct McpToolDef {
    /// Tool name (must be unique, ASCII alphanumeric + underscore).
    pub name: String,
    /// Human-readable description shown to the LLM.
    pub description: String,
    /// JSON Schema for input parameters (serde_json::Value of type "object").
    pub input_schema: serde_json::Value,
}
