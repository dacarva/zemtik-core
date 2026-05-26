# Zemtik Architecture

**Document type:** Explanation + Reference  
**Audience:** Bank CISOs, enterprise security architects, and technical evaluators  
**Goal:** Understand how Zemtik guarantees zero raw data exfiltration to external AI systems  

**Scope note:** This document is aligned with **v0.25.0** (see `CHANGELOG.md`). The ZK SlowLane was removed in v0.25.0; all routes now use FastLane. FastLane signing migrated from BabyJubJub to Ed25519 (RFC 8032) in v0.25.0.

- **v0.24.0 (breaking):** `receipt_mode.rs` deleted; `ZemtikMode::Receipt` removed; `ZEMTIK_MODE=receipt` → startup error with migration guide; `session_receipts_db_path` config field removed; `zemtik receipt show`/`receipt setup`/`status` CLI commands retired; new CLI: `zemtik receipt verify <session_id>`, `zemtik receipt list [--limit N]`; receipt recording always-on in standard proxy (all lanes wire `record_leaf` after response assembly)
- **v0.23.0:** Session Merkle receipts Phases 1–3: `src/merkle.rs` (RFC6962 leaf + root), `src/proxy/session.rs` (`SessionStore`, `record_leaf`, `close_and_sign`, `handle_receipt_status`, `handle_receipt_latest`); receipts DB v11 migration (`session_receipts` + `session_leaves` tables); `GET /receipt/status`, `GET /receipt/latest` routes on standard proxy; Ed25519 HKDF-derived signing key; idle timeout 30 min + max age 4h
- **v0.3.0–v0.4.0:** Intent extraction, routing, and FastLane middleware
- **v0.5.x:** Timing instrumentation, Poseidon caching, outgoing prompt hash tracking, sidecar manifests, configurable `bb verify` timeout
- **v0.6.0:** Supabase FastLane connector, configurable bind/CORS, multi-client support, `bb` process kill on timeout, hardened Supabase defaults
- **v0.7.0:** Universal FastLane engine (`schema_config.json` sensitivity routing); `AggFn` enum (SUM/COUNT); new `TableConfig` fields (`value_column`, `timestamp_column`, `category_column`, `agg_fn`, `metric_label`, `skip_client_id_filter`, `physical_table`); `attest_fast_lane()` public API; `signing_version: 2`; ISSUE-001 fix (`DB_BACKEND=sqlite` ignored when Supabase creds were set)
- **v0.8.0:** `AggFn::Avg` (ZK composite: two sequential proofs + attestation); mini-circuit layout (`circuit/sum/`, `circuit/count/`, `circuit/lib/`); variable row-count padding; `actual_row_count` field; `evidence_version: 2`; receipts DB v5 migration; per-agg pipeline locks
- **v0.8.2:** Docker support (multi-stage build, non-root user), `docker-compose.yml`; CI pipeline (`ci.yml`); `build_proxy_router()` extracted; `ZEMTIK_OPENAI_BASE_URL` + `ZEMTIK_OPENAI_MODEL` + `ZEMTIK_SKIP_CIRCUIT_VALIDATION` `ZEMTIK_*` env vars; integration tests (`tests/integration_proxy.rs`)
- **v0.9.0:** Tunnel Mode (`ZEMTIK_MODE=tunnel`): FORK 1 + FORK 2 passthrough + background ZK; `TunnelAuditRecord` persistence; `TunnelMatchStatus` (six variants: `Matched`, `Diverged`, `Unmatched`, `Error`, `Timeout`, `Backpressure`); dashboard endpoints (`/tunnel/audit`, `/tunnel/summary`)
- **v0.9.1:** `src/startup.rs` (Postgres column/row validation, ZK tools detection, `example_prompts` warnings, JSONL event log); `ZEMTIK_SKIP_DB_VALIDATION` + `ZEMTIK_VALIDATE_ONLY` `ZEMTIK_*` env vars; `ZemtikErrorCode` enum (`NoTableIdentified`, `StreamingNotSupported`, `InvalidRequest`, `QueryFailed`); streaming guard; `/health` `schema_validation` object; security fixes S1 (`danger_accept_invalid_certs` removed), S2 (`is_safe_identifier` on schema keys), S3 (Postgres errors suppressed from HTTP responses)
- **v0.10.0:** Hybrid query rewriter (`ZEMTIK_QUERY_REWRITER`): deterministic multi-turn resolution + LLM fallback; per-table `query_rewriting` flag; receipts DB v6 migration (`rewrite_method`, `rewritten_query` columns)
- **v0.11.0:** General Passthrough lane (`ZEMTIK_GENERAL_PASSTHROUGH`): non-data queries forwarded to OpenAI with receipt and `zemtik_meta` block; `ZEMTIK_GENERAL_MAX_RPM` rate limiter; `X-Zemtik-Engine` response header on all lanes
- **v0.13.0:** MCP Attestation Proxy (`src/mcp_proxy.rs`, `src/mcp_auth.rs`, `src/mcp_tools.rs`): wraps every MCP tool call with ZK-backed attestation; stdio transport (`zemtik mcp`, Claude Desktop) and Streamable HTTP transport (`zemtik mcp-serve`, `:4001`); `McpAuditRecord` persistence in `mcp_audit.db`; `ZEMTIK_MCP_MODE=tunnel|governed`; built-in tools (`zemtik_fetch`, `zemtik_read_file`) with path/domain allowlists; dynamic tool registration via `mcp_tools.json`
- **v0.13.2:** `evidence_version: 3`; `human_summary` and `checks_performed` fields on `EvidencePack`; `evidence_summary()` helper with shared const check names; AVG composite path gets distinct human_summary (two ZK circuits + attestation) and 11-item checks list (SUM circuit: intent + schema + sign + commit + prove + verify; COUNT circuit: sign + commit + prove + verify; division attestation)
- **v0.13.4:** `evidence_json TEXT` column in receipts DB (migration v9) — full serialized `EvidencePack` stored per receipt; `/receipts` list page (100 most recent, "Showing N of M total" banner, engine badges, thousands-separated aggregates, links to detail); `/verify/{id}` rewritten to render from `evidence_json` (aggregate with thousands separator, table from `human_summary`, `human_summary` narrative, `checks_performed` ordered list, `attestation_hash`, collapsible JSON accordion, back-link to `/receipts`); falls back to ZK bundle for pre-v9 receipts; `count_receipts()` and `update_evidence_json()` added to `receipts.rs`
- **v0.14.0:** Anonymizer v1 (`src/anonymizer.rs`, `src/entity_hashes.rs`, `sidecar/`): PII tokenization pipeline; `VaultStore` (in-memory session vault + TTL eviction); `[[Z:xxxx:n]]` token format; gRPC sidecar (GLiNER + Presidio) with regex fallback; multimodal message support (content-parts arrays); `zemtik_meta.anonymizer` block on all proxy paths; `/v1/anonymize/preview` debug endpoint; `ZEMTIK_ANONYMIZER_*` env vars

---

## The Problem Zemtik Solves

Financial institutions accumulate petabytes of transaction data that could generate competitive intelligence through AI analysis. The obstacle is contractual, regulatory, and fiduciary: raw ledger data cannot leave the enterprise perimeter. Sending individual transactions to a third-party LLM violates data residency rules, client confidentiality agreements, and in many jurisdictions, financial privacy law.

Existing workarounds (on-premises LLMs, data anonymization, synthetic data) involve substantial infrastructure cost, accuracy loss, or both.

Zemtik takes a different approach: **compute the answer locally, prove the computation was honest (or attest it on a lighter path), and send only the aggregate and provenance metadata to the LLM.**

---

## Core Guarantee

> **Zero raw transaction rows are transmitted to OpenAI at any point in the pipeline.**

What reaches the model is a deliberately small JSON summary: at minimum the aggregate metric, the category or table label, and a provenance tag (`ZEMTIK_VALID_ZK_PROOF` on the ZK path, `ZEMTIK_FAST_LANE_ATTESTATION` on FastLane). The proxy **merges a top-level `evidence` object** into the Chat Completions JSON returned to the client (serialized `EvidencePack` plus `engine` and `intent` summaries for tooling). The substituted user message to OpenAI still carries the same aggregate payload as before. None of these structures contain row-level ledger fields.

The **FastLane** path signs results with Ed25519 (RFC 8032) over a SHA-256 commitment of the query descriptor and aggregate. It is gated to non-critical tables by policy in `schema_config.json`. The ZK SlowLane was removed in v0.25.0 — all routes now use FastLane.

---

## Architecture Overview (FastLane — v0.25.0+)

> **Note:** ZK SlowLane removed in v0.25.0. All routes use FastLane. Diagram below reflects current architecture.

The diagram below is the trust boundary for all queries (v0.25.0+): aggregates are computed locally and attested with Ed25519 before being forwarded.

```mermaid
flowchart LR
    subgraph perimeter["Bank Perimeter"]
        DB["Transaction DB\n(SQLite or Supabase)"]
        KMS["Bank KMS\nEd25519 (RFC 8032)\ned25519_dalek"]
        FastLane["DB aggregate\nSUM or COUNT\nAttestation: SHA-256 payload\n→ Ed25519 sign"]
        DB -->|"aggregate + row_count only"| FastLane
        FastLane --> KMS
    end

    FastLane -->|"aggregate + attestation_hash\ndata_exfiltrated: 0"| OpenAI

    OpenAI["OpenAI API\nChat Completions\n{ category, total, data_provenance }"]

    style perimeter fill:#f0f4ff,stroke:#4a6fa5,stroke-width:2px
    style FastLane fill:#e8f0e8,stroke:#3a7a3a,stroke-width:1px
```

---

## Operational Modes

| Mode | Command | Role |
|------|---------|------|
| CLI pipeline | `cargo run` (default) | One-shot demo: seed 500 txs → batch sign → FastLane attestation → OpenAI |
| Proxy | `cargo run -- proxy` | Axum server (default `:4000`): intercepts `POST /v1/chat/completions`, runs intent → router → FastLane; receipt recording always-on |
| Verify | `cargo run -- verify <bundle.zip>` | Offline bundle verification (ZK bundles from pre-v0.25.0; removed `bb verify` in v0.25.0) |
| List | `cargo run -- list` | Prints recent rows from `~/.zemtik/receipts.db` (includes `intent_confidence` where present) |
| List-tunnel | `cargo run -- list-tunnel` | Prints recent tunnel audit records from `~/.zemtik/tunnel_audit.db` |
| Tunnel proxy | `ZEMTIK_MODE=tunnel cargo run -- proxy` | Transparent passthrough proxy: FORK 1 forwards all traffic unmodified; FORK 2 runs FastLane verification in background and logs `TunnelAuditRecord` |
| MCP stdio | `cargo run -- mcp` | MCP attestation proxy over stdio; integrates with Claude Desktop; wraps every tool call with ZK attestation; logs `McpAuditRecord` to `mcp_audit.db` |
| MCP HTTP | `cargo run -- mcp-serve` | MCP attestation HTTP server on `:4001` (Streamable HTTP transport) for IDE/CI integrations |
| List-mcp | `cargo run -- list-mcp` | Prints recent MCP audit records from `~/.zemtik/mcp_audit.db` |
| Receipt list | `zemtik receipt list [--limit N]` | Prints table of closed sessions from `receipts.db` |
| Receipt verify | `zemtik receipt verify <session_id>` | Validates provider counts, leaf hashes, Merkle root, and Ed25519 signature; exits 0 (VERIFIED) or 1 (ERROR) |

External toolchain on PATH: **Noir** `nargo` and **Barretenberg** `bb` removed in v0.25.0. No external ZK tools required.

---

## Proxy Data Flow (v0.3+)

Natural-language prompts are interpreted **without calling an LLM** for routing. v0.4.0 adds an embedding-based matcher; v0.3.0 regex logic remains available as fallback.

```mermaid
flowchart TD
    POST["POST /v1/chat/completions\n(user prompt)"]
    POST --> IntentBackend

    subgraph intent["Intent Extraction  (src/intent.rs — no LLM)"]
        IntentBackend{{"ZEMTIK_INTENT_BACKEND?"}}
        Embed["EmbeddingBackend\nBGE-small-en ONNX\ncosine similarity"]
        Regex["RegexBackend\nkeyword/substring\n(fallback)"]
        TimeParser["DeterministicTimeParser\n(src/time_parser.rs)"]
        IntentBackend -->|embed| Embed
        IntentBackend -->|regex| Regex
        Embed --> TimeParser
        Regex --> TimeParser
    end

    TimeParser --> Router

    subgraph routing["Routing  (src/router.rs)"]
        Router{{"schema_config.json\nsensitivity?"}}
    end

    Router -->|"low"| FastLane
    Router -->|"critical or unknown\n(fail-secure → FastLane; ZK SlowLane removed v0.25.0)"| FastLane

    subgraph fl["FastLane  (src/engine_fast.rs)"]
        FastLane["DB aggregate\nSUM or COUNT\n(SQLite or Supabase)"]
        Attest["Ed25519 attestation\n(RFC 8032, ed25519_dalek)\nattestation_hash"]
        FastLane --> Attest
    end

    Attest -->|"aggregate + attestation_hash\ndata_exfiltrated: 0"| OpenAI
    OpenAI["OpenAI API\ngpt-5.4-nano"]
```

**Configuration:** `schema_config.json` lives at `~/.zemtik/schema_config.json` in normal deployments; `schema_config.example.json` is the template. Embedding mode expects each table to include `description` and `example_prompts`; missing fields warn and fall back to `RegexBackend`.

**Environment (intent):** `ZEMTIK_INTENT_BACKEND` (`embed` | `regex`, case-insensitive), `ZEMTIK_INTENT_THRESHOLD` (default cosine threshold 0.65).

---

## Source Module Map (`src/`)

| Module | Responsibility |
|--------|------------------|
| `main.rs` | CLI routing: pipeline, `proxy`, `verify`, `list`, `list-tunnel`, `receipt verify <id>`, `receipt list [--limit N]`; `ZEMTIK_VALIDATE_ONLY` exit path |
| `proxy.rs` | HTTP proxy, FastLane / ZK dispatch, receipt headers; `GET /receipt/status` and `GET /receipt/latest` routes wired in standard mode |
| `intent.rs` | `IntentBackend` trait, `RegexBackend`, dispatch to embed backend |
| `intent_embed.rs` | `EmbeddingBackend`, schema index, cosine match |
| `time_parser.rs` | `DeterministicTimeParser` (quarters, FY, months, relative, YTD, etc.) |
| `router.rs` | Routing decision from table sensitivity → `Route::FastLane` (ZK SlowLane removed v0.25.0) |
| `engine_fast.rs` | FastLane: generic `aggregate_table()` (SUM or COUNT) → `attest_fast_lane()` (`signing_version: 3`, Ed25519 RFC 8032) |
| `evidence.rs` | `EvidencePack` for both engines |
| `db.rs` | SQLite / Supabase, seeding, signing, `aggregate_table()` / `query_aggregate_table()` (generic SUM/COUNT; `sum_by_category` deprecated v0.7.0), category codes for circuit |
| `merkle.rs` | RFC6962 Merkle tree: `session_leaf(req_hash, resp_hash) = SHA-256(0x00 \|\| req_hash \|\| resp_hash)`; `merkle_root()` (binary tree, last-leaf duplication for odd counts); `proxy_merkle_leaf()` for hashing raw request bytes |
| `proxy/session.rs` | `Session` struct (`leaves: Vec<[u8;32]>`, `anthropic_count`, `openai_count`); `SessionStore: Arc<TokioMutex<HashMap<String, Arc<TokioMutex<Session>>>>>` keyed by API key (`__global__` for unauthenticated); `record_leaf()`, `close_and_sign()`; idle timeout 30 min + max age 4h; `handle_receipt_status` (`GET /receipt/status`), `handle_receipt_latest` (`GET /receipt/latest`); `get_session_receipt_by_id`, `get_session_leaves`, `list_session_receipts`; exposed via `pub mod session_cli` in `lib.rs` |
| `prover.rs` | `nargo` / `bb` subprocess pipeline (removed in v0.25.0) |
| `verify.rs` / `bundle.rs` | Bundle ZIP + offline verification |
| `openai.rs` | Chat Completions client |
| `config.rs` | Layered config + schema load |
| `receipts.rs` | SQLite receipts ledger (CRUD + migrations: v11 adds `session_receipts` + `session_leaves` tables; v9 adds `evidence_json TEXT`; v8 `manifest_key_id`; v7 idx; v6 rewrite fields; v5 `actual_row_count`; v3 `outgoing_prompt_hash`; v2 `engine_used`, `proof_hash`, `data_exfiltrated`, `intent_confidence`); `count_receipts()` and `update_evidence_json()` added in v0.13.4 |
| `keys.rs` | Ed25519 key at `~/.zemtik/keys/bank_sk` (0600, via ed25519_dalek); used for both FastLane attestation (v0.25.0+, signing_version 3) and session receipts (HKDF-derived). BabyJubJub removed in v0.25.0. |
| `types.rs` | `IntentResult`, `Route`, `EngineResult`, `EvidencePack`, `ZemtikErrorCode`, `TunnelMatchStatus`, … |
| `audit.rs` | JSON audit records under `audit/` |
| `startup.rs` | Startup schema validation: Postgres column/row checks per table, `example_prompts` warnings, JSONL event log (ZK tools detection removed v0.25.0) |
| `tunnel.rs` | Tunnel mode: FORK 1 (transparent forward, streaming), FORK 2 (background FastLane verification), `TunnelAuditRecord` persistence, diff computation |
| `mcp_proxy.rs` | MCP attestation proxy: `run_mcp_stdio`, `run_mcp_serve`, `run_dry_run`; wraps every MCP tool call with ZK-backed attestation; `McpAuditRecord` persistence in `mcp_audit.db`; `list_mcp_audit_records`; SSRF guard (`ssrf_block_reason`, `ssrf_dns_guard`, `is_private_or_loopback`) |
| `mcp_auth.rs` | MCP bearer key validation for `/mcp/audit` and `/mcp/summary`; hard startup error if `ZEMTIK_MCP_API_KEY` unset in `mcp-serve` mode |
| `mcp_tools.rs` | Built-in MCP tool definitions (`zemtik_fetch`, `zemtik_read_file`); dynamic tool registration via `mcp_tools.json` (`ZEMTIK_MCP_TOOLS_PATH`); path and domain allowlist enforcement |
| `anonymizer.rs` | PII tokenization pipeline: `anonymize_conversation()` (gRPC sidecar + regex fallback), `VaultStore` (`HashMap<session_id, (Vault, Instant)>` + TTL eviction), `count_dropped_tokens()`, `SYSTEM_PROMPT_INJECT` constant, `AuditMeta` for `zemtik_meta.anonymizer` block |
| `entity_hashes.rs` | `ENTITY_HASHES` const table mapping entity-type strings to 4-char hex codes; `type_hash()` — canonical hash used in `[[Z:xxxx:n]]` token format; must stay in sync with `sidecar/entity_hashes.py`. **Drift risk:** these two files are manually kept in sync. TODO: add a CI test (`test_entity_hashes_match_python`) that invokes the Python sidecar to compare its mapping against `ENTITY_HASHES` and fails CI on any mismatch. |

Layered config order: defaults → `~/.zemtik/config.yaml` → env (`ZEMTIK_*`, `OPENAI_API_KEY`, `DB_BACKEND`, …) → CLI flags (`--port`). (`--circuit-dir` removed in v0.25.0.)

---

## Component Deep-Dive

### 1. Configuration and schema (`config.rs`)

Runtime paths and API keys are merged from the layers above. Proxy mode **requires** a valid `schema_config.json` so tables have sensitivity, aliases, and fiscal-year settings. The embedding backend additionally indexes human-readable `description` and `example_prompts` per table.

### 2. Intent and time (`intent.rs`, `intent_embed.rs`, `time_parser.rs`)

- **Embedding path:** Builds a fixed schema index at startup, embeds the user prompt, returns the best-matching table key with a **confidence** score (`IntentResult.confidence`). Evaluated against `eval/labeled_prompts.json` via `cargo run --bin intent-eval --features eval` (release CI gate; see CHANGELOG for accuracy thresholds).
- **Regex path:** Deterministic keyword-style matching, no ONNX.
- **Time:** Parsed from the same prompt string; unrecognized time phrases yield `TimeRangeAmbiguous` and conservative routing.

Confidence flows into `EvidencePack.zemtik_confidence` and the `receipts` table (`intent_confidence`).

### 3. Routing (`router.rs`)

Each table declares sensitivity (e.g. `critical` vs `low`). All tables use FastLane in v0.25.0+ (ZK SlowLane removed). Sensitivity field retained in `schema_config.json` for policy documentation.

### 4. FastLane (`engine_fast.rs`)

FastLane is the sub-50ms execution path for all tables (v0.25.0+; all `sensitivity` levels). It performs a direct database aggregate and attests the result with Ed25519 (RFC 8032, ed25519_dalek) — **no Noir circuit is compiled, no UltraHonk proof is generated**.

**Aggregate query.** `aggregate_table()` (SQLite) or `query_aggregate_table()` (Supabase PostgREST) runs a single SQL aggregate. The exact query shape is controlled by `TableConfig` fields: `agg_fn` (SUM or COUNT), `value_column`, `timestamp_column`, `category_column`, and `skip_client_id_filter`. Individual transaction rows are never fetched — only the final `(aggregate, row_count)` pair leaves the DB layer.

**Attestation — `attest_fast_lane()`.** Signs the aggregate with Ed25519 (RFC 8032, ed25519_dalek, v0.25.0+):

```
payload = SHA-256(
    category_name ||
    start_time_le || end_time_le ||
    aggregate_le || row_count_le || timestamp_now_le ||
    resolved_table ||
    value_column || timestamp_column || category_column_or_empty ||
    agg_fn || metric_label ||
    effective_client_id_le
)
sig = Ed25519_sign(bank_sk, payload)   // ed25519_dalek; bank_sk is Ed25519 key
attestation_hash = hex(SHA-256(sig.to_bytes()))  // SHA-256 of 64 raw sig bytes, then hex-encoded
```

`signing_version: 3` (introduced in v0.25.0) identifies Ed25519 signing. v2 (BabyJubJub, v0.7.0–v0.24.x) is retained in the DB for historical receipts. The `attestation_hash` is included in the `EvidencePack` and IS persisted to `receipts.db` via the `evidence_json` TEXT column (migration v9); the `proof_hash` column is `NULL` for all FastLane rows.

**Trust model — important limitation.** The attestation binds the aggregate to the institution's signing key and the query descriptor, but there is no circuit constraint. A malicious operator with access to `bank_sk` could call `attest_fast_lane()` with an arbitrary aggregate value without ever querying the database. FastLane is appropriate when the institution controls the Zemtik process end-to-end. (ZK SlowLane removed in v0.25.0.)

**Concurrency.** FastLane does not hold the global ZK `pipeline_lock`. Multiple FastLane requests can be served concurrently without contention.

**Database backend.** Works against both `DB_BACKEND=sqlite` (in-memory seeded ledger) and `DB_BACKEND=supabase` (PostgREST). The Supabase path uses `query_aggregate_table()`, which speaks the PostgREST HTTP protocol. `DB_BACKEND=supabase` must be set explicitly — having Supabase credentials without this env var keeps the SQLite path active (ISSUE-001 fix, v0.7.0).

### 5. The Bank Ledger (`src/db.rs`)

`DB_BACKEND` selects storage:

- **`sqlite`** (default): in-memory SQLite for development and CLI demo. FastLane uses this in local/dev mode.
- **`supabase`**: PostgreSQL via PostgREST + direct Postgres for DDL.

Production expectation: a read-only adapter to the bank’s real ledger.

**Schema (both backends):**

```sql
CREATE TABLE transactions (
    id        BIGINT PRIMARY KEY,
    client_id BIGINT NOT NULL,
    amount    BIGINT NOT NULL,    -- in USD
    category  BIGINT NOT NULL,    -- 1=Payroll, 2=AWS, 3=Coffee
    timestamp BIGINT NOT NULL     -- UNIX seconds
);
```

The POC seeds **500** transactions (10 batches × 50) for `client_id = 123` across Q1 2024. Both backends share `generate_seed_transactions()` so hashes and proofs stay reproducible.

### 6. The Bank KMS Mock (`src/db.rs`, batch signing)

Transaction batches are signed with **Ed25519** (RFC 8032, ed25519_dalek) in v0.25.0+. BabyJubJub EdDSA and Poseidon commitments were used through v0.24.x (ZK SlowLane path, now removed).

### 7. The ZK Circuits (`circuit/`) — removed in v0.25.0

> **Removed in v0.25.0.** Noir circuits and Barretenberg (`bb`) toolchain no longer required. Section kept for historical reference (v0.8.0–v0.24.x).

Mini-circuit layout (v0.8.0, historical). Three Noir packages:

| Directory | Purpose |
|-----------|---------|
| `circuit/sum/` | SUM mini-circuit — computes `SUM(amount)` per batch; used by SUM and AVG queries |
| `circuit/count/` | COUNT mini-circuit — computes `COUNT(non-null rows)` per batch; used by COUNT and AVG queries |
| `circuit/lib/` | Shared Noir library — Poseidon tree construction, EdDSA verify wrapper |

**Each mini-circuit** (Noir 1.0.0-beta.19) processes **`BATCH_COUNT` = 10** batches of **`TX_COUNT` = 50** transactions (500 rows total, padded with sentinel transactions when the actual result set is smaller). Each batch has its own Poseidon commitment and EdDSA signature (`BatchInput`).

**Public inputs (both circuits):** `target_category_hash`, `start_time`, `end_time`, `bank_pub_key_x`, `bank_pub_key_y`.  
**Private inputs:** `batches: [BatchInput; 10]` (rows + `sig_s`, `sig_r8_x`, `sig_r8_y` per batch).  
**Return value (public):** single `Field` — the aggregate across all 10 batches (total sum or total count).

Per batch: reconstruct 4-level Poseidon tree → `eddsa_verify::<PoseidonHasher>` → branchless masked accumulation over the 50 rows.

**AVG composite (historical, v0.8.0–v0.24.x):** `proxy.rs` ran the SUM circuit then COUNT circuit sequentially, computed `avg = sum / count` in Rust, and signed the triple with BabyJubJub. Removed in v0.25.0; AVG now runs via FastLane with Ed25519 attestation.

### 8. The Noir Pipeline (`src/prover.rs`) — removed in v0.25.0

> **Removed in v0.25.0.** `nargo` and `bb` no longer on PATH. Section kept for historical reference.

| Command (historical) | Purpose |
|---------|---------|
| `nargo compile` | ACIR bytecode |
| `nargo execute` | Witness + full constraint satisfaction |
| `bb prove` (UltraHonk) | ZK proof |
| `bb verify` | Verifies proof + VK |

### 9. Receipts, Bundles, and Verify (`receipts.rs`, `bundle.rs`, `verify.rs`, `merkle.rs`, `proxy/session.rs`)

ZK SlowLane (removed in v0.25.0) wrote portable ZIP bundles under `~/.zemtik/receipts/` with `manifest.json` sidecars. **`cargo run -- verify`** replays offline bundle verification (pre-v0.25.0 bundles only; `bb` removed). FastLane (v0.25.0+) does not generate ZK bundles — `attestation_hash` is stored in `receipts.db` (via the `evidence_json` column); the `proof_hash` column is `NULL` for all FastLane rows. The HTTP proxy exposes a receipt viewer route for bundle ids (see `proxy.rs`).

**Session Merkle receipts (v0.23+, always-on in standard proxy).** Every request through any proxy lane (FastLane, ZK, General, passthrough) automatically records a signed Merkle leaf into the active session. Sessions are keyed by API key (`__global__` for unauthenticated traffic). A session closes after 30 minutes of idle time or 4 hours of maximum age, at which point `close_and_sign()` computes the Merkle root and persists a `session_receipts` row to `receipts.db`.

**Leaf construction (RFC6962):**

```text
session_leaf(req_hash, resp_hash) = SHA-256(0x00 || req_hash || resp_hash)
```

`merkle_root()` builds a binary tree with last-leaf duplication for odd counts.

**Ed25519 signature payload (canonical):**

```text
merkle_root (32 bytes)
|| session_id (UUID, UTF-8)
|| leaf_count (u64 little-endian)
|| "anthropic:" (10 bytes)
|| anthropic_count (u64 little-endian)
|| "openai:" (7 bytes)
|| openai_count (u64 little-endian)
```

The signing key is derived via HKDF from `bank_sk` — no separate key file is stored.

**`receipts.db` v11 migration** adds two tables to the same DB file as ZK receipts:

```sql
CREATE TABLE session_receipts (
    session_id     TEXT PRIMARY KEY,
    merkle_root    BLOB NOT NULL,
    signature      BLOB NOT NULL,
    leaf_count     INTEGER NOT NULL,
    anthropic_count INTEGER NOT NULL DEFAULT 0,
    openai_count   INTEGER NOT NULL DEFAULT 0,
    started_at     TEXT NOT NULL,
    closed_at      TEXT NOT NULL,
    signing_key_id TEXT NOT NULL
);

CREATE TABLE session_leaves (
    session_id  TEXT NOT NULL,
    leaf_index  INTEGER NOT NULL,
    req_hash    BLOB NOT NULL,
    resp_hash   BLOB NOT NULL,
    provider    TEXT NOT NULL DEFAULT 'anthropic',
    leaf_hash   BLOB NOT NULL,
    recorded_at TEXT NOT NULL,
    PRIMARY KEY (session_id, leaf_index)
);
```

**Receipt CLI (`zemtik receipt`):**

| Subcommand | Action |
|------------|--------|
| `receipt list [--limit N]` | Prints table of closed sessions from `receipts.db` |
| `receipt verify <session_id>` | Validates provider counts, contiguous leaf indices, recomputes each leaf hash, recomputes Merkle root, verifies Ed25519 signature; exits 0 (VERIFIED) or 1 (ERROR) |

**`GET /receipt/status`** — returns current session state:

```json
{"status": "active", "session_id": "...", "leaves": 12, "anthropic_leaves": 7, "openai_leaves": 5, "started_at": "...", "proxy_uptime_secs": 3600}
```

`status` values: `"none"` (no session yet), `"waiting"` (session open, 0 leaves), `"active"` (1 or more leaves recorded).

**`GET /receipt/latest`** — returns most recently closed session receipt (HTTP 404 if no session has closed yet).

**Migration note for `ZEMTIK_MODE=receipt` users.** The dedicated Receipt mode was removed in v0.24.0. Standard proxy mode now provides equivalent coverage automatically. Clients that previously set `ZEMTIK_MODE=receipt` will receive a startup error with a migration guide on upgrade. No configuration change is required to enable receipt recording — it is always active in standard proxy mode.

### 10. Health Endpoint (`GET /health`)

Returns a JSON object with proxy status, version, and (v0.9.1+) the startup validation result:

```json
{
  "status": "ok",
  "version": "0.25.0",
  "schema_validation": {
    "status": "ok",
    "skipped": false,
    "tables": [
      { "table_key": "aws_spend", "physical_table": "aws_spend", "status": "ok",   "row_count": 500, "warnings": [] },
      { "table_key": "payroll",   "physical_table": "payroll",   "status": "warn", "row_count": 0,   "warnings": ["table is empty"] }
    ]
  },
  "anonymizer": {
    "enabled": true,
    "sidecar_addr": "http://sidecar:50051",
    "sidecar_status": "serving",
    "probe_latency_ms": 23
  }
}
```

> **Note:** `schema_validation.zk_tools` block (`{ "nargo": true, "bb": true }`) removed in v0.25.0. No ZK tools are probed at startup.

`schema_validation.skipped: true` when `ZEMTIK_SKIP_DB_VALIDATION=1` or the backend is SQLite.

The `anonymizer` block is always present. When `ZEMTIK_ANONYMIZER_ENABLED=false` (the default) it collapses to `{"enabled": false, "sidecar_status": "disabled"}` and no probe is run. When the anonymizer is enabled, a gRPC health check is performed against the sidecar at startup; `sidecar_status` reflects the result:

| `sidecar_status` | Meaning |
|---|---|
| `"serving"` | gRPC health check passed; sidecar is ready |
| `"not_serving"` | Sidecar is running but reports NOT_SERVING (model still loading) |
| `"unreachable"` | Could not connect or probe timed out (> 500 ms); regex fallback is active |
| `"disabled"` | `ZEMTIK_ANONYMIZER_ENABLED=false` — no probe was run |

The `/health` HTTP status code is not affected by sidecar state — it stays `200` as long as the database is up. A sidecar in `unreachable` state degrades to regex-only PII detection but does not prevent the proxy from serving requests (provided `ZEMTIK_ANONYMIZER_FALLBACK_REGEX=true`, which is the default).

### 11. The OpenAI Client (`src/openai.rs` and proxy injection)

**CLI pipeline** sends a JSON payload including `period_start` / `period_end` and `data_provenance: "ZEMTIK_VALID_ZK_PROOF"` (see `openai.rs`).

**Proxy FastLane** replaces the last user message with a summary that includes an **`evidence`** object: engine name, `attestation_hash`, `schema_config_hash`, aggregate, `actual_row_count`, `receipt_id`, `zemtik_confidence`, `outgoing_prompt_hash`, `evidence_version: 3`, `human_summary` (plain-language compliance narrative), `checks_performed` (ordered list of checks), and `data_exfiltrated: 0`.

**Proxy ZK slow lane (historical, removed v0.25.0):** Injected same compact summary and top-level `evidence` object (ZK `proof_hash`, `engine_used`, `intent`, `outgoing_prompt_hash`). All requests now use FastLane evidence format (`attestation_hash`, no `proof_hash`).

In all cases, individual transaction amounts, timestamps, and client identifiers stay out of the outbound LLM payload.

---

## PII Anonymizer

The anonymizer is an optional pipeline stage that pseudonymizes user input before forwarding it to the AI model, then restores original values in the model's response. It is disabled by default (`ZEMTIK_ANONYMIZER_ENABLED=false`).

### Token format

Every detected entity is replaced with a structured token:

```
[[Z:{type_hash}:{counter}]]
```

- `type_hash` — 4-hex code = `hex(SHA-256(entity_type)[0..2])`. Hardcoded in `src/entity_hashes.rs` (23 types). The Python sidecar uses `sidecar/entity_hashes.py` (canonical) and `sidecar/zemtik_entity_hashes.py` (re-export shim used by `server.py`) — all three must agree.
- `counter` — per-session monotonic integer starting at 1. The same entity within one request always gets the same counter so the model sees consistent references.

### Detection backends

```mermaid
flowchart TD
    Enabled{{"ZEMTIK_ANONYMIZER_ENABLED=true?"}}
    Enabled -->|"No"| Passthrough["Passthrough — no tokenization"]
    Enabled -->|"Yes"| gRPC["gRPC call to sidecar\n(default http://localhost:50051)"]

    gRPC -->|"Sidecar responds"| Full["GLiNER + Presidio\nAll 23 entity types"]
    gRPC -->|"Unreachable or timed out"| Fallback{{"ZEMTIK_ANONYMIZER_FALLBACK_REGEX?"}}

    Fallback -->|"true"| Regex["In-process Rust regex\n19 structured types\nNot covered: PERSON, ORG,\nLOCATION, PASSPORT"]
    Fallback -->|"false (recommended)"| Error["HTTP 503 — fail-closed\nRequest not forwarded"]

    style Passthrough fill:#f5f5f5,stroke:#aaa
    style Full fill:#e8f0e8,stroke:#3a7a3a
    style Regex fill:#fff8e1,stroke:#f9a825
    style Error fill:#fdecea,stroke:#c62828
```

**Production recommendation:** `ZEMTIK_ANONYMIZER_FALLBACK_REGEX=false`. A sidecar outage should be a visible failure, not a silent downgrade to partial detection.

### Default entity set

21 types by default (from `src/config/env.rs`). `PHONE_NUMBER` and `EMAIL_ADDRESS` are supported (entries in `entity_hashes.rs`) but excluded from the default. Override with `ZEMTIK_ANONYMIZER_ENTITY_TYPES`.

### Vault lifecycle

A fresh in-memory vault is created per request. `scopeguard::defer!` clears it immediately after the response is returned. A background task evicts any vault older than `ZEMTIK_ANONYMIZER_VAULT_TTL_SECS` (default 300s). The vault is never written to disk.

**v1 limitations:** Tokens do not persist across turns. MCP tool-result de-tokenization is not implemented. Both are planned for Phase 2.

### What pseudonymization is not

Zemtik performs **pseudonymization**, not legal anonymization. The vault holds the mapping between original values and tokens. Anyone with access to the process memory can reverse the substitution. Pseudonymized data remains personal data under GDPR Recital 26, LGPD, and equivalent laws. See `docs/FOR_LEGAL.md` and `docs/COMPLIANCE_LATAM.md`.

---

## Data Ingestion & Aggregation: From SQL to Zero-Knowledge

This section walks through exactly what happens when Zemtik processes a real query against a real database — from the SQL schema through to the payload sent to the LLM. No magic.

### Step 0: Schema Conformance

v1 requires your table to expose five columns with these exact names and types. Additional columns (PII, metadata, signatures) are harmlessly ignored.

```sql
-- Your enterprise table. Zemtik only touches the five columns below.
CREATE TABLE transactions (
    id            BIGINT PRIMARY KEY,
    client_id     BIGINT        NOT NULL,  -- tenant / cost-centre identifier
    amount        BIGINT        NOT NULL,  -- integer currency units (e.g. USD cents)
    category_name VARCHAR(93)   NOT NULL,  -- must match a key in schema_config.json
    timestamp     BIGINT        NOT NULL,  -- UNIX epoch seconds

    -- Everything below is ignored by Zemtik's query — it never appears in SELECT
    user_name     TEXT,                    -- PII: never read, never signed, never sent
    description   TEXT,                    -- free-text: same
    db_signature  TEXT                     -- your own DB-level integrity field: same
);
```

The `category_name` values must match the keys you declare in `schema_config.json`. Zemtik converts each key to a BN254 field element via `poseidon_of_string(key)` — trim + lowercase → three 31-byte chunks → `bn254::hash_3`. The Noir circuit receives this hash as a public input and uses it to filter rows without ever seeing the string itself.

**The only SQL Zemtik executes is:**

```sql
-- FastLane (aggregate only — no rows ever leave the DB layer):
-- Query shape is controlled by TableConfig: agg_fn (SUM/COUNT), value_column,
-- timestamp_column, category_column, and skip_client_id_filter.
-- Example for a SUM table with category and client_id filters:
SELECT SUM(amount), COUNT(*)
FROM   transactions
WHERE  category_name = $1          -- only when category_column is set
  AND  timestamp     >= $2         -- UNIX seconds from DeterministicTimeParser
  AND  timestamp     <= $3
  AND  client_id     = $4;         -- omitted when skip_client_id_filter=true

-- ZK SlowLane (fetches rows for private-witness construction):
SELECT amount, category_name, timestamp
FROM   transactions
WHERE  client_id = $1
ORDER  BY id
LIMIT  500;                        -- hard limit: circuit accepts exactly 500 rows
```

### Step 1 (Fast Lane) — "What is the total marketing spend last quarter?"

Concretely, this is what executes at each layer.

**1. Intent extraction** (`src/intent.rs`, `src/intent_embed.rs`)

The proxy receives `POST /v1/chat/completions` with `"content": "What is the total marketing spend last quarter?"`.

- EmbeddingBackend encodes the prompt via BGE-small-en ONNX and runs cosine similarity over the schema index.
- `DeterministicTimeParser` (`src/time_parser.rs`) extracts `"last quarter"` → Q4 2025 → `(1727740800, 1735689599)` Unix seconds.
- Returns: `IntentResult { table: "marketing", time_range: (1727740800, 1735689599), confidence: 0.89 }`

**2. Routing** (`src/router.rs`)

```rust
// schema_config.json: "marketing": { "sensitivity": "low", ... }
decide_route(&intent, &schema) // → Route::FastLane
```

**3. Database query** (`src/db.rs::aggregate_table`)

The query is built dynamically from `TableConfig` (`value_column`, `timestamp_column`, `category_column`, `agg_fn`). For a SUM table with a category column this looks like:

```sql
SELECT SUM(amount), COUNT(*)
FROM   transactions
WHERE  category_name = 'marketing'
  AND  timestamp >= 1727740800
  AND  timestamp <= 1735689599
  AND  client_id = 123;
-- → (41200000, 47)   -- $412,000.00 in cents; 47 matching rows
```

For a COUNT table with `skip_client_id_filter: true` and no `category_column` (e.g. `new_hires`), the query omits those filters and uses `COUNT(employee_id)` instead.

Individual rows, `user_name`, and `description` are **never fetched**.

**4. Attestation** (`src/engine_fast.rs::attest_fast_lane`)

```
payload = SHA-256(
  "marketing" ||
  1727740800_le || 1735689599_le ||
  41200000_le || 47_le || now_le ||
  "transactions" ||
  "amount" || "timestamp" || "category" ||
  "SUM" || "total spend" ||
  123_le
)
  → 32-byte payload hash

sig = Ed25519_sign(bank_sk, payload)   // ed25519_dalek (RFC 8032)
attestation_hash = hex(SHA-256(sig.to_bytes()))  // SHA-256 of 64 raw sig bytes, then hex-encoded
```

**5. OpenAI payload (what actually crosses the perimeter)**

```json
{
  "role": "user",
  "content": "The verified aggregate for marketing (Q4 2025) is $412,000.\nEvidence: { \"engine\": \"fastlane\", \"aggregate\": 412000, \"row_count\": 47, \"data_exfiltrated\": 0, \"attestation_hash\": \"a3f9...\" }"
}
```

What is **not** in the payload: no `user_name`, no individual transaction amounts, no timestamps, no account identifiers.

Total latency: **< 50 ms**.

---

### Step 2 (ZK SlowLane — removed in v0.25.0) — "What is the total payroll this quarter?"

> **Removed in v0.25.0.** `critical`-sensitivity tables now route to FastLane with Ed25519 attestation. Section kept as historical reference for v0.8.0–v0.24.x.

**1. Intent + routing (historical)**

Same extraction as above. `schema_config.json` had `"payroll": { "sensitivity": "critical" }`.

```rust
decide_route(&intent, &schema) // → Route::ZkSlowLane  (historical; now → Route::FastLane)
```

**2. Fetch private witnesses** (`src/db.rs::query_transactions`)

```sql
SELECT amount, category_name, timestamp
FROM   transactions
WHERE  client_id = 123
ORDER  BY id
LIMIT  500;
-- Returns up to 500 rows — the hard circuit limit.
-- If your query window contains > 500 rows the pipeline will error.
-- See SCALING.md for the production multi-batch path.
```

Rows stay **inside the Rust process** as in-memory structs. They are private witnesses — never written to disk, never sent over the network.

**3. Category hash** (`src/db.rs::poseidon_of_string`)

```
"payroll"
  → trim + lowercase → b"payroll" (7 bytes)
  → zero-pad to 3 × 31-byte chunks: [chunk0=b"payroll\x00...", chunk1=0, chunk2=0]
  → bn254::hash_3([chunk0, chunk1, chunk2])
  → Field(0x1d3f...)   ← target_category_hash (PUBLIC input to circuit)
```

**4. Batch signing** — 500 rows → 10 batches of 50 (`src/db.rs::sign_transaction_batches`)

For each batch:

```
L1: hash_3([amount_i, category_hash_i, timestamp_i])  × 50 rows
L2: hash_5([L1[0..4]]),  hash_5([L1[5..9]]),  …       × 10
L3: hash_5([L2[0..4]]),  hash_5([L2[5..9]])            × 2
L4: hash_2([L3[0], L3[1]])                             → batch_commitment

sig = EdDSA_sign(bank_sk, batch_commitment)
    → (sig_s, sig_r8_x, sig_r8_y)
```

**5. Witness file** (`src/prover.rs::generate_batched_prover_toml`) — written to a temp run directory, never persisted to `~/.zemtik/`

```toml
# Public inputs — visible to the verifier
target_category_hash = "8029374..."
start_time           = "1735689600"
end_time             = "1743465599"
bank_pub_key_x       = "11559732..."
bank_pub_key_y       = "17671386..."

# Private inputs — hidden from the verifier, never leave the process
[[batches]]
sig_s    = "2819374..."
sig_r8_x = "9182736..."
sig_r8_y = "1029384..."

[[batches.transactions]]
amount    = "12500000"    # $125,000.00 in cents
category  = "8029374..."  # poseidon_of_string("payroll") — same as target
timestamp = "1735689601"

[[batches.transactions]]
amount    = "7500000"     # $75,000.00
category  = "8029374..."
timestamp = "1735689602"
# ... 48 more rows in this batch; 9 more batches follow
```

**6. Noir circuit** (`circuit/src/main.nr`)

For each of the 10 batches, `process_batch()`:

1. Rebuilds the identical 4-level Poseidon commitment tree from the private transaction rows.
2. Runs `assert(eddsa_verify(bank_pub_key_x, bank_pub_key_y, sig_s, sig_r8_x, sig_r8_y, batch_commitment))`. If the data was tampered with, this assertion fails and no valid witness exists.
3. Accumulates a branchless masked sum:
   ```noir
   total += if (tx.category == target_category_hash)
               & (tx.timestamp >= start_time)
               & (tx.timestamp <= end_time)
            { tx.amount as Field } else { 0 };
   ```

`main()` sums the 10 partial aggregates and returns a single public `Field`.

**7. Proof generation**

```bash
nargo execute   # constraint check + witness; returns aggregate as hex
bb prove        # UltraHonk proof (728k gates, ~17s on CPU)
bb verify       # local soundness check before forwarding to OpenAI
```

**8. OpenAI payload (what actually crosses the perimeter)**

```json
{
  "role": "user",
  "content": "The ZK-verified aggregate for payroll (Q1 2025) is $4,250,000.\nEvidence: { \"engine\": \"zk_slowlane\", \"aggregate\": 4250000, \"data_exfiltrated\": 0, \"proof_hash\": \"7c3a...\" }"
}
```

> **Historical (v0.8.0–v0.24.x).** In v0.25.0+, `engine` is `"fastlane"` and `attestation_hash` replaces `proof_hash`.

**What the verifier (and OpenAI) learns:** the aggregate ($4,250,000), the category name, the time range, and the proof hash. **What stays private:** every individual payroll amount, every employee's `user_name`, every transaction timestamp, the batch signatures, and the private key.

---

### Step 3: Database Connectivity — What "Supabase" Actually Means

Zemtik v1 supports two `DB_BACKEND` values:

| `DB_BACKEND` | What it connects to | Use case |
|---|---|---|
| `sqlite` (default) | In-memory SQLite seeded with 500 demo rows | Local development, CLI demo |
| `supabase` | Your PostgreSQL via PostgREST REST API | Integration testing, early production |

**`DB_BACKEND=supabase` is not a raw Postgres connection.** It speaks the PostgREST HTTP protocol. Required env vars:

```bash
SUPABASE_URL=https://your-project.supabase.co   # PostgREST base URL
SUPABASE_SERVICE_KEY=eyJhbGci...                # Service-role JWT (Supabase dashboard → Settings → API)
```

If you are running your own Postgres (not Supabase), you need PostgREST deployed in front of it. The Zemtik Rust process never opens a raw Postgres socket in v1.

**Schema conformance:** The five required columns (`id`, `client_id`, `amount`, `category_name`, `timestamp`) must exist with those exact names. Zemtik does not do schema introspection or column aliasing. If your table uses `category_code` instead of `category_name`, you must add the column or rename it before connecting.

> **Roadmap:** A native `sqlx`-based Postgres connector (`DB_BACKEND=postgres`) that accepts a `DATABASE_URL` and a column-mapping config is planned for v2. Until then, self-hosted PostgREST is the integration path for non-Supabase deployments.

---

## Data Flow: CLI Pipeline (Default `cargo run`)

```
1. `AppConfig::load()` (config layers + paths)

2. `db::init_db()` → `query_transactions(client 123)` → 500 rows, 10 batches of 50

3. `keys::load_or_generate_key()`

4. `db::sign_transaction_batches()` (Ed25519 per batch; BabyJubJub removed v0.25.0)

5. `prover::generate_batched_prover_toml()`

6. `prover::compile_circuit()` (cached)

7. `prover::execute_circuit()` (constraint check + aggregate)

8. `prover::generate_proof()` + `prover::verify_proof()` (UltraHonk, CRS-dependent)

9. `bundle::generate_bundle()` + `receipts::insert_receipt()` when fully verifiable

10. `openai::query_openai(...)` (aggregate-only payload)

11. `audit::write_audit_record(...)`
```

Proxy mode replaces steps 2–10 with: **parse Chat Completions body → intent → router →** either FastLane handler or the same ZK pipeline as above keyed off extracted `IntentResult` (category + time range).

---

## Cryptographic Security Properties

### Soundness (ZK path)

A dishonest prover cannot forge a valid proof for a wrong aggregate without breaking the signature assumption on the Poseidon commitment: the witness must match a bank-signed message hash.

### Zero-knowledge

The proof reveals nothing about private rows beyond what public inputs and the aggregate imply.

### Completeness

Honest prover with valid signed data matching public inputs can produce a witness; proof generation additionally requires a sufficient CRS / `bb` environment.

### FastLane caveat

FastLane provides an Ed25519 (RFC 8032) attestation over the `(aggregate, query_descriptor)` pair — **not** a Zero-Knowledge proof. Key differences from the ZK path (historical; ZK SlowLane removed v0.25.0):

- **No circuit constraint.** There is no mathematical statement that the prover must satisfy. A malicious operator with the signing key could produce a valid attestation for an arbitrary aggregate without querying the database.
- **No offline verification.** FastLane responses cannot be independently verified with `bb verify`. An auditor can confirm the `attestation_hash` was produced by the institution's key, but cannot prove the aggregate was derived from real database rows.
- **Appropriate use.** FastLane is acceptable when the institution trusts its own Zemtik deployment end-to-end. All tables use FastLane in v0.25.0+.

Policy (`schema_config.json` `"sensitivity"` field) controls table configuration. All routes use FastLane in v0.25.0+ (ZK SlowLane removed).

---

## Technology Stack

| Component | Technology | Notes |
|-----------|------------|--------|
| ZK circuit | Noir | removed in v0.25.0 (was 1.0.0-beta.19) |
| Proof system | Barretenberg UltraHonk | removed in v0.25.0 |
| EdDSA (Noir) | noir-lang/eddsa | removed in v0.25.0 |
| Orchestrator | Rust | edition 2021 |
| DB | rusqlite / Supabase | `DB_BACKEND` |
| Signing | ed25519_dalek (RFC 8032) | FastLane attestation + session receipts; babyjubjub-rs removed v0.25.0 |
| HTTP | axum, reqwest | Proxy + OpenAI |
| Intent (embed) | fastembed 5, BGE-small-en ONNX | Optional feature `embed`; `regex-only` build skips |
| Eval | `intent-eval` binary | Feature `eval`; labeled prompts in `eval/labeled_prompts.json` |

---

## Known Limitations

1. **CRS / proof generation (historical, removed v0.25.0):** The full 500-transaction circuit (10 signed batches) was large; local SRS was sometimes insufficient for `bb prove`. `nargo`/`bb` no longer required.

2. **Deterministic demo key:** Bank key is generated or loaded from disk for demos; production should use an HSM or KMS.

3. **Fixed batch geometry (historical, removed v0.25.0):** `TX_COUNT` and `BATCH_COUNT` were compile-time constants (50 × 10 = 500 rows). FastLane has no fixed row geometry.

4. **Query expressiveness:** FastLane supports SUM and COUNT only. AVG was removed in v0.25.0 (caused startup Exit 1 when `agg_fn=AVG` is in schema_config.json). MIN/MAX, GROUP BY, and multi-table JOINs are not supported.

5. **Public inputs sidecar (historical, removed v0.25.0):** Human-readable metadata in ZK bundles was not committed inside the circuit. FastLane uses `attestation_hash` in `receipts.db` instead.

6. **`bb verify` process cleanup (historical, removed v0.25.0):** `ZEMTIK_VERIFY_TIMEOUT_SECS` bounded `bb verify` wait time. `bb` removed in v0.25.0.

7. **Universal category hash (historical, removed v0.25.0):** The circuit used Poseidon BN254 hash of table key. FastLane uses SHA-256 of query descriptor instead.

8. **FastLane data source:** FastLane supports two backends. With `DB_BACKEND=sqlite` (default), it queries the in-memory seeded SQLite ledger via `aggregate_table()`. With `DB_BACKEND=supabase` (and `SUPABASE_URL` + `SUPABASE_SERVICE_KEY` set), it queries PostgREST via `query_aggregate_table()` and signs the aggregate. The Supabase path is now fully generic (SUM/COUNT, any table) as of v0.7.0. Note: `DB_BACKEND=supabase` must be set explicitly — having Supabase credentials without this env var keeps the SQLite path active (ISSUE-001 fix, v0.7.0).

9. **Embedding model:** First proxy start may download ~130MB ONNX to `~/.zemtik/models/`; air-gapped deploys can set `ZEMTIK_INTENT_BACKEND=regex`.

---

## Startup Validation (v0.9.1)

`src/startup.rs::run_startup_validation()` runs once at proxy startup (before accepting requests) and exposes results via `/health`. It is non-blocking — warnings do not prevent the server from starting.

```mermaid
flowchart TD
    Start["run_startup_validation()\nsrc/startup.rs"]
    Start --> SkipCheck{{"ZEMTIK_SKIP_DB_VALIDATION\nor DB_BACKEND != supabase?"}}
    SkipCheck -->|yes| Skipped["Return SchemaValidationResult\n(skipped: true)"]
    SkipCheck -->|no| ZKTools

    ZKTools["ZK tools probe removed in v0.25.0\n(nargo/bb no longer required)"]
    ZKTools --> ExPrompts

    ExPrompts["Warn: tables without\nexample_prompts\n(embedding fallback risk)"]
    ExPrompts --> DBCheck

    DBCheck{{"DATABASE_URL\nset?"}}
    DBCheck -->|no| NoURL["Warn, return partial result\n(no Postgres checks)"]
    DBCheck -->|yes| ForEach

    ForEach["For each table in schema_config.json"]
    ForEach --> Validate["is_safe_identifier(physical_table)\n(SQL injection guard)"]
    Validate --> Connect["Connect Postgres\n500ms timeout"]
    Connect --> Count["SELECT COUNT\n500ms timeout"]
    Count --> Result["TableValidationResult\n{status, row_count, warnings}"]
    Result --> ForEach

    ForEach -->|"all done"| Print["Print validation block\n[ZEMTIK] Schema validation..."]
    Print --> JSONL["Append to\n~/.zemtik/startup_events.jsonl"]
    JSONL --> Return["Return SchemaValidationResult\n→ ProxyState → /health"]
```

**Skip paths:** `ZEMTIK_SKIP_DB_VALIDATION=1` skips all validation (required in Docker and integration tests where Postgres is unavailable). Non-Supabase backends (SQLite) skip automatically.

**`ZEMTIK_VALIDATE_ONLY=1`:** Runs the full startup validation, prints results, then exits with code `0` (all OK) or `1` (any warnings). Analogous to `nginx -t` — useful for pre-deployment config verification.

---

## Structured Error Codes (v0.9.1)

All proxy error responses (`4xx` / `5xx`) include a structured body:

```json
{
  "error": {
    "type": "zemtik_intent_error",
    "code": "NoTableIdentified",
    "message": "Could not identify a target table from the prompt.",
    "hint": "Check that schema_config.json has a table matching your query.",
    "doc_url": "https://github.com/.../docs/TROUBLESHOOTING.md"
  }
}
```

| Code | HTTP | Trigger | `type` |
|------|------|---------|--------|
| `StreamingNotSupported` | 400 | `stream: true` in standard proxy mode | `zemtik_config_error` |
| `InvalidRequest` | 400 | Empty or unreadable user message | `zemtik_config_error` |
| `NoTableIdentified` | 400 | Intent extraction returns no table | `zemtik_intent_error` |
| `QueryFailed` | 500 | Database query error | `zemtik_db_error` |

Raw Postgres error strings are **never** included in HTTP responses (S3 fix). Server-side errors are logged to stderr; the response body says "check server logs" with a link to `TROUBLESHOOTING.md`.

**Streaming note:** `stream: true` in standard mode returns HTTP 400 with `StreamingNotSupported`. Tunnel mode is excluded from this guard — it forwards streaming requests (including SSE) to OpenAI unmodified via FORK 1.

---

## Security Boundaries

| Boundary | Enforcement |
|----------|-------------|
| Inbound SQL identifiers | `is_safe_identifier()` — `[a-zA-Z_][a-zA-Z0-9_]*`, max 63 chars |
| Outbound SSRF (MCP fetch) | `ssrf_block_reason()` (sync) + `ssrf_dns_guard()` (async DNS pin) |
| MCP audit endpoints | Bearer key (`ZEMTIK_MCP_API_KEY`), hard startup error if unset in `mcp-serve` mode |
| Tunnel audit endpoints | Bearer key (`ZEMTIK_DASHBOARD_API_KEY`) |
| Proxy API key | `ZEMTIK_PROXY_API_KEY` required; gates all inbound requests |
| ZK proof verification | `bb verify` removed in v0.25.0 (`ZEMTIK_VERIFY_TIMEOUT_SECS` env var also removed) |
| PII anonymization | Sidecar gRPC + regex fallback; vault cleared per-request + TTL eviction |

---

## Security Hardening (v0.9.1)

Three security fixes landed in v0.9.1:

- **S1 — TLS verification restored (`src/db.rs`):** `danger_accept_invalid_certs(true)` was removed from the Supabase client in `ensure_supabase_table()`. Supabase uses valid CA-signed certificates; the prior bypass created a MitM window for anyone on the network path.
- **S2 — SQL identifier validation on schema keys (`src/config.rs`):** `is_safe_identifier()` (now `pub(crate)`) is applied to all `schema_config.json` table keys during `validate_schema_config()` at startup, not just to column names. A malformed key such as `"aws; DROP TABLE transactions--"` is rejected before it can reach a SQL query.
- **S3 — No raw Postgres errors in HTTP responses (`src/proxy.rs`):** Database errors caught by the proxy are logged to stderr with full detail; the HTTP response body contains only a generic `QueryFailed` code and a doc link. No raw `pq: ...` or driver error strings are exposed to callers.

---

## CI/CD Pipeline

```mermaid
flowchart TD
    subgraph ci["ci.yml — every push / PR"]
        Tests["cargo test\n--no-default-features --features regex-only\nZEMTIK_SKIP_CIRCUIT_VALIDATION=1\nZEMTIK_SKIP_DB_VALIDATION=1"]
        Tunnel["cargo test --test integration_tunnel\n--no-default-features --features regex-only\nZEMTIK_SKIP_CIRCUIT_VALIDATION=1"]
        Docker["Docker build\nlinux/amd64\n(smoke test, no push)"]
        Clippy["cargo clippy\n-D warnings"]
        Tests & Tunnel & Docker & Clippy
    end

    subgraph release["release.yml — on tag v*"]
        Eval["Intent eval gate\ncargo run --bin intent-eval\n≥95% accuracy required"]
        Build["Cross-compile\nx86_64-linux\naarch64-darwin"]
        DockerPush["Docker build + push\nGHCR multi-arch\nlinux/amd64 + linux/arm64"]
        Release["GitHub Release\nauto release notes\npre-release if tag contains '-'"]
        Eval --> Build
        Eval --> DockerPush
        Build --> Release
    end
```

Postgres 16 service container is available in CI for future DB integration tests. `ZEMTIK_SKIP_DB_VALIDATION=1` is set in all test jobs to skip startup schema validation when `DATABASE_URL` is absent.

---

## Running the POC

```bash
# Prerequisites: nargo 1.0.0-beta.19, bb v4 (UltraHonk), Rust stable
cp .env.example .env
# Set OPENAI_API_KEY in .env or ~/.zemtik/config.yaml

cargo build --release

# Default: full CLI ZK pipeline (500 txs, Q1 2024, aws_spend category)
cargo run

# OpenAI-compatible proxy (needs ~/.zemtik/schema_config.json)
cargo run -- proxy

# Offline bundle check
cargo run -- verify path/to/bundle.zip

# Receipt ledger
cargo run -- list
```

**Typical CLI output shape:** `[DB]` ledger init, `[KMS]` batch signing, `[NOIR]` compile/execute, optional `[NOIR] Generating UltraHonk proof (bb v4, CRS auto-download)...`, `[AI]` with aggregate-only payload and `Raw rows sent to OpenAI: 0`.

For supported natural-language patterns in proxy mode, see `docs/SUPPORTED_QUERIES.md`.

---

## Stable API Surface

The following items are stable across patch and minor releases of `zemtik-core`. They are re-exported from the crate root and documented via `cargo doc --no-deps`.

### Entry points

| Symbol | Signature | Notes |
|--------|-----------|-------|
| `build_proxy_router` | `async fn(AppConfig) -> Result<axum::Router, ZemtikError>` | Build Axum router; use in tests to avoid binding a real port |
| `run_proxy` | `async fn(AppConfig) -> Result<(), ZemtikError>` | Bind + serve; one-shot proxy startup |

### Configuration

| Symbol | Kind | Notes |
|--------|------|-------|
| `AppConfig` | `struct` (`#[non_exhaustive]`) | Full resolved config; construct via `load_from_sources` or `AppConfig::default()` |
| `ZemtikMode` | `enum` | `Standard` \| `Tunnel` (v0.24.0: `Receipt` variant removed) |
| `SchemaConfig` | `struct` | Loaded from `schema_config.json` |
| `TableConfig` | `struct` | Per-table sensitivity + routing config |
| `AggFn` | `enum` | `Sum` \| `Count` \| `Avg` |
| `load_from_sources` | `fn` | Build `AppConfig` from YAML + env + CLI args |

### Types

| Symbol | Kind | Notes |
|--------|------|-------|
| `ZemtikError` | `struct` | Opaque error wrapping internal `anyhow::Error` |
| `EvidencePack` | `struct` | Attestation/proof bundle returned per request |
| `EngineResult` | `enum` | `Ok(FastLaneResult)` (ZkProof variant removed v0.25.0) |
| `FastLaneResult` | `struct` | Ed25519 attestation output (signing_version 3) |
| `IntentResult` | `struct` | Table match + confidence score |
| `Route` | `enum` | Routing decision for a request |
| `AuditRecord` | `struct` | Proxy request audit entry |
| `Transaction` | `struct` | Seeded financial transaction row |
| `TunnelAuditRecord` | `struct` | Tunnel mode comparison audit entry |
| `McpAuditRecord` | `struct` | MCP attestation audit entry |

Items marked `#[doc(hidden)]` are **internal** and may change without notice in any release. Do not depend on them from external crates.

---

## Semver Policy

- **Patch** (`0.x.y → 0.x.z`): bug fixes only, no API changes.
- **Minor** (`0.x → 0.x+1`): additive changes to the stable surface. New fields on `#[non_exhaustive]` structs, new enum variants on non-exhaustive enums, new re-exports. Existing stable items unchanged.
- **Major** (`0.x → 1.0`): breaking changes to the stable surface. Will include migration notes.

## Transitive Stable Dependencies

`build_proxy_router` returns `axum::Router`, making `axum` an effective part of the semver contract. The crate targets `axum 0.7.x`. If axum introduces breaking changes we will bump our minor version and document the required axum version in the changelog.
