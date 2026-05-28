# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Communication style

If the `caveman` skill is listed in available skills, invoke it with the Skill tool at
the start of EVERY session before doing anything else. Caveman mode must stay active for
the entire session.

## Skill routing

When the user's request matches an available skill, ALWAYS invoke it using the Skill
tool as your FIRST action. Do NOT answer directly, do NOT use other tools first.
The skill has specialized workflows that produce better results than ad-hoc answers.

Key routing rules:
- Product ideas, "is this worth building", brainstorming → invoke office-hours
- Bugs, errors, "why is this broken", 500 errors → invoke investigate
- Ship, deploy, push, create PR → invoke ship
- QA, test the site, find bugs → invoke qa
- Code review, check my diff → invoke review
- Update docs after shipping → invoke document-release
- Weekly retro → invoke retro
- Design system, brand → invoke design-consultation
- Visual audit, design polish → invoke design-review
- Architecture review → invoke plan-eng-review
- Write Rust code → invoke rust-best-practices
- Write zk circuits in Noir - → invoke noir-idioms

## Testing conventions

Write tests in the `tests/` directory, not inline in `src/`. Inline `#[cfg(test)]` modules are only acceptable when tests must access private functions or types that cannot be exposed. In all other cases, add tests to the appropriate `tests/test_<module>.rs` file (or create one if it doesn't exist). New test files follow the naming convention `test_<module>.rs` and import via `use zemtik::<module>::<item>`.

Integration tests live in `tests/integration_proxy.rs` (proxy/FastLane/ZK routing, CORS, `/health`) and `tests/integration_tunnel.rs` (tunnel mode: FORK 1 passthrough, FORK 2 background verification, audit endpoints, match status, dashboard auth). Both spin up the full Axum router with a mock OpenAI server and require `ZEMTIK_SKIP_CIRCUIT_VALIDATION=1`. Run them with `cargo test --test integration_proxy` and `cargo test --test integration_tunnel`.

## Commands

```bash
# Build
cargo build --release

# Run (CLI pipeline mode — default)
cargo run

# Run proxy mode (OpenAI-compatible HTTP server on :4000)
cargo run -- proxy

# Verify a proof bundle offline
cargo run -- verify <bundle.zip>

# List recent receipts
cargo run -- list

# List recent tunnel audit records (tunnel mode only)
cargo run -- list-tunnel

# Run MCP attestation proxy (stdio, for Claude Desktop)
cargo run -- mcp

# Run MCP attestation HTTP server on :4001 (Streamable HTTP transport)
cargo run -- mcp-serve

# List recent MCP audit records
cargo run -- list-mcp

# Tests
cargo test

# Install binary to ~/.local/bin and set up ~/.zemtik/
./install.sh
```

External tools required on PATH: none for v0.25.0+ (`nargo` and `bb` removed in v0.25.0).

## Architecture

Zemtik Core is a **Rust middleware** that enforces Ed25519-attested aggregate-only data access before allowing LLM queries (ZK SlowLane removed in v0.25.0). It runs in three modes:

| Mode | Entry point | What it does |
|------|-------------|--------------|
| CLI pipeline | `cargo run` | One-shot: seed 500 txs → sign → prove → verify → call OpenAI |
| Proxy | `cargo run -- proxy` | Axum HTTP server on `:4000`; intercepts `POST /v1/chat/completions`, extracts intent → routes to FastLane (ZK SlowLane removed v0.25.0) → forwards sanitized request |
| Tunnel | `ZEMTIK_MODE=tunnel cargo run -- proxy` | Transparent passthrough proxy; forwards every request to OpenAI unmodified (FORK 1) while running FastLane verification in the background (FORK 2) and logging a comparison audit record. No customer impact. |
| Verify | `cargo run -- verify <bundle.zip>` | Offline bundle verification via `bb verify` |
| List | `cargo run -- list` | List recent receipts from `~/.zemtik/receipts.db` |
| List-tunnel | `cargo run -- list-tunnel` | List recent tunnel audit records from `~/.zemtik/tunnel_audit.db` |
| MCP stdio | `cargo run -- mcp` | MCP attestation proxy over stdio; integrates with Claude Desktop; wraps every MCP tool call with ZK-backed attestation and logs to `mcp_audit.db` |
| MCP HTTP | `cargo run -- mcp-serve` | MCP attestation HTTP server on `:4001` (Streamable HTTP transport); for IDE/CI integrations that use HTTP instead of stdio |
| List-mcp | `cargo run -- list-mcp` | List recent MCP audit records from `~/.zemtik/mcp_audit.db` |

### Proxy Data Flow (v0.8+)

```
POST /v1/chat/completions (user prompt)
  → Intent extraction (intent.rs — IntentBackend trait dispatch, no LLM)
      ├── EmbeddingBackend (default): fastembed BGE-small-en ONNX, cosine similarity
      │     → DeterministicTimeParser (time_parser.rs) for time range extraction
      │     → confidence < threshold or low margin → Err(NoTableIdentified) → 400 (or GeneralLane if ZEMTIK_GENERAL_PASSTHROUGH=1)
      │     → unrecognized time token → Err(TimeRangeAmbiguous) → 400
      └── RegexBackend (fallback if model unavailable): keyword/.contains() matching
  → Routing decision (router.rs — schema_config.json sensitivity)
      ├── FastLane (all sensitivity levels in v0.25.0+): DB aggregate (SUM or COUNT) → Ed25519 attestation → EvidencePack
      └── ZK SlowLane (removed in v0.25.0 — historical):
            Raw Transactions (private witnesses, never leave the host)
              → BabyJubJub EdDSA signing (per batch of 50)
              → Noir mini-circuit: Poseidon commitment verification + SUM or COUNT aggregation
                  (circuit/sum/ for SUM/AVG, circuit/count/ for COUNT; shared lib in circuit/lib/)
              → UltraHonk proof (bb v4 / Barretenberg)
              → Proof verified locally ✓
              → AVG: two sequential proofs (SUM + COUNT) + BabyJubJub attestation for division
              → Aggregate only → OpenAI; response includes evidence_version: 2, actual_row_count
```

### Source Modules (`src/`)

| File | Role |
|------|------|
| `main.rs` | Pipeline orchestrator; CLI arg parsing; routes to proxy / verify / list / list-tunnel / pipeline |
| `proxy.rs` | Axum HTTP server; `POST /v1/chat/completions` interception; FastLane + ZK dispatch; tunnel mode routing; `GET /health` returns `schema_validation` + `anonymizer` block (`enabled`, `sidecar_addr`, `sidecar_status`, `probe_latency_ms`) |
| `tunnel.rs` | Tunnel mode handlers: `handle_tunnel` (FORK 1 + FORK 2 dispatch), `handle_audit`, `handle_audit_csv`, `handle_summary`, `handle_tunnel_passthrough`; `TunnelAuditRecord` persistence; diff computation |
| `intent.rs` | `IntentBackend` trait + `RegexBackend` (fallback); dispatches to embedding or regex backend |
| `intent_embed.rs` | `EmbeddingBackend` (fastembed + BGE-small-en ONNX, CPU-only); schema index builder; cosine similarity |
| `time_parser.rs` | `DeterministicTimeParser` — Q/H/FY/MMM/relative/YTD patterns; unrecognized → `TimeRangeAmbiguous` |
| `router.rs` | Routing decision: `schema_config.json` sensitivity → `FastLane` (ZK SlowLane removed v0.25.0) |
| `engine_fast.rs` | FastLane: generic `aggregate_table()` (SUM or COUNT) → Ed25519 attestation `attest_fast_lane()` (no ZK, fully concurrent); `signing_version: 3` |
| `evidence.rs` | Builds `EvidencePack` for both engine paths (attestation_hash or proof_hash) |
| `db.rs` | DB abstraction (SQLite + Supabase); transaction seeding; EdDSA signing; `aggregate_table()` / `query_aggregate_table()` (generic SUM/COUNT; `sum_by_category` deprecated since v0.7.0) |
| `prover.rs` | Subprocess management for `nargo compile`, `nargo execute`, `bb generate` (historical — ZK removed v0.25.0) |
| `verify.rs` | Proof bundle extraction + `bb verify` invocation (historical — ZK removed v0.25.0; `cargo run -- verify` exits with deprecation message) |
| `bundle.rs` | ZIP bundle creation for portable proofs |
| `openai.rs` | OpenAI Chat Completions API client |
| `config.rs` | Layered config + `SchemaConfig` / `TableConfig` loading from `schema_config.json`; `AggFn` enum (SUM/COUNT/AVG); identifier validation; `use_supabase_fast_lane()` |
| `startup.rs` | Startup validation: Postgres column+row checks per table, ZK tools detection, formatted validation block, `ZEMTIK_VALIDATE_ONLY` exit path, startup events JSONL log |
| `receipts.rs` | SQLite receipts ledger (CRUD + v12 migration: adds `pii_categories_json`, `controller_identity_json`, `law_references_json`, `session_id` to `receipts`; `session_content_hash` to `session_receipts`; v11: `session_receipts` + `session_leaves` tables; v9: `evidence_json TEXT`; v8: `manifest_key_id`; v7: idx; v6: rewrite fields; v5: `actual_row_count`; v4: `signing_version`; v3: `outgoing_prompt_hash`; v2: `engine_used`, `proof_hash`, `data_exfiltrated`, `intent_confidence`); `count_receipts()` and `update_evidence_json()` added in v0.13.4 |
| `keys.rs` | Ed25519 key generation + persistence (`~/.zemtik/keys/bank_sk`, mode 0600) |
| `types.rs` | Shared types: `Transaction`, `AuditRecord`, `IntentResult`, `Route`, `EngineResult`, … |
| `audit.rs` | JSON audit record writer → `audit/` directory |
| `proxy/session.rs` | Unified Merkle session receipts (v0.24.0+): `Session`, `SessionStore` (`Arc<TokioMutex<HashMap<String, Arc<TokioMutex<Session>>>>>>`), `record_leaf` (appends RFC6962 leaf to active session + writes to SQLite), `close_and_sign` (finalises Merkle root, signs with Ed25519, persists `session_receipts` row). `SessionReceiptRow` and `SessionLeafRow` types for CLI reads. Sig payload: `merkle_root \|\| session_id \|\| leaf_count \|\| "anthropic:" \|\| anthropic_count \|\| "openai:" \|\| openai_count`. DB: v12 migration in `receipts.rs` adds `session_content_hash` to `session_receipts` (v11 added the tables). WAL mode enabled on session_db. Provider attribution: `"anthropic" \| "gemini" \| _ => "openai"` 3-way match in all lanes. |
| `mcp_proxy.rs` | MCP attestation proxy: `run_mcp_stdio`, `run_mcp_serve`, `run_dry_run`; wraps every MCP tool call with Ed25519-backed attestation; persists `McpAuditRecord` to `mcp_audit.db`; `list_mcp_audit_records`; SSRF guard applied in `handle_fetch` (called from all three entry points — stdio, HTTP serve, dry-run): (1) `pub fn ssrf_block_reason(url)` (sync — scheme, literal IP, hostname patterns; malformed URLs blocked); (2) `pub async fn ssrf_dns_guard(url)` (async — resolves hostname via `tokio::net::lookup_host`, rejects if any returned IP is private; returns vetted `(host, Vec<SocketAddr>)` used to pin addresses via `resolve_to_addrs` in the per-request client — prevents TOCTOU rebinding where reqwest would otherwise do a second DNS lookup at connect time); (3) `pub fn is_private_or_loopback(addr)` — RFC 1918, loopback, 0.0.0.0/8, 169.254/16 IMDS, 100.64/10 CGNAT, broadcast, IPv6 ULA/link-local/unspecified, IPv4-mapped IPv6; (4) `redirect::Policy::none()` on the per-request client — redirects to private IPs are not followed |
| `mcp_auth.rs` | MCP authentication: bearer key validation for `/mcp/audit` and `/mcp/summary`; startup error if `ZEMTIK_MCP_API_KEY` unset in `mcp-serve` mode |
| `mcp_tools.rs` | MCP built-in tool definitions (`zemtik_fetch`, `zemtik_read_file`); dynamic tool registration from `mcp_tools.json` (`ZEMTIK_MCP_TOOLS_PATH`); path and domain allowlist enforcement |
| `anonymizer.rs` | PII tokenization pipeline (`anonymize_conversation()`); `VaultStore` (in-memory `HashMap<session_id, (Vault, Instant)>` with TTL eviction); gRPC path (sidecar) + regex fallback; `AuditMeta` for `zemtik_meta.anonymizer` block; `count_dropped_tokens()`; `per_category_counts` (HashMap<entity_type, u32> returned per request — populates `pii_category_breakdown` in EvidencePack v4); `SYSTEM_PROMPT_INJECT` constant |
| `entity_hashes.rs` | SHA-256-derived 4-hex type hash table (`ENTITY_HASHES` const — 23 entries); `type_hash()` → 4-char hex code for `[[Z:xxxx:n]]` token format; must stay in sync with `sidecar/entity_hashes.py` and `sidecar/zemtik_entity_hashes.py` |

### ZK Circuit (`circuit/`) — removed in v0.25.0

Mini-circuit layout introduced in v0.8.0 and removed in v0.25.0. Historical reference only. Three subdirectories:

- `circuit/sum/` — SUM circuit (used by SUM and AVG queries)
- `circuit/count/` — COUNT circuit (used by COUNT and AVG queries)
- `circuit/lib/` — Shared Noir library (Poseidon helpers, EdDSA wrappers)

Each mini-circuit verified Poseidon commitments per signed batch and computed its respective aggregate. The vendored EdDSA library lived in `vendor/eddsa/` (deleted in v0.25.1). AVG ran both circuits sequentially and combined results with a BabyJubJub attestation.

### Configuration

Layered resolution order (later overrides earlier):

1. Hardcoded defaults (`~/.zemtik/` subdirs: `circuit/`, `runs/`, `keys/`, `receipts/`, `receipts.db`, `zemtik.db`)
2. YAML file (`~/.zemtik/config.yaml`)
3. Environment variables (`ZEMTIK_*` prefix, plus `OPENAI_API_KEY`, `SUPABASE_URL`, `SUPABASE_SERVICE_KEY`, `DB_BACKEND`, `ZEMTIK_LLM_PROVIDER` (`openai`|`anthropic`|`gemini`; default `openai`), `ZEMTIK_ANTHROPIC_API_KEY` (required when provider=anthropic), `ZEMTIK_ANTHROPIC_MODEL` (default `claude-sonnet-4-6`), `ZEMTIK_ANTHROPIC_BASE_URL` (default `https://api.anthropic.com`), `ZEMTIK_GEMINI_API_KEY` (required when provider=gemini; stays server-side — clients authenticate via `ZEMTIK_PROXY_API_KEY`), `ZEMTIK_GEMINI_MODEL` (default `gemini-2.5-flash`; non-`gemini-*` model names from the client are substituted with this value), `ZEMTIK_GEMINI_BASE_URL` (default `https://generativelanguage.googleapis.com/v1beta/openai`; already includes `/v1beta/openai` — do NOT append `/v1/chat/completions`; streaming unsupported in v1), `ZEMTIK_INTENT_BACKEND` (`embed`|`regex`), `ZEMTIK_INTENT_THRESHOLD`, `ZEMTIK_INTENT_SUBSTRING_GATE_MAX_CHARS` (default `300` — prompts longer than this skip the substring short-circuit gate; long document bodies with incidental table-term mentions are not silently routed to data lanes; see issue #36), `ZEMTIK_INTENT_EMBED_PROMPT_MAX_CHARS` (default `250` — max chars of the user prompt embedded by the EmbeddingBackend; prevents document bodies from dominating cosine similarity; see issue #36), `ZEMTIK_VERIFY_TIMEOUT_SECS` (default 120), `ZEMTIK_CLIENT_ID` (default 123), `ZEMTIK_BIND_ADDR` (default `127.0.0.1:4000`), `ZEMTIK_CORS_ORIGINS` (comma-separated; `*` for wildcard), `ZEMTIK_OPENAI_BASE_URL` (default `https://api.openai.com`; override in tests/dev), `ZEMTIK_OPENAI_MODEL` (default `gpt-5.4-nano`; `gpt-5.4-nano` is a real OpenAI model, not a placeholder), `ZEMTIK_SKIP_CIRCUIT_VALIDATION` (`1`|`true`; skips nargo/bb circuit dir check — required in Docker and integration tests), `ZEMTIK_SKIP_DB_VALIDATION` (`1`|`true`; skips startup schema validation — use when `DATABASE_URL` is not available), `ZEMTIK_VALIDATE_ONLY` (`1`|`true`; run startup schema validation then exit 0/1 — pre-demo config check, no server started), `ZEMTIK_MODE` (`standard`|`tunnel`; default `standard`), `ZEMTIK_TUNNEL_API_KEY` (required when `ZEMTIK_MODE=tunnel`; hard startup error if unset), `ZEMTIK_TUNNEL_MODEL` (default: `ZEMTIK_OPENAI_MODEL`), `ZEMTIK_TUNNEL_TIMEOUT_SECS` (default 180), `ZEMTIK_TUNNEL_SEMAPHORE_PERMITS` (default 50), `ZEMTIK_DASHBOARD_API_KEY` (protects `/tunnel/audit` and `/tunnel/summary`; warning if unset in tunnel mode), `ZEMTIK_TUNNEL_AUDIT_DB_PATH` (default `~/.zemtik/tunnel_audit.db`), `ZEMTIK_TUNNEL_DEBUG_PREVIEWS` (`0`|`1`; default `0` — when enabled, stores 500-char plaintext snippets of original LLM responses in the audit DB; disable in production to avoid persisting customer output), `ZEMTIK_QUERY_REWRITER` (`1`|`true`; default `false` — enable hybrid query rewriter for multi-turn proxy mode), `ZEMTIK_QUERY_REWRITER_MODEL` (default: `ZEMTIK_OPENAI_MODEL`), `ZEMTIK_QUERY_REWRITER_TURNS` (default 6 — conversation turns included in LLM rewrite context), `ZEMTIK_QUERY_REWRITER_SCAN_MESSAGES` (default 5 — max prior messages scanned by deterministic_resolve), `ZEMTIK_QUERY_REWRITER_TIMEOUT_SECS` (default 10 — per-request timeout for LLM rewrite call), `ZEMTIK_QUERY_REWRITER_MAX_CONTEXT_TOKENS` (default 2000 — token budget for LLM context, estimated via char/4), `ZEMTIK_GENERAL_PASSTHROUGH` (`1`|`true`; default `false` — enables General Passthrough lane; non-data queries that fail intent extraction are forwarded to OpenAI with a receipt and zemtik_meta block instead of returning 400), `ZEMTIK_GENERAL_MAX_RPM` (default `0` — max requests/minute for the general lane; `0` = unlimited; per-instance, not cluster-wide; 429 with GeneralLaneBudgetExceeded on breach), `ZEMTIK_MCP_BIND_ADDR` (default `127.0.0.1:4001` — bind address for the MCP HTTP server in `mcp-serve` mode), `ZEMTIK_MCP_API_KEY` (bearer key protecting `/mcp/audit` and `/mcp/summary`; hard startup error in `mcp-serve` mode if unset), `ZEMTIK_MCP_MODE` (`tunnel`|`governed`; default `tunnel` — `governed` blocks tool calls that fail attestation), `ZEMTIK_MCP_TRANSPORT` (deprecated; `sse` rejected at startup since 2026-04-01; use `http`), `ZEMTIK_MCP_AUDIT_DB_PATH` (default `~/.zemtik/mcp_audit.db`), `ZEMTIK_MCP_FETCH_TIMEOUT_SECS` (default `30` — HTTP timeout for `zemtik_fetch` tool; must be >= 1), `ZEMTIK_MCP_ALLOWED_PATHS` (comma-separated glob allowlist for `zemtik_read_file`; empty = allow-all in stdio mode, deny-all in `mcp-serve` mode), `ZEMTIK_MCP_ALLOWED_FETCH_DOMAINS` (comma-separated domain allowlist for `zemtik_fetch`; empty = allow-all in stdio, deny-all in `mcp-serve`), `ZEMTIK_MCP_TOOLS_PATH` (path to `mcp_tools.json` for dynamic tool registration; omit to use built-in tools only), `ZEMTIK_ANONYMIZER_ENABLED` (`true`|`false`; default `false` — master switch; anonymizer is a no-op when disabled), `ZEMTIK_ANONYMIZER_SIDECAR_ADDR` (gRPC address of the sidecar; default `http://localhost:50051`; deprecated alias `ZEMTIK_ANONYMIZER_SIDECAR_URL` accepted with a warning), `ZEMTIK_ANONYMIZER_SIDECAR_TIMEOUT_MS` (default `1500` — gRPC call timeout in milliseconds; increase if sidecar is slow to respond), `ZEMTIK_ANONYMIZER_FALLBACK_REGEX` (`true`|`false`; default `true` — use regex fallback when sidecar unreachable), `ZEMTIK_ANONYMIZER_ENTITY_TYPES` (comma-separated entity types forwarded to sidecar; default `PERSON,ORG,LOCATION,CO_NIT,CO_CEDULA,AR_DNI,CL_RUT,BR_CPF,BR_CNPJ,MX_CURP,MX_RFC,ES_NIF,IBAN_CODE,DATE_TIME,MONEY,EC_RUC,PE_RUC,BO_NIT,UY_CI,VE_CI,PASSPORT` — 21-type default set; `PHONE_NUMBER` and `EMAIL_ADDRESS` are supported but excluded from the default; 23 entity types total in `entity_hashes.rs`), `ZEMTIK_ANONYMIZER_DEBUG_PREVIEW` (`true`|`false`; default `false` — emit `outgoing_preview` in `zemtik_meta.anonymizer`; disable in production), `ZEMTIK_ANONYMIZER_VAULT_TTL_SECS` (default `300` — seconds before a session vault is evicted from memory), `ZEMTIK_CONTROLLER_COMPANY_NAME` (legal name of data controller; populates `controller_identity.company_name` in EvidencePack v4), `ZEMTIK_CONTROLLER_TAX_ID` (tax ID / NIT of data controller), `ZEMTIK_CONTROLLER_JURISDICTION` (ISO 3166-1 alpha-2 country code; controls jurisdiction-adaptive DPO report rendering), `ZEMTIK_GDPR_ARTICLE` (GDPR article citation included in `law_references`; e.g. `"GDPR Art. 25"`), `ZEMTIK_APPLICABLE_LAWS` (comma-separated additional regulatory references; e.g. `"Ley 1581 de 2012,Decreto 1377 de 2013"`))
4. CLI flags (`--port`, `--circuit-dir`)

Copy `.env.example` to `.env` and set `OPENAI_API_KEY` at minimum for end-to-end runs.

### Database backends

- **SQLite** (default) — auto-seeded in-memory on first run; path `~/.zemtik/zemtik.db`
- **Supabase** — set `DB_BACKEND=supabase`; schema in `supabase/migrations/`; set `SUPABASE_AUTO_CREATE_TABLE=1` to create the table on startup (default: `false`); set `SUPABASE_AUTO_SEED=1` to insert 500 demo rows (default: `false` — prevents accidental writes to client production databases)

### Release / CI

Two GitHub Actions workflows:

- **`ci.yml`** — runs on every push/PR: `cargo test` (unit + integration), `cargo clippy`, and a Docker build smoke-test. Integration tests require `ZEMTIK_SKIP_CIRCUIT_VALIDATION=1` (no nargo/bb in CI).
- **`release.yml`** — runs on version tags (`v*`): intent eval gate (`cargo run --bin intent-eval --features eval`), cross-compile for `x86_64-linux` + `aarch64-darwin`, Docker multi-platform publish to GHCR. Archives include binary + `install.sh` + `config.example.yaml`. (`aarch64-linux` and `x86_64-darwin` removed in v0.6.0 due to `ort-sys` ABI mismatch.)

## Key constraints and known gaps

- CLI pipeline query is hardcoded (500 txs, client 123, `aws_spend`, Q1 2024). Proxy mode supports natural-language queries via `schema_config.json`-defined tables.
- `schema_config.json` required in proxy mode — copy `schema_config.example.json` to `~/.zemtik/schema_config.json`. Tables must include `description` and `example_prompts` fields for the embedding backend.
- FastLane supports both `DB_BACKEND=sqlite` (in-memory seeded ledger) and `DB_BACKEND=supabase` (PostgREST). The Supabase path uses the generic `query_aggregate_table()` introduced in v0.7.0. `DB_BACKEND=supabase` must be set explicitly — Supabase credentials alone do not activate the Supabase path (ISSUE-001 fix).
- ZK slow lane removed in v0.25.0. Tables with `"sensitivity": "critical"` now route to FastLane with Ed25519 attestation.
- `bb verify` removed in v0.25.0. `cargo run -- verify` exits with deprecation message. `ZEMTIK_VERIFY_TIMEOUT_SECS` has no effect.
- `--no-verify` hook bypass and force-push to main are never acceptable.
- Public inputs sidecar is not cryptographically committed (known limitation, tracked).
- EmbeddingBackend downloads BGE-small-en model (~130MB) on first proxy start to `~/.zemtik/models/`. Set `ZEMTIK_INTENT_BACKEND=regex` to skip. First start can take 30–120s.
- `IntentBackend` trait: `index_schema(&mut self, schema)` called once at startup; `match_prompt(&self, prompt, k)` returns sorted `Vec<(table_key, score)>`. Add new backends by implementing this trait.
- **`zemtik_mode` request field (v0.15.4+):** Clients can add `"zemtik_mode": "document"` to the top-level request body to skip intent matching entirely and force `general_lane`. Requires `ZEMTIK_GENERAL_PASSTHROUGH=1`. Returns 400 if passthrough is disabled. `"zemtik_mode": "data"` forces normal routing. Ignored in tunnel mode. The field is stripped before forwarding to OpenAI.
- **Document-only deployments:** Use `schema_config.legal.json` (repo root) — an empty `tables` map that forces all requests to `general_lane` (with passthrough enabled) while keeping the anonymizer pipeline active. Mount via `ZEMTIK_SCHEMA_CONFIG_PATH=./schema_config.legal.json` or Docker volume: `-v ./schema_config.legal.json:/root/.zemtik/schema_config.json`.
- **Intent false-positive fix (v0.15.4+, issue #36):** The substring gate is skipped for prompts longer than `ZEMTIK_INTENT_SUBSTRING_GATE_MAX_CHARS` (default 300). Both the substring gate and backend prompt are capped to prevent document bodies from matching table terms. The EmbeddingBackend further caps its input at `ZEMTIK_INTENT_EMBED_PROMPT_MAX_CHARS` (default 250). The `extract_intent` CLI shim passes `usize::MAX` so backward-compat non-proxy callers are unaffected.
- **Testing model:** All curl examples, test payloads, and end-to-end tests use `gpt-5.4-nano` (the current default in `src/openai.rs`). `gpt-5.4-nano` is a real OpenAI model (the latest as of 2026-04). Do NOT use `gpt-4o` or other model names in test commands — they won't match the proxy fallback and will pass through unmodified. The model name is configurable via `ZEMTIK_OPENAI_MODEL` env var (see `src/openai.rs`).
- **Tunnel mode (`ZEMTIK_MODE=tunnel`):** `ZEMTIK_TUNNEL_API_KEY` is a **hard startup error** if unset — proxy refuses to start. This is intentional: verification calls must be billed to zemtik's account, not the pilot customer's. `TunnelMatchStatus` has six variants: `Matched`, `Diverged` (diff outside tolerance), `Unmatched`, `Error`, `Timeout`, `Backpressure`. The `Diverged` variant was added in v0.9.0 — it distinguishes "verification ran but values don't agree" from "verification couldn't run at all". See `src/types.rs:TunnelMatchStatus`.

<!-- code-review-graph MCP tools -->
## MCP Tools: code-review-graph

**IMPORTANT: This project has a knowledge graph. ALWAYS use the
code-review-graph MCP tools BEFORE using Grep/Glob/Read to explore
the codebase.** The graph is faster, cheaper (fewer tokens), and gives
you structural context (callers, dependents, test coverage) that file
scanning cannot.

### When to use graph tools FIRST

- **Exploring code**: `semantic_search_nodes` or `query_graph` instead of Grep
- **Understanding impact**: `get_impact_radius` instead of manually tracing imports
- **Code review**: `detect_changes` + `get_review_context` instead of reading entire files
- **Finding relationships**: `query_graph` with callers_of/callees_of/imports_of/tests_for
- **Architecture questions**: `get_architecture_overview` + `list_communities`

Fall back to Grep/Glob/Read **only** when the graph doesn't cover what you need.

### Key Tools

| Tool | Use when |
|------|----------|
| `detect_changes` | Reviewing code changes — gives risk-scored analysis |
| `get_review_context` | Need source snippets for review — token-efficient |
| `get_impact_radius` | Understanding blast radius of a change |
| `get_affected_flows` | Finding which execution paths are impacted |
| `query_graph` | Tracing callers, callees, imports, tests, dependencies |
| `semantic_search_nodes` | Finding functions/classes by name or keyword |
| `get_architecture_overview` | Understanding high-level codebase structure |
| `refactor_tool` | Planning renames, finding dead code |

### Workflow

1. The graph auto-updates on file changes (via hooks).
2. Use `detect_changes` for code review.
3. Use `get_affected_flows` to understand impact.
4. Use `query_graph` pattern="tests_for" to check coverage.
