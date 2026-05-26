# Zemtik

> **License change — v0.25.0:** zemtik-core is now distributed under [BUSL-1.1](LICENSE).
> Internal self-hosted use and SI deployments (with Zemtik subscription) remain free.
> Versions 0.1–0.24 remain MIT-licensed. See [docs/LICENSING.md](docs/LICENSING.md) for details.

> A Rust proxy that keeps sensitive data out of LLM API calls — two ways: (1) for structured database queries, it computes an aggregate locally and sends only the proven number; (2) for documents and conversations, it tokenizes PII before the prompt leaves the host. Neither raw rows nor raw personal identifiers ever reach the model.

Every enterprise that queries an LLM with internal data creates a **shadow copy** of proprietary records on third-party infrastructure. For financial institutions, healthcare providers, and legal teams, this is a legal problem. Raw transaction rows cannot leave a regulated perimeter. Patient names, tax IDs, and contract parties cannot appear in a cloud LLM's context window.

Zemtik intercepts every request at the proxy layer and enforces two complementary controls:

**For structured data queries** — Intent is extracted from the natural-language prompt, the matching table is queried locally for an aggregate (`SUM` or `COUNT`), and only that number reaches the model. An Ed25519 attestation signs the aggregate and query descriptor. Raw rows never leave the Zemtik process.

**For documents and conversations** — The GLiNER/Presidio sidecar detects PII (names, tax IDs, dates, organizations, financial identifiers) and replaces each entity with a typed `[[Z:xxxx:n]]` token before the prompt is forwarded. The model reasons over tokens, not raw identifiers. This covers contract review, legal analysis, HR document summarization, and multi-turn chat.

See [Two Lanes](#two-lanes-fastlane-vs-zk-slowlane), [PII-Safe Document Processing](#pii-anonymization), and [v1 Capability Boundary](#v1-capability-boundary) before evaluating for production.

---

## Two kinds of receipts

Zemtik uses the word "receipt" for two unrelated features. If you hit a 501 on `/receipt/latest` or wondered why `/receipts` returns HTML instead of JSON, this is why.

|   | ZK compliance receipt | Merkle session receipt |
|---|---|---|
| **Mode** | `ZEMTIK_MODE=standard` (default) | `ZEMTIK_MODE=receipt` |
| **HTTP route** | `GET /receipts` (HTML list), `GET /verify/{id}` | `GET /receipt/latest`, `GET /receipt/status` |
| **Port (docker compose)** | `:4000` | `:4002` |
| **Data store** | `receipts.db` | `session_receipts.db` |
| **What it proves** | A single data query was answered without exfiltrating private rows (ZK proof bundle — FastLane signature or SlowLane Noir proof) | A stream of LLM API calls was tamper-evidently recorded (RFC6962 Merkle hash tree + Ed25519 signature) |
| **Built when** | Each prompt routed through the ZK pipeline | Each API call passes through the receipt-mode tee handler |
| **Consumer example** | Evidence-pack auditor, compliance officer | PDF + QR exporter, DPO receipt viewer |

The two modes are mutually exclusive in one process — `docker compose up` runs both side-by-side so you can use either feature without choosing.

---

## Quick Start (Docker)

No Rust toolchain or ZK tools required.

**OpenAI (default):**

```bash
export OPENAI_API_KEY=sk-...
docker compose up --build
curl http://localhost:4000/health

curl -X POST http://localhost:4000/v1/chat/completions \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer $OPENAI_API_KEY" \
  -d '{"model":"gpt-5.4-nano","messages":[{"role":"user","content":"What was our total AWS spend for Q1 2024?"}]}'
```

> **Demo circuit cap:** the example query matches 500 demo transactions — the hard circuit limit. Queries matching > 500 rows will error. See [Known Limitations](#known-limitations-poc) and [docs/SCALING.md](docs/SCALING.md).

The response includes an `evidence` block with `data_exfiltrated: 0` and an `attestation_hash` or `proof_hash`. On FastLane (the default for `aws_spend`), this is a key-bound signature receipt with no ZK constraint. Use `"sensitivity": "critical"` in `schema_config.json` for ZK proof generation. See [docs/COMPLIANCE_RECEIPT.md](docs/COMPLIANCE_RECEIPT.md).

**Anthropic Claude (v0.16.0+):**

```bash
export ZEMTIK_ANTHROPIC_API_KEY=sk-ant-...
export ZEMTIK_PROXY_API_KEY=your-strong-random-secret
ZEMTIK_LLM_PROVIDER=anthropic docker compose up --build
```

**Build variants:**

> **GHCR images:** `ghcr.io/dacarva/zemtik-core` (proxy) is the `regex-only` / FastLane variant — no ONNX model, no ZK tools. `ghcr.io/dacarva/zemtik-sidecar` (anonymizer sidecar) is CPU-only (`linux/amd64`). GPU inference and the `embed` / ZK variants require a local build. See notes below.

| Image | Command | Size | Notes |
|---|---|---|---|
| Default (regex intent) | `docker compose up --build` | ~150 MB | No model download. **This is the variant published to GHCR.** Starts two services: proxy on `:4000` (ZK pipeline) and receipt proxy on `:4002` (Merkle session receipts). |
| Semantic intent (BGE-small-en) | `docker build --build-arg BUILD_FEATURES=embed --build-arg BUILDER_IMAGE=ubuntu:24.04 --build-arg RUNTIME_IMAGE=ubuntu:24.04 -t zemtik:embed .` | ~450 MB + 130 MB first-start download | Requires glibc 2.38+ (ubuntu:24.04). Local build only — not published to GHCR. |
| Anonymizer — CPU (pre-built) | `ZEMTIK_ANONYMIZER_ENABLED=true docker compose --profile anonymizer up` | ~900 MB sidecar | Pulls `ghcr.io/dacarva/zemtik-sidecar:latest` automatically. `linux/amd64` only. CPU inference ~2–4s. |
| Anonymizer — GPU (local build) | `INSTALL_CUDA=true DOCKER_BUILDKIT=1 docker compose --profile anonymizer build --secret id=hf_token,env=HF_TOKEN && ZEMTIK_ANONYMIZER_ENABLED=true docker compose --profile anonymizer up` | ~900 MB sidecar | CUDA 12.4, driver ≥ 550, `nvidia-container-toolkit` required. GPU inference ~50–100ms. Set `HF_TOKEN` for authenticated model CDN. |
| MCP attestation server | `export ZEMTIK_MCP_API_KEY=<secret> && docker compose --profile mcp up` | no extra image | Reuses proxy image; exposes port 4001; `ZEMTIK_MCP_API_KEY` required |
| Everything | `export ZEMTIK_MCP_API_KEY=<secret> && ZEMTIK_ANONYMIZER_ENABLED=true docker compose --profile anonymizer --profile mcp up` | ~150 MB proxy + ~900 MB sidecar | Proxy (4000) + receipt proxy (4002) + GLiNER sidecar (pre-built CPU) + MCP server (4001). For GPU sidecar add `INSTALL_CUDA=true DOCKER_BUILDKIT=1 docker compose --profile anonymizer build --secret id=hf_token,env=HF_TOKEN` first. |

> **POC status (v0.16.1):** working proof-of-concept, not a production product. ZK circuit capped at 500 transactions; FastLane supports SQLite (default) and Supabase; signing key is file-based. See [Known Limitations](#known-limitations-poc).

---

## How It Works

```mermaid
flowchart TD
    App["Your Application"]
    App -->|"POST /v1/chat/completions\nnatural-language query"| Anon

    subgraph Proxy["Zemtik Proxy  (localhost:4000)"]
        Anon["Anonymizer\n(if enabled)\nPII → [[Z:xxxx:n]] tokens"]
        Intent["Intent extraction\n+ routing\nschema_config.json sensitivity"]

        subgraph FastLane["FastLane  (all data-lane tables, v0.25.0+)"]
            FL1["DB aggregate query\nSUM or COUNT"]
            FL2["Ed25519 sign\n(aggregate +\nquery descriptor)"]
            FL3["< 50ms"]
            FL1 --> FL2 --> FL3
        end

        subgraph General["General Lane  (zemtik_mode: document or no table match)"]
            GL1["Forward to LLM\nno data query\nPII already tokenized"]
        end

        Anon --> Intent
        Intent -->|"table matched"| FastLane
        Intent -->|"zemtik_mode: document\nor ZEMTIK_GENERAL_PASSTHROUGH"| General
    end

    FL3 -->|"aggregate + attestation_hash\ndata_exfiltrated: 0"| LLM
    GL1 -->|"tokenized prompt\nno raw data"| LLM

    LLM["LLM API\nOpenAI (default) or Anthropic Claude\n(ZEMTIK_LLM_PROVIDER)"]
```

### Six lanes

| Lane | Trigger | Privacy mechanism | Latency |
|---|---|---|---|
| **FastLane** | All data-lane tables (v0.25.0+) | Ed25519 attestation; aggregate only transmitted | < 50ms |
| **General Passthrough** | No table match + `ZEMTIK_GENERAL_PASSTHROUGH=1` | Anonymizer only; no data query | LLM latency |
| **Document Mode** | `"zemtik_mode": "document"` in request | Anonymizer only; skips intent routing | LLM latency |
| **Tunnel Mode** | `ZEMTIK_MODE=tunnel` | **None — measurement only.** FORK 1 forwards request unmodified; FORK 2 runs ZK verification in background | Zero added latency |
| **Unified Receipts** | Always-on (v0.24.0+) | RFC6962 Merkle tree over all request/response SHA-256 hashes; Ed25519-signed session receipt persisted to SQLite on every `zemtik proxy` invocation | LLM latency |

On all data-lane paths, raw transaction rows never leave the Zemtik process. **Tunnel Mode is a measurement mode, not a privacy enforcement mode** — use Standard Mode to enforce the perimeter. **Unified Receipts** (v0.24.0+) generate a cryptographic audit trail for every request without requiring `schema_config.json` — `ZEMTIK_MODE=receipt` is removed. See [docs/RECEIPT_QUICKSTART.md](docs/RECEIPT_QUICKSTART.md).

---

## Data Lane: FastLane (v0.25.0+)

All data-lane queries use FastLane with Ed25519 attestation. The ZK SlowLane (Noir + UltraHonk) was removed in v0.25.0.

| | FastLane |
|---|---|
| Raw rows sent to LLM | Never |
| Cryptographic attestation | Ed25519 signature over aggregate + metadata |
| AVG supported | No — use SUM or COUNT |
| Latency | < 50ms |
| Config (`schema_config.json`) | `"sensitivity"` field retained for compat; ignored for routing |

Unknown tables not in `schema_config.json` route to the General Passthrough lane (if `ZEMTIK_GENERAL_PASSTHROUGH=1`) or return 400.

> **Attestation model:** Ed25519 signs the aggregate and query descriptor but does not generate a zero-knowledge proof of computation. An honest-prover model applies. For ZK proof requirements, contact [david@zemtik.com](mailto:david@zemtik.com).

---

## PII Anonymization

The GLiNER/Presidio sidecar detects named entities and replaces them with typed tokens before any lane runs:

```
"Can José García help with our payroll?"
→ "Can [[Z:a1b2:0]] help with our payroll?"
```

The `[[Z:xxxx:n]]` format encodes the entity type (4-char SHA-256-derived hash) and a per-session counter. A session vault maps each token to its original value.

> **Pseudonymization, not anonymization:** PII is replaced with reversible tokens before the request reaches the model — this is pseudonymization, not legal anonymization under GDPR Recital 26. The vault is reversible; tokens can be mapped back to originals within the session.
> **Not in v1 (planned Phase 2):** Multi-turn vault persistence across restarts, MCP tool-result anonymization, and streaming anonymization are not implemented in this release.

**Quick start:**

```bash
docker build -f sidecar/Dockerfile -t zemtik-sidecar .
docker run -p 50051:50051 zemtik-sidecar

export ZEMTIK_ANONYMIZER_ENABLED=true
export ZEMTIK_ANONYMIZER_SIDECAR_ADDR=http://localhost:50051
cargo run -- proxy
```

Use `"zemtik_mode": "document"` in any request to skip intent routing and send straight to the general lane — the anonymizer still runs. Suitable for contract review, legal analysis, HR summarization.

**Detection quality:** tokenization accuracy depends on GLiNER entity boundary precision. Compound organizational names, abbreviated identifiers, and code-switched text may be partially tokenized. Verify output via `POST /v1/anonymize/preview` before relying on this in regulated environments. The regex fallback (`ZEMTIK_ANONYMIZER_FALLBACK_REGEX`) covers obvious patterns only.

See [sidecar/README.md](sidecar/README.md) for sidecar setup and [docs/CONFIGURATION.md](docs/CONFIGURATION.md) for all anonymizer env vars (21 entity types on by default; 23 supported total — `PHONE_NUMBER` and `EMAIL_ADDRESS` excluded from the default).

---

## MCP + Claude Desktop (v0.17.0+)

### Quick Install (Claude Desktop — no terminal required)

Download `zemtik-macos.mcpb` from the [latest release](https://github.com/dacarva/zemtik-core/releases/latest) and double-click it. Claude Desktop installs Zemtik automatically. Then ask Claude:

> "Please read /Users/yourname/Desktop/contract.pdf and summarize the key parties."

To get a file path on macOS: right-click the file in Finder → hold Option → choose **Copy Pathname**.

Supported: PDF (text-layer), DOCX, plain text. Max 25 MB for PDF/DOCX, 10 MB for text.

---

### Manual install (developers)

Zemtik ships an MCP server that reads PDF, DOCX, and plain text files with optional PII anonymization. Every tool call is signed with an Ed25519 signature and logged to `~/.zemtik/mcp_audit.db` as a tamper-evident audit trail.

```bash
export ZEMTIK_MCP_API_KEY=$(openssl rand -hex 32)
ZEMTIK_ANONYMIZER_ENABLED=true docker compose --profile anonymizer --profile mcp up -d
```

| Command | Transport | Use case |
|---|---|---|
| `zemtik mcp` | stdio | Claude Desktop (local binary, no Docker needed) |
| `zemtik mcp --dry-run` | — | Validate config + create test audit record; exits 0 (success) or 1 (failure) |
| `zemtik mcp-serve` | Streamable HTTP on `:4001` | Docker, IDE plugins, CI |
| `zemtik list-mcp --id <uuid>` | local audit DB | Inspect a single MCP audit receipt by ID (incident investigation) |

**Claude Desktop config file locations:**

| OS | Path |
|---|---|
| macOS | `~/Library/Application Support/Claude/claude_desktop_config.json` |
| Windows | `%APPDATA%\Claude\claude_desktop_config.json` |
| Linux | `~/.config/Claude/claude_desktop_config.json` |

See [docs/MCP_ATTESTATION.md](docs/MCP_ATTESTATION.md) for full setup, audit record schema, and governed mode.

---

## Where Zemtik Applies

| Industry | What stays private | Lane |
|---|---|---|
| **Healthcare** | Patient identifiers, individual claim amounts | FastLane + anonymizer |
| **Legal** | Matter IDs, attorney-client assignments | FastLane + anonymizer |
| **Insurance** | Policy holder IDs, individual payouts | FastLane + anonymizer |
| **E-commerce** | Customer IDs, purchase history | FastLane |
| **Government / Defense** | Contractor identities, program funding | FastLane + anonymizer |
| **Pharma / Biotech** | Trial IDs, per-compound pipeline spend | FastLane + anonymizer |
| **Fintech / Crypto** | Wallet addresses, transaction counterparties | FastLane + anonymizer |

> **Regulatory citations** indicate where Zemtik's controls are relevant — not that Zemtik constitutes HIPAA, GDPR, FedRAMP, or other compliance. Consult legal counsel to assess applicability.
>
> **Document review / RAG workloads** (contract analysis, legal drafting, HR summarization) do not route to ZK or FastLane. Only the anonymizer pipeline applies.

See [docs/INDUSTRY_USE_CASES.md](docs/INDUSTRY_USE_CASES.md) for SQL schemas, `schema_config.json` examples, and column mapping per industry.

---

## v1 Capability Boundary

| Capability | v1 status |
|---|---|
| Connect to arbitrary Postgres directly | Not supported — requires Supabase/PostgREST |
| ZK-prove queries with > 500 matching rows | Not supported — circuit fixed at 500 rows (10 × 50) |
| AVG, multi-table JOINs, GROUP BY | AVG via ZK composite proof. JOINs and GROUP BY not supported. |
| Sub-second ZK proofs | Not supported — ~17s on CPU |
| Eliminate need to trust the Zemtik process | Not possible — binary reads signing key and constructs witnesses |

---

## Measured Performance

| Metric | Value |
|---|---|
| FastLane latency (DB → attestation → AI response) | < 50ms |
| Attestation scheme | Ed25519 (v0.25.0+) |
| Raw rows sent to LLM | **0** |

---

## Technology Stack

| Component | Technology | Version |
|---|---|---|
| Attestation scheme | Ed25519 (RFC 8032) | ed25519-dalek 2 |
| Proxy / orchestrator | Rust + Axum | 1.70+ / 0.8 |
| Database | SQLite (in-memory) or Supabase (PostgREST) | — |
| LLM inference (default) | OpenAI `gpt-5.4-nano` | Chat Completions API |
| LLM inference (optional) | Anthropic Claude `claude-sonnet-4-6` | Messages API (v0.16.0+) |

---

## Known Limitations (POC)

- **No raw Postgres connector** — supports `sqlite` (demo) and `supabase` (PostgREST). Native `sqlx` connector planned for v2.
- **File-based signing key** — `~/.zemtik/keys/bank_sk`. A compromised file produces validly-signed but fraudulent attestations. Production requires HSM/KMS.
- **Aggregation support** — FastLane: `SUM`, `COUNT`. No AVG, no JOINs, no GROUP BY.
- **CLI pipeline hardcoded** — 500 txs, client 123, `aws_spend`, Q1 2024. Proxy mode supports arbitrary tables via `schema_config.json`.
- **Ed25519 attestation model** — signs the aggregate and query descriptor; does not generate a zero-knowledge proof of computation. An honest-prover model applies.
- **Anonymizer: partial entity detection** — compound ORG names and abbreviated identifiers may be partially tokenized. Verify via `/v1/anonymize/preview`.

---

## Zemtik Enterprise

This repository is licensed under BUSL-1.1 (source-available; non-production use free). The commercial product adds:

| Feature | Description |
|---|---|
| **Map-Reduce ZK aggregator** | Horizontal proof generation — scales from 500 to 500,000+ transactions |
| **CISO dashboard** | Real-time visibility: what was queried, what was transmitted, SOC2-ready audit exports |
| **SSO / RBAC** | Active Directory, Okta, SAML; per-team query authorization policies |
| **LLM fallback routing** | Automatic failover across model providers |
| **On-prem GPU proving** | Sub-second latency at enterprise scale |

**Contact:** [david@zemtik.com](mailto:david@zemtik.com)

---

## Docs

- [For legal/compliance (plain language)](docs/FOR_LEGAL.md) — plain-language guide for lawyers, DPOs, and compliance officers
- [Getting Started](docs/GETTING_STARTED.md) — end-to-end setup: Docker, build-from-source, Anthropic backend, MCP
- [Operator Runbook](docs/RUNBOOK.md) — production operations: key rotation, audit DB retention, incident response
- [LATAM/EU Regulatory Mapping](docs/COMPLIANCE_LATAM.md) — LGPD, Habeas Data, GDPR field-by-field mapping
- [Configuration](docs/CONFIGURATION.md) — all env vars, `schema_config.json` format, general passthrough, query rewriter
- [Architecture](docs/ARCHITECTURE.md) — component breakdown, data flow, cryptographic properties
- [ZK Circuits](docs/ZK_CIRCUITS.md) — Poseidon Merkle tree, mini-circuit layout, public input schema, offline verification, threat model
- [Compliance Receipt](docs/COMPLIANCE_RECEIPT.md) — `evidence` response fields for auditors
- [Evidence Pack Auditor Guide](docs/EVIDENCE_PACK_AUDITOR_GUIDE.md) — field-by-field guide, independent ZK verification steps, SOC 2 mapping
- [How to Add a Table](docs/HOW_TO_ADD_TABLE.md) — step-by-step `schema_config.json` entry
- [Supported Queries](docs/SUPPORTED_QUERIES.md) — v1 query contract, time expressions, error reference
- [Intent Engine](docs/INTENT_ENGINE.md) — EmbeddingBackend, DeterministicTimeParser, confidence thresholds
- [Tunnel Mode](docs/TUNNEL_MODE.md) — full config, audit record schema, dashboard endpoints, match status variants
- [Receipt Quickstart](docs/RECEIPT_QUICKSTART.md) — Unified Merkle receipts (v0.24.0+), `zemtik receipt verify`, `zemtik receipt list`, migration from `ZEMTIK_MODE=receipt`
- [MCP Attestation](docs/MCP_ATTESTATION.md) — `zemtik_analyze`, Claude Desktop setup, governed mode, audit schema
- [Key Concepts](docs/CONCEPTS.md) — pseudonymization vs anonymization, token format, six lanes, vault lifecycle
- [Industry Use Cases](docs/INDUSTRY_USE_CASES.md) — SQL schemas and `schema_config.json` examples per vertical
- [Scaling](docs/SCALING.md) — recursive proofs, GPU/FPGA path, why remote proving breaks the privacy guarantee
- [Anonymizer Sidecar](sidecar/README.md) — GLiNER + Presidio gRPC sidecar, entity types, byte-offset invariant

---

## Using zemtik-core as a Library

Add to `Cargo.toml`:

```toml
[dependencies]
zemtik = { git = "https://github.com/dacarva/zemtik-core", tag = "v0.16.0" }
axum = "0.7"
tokio = { version = "1", features = ["full"] }
```

Minimal proxy startup:

```rust
use zemtik::{AppConfig, build_proxy_router, ZemtikError};

type BoxError = Box<dyn std::error::Error + Send + Sync + 'static>;

#[tokio::main]
async fn main() -> Result<(), BoxError> {
    // Load config from ~/.zemtik/config.yaml + env vars
    let config = AppConfig::load(&Default::default())?;

    let router = build_proxy_router(config.clone()).await?;
    let listener = tokio::net::TcpListener::bind(&config.bind_addr).await?;
    axum::serve(listener, router).await?;
    Ok(())
}
```

Or use the one-shot helper that binds and serves:

```rust
use zemtik::{AppConfig, run_proxy, ZemtikError};

#[tokio::main]
async fn main() -> Result<(), ZemtikError> {
    let config = AppConfig::load(&Default::default())
        .map_err(ZemtikError::from)?;
    run_proxy(config).await
}
```

**Stable surface** — `AppConfig`, `ZemtikMode`, `SchemaConfig`, `TableConfig`, `AggFn`,
`load_from_sources`, `build_proxy_router`, `run_proxy`, `ZemtikError`, and the types in
`zemtik::types` (`EvidencePack`, `EngineResult`, `FastLaneResult`, …) are stable across
patch and minor releases. All other items are `#[doc(hidden)]` internal modules.

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the full stable API reference and semver policy.

---

## License

[![License: BUSL-1.1](https://img.shields.io/badge/License-BUSL_1.1-blue.svg)](LICENSE)

[BUSL-1.1](LICENSE) — © 2026 David Carvajal / Zemtik.
Internal self-hosted use and SI deployments (with Zemtik commercial subscription) are permitted.
Offering zemtik-core as a managed service to third parties requires a commercial license.
Converts to Apache 2.0 on 2030-05-25. See [docs/LICENSING.md](docs/LICENSING.md) for use grant details.
Commercial licensing: david@zemtik.com
