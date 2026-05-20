# ZemtiK Receipt Quickstart — For Data Protection Officers and Developers

**What this document covers:** What a ZemtiK session receipt is, what it proves, how to route clients through the proxy, and how to verify a receipt.

**Audience:** Data Protection Officers, privacy lawyers, compliance officers, and developers using Cursor or Windsurf — no deep technical knowledge required to read a receipt.

---

## What is a ZemtiK session receipt?

A ZemtiK session receipt is a tamper-evident log of every AI API call your organization made during one work session — whether through Claude Desktop, Cursor, Windsurf, or any OpenAI-compatible client. Each call is recorded as a cryptographic hash — a mathematical fingerprint — not as content.

The receipt is sealed with a digital signature. If anyone modifies the receipt after it was created, the signature becomes invalid.

---

## Running via docker-compose

`docker compose up` starts both the standard proxy (`:4000`) and the receipt proxy (`:4002`) side-by-side. Point your Anthropic/OpenAI-compatible client at `:4002` for session receipts; point your ZK-pipeline client at `:4000` for structured data queries.

```bash
docker compose up -d --build

# Receipt proxy health check
curl -s http://localhost:4002/health

# Poll the latest closed receipt (404 until the first session expires)
curl -i http://localhost:4002/receipt/latest
# HTTP/1.1 404 Not Found
# {"error":"no closed session receipt found"}

# Live session status (active session — counts update in real time)
curl -s http://localhost:4002/receipt/status
```

Sessions close automatically after 30 minutes of inactivity (`IDLE_TIMEOUT_SECS=1800`). To see a 200 from `/receipt/latest` in local testing, run `cargo run -- proxy` in receipt mode (not docker), send a few test API calls through `:4000`, then wait for the idle timeout or restart the process.

---

## Cursor & Windsurf Developer Setup

ZemtiK receipt mode intercepts both Anthropic (`/v1/messages`) and OpenAI (`/v1/chat/completions`) requests, so it works out-of-the-box with any AI coding assistant.

### Step 1 — Start the receipt proxy

```bash
ZEMTIK_MODE=receipt zemtik proxy
# Proxy listening on http://127.0.0.1:4000
```

### Step 2 — Point your IDE at the proxy

**Cursor:**
`Settings → Features → OpenAI → Override Base URL` → `http://localhost:4000`

The field is labelled "OpenAI base URL" but applies to any OpenAI-compatible endpoint. ZemtiK's proxy accepts both Claude and OpenAI request formats on the same port.

**Windsurf:**
`Settings → AI Provider → Base URL` → `http://localhost:4000`

**Claude Desktop:**
Run `zemtik receipt setup` (macOS) to install a LaunchAgent that sets `ANTHROPIC_BASE_URL=http://localhost:4000` at login.

### Step 3 — Confirm calls are being recorded

```bash
curl http://localhost:4000/receipt/status
```

Example response after a few API calls:

```json
{
  "session_id": "4a7f2c1d-...",
  "started_at": "2026-05-19T14:00:00Z",
  "leaves": 5,
  "anthropic_leaves": 3,
  "openai_leaves": 2,
  "status": "active"
}
```

`anthropic_leaves` counts Claude Desktop and Claude-model requests; `openai_leaves` counts Cursor, Windsurf, and GPT-model requests. Both providers share the same Merkle tree and the same signed receipt.

---

## What this receipt PROVES

- **Which requests happened.** The Merkle tree root covers every recorded call. Add, remove, or reorder any call and the root changes.
- **When the session ran.** Start time and end time are part of the signed receipt.
- **How many API calls were made.** The leaf count is signed and tamper-evident.
- **That the ZemtiK proxy was running.** Only the proxy could have created this receipt, because only it saw the raw API traffic.

---

## What this receipt does NOT prove

**Read this section carefully before presenting a receipt to regulators or ethics committees.**

- ❌ **Does NOT prove PII was absent from requests.** The receipt hashes the full request body — it does not inspect or certify the contents. If a user sent client names, case numbers, or personal data to Claude, those facts appear in the request body that was hashed — but the hash itself tells you nothing about what was inside.

- ❌ **Does NOT prove data stayed on the machine.** The proxy forwards requests to Anthropic's API. The receipt proves the proxy saw and logged each request. It does not prevent Anthropic from receiving the data.

- ❌ **Does NOT prove requests were authorized.** The receipt records what happened, not whether it was permitted under your data governance policy.

- ❌ **Trust model: honest operator + key custody.** The signing key lives on the machine running the ZemtiK proxy. A dishonest operator with physical access to that machine could in theory generate fraudulent receipts. This is the same trust model as a corporate VPN log or an on-premises SIEM. For higher assurance, ZK proof mode (v1 roadmap) replaces operator trust with cryptographic proof.

---

## Understanding the receipt fields

| Field | What it means |
|---|---|
| `session_id` | Unique identifier for this work session |
| `started_at` | When the first API call in this session was recorded |
| `closed_at` | When the session was sealed (after 30 minutes of inactivity or 4-hour cap) |
| `leaf_count` | Number of API calls recorded |
| `merkle_root` | SHA-256 Merkle tree root over all call hashes. Any modification invalidates this value. |
| `signature` | Ed25519 digital signature. **v0.21.0+ payload:** `merkle_root (32 bytes) \|\| session_id (UTF-8) \|\| leaf_count (u64 LE) \|\| "anthropic:" \|\| anthropic_count (u64 LE) \|\| "openai:" \|\| openai_count (u64 LE)`. Pre-v0.21.0 receipts used the shorter format `merkle_root \|\| session_id \|\| leaf_count`. Verify with `signing_key_id`. |
| `signing_key_id` | Fingerprint (SHA-256) of the public key that signed this receipt |
| `signing_key_host` | Hostname of the machine that generated the signing key |
| `signing_key_generated_at` | When the signing key was first created |
| `injection_risk_score` | Not evaluated in v0. See ZK upgrade roadmap. |
| `receipt_label` | Version label. "Audit Receipt v0 — Merkle hash" means this is hash-only (no ZK proof). |

Each `leaf` in the receipt represents one API call:

| Field | What it means |
|---|---|
| `leaf_hash` | SHA-256(0x00 \|\| req_hash \|\| resp_hash) — the RFC6962 leaf commitment |
| `req_hash` | SHA-256 of the full request body sent to the LLM |
| `resp_hash` | SHA-256 of the full response body received from the LLM |
| `created_at` | Timestamp of this specific API call |
| `provider` | Which upstream handled this call: `anthropic` (Claude Desktop, /v1/messages) or `openai` (Cursor, Windsurf, /v1/chat/completions) |

---

## How to verify the signature {#verify}

Prerequisites: `openssl` command-line tool (pre-installed on macOS and most Linux).

1. Extract the public key from the running ZemtiK proxy:
   ```bash
   curl http://localhost:4000/public-key
   ```
   This returns the Ed25519 public key in hex.

2. Convert to PEM format (for use with openssl):
   ```bash
   echo "302a300506032b6570032100$(curl -s http://localhost:4000/public-key | jq -r .ed25519_pub_hex)" | xxd -r -p | openssl pkey -pubin -inform DER
   ```
   The 12-byte DER prefix `302a300506032b6570032100` identifies this as an Ed25519 SubjectPublicKeyInfo structure.

3. Verify the signature:
   The `signature` field in the receipt is `Ed25519Sign(signing_key, payload)` where the canonical payload is:
   ```
   merkle_root       (32 bytes, raw)
   || session_id     (UTF-8 bytes, variable length)
   || leaf_count     (8 bytes, little-endian u64)
   || "anthropic:"   (9 bytes, ASCII literal)
   || anthropic_count (8 bytes, little-endian u64)
   || "openai:"      (7 bytes, ASCII literal)
   || openai_count   (8 bytes, little-endian u64)
   ```
   `anthropic_count` and `openai_count` are the number of leaves from each provider. They can be derived by counting leaf entries with `"provider": "anthropic"` and `"provider": "openai"` in the receipt JSON.

   To verify, construct the payload from the receipt fields in that order, then verify the `signature` against it using the public key identified by `signing_key_id`.

   **Note:** Receipts generated before v0.21.0 used the shorter payload format `merkle_root || session_id || leaf_count` and will not verify against this extended format. The `receipt_label` field identifies v0 receipts from both eras.

   To confirm the key identity: `signing_key_id` in the receipt is `SHA-256(raw_verifying_key_bytes)`.
   Compare it against `SHA-256` of the 32-byte raw key (not the DER-wrapped form).

   **Recommended:** use `zemtik verify --receipt <path_to_receipt.json>` (v1 roadmap — automates the above).

---

## ZK upgrade roadmap

Receipt v0 (this version) uses SHA-256 Merkle trees + Ed25519 signatures. Trust model: honest operator + key custody.

Receipt v1 (roadmap) will add ZK proofs: the proxy will generate a zero-knowledge proof that the Merkle root was computed correctly from real API traffic, without revealing the request contents. This removes the honest-operator assumption.

Receipt v2 (roadmap) will anchor Merkle roots to a public blockchain for regulatory-grade tamper evidence.

Current version: Audit Receipt v0 — Merkle hash. ZK proof upgrade documented here.

---

## Quick reference: what to tell the ethics committee

**What ZemtiK provides:** A cryptographic log that Claude Desktop made N API calls during this session, sealed with a digital signature that detects tampering.

**What ZemtiK does not provide:** Proof that no personal data was sent to Claude. For that, use ZemtiK's PII anonymizer module (separate feature).

**Analogy:** A ZemtiK receipt is like a notarized shipping manifest — it proves packages were shipped and when, but does not certify what was inside them.
