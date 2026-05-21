# ZemtiK Receipt Quickstart — For Data Protection Officers and Developers

**What this document covers:** What a ZemtiK session receipt is, what it proves, how to route clients through the proxy, and how to verify a receipt.

**Audience:** Data Protection Officers, privacy lawyers, compliance officers, and developers using Cursor or Windsurf.

> **v0.24.0 change:** Receipt mode is now always-on — every request through `zemtik proxy` generates a signed Merkle leaf automatically. `ZEMTIK_MODE=receipt` is no longer supported. See [Migration from v0.23](#migration-from-v023) below.

---

## What is a ZemtiK session receipt?

A ZemtiK session receipt is a tamper-evident log of every AI API call your organization made during one work session — whether through Claude Desktop, Cursor, Windsurf, or any OpenAI-compatible client. Each call is recorded as a cryptographic hash — a mathematical fingerprint — not as content.

The receipt is sealed with a digital signature. If anyone modifies the receipt after it was created, the signature becomes invalid.

---

## Developer Setup (v0.24.0+)

Receipt recording is built into the standard proxy — no special mode is required.

### Step 1 — Start the proxy

```bash
zemtik proxy
# Proxy listening on http://127.0.0.1:4000
# Every request automatically generates a signed Merkle leaf
```

### Step 2 — Point your IDE at the proxy

**Cursor:**
1. Open **Settings → Models → Override Base URL**
2. Set to `http://127.0.0.1:4000`
3. Click **Verify** — Cursor will use the proxy for all AI requests

**Windsurf:**
1. Open **Settings → Windsurf Settings → AI Providers**
2. Set OpenAI Base URL to `http://127.0.0.1:4000`

---

## Viewing receipt status

While the proxy is running, check the current session:

```bash
curl http://localhost:4000/receipt/status
```

Example response (active session):
```json
{
  "status": "active",
  "session_id": "550e8400-e29b-41d4-a716-446655440000",
  "leaves": 12,
  "anthropic_leaves": 7,
  "openai_leaves": 5,
  "started_at": "2026-05-21T14:00:00Z",
  "proxy_uptime_secs": 3600
}
```

Status values:
- `"none"` — proxy just started, no session yet
- `"waiting"` — session open, 0 leaves recorded yet  
- `"active"` — session open with ≥1 leaf

---

## Listing and verifying receipts

Sessions are closed and signed when they expire (idle >30 min or age >4 h) or when the proxy shuts down.

### List recent sessions

```bash
zemtik receipt list
zemtik receipt list --limit 20
```

Output:
```text
Session ID                              Closed At                   Leaves    Anthropic    OpenAI
----------------------------------------------------------------------------------------------------
550e8400-e29b-41d4-a716-446655440000    2026-05-21T18:32:10+00:00       12            7         5
...
```

### Verify a session

```bash
zemtik receipt verify 550e8400-e29b-41d4-a716-446655440000
```

**On success:**
```text
VERIFIED: 12 leaves, root 0x3d4a7b2e..., signed by key 0xf8c1d23a...
  session_id:       550e8400-e29b-41d4-a716-446655440000
  started_at:       2026-05-21T14:00:00Z
  closed_at:        2026-05-21T18:32:10Z
  leaf_count:       12
  anthropic_leaves: 7
  openai_leaves:    5
  merkle_root:      3d4a7b2e...
```

**On failure:**
```text
ERROR: Signature invalid: Merkle root has been tampered. Expected signed root does not match computed root.
```

Exit code 0 = verified, exit code 1 = failed.

---

## Latest receipt via HTTP

```bash
curl http://localhost:4000/receipt/latest
```

Returns the most recently closed session:
```json
{
  "session_id": "550e8400-e29b-41d4-a716-446655440000",
  "merkle_root": "3d4a7b2e...",
  "signature": "ed25519:f1a2b3...",
  "leaf_count": 12,
  "anthropic_count": 7,
  "openai_count": 5,
  "signed_at": "2026-05-21T18:32:10Z",
  "signing_key_id": "sha256:f8c1d23a..."
}
```

Returns 404 if no session has been closed yet.

---

## Public key

The signing key is derived from your installation's `~/.zemtik/keys/bank_sk` via HKDF-SHA256. Retrieve the verifying key:

```bash
curl http://localhost:4000/public-key
```

---

## What the signature proves

For each signed receipt, the Ed25519 signature covers:

```text
merkle_root (32 bytes)
|| session_id (UUID, UTF-8)
|| leaf_count (u64 little-endian)
|| "anthropic:" (10 bytes)
|| anthropic_count (u64 little-endian)
|| "openai:" (7 bytes)
|| openai_count (u64 little-endian)
```

Each leaf is computed as:
```text
SHA-256(0x00 || req_hash || resp_hash)
```

where `req_hash` and `resp_hash` are SHA-256 hashes of the request and response bodies respectively (RFC6962 leaf prefix).

---

## Migration from v0.23

| Old command | New command |
|-------------|-------------|
| `ZEMTIK_MODE=receipt zemtik proxy` | `zemtik proxy` |
| `zemtik receipt show --session last` | `zemtik receipt list` then `zemtik receipt verify <id>` |
| `zemtik receipt setup` | Not needed — proxy runs normally |
| `zemtik status` | `curl http://localhost:4000/receipt/status` |

**Environment variable changes:**
- `ZEMTIK_MODE=receipt` → removed. Use `ZEMTIK_MODE=standard` (default) or omit entirely.
- `ZEMTIK_SESSION_RECEIPTS_DB_PATH` → removed. Session receipts are now stored in `receipts.db` (same file as ZK receipts), in the `session_receipts` and `session_leaves` tables.

**DB location:** `~/.zemtik/receipts.db` (v11 migration adds `session_receipts` and `session_leaves` tables).

---

## Failure messages

| Message | Cause |
|---------|-------|
| `Session <id> not found in receipts.db` | Session ID does not exist in the DB |
| `Leaf index gap: expected index N, found M` | A leaf was dropped (e.g. SSE stream error) |
| `Signature invalid: Merkle root has been tampered` | Root or leaf data was modified after signing |
| `Provider count mismatch: anthropic(A) + openai(B) = C, expected leaf_count=D` | Per-provider counts don't sum to total |
