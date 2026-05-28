# Compliance Receipt

Every query intercepted by Zemtik returns an `evidence` object alongside the LLM response.
This document explains each field for compliance review, audit, and regulatory purposes.

> **For auditors:** See [`docs/EVIDENCE_PACK_AUDITOR_GUIDE.md`](./EVIDENCE_PACK_AUDITOR_GUIDE.md) for a non-technical explanation of the Evidence Pack, field-by-field guidance for audit review, independent verification instructions, and a preliminary SOC 2 criteria mapping.

## What is a Compliance Receipt?

A compliance receipt is a record that proves:
1. The LLM received only an aggregate result (e.g. total AUM = $142M), **not raw client records**.
2. The aggregate was computed locally on your infrastructure, under a signing key that never leaves your environment.
3. No individual portfolio records were transmitted to any third party.

**Two strength levels:**
- **ZK SlowLane** (`engine_used: "zk_slow_lane"`) — historical; ZK SlowLane removed in v0.25.0. Receipts in DB from v0.24 and earlier may carry this value. The receipt includes a `proof_hash` pointing to an independently verifiable UltraHonk proof. A cryptographic constraint guarantees the aggregate was computed correctly from signed source rows. Independently verifiable offline with `zemtik verify <bundle.zip>` or `bb verify`.
- **FastLane** (`engine_used: "fast_lane"`) — the receipt includes an `attestation_hash` (a key-bound Ed25519 attestation, RFC 8032). There is no circuit constraint; a malicious operator with key access could sign an arbitrary aggregate. Trust model: honest operator + key custody. FastLane receipts cannot be independently verified with `bb verify`.

The receipt can be presented to auditors as evidence of data handling controls for each LLM query. Auditors should confirm which engine path was used before relying on the cryptographic guarantee.

---

## Evidence Fields

### `data_exfiltrated`

**Value: always `0`**

Certifies that zero individual client records were transmitted to the LLM provider. The LLM receives only the verified aggregate scalar. This field is hardcoded by Zemtik's architecture — it is not configurable.

### `engine_used`

**Values: `"fast_lane"` or `"zk_slow_lane"`**

- `fast_lane` — aggregate computed in-process using Ed25519 attestation (RFC 8032). Response time: < 50ms.
- `zk_slow_lane` — (historical — ZK SlowLane removed in v0.25.0; receipts in DB from v0.24 and earlier may carry this value) aggregate computed inside a zero-knowledge circuit (UltraHonk proof via Barretenberg). Response time: ~17–20s on CPU (first query per table may include circuit compile time). The proof is independently verifiable by any third party using `bb verify` and the public verification key.

### `attestation_hash`

**Present when `engine_used = "fast_lane"`, null for ZK slow lane.**

SHA-256 of the Ed25519 signature bytes (64-byte raw signature). This hash binds the aggregate result to the institution's signing key. If the aggregate value is altered, the `attestation_hash` will not match the signature — the receipt cannot be forged.

### `proof_hash`

**Present when `engine_used = "zk_slow_lane"`, null for FastLane. (ZK SlowLane only — historical; always null for v0.25.0+ receipts)**

SHA-256 of the UltraHonk ZK proof bytes. The proof itself is stored in the proof bundle and can be independently verified with `zemtik verify <bundle.zip>` or `bb verify`. The `proof_hash` acts as a tamper-evident pointer to the bundle artifact.

### `privacy_model`

**Value: always `"architectural_isolation"`**

Describes the privacy mechanism: raw records are processed inside the Zemtik process boundary and the aggregate is the only value that crosses into the LLM request. This is an architectural guarantee, not a policy assertion.

### `receipt_id`

Unique UUIDv4 for this computation. Use this to look up the full audit record or verify the receipt via the `/verify/<receipt_id>` endpoint.

### `timestamp`

Unix epoch seconds (UTC) when the aggregate was computed. Use this to cross-reference with your own audit log or data access records.

### `aggregate`

The numeric aggregate result that was sent to the LLM (e.g. total AUM in USD, headcount, etc.). The LLM's response is based exclusively on this value.

### `row_count`

Number of rows included in the aggregate query (FastLane); ZK SlowLane removed in v0.25.0. For historical ZK slow lane receipts, see `actual_row_count`.

### `actual_row_count`

(ZK slow lane only — historical) The real number of matching transactions included in the proof, excluding padding rows. The ZK circuit pads to 500 rows for a fixed-size proof; this field tells you how many of those were real data.

### `key_id`

SHA-256 of the institution's Ed25519 verifying key bytes (32 bytes). Use this to verify which signing key produced this receipt. The key is stored at `~/.zemtik/keys/bank_sk` and never leaves the host.

### `schema_config_hash`

SHA-256 of the `schema_config.json` file in use at the time of the query. Allows auditors to confirm which table definitions and sensitivity classifications governed the routing decision.

### `rewrite_method`

**Values: `"deterministic"`, `"llm"`, or absent**

Present only when the hybrid query rewriter resolved the request (v0.10.0+, requires `ZEMTIK_QUERY_REWRITER=1`).

- `"deterministic"` — the rewriter carried the table forward from a prior user message and merged the time expression from the current message. No LLM call was made during rewriting.
- `"llm"` — the deterministic pass could not resolve the request; the rewriter called `gpt-5.4-nano` (or the model in `ZEMTIK_QUERY_REWRITER_MODEL`) with the conversation history to produce a self-contained query, which was then re-run through intent extraction.
- absent — intent extraction succeeded directly from the current message; no rewriting occurred.

**Attestation guarantee:** The rewrite method does not affect the attestation. The Ed25519 attestation (or historical ZK proof for pre-v0.25.0 receipts) covers the aggregated database result — not the query text. A rewritten query that resolves to the same table and time range produces an identical result. The `data_exfiltrated: 0` guarantee holds regardless of `rewrite_method`.

**Data residency when `rewrite_method: "llm"`:** The conversation history in the request body was sent to the OpenAI endpoint configured by `ZEMTIK_OPENAI_BASE_URL`, using `OPENAI_API_KEY`. This is the same endpoint used for the main LLM request. The rewritten query text is stored in `rewritten_query TEXT` in `receipts.db` alongside the `rewrite_method TEXT` column (both added in the v6 receipts DB migration).

**Receipts DB columns (v6+):**

| Column | Type | Description |
|--------|------|-------------|
| `rewrite_method` | `TEXT` | `"deterministic"`, `"llm"`, or `NULL` when no rewriting occurred |
| `rewritten_query` | `TEXT` | The rewritten query string sent to intent extraction, or `NULL` when no rewriting occurred |

### `human_summary`

**(v3+)** Plain-language description of what computation ran, what data stayed local, and (for ZK SlowLane) how to verify the result independently. Written for compliance officers and auditors who do not have a background in cryptography.

Examples:
- FastLane (v0.25.0+): *"Aggregated 47 rows from 'aws_spend' into a single SUM attested by Zemtik (Ed25519, RFC 8032). No individual records left the institution's infrastructure."*
- ZK SlowLane (SUM/COUNT — historical, pre-v0.25.0): *"Computed COUNT over 47 rows from 'employee_records' inside a zero-knowledge circuit (UltraHonk proof). Raw records never left the institution's infrastructure. Proof is independently verifiable offline via `zemtik verify <bundle.zip>`."*
- ZK SlowLane (AVG — historical, pre-v0.25.0): *"Computed AVG over 50 rows from 'deals' using two sequential zero-knowledge circuits (SUM + COUNT, each UltraHonk proof), then attested the division result with BabyJubJub EdDSA. Raw records never left the institution's infrastructure. SUM proof is independently verifiable offline via `zemtik verify <bundle.zip>`."*

This field is designed to be copy-pasted into an audit leave-behind or compliance report without modification.

### `checks_performed`

**(v3+)** Ordered list of machine-stable identifiers describing every cryptographic and policy check Zemtik ran before forwarding the result to the LLM. The order reflects the actual execution sequence.

| Identifier | Meaning |
|------------|---------|
| `intent_classification` | The user's natural-language prompt was classified against the schema to identify which table and aggregation function to run. |
| `schema_sensitivity_check` | The identified table's sensitivity level was looked up from `schema_config.json` to determine the routing path (FastLane or ZK SlowLane). |
| `aggregate_only_enforcement` | (FastLane only) The query was confirmed to produce a single aggregate scalar. No individual records are accessible in this path. |
| `ed25519_attestation` | The aggregate result was signed with the institution's Ed25519 private key (RFC 8032). The signature binds the result to the institution's key and cannot be forged. |
| `babyjubjub_signing` | (ZK SlowLane — historical; ZK SlowLane removed v0.25.0) Each batch of raw transactions was signed with BabyJubJub before entering the ZK circuit, creating per-batch commitments. |
| `poseidon_commitment` | (ZK SlowLane — historical; ZK SlowLane removed v0.25.0) A Poseidon hash commitment was computed over each signed batch inside the circuit. Poseidon is a ZK-native hash function chosen for circuit efficiency. |
| `ultrahonk_proof` | (ZK SlowLane — historical; ZK SlowLane removed v0.25.0) The UltraHonk zero-knowledge proof was generated. This proof cryptographically certifies the aggregate is correct without revealing any underlying rows. |
| `bb_verify_local` | (ZK SlowLane — historical; ZK SlowLane removed v0.25.0) The proof was verified locally on the institution's host using `bb verify` before the result was forwarded to the LLM. The result was only sent after local verification passed. |

For FastLane queries (v0.25.0+), four checks are always present. For historical ZK SlowLane SUM/COUNT queries (pre-v0.25.0), six checks were present. For historical AVG composite queries, eleven checks were present: two complete ZK circuits (SUM: sign→commit→prove→verify, COUNT: sign→commit→prove→verify) plus the division attestation step.

### `session_content_hash` (v4+)

SHA-256 of all PII tokens accumulated across the session up to and including this request. Appended to the Ed25519 signature payload when `schema_version = 2` (v0.26.0+). Allows cross-session tamper detection: if any token in the session vault was altered, the hash and therefore the signature will not verify.

Present only when the anonymizer is enabled and a session is active. Absent on pre-v4 receipts.

### `pii_category_breakdown` (v4+)

JSON object mapping each PII entity type to the number of tokens replaced in this request (e.g. `{"PERSON": 2, "CO_NIT": 1}`). Present when the anonymizer is enabled. Absent or null otherwise.

### `controller_identity` (v4+)

JSON object with `company_name`, `tax_id`, `jurisdiction`. Populated from `ZEMTIK_CONTROLLER_*` env vars. Used in the DPO Evidence Report.

### `law_references` (v4+)

JSON array of applicable regulatory references. Populated from `ZEMTIK_GDPR_ARTICLE` and `ZEMTIK_APPLICABLE_LAWS`. Used in the DPO Evidence Report.

### `session_id` (v4+)

Session identifier linking this receipt to a Merkle session. Matches the `session_id` in `session_receipts` table.

### `zemtik_confidence`

Intent matching confidence score (0.0–1.0). For the regex backend, this is always 1.0 (exact substring match). For the embedding backend, this is the cosine similarity between the prompt and the matched table's description vector.

---

## Reading a Receipt

Example receipt from a FastLane SUM query:

```json
{
  "engine_used": "fast_lane",
  "data_exfiltrated": 0,
  "privacy_model": "architectural_isolation",
  "attestation_hash": "a3f2b1c9d4e5...",
  "proof_hash": null,
  "aggregate": 142500000,
  "row_count": 127,
  "actual_row_count": null,
  "receipt_id": "550e8400-e29b-41d4-a716-446655440000",
  "timestamp": 1743972600,
  "key_id": "7f3a91b2...",
  "schema_config_hash": "d4e5f6a7...",
  "zemtik_confidence": 1.0,
  "outgoing_prompt_hash": "c9b8a7f6..."
}
```

**What to tell a regulator:**

> "For this query, Zemtik computed the aggregate locally on our infrastructure. The `data_exfiltrated: 0` field certifies that no individual client records were transmitted to OpenAI. The `attestation_hash` is a cryptographic signature over the aggregate result, bound to our institution's signing key. This receipt cannot be fabricated — if the aggregate were altered after signing, the signature would not verify."

---

## Verifying a ZK Receipt

> **Deprecation notice:** ZK SlowLane removed in v0.25.0. `cargo run -- verify` exits with a deprecation message. The section below applies to pre-v0.25.0 proof bundles only.

For historical receipts with `engine_used: "zk_slow_lane"`, the proof can be independently verified:

```bash
zemtik verify path/to/bundle.zip
```

This runs `bb verify` on the UltraHonk proof using the public verification key. A `VALID` result confirms that the aggregate was computed inside the zero-knowledge circuit — no individual records could have been exposed without invalidating the proof.

## Verifying a v2 FastLane Sig (v0.26.0+)

Receipts produced with schema_version v2 include `session_content_hash` in the Ed25519 signature payload. The CLI verifier (`zemtik receipt verify`) supports v2 automatically:

```bash
zemtik receipt verify --id <receipt_id>
```

The verifier detects `schema_version` in the receipt row and appends `session_content_hash` bytes to the payload before verifying the signature. v1 receipts are verified with the original 13-field payload unchanged. Mixing v1 and v2 receipts in the same audit DB is safe — the verifier selects the correct path per receipt.
