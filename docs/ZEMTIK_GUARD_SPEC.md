# Spec: `zemtik-guard` — Reusable PII Anonymization Sidecar for Microsoft Agent Framework & Langfuse

> Status: MVP spec / proposal. Target: a new standalone repo `zemtik-guard`.
> This document is the implementation spec; no new repo has been created yet.

## Context

`zemtik-core` is a Rust middleware that does many things (intent routing, FastLane
attestation, Merkle session receipts, ZK lanes, MCP proxying). Most of that
overlaps with what **Microsoft Agent Framework** (orchestration/middleware) and
**Langfuse** (observability/tracing) already provide off-the-shelf. The one piece
that is genuinely differentiated and *not* commoditized is the **PII anonymizer
sidecar** (`sidecar/` + `src/anonymizer.rs`): a Presidio + GLiNER gRPC service
tuned for LatAm/Spanish identifiers (23 entity types incl. CO_CEDULA, BR_CPF,
MX_CURP, CL_RUT, …) with a reversible token vault that lets PII be stripped
before the LLM and restored in the response.

**Goal:** prove that this sidecar can be lifted out of zemtik-core and reused to
(a) *prevent PII from ever reaching the LLM* and (b) *block PII from being passed
to a specific tool* — inside Microsoft Agent Framework and Langfuse, without
rewriting the detection engine.

**Decisions locked with stakeholder:**
- **Scope:** Both products. **Microsoft Agent Framework is primary** (only one of
  the two that can truly block PII pre-LLM); Langfuse is a secondary
  trace-redaction adapter.
- **Packaging:** Reuse the existing Python gRPC sidecar **unchanged**. Build a new
  thin **Python client library** that ports the vault/de-anonymize logic currently
  living in `src/anonymizer.rs`.

### Critical architectural finding (reflected honestly throughout)

| Product | Inline (can block PII *before* the LLM)? | What the sidecar does there |
|---|---|---|
| **MS Agent Framework** | ✅ Yes — `ChatMiddleware` sees every message before the model; `FunctionMiddleware` sees every tool call | Anonymize outbound / de-anonymize response; block PII per-tool |
| **Langfuse** | ❌ No — observability only; `mask` runs *before trace storage*, not before the provider call | Redact PII in stored traces (compliance), **not** pre-LLM prevention |

So the headline "PII never reaches the LLM" claim is provable **only** via Agent
Framework. Langfuse's honest value is "PII never reaches your observability store"
(plus, if someone wants inline blocking with Langfuse, they pair it with an inline
gateway — which is exactly what zemtik already is).

---

## What gets reused as-is

From `zemtik-core`, copied verbatim into the new repo (no behavior change):
- `proto/anonymizer.proto` — the gRPC contract (`AnonymizerService.Anonymize`).
- `sidecar/` — `server.py`, `entity_hashes.py`, `zemtik_entity_hashes.py`,
  `recognizers.py`, `offsets.py`, `requirements.txt`, `Dockerfile`.
- The canonical entity-hash table from `src/entity_hashes.rs` (23 types →
  4-hex codes), re-expressed in Python (it already exists as
  `sidecar/entity_hashes.py` — reuse that module directly; do not duplicate).

The gRPC contract (verbatim) the Python client codes against:
```
Anonymize(AnonymizeRequest{ messages[{role,content}], session_id, entity_types_csv })
  -> AnonymizeResponse{ messages[{role, anonymized_content, spans[{byte_start,byte_end,entity_type,score}]}] }
```
Note: the sidecar emits token counter `0`; the **client** assigns real counters
and builds the vault. The Python client must replicate the Rust algorithm exactly
(below) so behavior matches zemtik-core.

---

## New repo layout: `zemtik-guard`

```
zemtik-guard/
├── proto/anonymizer.proto                      # copied from zemtik-core
├── sidecar/                                     # copied from zemtik-core, unchanged
│   ├── server.py, entity_hashes.py, recognizers.py, offsets.py
│   ├── requirements.txt, Dockerfile
├── packages/zemtik_guard/                       # NEW: the thin Python client lib
│   ├── __init__.py
│   ├── _proto/                                  # generated from anonymizer.proto (grpcio-tools)
│   ├── client.py                                # gRPC client + vault build + de-anon (port of anonymizer.rs)
│   ├── vault.py                                 # Vault, VaultEntry, VaultStore (TTL), session mgmt
│   ├── detect.py                                # regex fallback (port of REGEX_PATTERNS)
│   ├── config.py                                # env-var config (ZEMTIK_ANONYMIZER_*)
│   └── entity_hashes.py                         # re-export of sidecar table (single source of truth)
├── integrations/
│   ├── agentframework/zemtik_guard_af.py        # ChatMiddleware + FunctionMiddleware
│   └── langfuse/zemtik_guard_langfuse.py        # mask() callable for Langfuse SDK
├── examples/
│   ├── af_chat_and_tool_block.py                # end-to-end AF demo
│   └── langfuse_trace_masking.py                # end-to-end Langfuse demo
├── docker-compose.yml                           # sidecar + example app
├── tests/
│   ├── test_vault_parity.py                     # golden-vector parity vs zemtik-core
│   ├── test_af_middleware.py
│   └── test_langfuse_mask.py
├── pyproject.toml                               # extras: [agentframework], [langfuse]
└── README.md
```

---

## Core component 1 — `zemtik_guard` client library

This is the only nontrivial new code. It ports `src/anonymizer.rs` to Python.

### `client.py` — `GuardClient`
- `__init__(sidecar_addr, entity_types_csv, timeout_ms, fallback_regex)` — lazy
  gRPC channel (`grpc.aio.insecure_channel`), mirrors `ZEMTIK_ANONYMIZER_*` config.
- `async anonymize(messages: list[dict], session_id: str) -> (messages, Vault, AuditMeta)`
  — port of `anonymize_conversation` (`src/anonymizer.rs:275`). Algorithm to
  replicate **exactly** (verified against `src/anonymizer.rs:402-454`):
  1. Send only `user` (and `assistant`) non-empty messages to the sidecar.
  2. For each returned message's spans, slice the **original** content by
     `byte_start..byte_end` on the UTF-8 **bytes** (not chars) and decode.
  3. `type_hash(entity_type)` via the shared table; unknown → `"0000"` + warn.
  4. Counter assignment: same `(original, entity_type)` reuses its counter;
     otherwise increment a per-request counter and make
     `token = f"[[Z:{hash}:{counter}]]"` (`make_token`, line 100).
  5. Sort vault by `len(original)` **descending** (longest-first) — prevents
     "Jose" clobbering "Jose Garcia".
  6. Build anonymized content by `str.replace(original, token)` longest-first.
  7. On sidecar error: if `fallback_regex`, run `detect.py` regex path (LatAm IDs
     only, **no** PERSON/ORG/LOCATION — matches Rust `:462-467`); else raise.
- `deanonymize(text, vault) -> str` — port of `deanonymize` (`:532`): for each
  entry, `text.replace(token, original)`.
- Helpers: `count_dropped_tokens`, `count_tokens_injected` for audit parity.

### `vault.py`
- `VaultEntry(token, original, entity_type)`, `Vault = list[VaultEntry]`.
- `VaultStore` — `dict[session_id, (Vault, monotonic_ts)]` guarded by a lock,
  with `ttl_secs` (default 300) eviction; mirrors the Rust `VaultStore` +
  scopeguard cleanup so multi-turn de-anonymization works.

### `detect.py`, `config.py`, `entity_hashes.py`
- `detect.py`: ordered regex list ported from `REGEX_PATTERNS` (specific→generic:
  EMAIL, IBAN, MONEY×3, CO_NIT before CO_CEDULA, CL_RUT, AR_DNI, MX_*, BR_*,
  ES_NIF, PHONE, EC/PE/VE/UY). Same ordering bugs-as-features as Rust.
- `config.py`: read `ZEMTIK_ANONYMIZER_ENABLED`, `_SIDECAR_ADDR` (default
  `http://localhost:50051`), `_SIDECAR_TIMEOUT_MS` (1500), `_FALLBACK_REGEX`
  (true), `_ENTITY_TYPES` (the 21-type default), `_VAULT_TTL_SECS` (300).
- `entity_hashes.py`: import from the copied `sidecar/entity_hashes.py` so there is
  one source of truth (the Rust `test_entity_hashes.rs` parity guarantee carries
  over).

---

## Core component 2 — Microsoft Agent Framework adapter (PRIMARY)

`integrations/agentframework/zemtik_guard_af.py` — two middlewares registered on
`ChatAgent(..., middleware=[...])`.

### `ZemtikChatMiddleware(ChatMiddleware)` — "PII never reaches the LLM"
```python
async def process(self, context, call_next):
    sid = self._session_id(context)
    anon_msgs, vault, meta = await self.client.anonymize(
        [{"role": m.role, "content": m.text} for m in context.messages], sid)
    self.store.put(sid, vault)
    for m, a in zip(context.messages, anon_msgs):
        m.text = a["content"]                 # mutate in place, pre-LLM
    await call_next()                          # model sees only tokens
    if context.result:                         # de-anonymize on the way back
        context.result = self.client.deanonymize(context.result, vault)
```
- This is the chokepoint that proves the headline claim: between the agent and the
  underlying chat client, every model call passes through, request and response
  both editable (`context.messages`, `context.result`).
- Inject the `SYSTEM_PROMPT_INJECT` note ("preserve `[[Z:xxxx:n]]` tokens exactly")
  ported from `anonymizer.rs` so the model doesn't mangle tokens.

### `ZemtikToolGuardMiddleware(FunctionMiddleware)` — "block PII from a tool"
```python
async def process(self, context, call_next):
    if context.function.name in self.guarded_tools:
        _, vault, _ = await self.client.anonymize(
            [{"role": "user", "content": str(context.arguments)}], sid)
        if vault:                              # PII detected in tool args
            if self.mode == "block":
                context.result = {"blocked": True,
                                  "reason": "PII in arguments",
                                  "categories": sorted({e.entity_type for e in vault})}
                return                          # short-circuit: tool never runs
            else:  # "redact": pass tokenized args to the tool
                context.arguments = self._tokenize_args(context.arguments, vault)
    await call_next()
```
- `guarded_tools` is configurable (e.g. `{"send_email", "post_to_api"}`); `mode` ∈
  `{block, redact}`. This directly delivers "prevent PII from being used in a
  particular tool."

---

## Core component 3 — Langfuse adapter (SECONDARY, trace redaction)

`integrations/langfuse/zemtik_guard_langfuse.py`

```python
def build_mask(client: GuardClient):
    def mask(data, **kwargs):                  # Langfuse SDK mask signature
        # recursively walk str/dict/list; anonymize strings via the sidecar
        ...
        return masked
    return mask

langfuse = Langfuse(public_key=..., secret_key=..., mask=build_mask(client))
```
- README must state plainly: this **redacts PII in stored traces only** — it runs
  before data is sent to Langfuse, *not* before the LLM provider. To also block
  PII pre-LLM with a Langfuse-centric stack, use the Agent Framework middleware
  above (or an inline gateway) and let Langfuse observe the already-tokenized flow.
- Optional stretch: a `docs/langfuse-ingestion-mask.md` note showing the
  self-hosted `LANGFUSE_INGESTION_MASKING_CALLBACK_URL` server-side variant
  pointing at a tiny HTTP wrapper over the sidecar (no code required for MVP).

---

## Verification (end-to-end)

1. **Sidecar up:** `docker compose up sidecar`; wait for gRPC health `SERVING`.
2. **Vault parity (the key correctness gate):** `tests/test_vault_parity.py`
   feeds canonical inputs (e.g. `"Cédula 79.123.456 de José García"`) through the
   Python `GuardClient` and asserts the produced tokens, counters, and
   de-anonymized round-trip match golden vectors captured from zemtik-core's
   `integration_anonymizer.rs`. Accented-char byte-offset handling is the main
   risk — assert exact reconstruction.
3. **Agent Framework demo:** `python examples/af_chat_and_tool_block.py` with a
   mock/echo chat client that echoes the prompt it received. Assert:
   - the echoed prompt the "LLM" saw contains `[[Z:...]]` tokens, **no raw PII**;
   - the final agent output has PII **restored**;
   - calling a guarded tool with PII args returns `{"blocked": True, ...}` and the
     tool body never executes (spy/flag).
4. **Langfuse demo:** `python examples/langfuse_trace_masking.py` against a local
   Langfuse (or stub mask harness); assert the captured trace payload contains
   tokens, not raw PII.
5. **Fallback path:** stop the sidecar, set `fallback_regex=true`, re-run the AF
   demo; assert LatAm-ID PII (e.g. CO_CEDULA) is still tokenized and PERSON is not
   (matches Rust fallback semantics).
6. `pytest -q` green across `tests/`.

## Out of scope for the MVP
- Distributed/Redis vault store (in-memory `VaultStore` only).
- Re-implementing intent routing, FastLane attestation, Merkle receipts, ZK lanes.
- .NET Agent Framework adapter (Python only; note the same `ChatMiddleware` seam
  exists in .NET for a follow-up).
- Streaming response de-anonymization (note as a known gap; MVP handles
  non-streaming `get_response`).
