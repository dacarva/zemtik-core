//! Behavioral unit tests for the session Merkle receipt module.
//! Tests: record_leaf, close_and_sign, empty-close no-op.

use rusqlite::Connection;
use std::sync::Mutex;

fn make_session_db() -> Mutex<Connection> {
    let conn = Connection::open_in_memory().unwrap();
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS session_receipts (
            id                       TEXT PRIMARY KEY,
            started_at               TEXT NOT NULL,
            closed_at                TEXT NOT NULL,
            leaf_count               INTEGER NOT NULL,
            merkle_root              TEXT NOT NULL,
            anthropic_count          INTEGER NOT NULL DEFAULT 0,
            openai_count             INTEGER NOT NULL DEFAULT 0,
            signing_key_id           TEXT NOT NULL,
            signing_key_host         TEXT NOT NULL,
            signing_key_generated_at TEXT NOT NULL,
            signature                TEXT NOT NULL,
            schema_version           TEXT NOT NULL DEFAULT 'v1',
            session_content_hash     TEXT
        );
        CREATE TABLE IF NOT EXISTS session_leaves (
            id         INTEGER PRIMARY KEY AUTOINCREMENT,
            session_id TEXT NOT NULL,
            leaf_index INTEGER NOT NULL,
            leaf_hash  TEXT NOT NULL,
            req_hash   TEXT NOT NULL,
            resp_hash  TEXT NOT NULL,
            lane       TEXT NOT NULL,
            provider   TEXT NOT NULL DEFAULT 'openai',
            created_at TEXT NOT NULL,
            UNIQUE (session_id, leaf_index)
        );
        CREATE INDEX IF NOT EXISTS idx_session_receipts_closed_at
            ON session_receipts(closed_at DESC);",
    ).unwrap();
    Mutex::new(conn)
}

// ── R1 fix: record_leaf now returns Option<(u64, String)> ──────────────────

#[tokio::test]
async fn test_record_leaf_increments_count() {
    use zemtik::session_test::{new_session_store, record_leaf};

    let store = new_session_store();
    let db = make_session_db();
    let req = [0x01u8; 32];
    let resp = [0x02u8; 32];

    // R1: destructure (leaf_index, session_id)
    let result = record_leaf(&store, &db, "__global__", &req, &resp, "openai", "fast", None).await;
    let (idx, _) = result.expect("first leaf must succeed");
    assert_eq!(idx, 0, "first leaf must be index 0");

    let result2 = record_leaf(&store, &db, "__global__", &req, &resp, "anthropic", "general", None).await;
    let (idx2, _) = result2.expect("second leaf must succeed");
    assert_eq!(idx2, 1, "second leaf must be index 1");
}

#[tokio::test]
async fn test_close_and_sign_returns_session_id() {
    use zemtik::session_test::{new_session_store, record_leaf, close_and_sign};
    use ed25519_dalek::SigningKey;

    let store = new_session_store();
    let db = make_session_db();
    let req = [0xAAu8; 32];
    let resp = [0xBBu8; 32];

    // R1: destructure
    record_leaf(&store, &db, "__global__", &req, &resp, "openai", "fast", None).await;

    let seed = [0x42u8; 32];
    let sk = SigningKey::from_bytes(&seed);

    let result = close_and_sign(
        &store, &db, "__global__", &sk, "key-id", "localhost", "2026-01-01T00:00:00Z"
    ).await;
    assert!(result.is_some(), "close_and_sign must return session_id when leaves exist");
}

#[tokio::test]
async fn test_empty_close_is_noop() {
    use zemtik::session_test::{new_session_store, close_and_sign};
    use ed25519_dalek::SigningKey;

    let store = new_session_store();
    let db = make_session_db();

    let seed = [0x11u8; 32];
    let sk = SigningKey::from_bytes(&seed);

    let result = close_and_sign(
        &store, &db, "__global__", &sk, "k", "h", "g"
    ).await;
    assert!(result.is_none(), "empty/missing session must be a no-op (returns None)");
}

#[tokio::test]
async fn test_session_with_no_leaves_close_is_noop() {
    use zemtik::session_test::{new_session_store, close_and_sign, Session};
    use ed25519_dalek::SigningKey;
    use tokio::sync::Mutex as TokioMutex;
    use std::sync::Arc;

    let store = new_session_store();
    let db = make_session_db();

    {
        let mut map = store.lock().await;
        map.insert(
            "__global__".to_owned(),
            Arc::new(TokioMutex::new(Session::new())),
        );
    }

    let seed = [0x22u8; 32];
    let sk = SigningKey::from_bytes(&seed);

    let result = close_and_sign(
        &store, &db, "__global__", &sk, "k", "h", "g"
    ).await;
    assert!(result.is_none(), "session with 0 leaves must return None from close_and_sign");
}

#[tokio::test]
async fn test_receipt_stored_after_close_and_sign() {
    use zemtik::session_test::{new_session_store, record_leaf, close_and_sign, get_latest_session_receipt};
    use ed25519_dalek::SigningKey;

    let store = new_session_store();
    let db = make_session_db();

    let req = [0xCAu8; 32];
    let resp = [0xFEu8; 32];

    // R1: destructure both calls
    record_leaf(&store, &db, "__global__", &req, &resp, "openai", "zk", None).await;
    record_leaf(&store, &db, "__global__", &req, &resp, "anthropic", "passthrough", None).await;

    let seed = [0x55u8; 32];
    let sk = SigningKey::from_bytes(&seed);

    let session_id = close_and_sign(
        &store, &db, "__global__", &sk, "keyid", "myhost", "2026-05-01T00:00:00Z"
    ).await;
    assert!(session_id.is_some());

    let conn = db.lock().unwrap();
    let row = get_latest_session_receipt(&conn).unwrap();
    assert!(row.is_some(), "session receipt must be stored in DB after close_and_sign");
    let row = row.unwrap();
    assert_eq!(row.leaf_count, 2, "leaf_count must be 2");
    assert_eq!(row.openai_count, 1, "openai_count must be 1");
    assert_eq!(row.anthropic_count, 1, "anthropic_count must be 1");
    assert_eq!(row.signing_key_id, "keyid");
    assert!(!row.signature.is_empty(), "signature must not be empty");
    assert!(!row.merkle_root.is_empty(), "merkle_root must not be empty");
}

// ── G5: record_leaf returns (leaf_index, session_id) ──────────────────────

#[tokio::test]
async fn test_record_leaf_returns_index_and_session_id() {
    use zemtik::session_test::{new_session_store, record_leaf};

    let store = new_session_store();
    let db = make_session_db();
    let req = [0x10u8; 32];
    let resp = [0x20u8; 32];

    let first = record_leaf(&store, &db, "__global__", &req, &resp, "openai", "fast", None).await;
    let (idx0, sid0) = first.expect("first leaf should succeed");
    assert_eq!(idx0, 0, "first leaf index = 0");
    assert!(!sid0.is_empty(), "session_id must be non-empty UUID");

    let second = record_leaf(&store, &db, "__global__", &req, &resp, "openai", "fast", None).await;
    let (idx1, sid1) = second.expect("second leaf should succeed");
    assert_eq!(idx1, 1, "second leaf index = 1");
    assert_eq!(sid0, sid1, "session_id must be the same for both leaves of the same session");
}

// ── G4: token accumulation across multiple leaves ─────────────────────────

#[tokio::test]
async fn test_token_set_accumulates_across_leaves() {
    use zemtik::session_test::{new_session_store, record_leaf, close_and_sign, get_latest_session_receipt};
    use ed25519_dalek::SigningKey;

    let store = new_session_store();
    let db = make_session_db();

    let req = [0x30u8; 32];
    let resp = [0x40u8; 32];

    // Three leaves with different token sets
    let tokens1 = Some(vec!["[[Z:1a2b:0]]".to_owned()]);
    let tokens2 = Some(vec!["[[Z:3c4d:0]]".to_owned()]);
    let tokens3 = Some(vec!["[[Z:5e6f:0]]".to_owned(), "[[Z:1a2b:0]]".to_owned()]);

    record_leaf(&store, &db, "__global__", &req, &resp, "openai", "general", tokens1).await;
    record_leaf(&store, &db, "__global__", &req, &resp, "openai", "general", tokens2).await;
    record_leaf(&store, &db, "__global__", &req, &resp, "openai", "general", tokens3).await;

    let seed = [0x66u8; 32];
    let sk = SigningKey::from_bytes(&seed);
    let session_id = close_and_sign(
        &store, &db, "__global__", &sk, "k", "h", "2026-05-27T00:00:00Z"
    ).await;
    assert!(session_id.is_some());

    // session_content_hash must be Some (we accumulated tokens)
    let conn = db.lock().unwrap();
    let row = get_latest_session_receipt(&conn).unwrap().unwrap();
    let schema_ver: String = conn.query_row(
        "SELECT schema_version FROM session_receipts WHERE id = ?1",
        rusqlite::params![row.session_id],
        |r| r.get(0),
    ).unwrap();
    assert_eq!(schema_ver, "v2", "sessions with tokens must use schema_version v2");
}

// ── G1: session_content_hash is deterministic regardless of insertion order ─

#[tokio::test]
async fn test_session_content_hash_determinism() {
    use zemtik::session_test::{new_session_store, record_leaf, close_and_sign, get_latest_session_receipt};
    use ed25519_dalek::SigningKey;

    async fn run_session_with_tokens(tokens_order: Vec<Vec<String>>) -> Option<String> {
        let store = new_session_store();
        let db = make_session_db();
        let req = [0xA0u8; 32];
        let resp = [0xB0u8; 32];
        for toks in tokens_order {
            record_leaf(&store, &db, "__global__", &req, &resp, "openai", "general", Some(toks)).await;
        }
        let seed = [0x77u8; 32];
        let sk = SigningKey::from_bytes(&seed);
        close_and_sign(&store, &db, "__global__", &sk, "k", "h", "2026-05-27T00:00:00Z").await;
        let conn = db.lock().unwrap();
        let row = get_latest_session_receipt(&conn).unwrap()?;
        conn.query_row(
            "SELECT session_content_hash FROM session_receipts WHERE id = ?1",
            rusqlite::params![row.session_id],
            |r| r.get::<_, Option<String>>(0),
        ).ok()?
    }

    let t1 = "[[Z:1111:0]]".to_owned();
    let t2 = "[[Z:2222:0]]".to_owned();

    // Order 1: t1 first, t2 second
    let hash_a = run_session_with_tokens(vec![vec![t1.clone()], vec![t2.clone()]]).await;
    // Order 2: t2 first, t1 second
    let hash_b = run_session_with_tokens(vec![vec![t2.clone()], vec![t1.clone()]]).await;

    assert!(hash_a.is_some(), "session_content_hash must be Some when tokens present");
    assert_eq!(hash_a, hash_b, "session_content_hash must be the same regardless of insertion order");
}

// ── G3: schema_version stored as 'v1' when no tokens, 'v2' with tokens ────

#[tokio::test]
async fn test_schema_version_v1_no_tokens_v2_with_tokens() {
    use zemtik::session_test::{new_session_store, record_leaf, close_and_sign, get_latest_session_receipt};
    use ed25519_dalek::SigningKey;

    // Session with NO tokens → schema_version = 'v1'
    let store = new_session_store();
    let db = make_session_db();
    let req = [0xC0u8; 32];
    let resp = [0xD0u8; 32];
    record_leaf(&store, &db, "__global__", &req, &resp, "openai", "fast", None).await;
    let seed = [0x88u8; 32];
    let sk = SigningKey::from_bytes(&seed);
    close_and_sign(&store, &db, "__global__", &sk, "k", "h", "2026-05-27T00:00:00Z").await;
    {
        let conn = db.lock().unwrap();
        let row = get_latest_session_receipt(&conn).unwrap().unwrap();
        let schema_ver: String = conn.query_row(
            "SELECT schema_version FROM session_receipts WHERE id = ?1",
            rusqlite::params![row.session_id],
            |r| r.get(0),
        ).unwrap();
        assert_eq!(schema_ver, "v1", "no-token session → schema_version v1");
        let hash: Option<String> = conn.query_row(
            "SELECT session_content_hash FROM session_receipts WHERE id = ?1",
            rusqlite::params![row.session_id],
            |r| r.get(0),
        ).unwrap();
        assert!(hash.is_none(), "no-token session → session_content_hash NULL");
    }

    // Session WITH tokens → schema_version = 'v2'
    let store2 = new_session_store();
    let db2 = make_session_db();
    record_leaf(&store2, &db2, "__global__", &req, &resp, "openai", "general",
        Some(vec!["[[Z:abcd:0]]".to_owned()])).await;
    let seed2 = [0x99u8; 32];
    let sk2 = SigningKey::from_bytes(&seed2);
    close_and_sign(&store2, &db2, "__global__", &sk2, "k", "h", "2026-05-27T00:00:00Z").await;
    {
        let conn = db2.lock().unwrap();
        let row = get_latest_session_receipt(&conn).unwrap().unwrap();
        let schema_ver: String = conn.query_row(
            "SELECT schema_version FROM session_receipts WHERE id = ?1",
            rusqlite::params![row.session_id],
            |r| r.get(0),
        ).unwrap();
        assert_eq!(schema_ver, "v2", "token session → schema_version v2");
    }
}

// ── G2: session_content_hash included in sig payload ─────────────────────
// Verify that two identical sessions but one with tokens produce DIFFERENT signatures.

#[tokio::test]
async fn test_session_content_hash_bound_to_signature() {
    use zemtik::session_test::{new_session_store, record_leaf, close_and_sign, get_latest_session_receipt};
    use ed25519_dalek::SigningKey;

    let req = [0xE0u8; 32];
    let resp = [0xF0u8; 32];
    let seed = [0xABu8; 32];

    // Session A: no tokens
    let store_a = new_session_store();
    let db_a = make_session_db();
    record_leaf(&store_a, &db_a, "__global__", &req, &resp, "openai", "fast", None).await;
    let sk = SigningKey::from_bytes(&seed);
    close_and_sign(&store_a, &db_a, "__global__", &sk, "k", "h", "2026-05-27T00:00:00Z").await;
    let sig_a = {
        let conn = db_a.lock().unwrap();
        let row = get_latest_session_receipt(&conn).unwrap().unwrap();
        row.signature
    };

    // Session B: same leaves + tokens
    let store_b = new_session_store();
    let db_b = make_session_db();
    record_leaf(&store_b, &db_b, "__global__", &req, &resp, "openai", "fast",
        Some(vec!["[[Z:dead:0]]".to_owned()])).await;
    let sk2 = SigningKey::from_bytes(&seed);
    close_and_sign(&store_b, &db_b, "__global__", &sk2, "k", "h", "2026-05-27T00:00:00Z").await;
    let sig_b = {
        let conn = db_b.lock().unwrap();
        let row = get_latest_session_receipt(&conn).unwrap().unwrap();
        row.signature
    };

    assert_ne!(sig_a, sig_b,
        "sessions with and without tokens must produce different Ed25519 signatures \
         (session_content_hash must be bound into the sig payload)");
}

// ── G17: None tokens → schema_version v1 + session_content_hash NULL ──────
// (Covered by test_schema_version_v1_no_tokens_v2_with_tokens above — schema_version v1 case)

// ── G18: SessionReceiptRow exposes schema_version + session_content_hash ────

#[tokio::test]
async fn test_session_receipt_row_schema_version_and_hash_fields() {
    use zemtik::session_test::{new_session_store, record_leaf, close_and_sign, get_latest_session_receipt};
    use ed25519_dalek::SigningKey;

    let req = [0x42u8; 32];
    let resp = [0x43u8; 32];
    let seed = [0x44u8; 32];

    // v2 session (with token) → row.schema_version == "v2" + row.session_content_hash == Some(64-char hex)
    let store = new_session_store();
    let db = make_session_db();
    record_leaf(&store, &db, "__global__", &req, &resp, "openai", "general",
        Some(vec!["[[Z:beef:0]]".to_owned()])).await;
    let sk = SigningKey::from_bytes(&seed);
    close_and_sign(&store, &db, "__global__", &sk, "k", "h", "2026-05-27T00:00:00Z").await;
    {
        let conn = db.lock().unwrap();
        let row = get_latest_session_receipt(&conn).unwrap().unwrap();
        assert_eq!(row.schema_version, "v2",
            "v2 session must expose schema_version='v2' via SessionReceiptRow (needed by external verifiers)");
        assert!(row.session_content_hash.is_some(),
            "v2 session must expose session_content_hash via SessionReceiptRow");
        assert_eq!(row.session_content_hash.as_deref().map(|h| h.len()), Some(64),
            "session_content_hash must be a 64-char hex-encoded SHA-256");
    }

    // v1 session (no tokens) → row.schema_version == "v1" + row.session_content_hash == None
    let store2 = new_session_store();
    let db2 = make_session_db();
    record_leaf(&store2, &db2, "__global__", &req, &resp, "openai", "fast", None).await;
    let sk2 = SigningKey::from_bytes(&seed);
    close_and_sign(&store2, &db2, "__global__", &sk2, "k", "h", "2026-05-27T00:00:00Z").await;
    {
        let conn = db2.lock().unwrap();
        let row = get_latest_session_receipt(&conn).unwrap().unwrap();
        assert_eq!(row.schema_version, "v1",
            "v1 session (no tokens) must expose schema_version='v1' via SessionReceiptRow");
        assert!(row.session_content_hash.is_none(),
            "v1 session must have session_content_hash=None in SessionReceiptRow");
    }
}
