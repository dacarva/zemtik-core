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
            schema_version           TEXT NOT NULL DEFAULT 'v1'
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

#[tokio::test]
async fn test_record_leaf_increments_count() {
    use zemtik::session_test::{new_session_store, record_leaf};

    let store = new_session_store();
    let db = make_session_db();
    let req = [0x01u8; 32];
    let resp = [0x02u8; 32];

    let idx = record_leaf(&store, &db, "__global__", &req, &resp, "openai", "fast").await;
    assert_eq!(idx, Some(0), "first leaf must be index 0");

    let idx2 = record_leaf(&store, &db, "__global__", &req, &resp, "anthropic", "general").await;
    assert_eq!(idx2, Some(1), "second leaf must be index 1");
}

#[tokio::test]
async fn test_close_and_sign_returns_session_id() {
    use zemtik::session_test::{new_session_store, record_leaf, close_and_sign};
    use ed25519_dalek::SigningKey;

    let store = new_session_store();
    let db = make_session_db();
    let req = [0xAAu8; 32];
    let resp = [0xBBu8; 32];

    record_leaf(&store, &db, "__global__", &req, &resp, "openai", "fast").await;

    // Create a deterministic signing key from a fixed seed.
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
    // No session created, no leaves added — both cases are no-ops.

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

    // Manually insert a session with 0 leaves.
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

    record_leaf(&store, &db, "__global__", &req, &resp, "openai", "zk").await;
    record_leaf(&store, &db, "__global__", &req, &resp, "anthropic", "passthrough").await;

    let seed = [0x55u8; 32];
    let sk = SigningKey::from_bytes(&seed);

    let session_id = close_and_sign(
        &store, &db, "__global__", &sk, "keyid", "myhost", "2026-05-01T00:00:00Z"
    ).await;
    assert!(session_id.is_some());

    // Verify the receipt exists in DB.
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

/// Regression: provider field in session_leaves must accept "gemini" (not coerced to "openai").
/// Before the fix, all non-anthropic providers fell into the else branch → "openai".
/// Found by /qa on 2026-05-21.
/// Report: .gstack/qa-reports/qa-report-zemtik-core-2026-05-21.md
#[tokio::test]
async fn test_record_leaf_gemini_provider_stored_correctly() {
    use zemtik::session_test::{new_session_store, record_leaf, close_and_sign, get_latest_session_receipt};
    use zemtik::session_cli::get_session_leaves;
    use ed25519_dalek::SigningKey;

    let store = new_session_store();
    let db = make_session_db();
    let req = [0xA1u8; 32];
    let resp = [0xB2u8; 32];

    // Record one leaf with provider="gemini" — must survive the DB round-trip unchanged.
    record_leaf(&store, &db, "__global__", &req, &resp, "gemini", "general").await;

    let seed = [0x77u8; 32];
    let sk = SigningKey::from_bytes(&seed);
    close_and_sign(&store, &db, "__global__", &sk, "k", "h", "g").await;

    let conn = db.lock().unwrap();
    let receipt = get_latest_session_receipt(&conn).unwrap().expect("receipt must exist");
    let leaves = get_session_leaves(&conn, &receipt.session_id).unwrap();
    assert_eq!(leaves.len(), 1, "must be exactly 1 leaf");
    // SessionLeafRow tuple: (leaf_index, leaf_hash, req_hash, resp_hash, provider, lane)
    assert_eq!(
        leaves[0].4, "gemini",
        "provider (index 4) must be stored as 'gemini', not coerced to 'openai'"
    );
}

/// list_session_receipts returns all closed sessions in descending order.
/// Covers the `session_cli::list_session_receipts` path used by `zemtik receipt list`.
#[tokio::test]
async fn test_list_session_receipts_returns_all_closed() {
    use zemtik::session_test::{new_session_store, record_leaf, close_and_sign};
    use zemtik::session_cli::list_session_receipts;
    use ed25519_dalek::SigningKey;

    let db = make_session_db();
    let req = [0x10u8; 32];
    let resp = [0x20u8; 32];

    // Close two independent sessions (different store keys simulate sequential sessions).
    let store1 = new_session_store();
    record_leaf(&store1, &db, "__global__", &req, &resp, "openai", "fast").await;
    let seed1 = [0xA1u8; 32];
    let sk1 = SigningKey::from_bytes(&seed1);
    close_and_sign(&store1, &db, "__global__", &sk1, "k1", "h", "g").await;

    let store2 = new_session_store();
    record_leaf(&store2, &db, "__global__", &req, &resp, "anthropic", "general").await;
    record_leaf(&store2, &db, "__global__", &req, &resp, "openai", "zk").await;
    let seed2 = [0xA2u8; 32];
    let sk2 = SigningKey::from_bytes(&seed2);
    close_and_sign(&store2, &db, "__global__", &sk2, "k2", "h", "g").await;

    let conn = db.lock().unwrap();
    let receipts = list_session_receipts(&conn, 10).unwrap();
    assert_eq!(receipts.len(), 2, "must list exactly 2 closed sessions");
    // The second session (2 leaves) should be returned first (DESC order by closed_at).
    // Both were closed in quick succession so order depends on insertion; at minimum assert counts.
    let total_leaves: u64 = receipts.iter().map(|r| r.leaf_count).sum();
    assert_eq!(total_leaves, 3, "total leaves across both sessions must be 3");
}

/// get_session_receipt_by_id returns the correct row when the session exists.
/// Covers the `session_cli::get_session_receipt_by_id` path used by `zemtik receipt verify`.
#[tokio::test]
async fn test_get_session_receipt_by_id_returns_correct_row() {
    use zemtik::session_test::{new_session_store, record_leaf, close_and_sign};
    use zemtik::session_cli::{get_session_receipt_by_id, get_session_leaves};
    use ed25519_dalek::SigningKey;

    let store = new_session_store();
    let db = make_session_db();
    let req = [0xDDu8; 32];
    let resp = [0xEEu8; 32];

    record_leaf(&store, &db, "__global__", &req, &resp, "openai", "fast").await;
    record_leaf(&store, &db, "__global__", &req, &resp, "anthropic", "zk").await;

    let seed = [0xCCu8; 32];
    let sk = SigningKey::from_bytes(&seed);
    let session_id = close_and_sign(&store, &db, "__global__", &sk, "key-cc", "myhost", "2026-01-01T00:00:00Z")
        .await
        .expect("close_and_sign must succeed");

    let conn = db.lock().unwrap();
    let row = get_session_receipt_by_id(&conn, &session_id)
        .unwrap()
        .expect("receipt must be found by session_id");

    assert_eq!(row.session_id, session_id, "session_id must match");
    assert_eq!(row.leaf_count, 2, "leaf_count must be 2");
    assert_eq!(row.openai_count, 1, "openai_count must be 1");
    assert_eq!(row.anthropic_count, 1, "anthropic_count must be 1");
    assert_eq!(row.signing_key_id, "key-cc", "signing_key_id must match");
    assert!(!row.signature.is_empty(), "signature must not be empty");
    assert!(!row.merkle_root.is_empty(), "merkle_root must not be empty");

    // Verify leaves are retrievable by session_id.
    let leaves = get_session_leaves(&conn, &session_id).unwrap();
    assert_eq!(leaves.len(), 2, "must retrieve exactly 2 leaves by session_id");

    // get_session_receipt_by_id must return None for unknown session.
    let missing = get_session_receipt_by_id(&conn, "nonexistent-session-id").unwrap();
    assert!(missing.is_none(), "unknown session_id must return None");
}
