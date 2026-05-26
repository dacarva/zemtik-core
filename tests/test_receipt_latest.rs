use rusqlite::Connection;

// Updated schema to match v11 migration (session_receipts table).
const CREATE_TABLE: &str = "CREATE TABLE session_receipts (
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
);";

fn open_db() -> Connection {
    let conn = Connection::open_in_memory().unwrap();
    conn.execute_batch(CREATE_TABLE).unwrap();
    conn
}

fn query_latest(conn: &Connection) -> rusqlite::Result<(String, i64, String, String, String)> {
    conn.query_row(
        "SELECT merkle_root, leaf_count, id, started_at, closed_at \
         FROM session_receipts \
         ORDER BY closed_at DESC \
         LIMIT 1",
        [],
        |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
            ))
        },
    )
}

#[test]
fn receipt_latest_sql_returns_no_rows_on_empty_db() {
    let conn = open_db();
    let result = conn.query_row(
        "SELECT merkle_root FROM session_receipts ORDER BY closed_at DESC LIMIT 1",
        [],
        |row| row.get::<_, String>(0),
    );
    assert!(
        matches!(result, Err(rusqlite::Error::QueryReturnedNoRows)),
        "empty table must return QueryReturnedNoRows, got: {result:?}"
    );
}

#[test]
fn receipt_latest_sql_returns_most_recent_by_closed_at() {
    let conn = open_db();
    conn.execute_batch(
        "INSERT INTO session_receipts (id, started_at, closed_at, leaf_count, merkle_root,
                                       anthropic_count, openai_count, signing_key_id,
                                       signing_key_host, signing_key_generated_at, signature,
                                       schema_version)
         VALUES
            ('s1','2026-05-20T10:00:00Z','2026-05-20T10:30:00Z',2,'0xroot1',0,2,'kid','host','2026-01-01Z','sig1','v1'),
            ('s2','2026-05-20T11:00:00Z','2026-05-20T11:45:00Z',5,'0xroot2',1,4,'kid','host','2026-01-01Z','sig2','v1');",
    )
    .unwrap();

    let (merkle_root, leaf_count, session_id, _started_at, closed_at) =
        query_latest(&conn).unwrap();

    assert_eq!(merkle_root, "0xroot2", "must return latest by closed_at");
    assert_eq!(leaf_count, 5);
    assert_eq!(session_id, "s2");
    assert_eq!(closed_at, "2026-05-20T11:45:00Z");
}

#[test]
fn receipt_latest_sql_single_row_returns_that_row() {
    let conn = open_db();
    conn.execute_batch(
        "INSERT INTO session_receipts (id, started_at, closed_at, leaf_count, merkle_root,
                                       anthropic_count, openai_count, signing_key_id,
                                       signing_key_host, signing_key_generated_at, signature,
                                       schema_version)
         VALUES
            ('s1','2026-05-20T09:00:00Z','2026-05-20T09:30:00Z',1,'0xabc',0,1,'kid','host','2026-01-01Z','sig','v1');",
    )
    .unwrap();

    let (merkle_root, leaf_count, session_id, ..) = query_latest(&conn).unwrap();
    assert_eq!(merkle_root, "0xabc");
    assert_eq!(leaf_count, 1);
    assert_eq!(session_id, "s1");
}
