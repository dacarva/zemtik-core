use crate::config::SchemaConfig;
use crate::types::{IntentResult, Route};

/// Route a single-table intent to FastLane or GeneralLane.
///
/// All tables now route to FastLane (Ed25519 attestation).
/// ZK SlowLane was removed in v0.25.0. Unknown tables default to FastLane.
pub fn decide_route(intent: &IntentResult, schema: &SchemaConfig) -> Route {
    match schema.tables.get(&intent.table) {
        None => Route::FastLane,
        Some(_tc) => Route::FastLane,
    }
}

/// Route a multi-table query: always FastLane (OR rule no longer applies).
///
/// v1 always produces single-table intents; this is here for future use and
/// is exercised only in unit tests.
#[allow(dead_code)]
pub fn decide_route_multi(_tables: &[&str], _schema: &SchemaConfig) -> Route {
    Route::FastLane
}
