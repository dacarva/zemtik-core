use std::collections::HashMap;

use zemtik::config::{SchemaConfig, TableConfig};
use zemtik::router::{decide_route, decide_route_multi};
use zemtik::types::{IntentResult, Route};

fn test_schema() -> SchemaConfig {
    let mut tables = HashMap::new();
    tables.insert(
        "aws_spend".to_owned(),
        TableConfig {
            sensitivity: "low".to_owned(),
            aliases: Some(vec!["AWS".to_owned()]),
            ..Default::default()
        },
    );
    tables.insert(
        "payroll".to_owned(),
        TableConfig {
            sensitivity: "critical".to_owned(),
            aliases: None,
            ..Default::default()
        },
    );
    SchemaConfig {
        fiscal_year_offset_months: 0,
        tables,
    }
}

fn intent(table: &str) -> IntentResult {
    IntentResult {
        table: table.to_owned(),
        category_name: table.to_owned(),
        start_unix_secs: 0,
        end_unix_secs: 0,
        confidence: 1.0,
        rewritten_query: None,
        rewrite_method: None,
    }
}

#[test]
fn aws_spend_routes_fast_lane() {
    let schema = test_schema();
    assert!(matches!(decide_route(&intent("aws_spend"), &schema), Route::FastLane));
}

/// ZkSlowLane was removed in v0.25.0 — all tables now route to FastLane (Ed25519 attestation).
#[test]
fn payroll_routes_fast_lane() {
    let schema = test_schema();
    assert!(matches!(decide_route(&intent("payroll"), &schema), Route::FastLane));
}

/// Unknown tables also route to FastLane in v0.25.0 (formerly ZkSlowLane as a secure default).
#[test]
fn unknown_table_routes_fast_lane() {
    let schema = test_schema();
    assert!(matches!(decide_route(&intent("unknown_table"), &schema), Route::FastLane));
}

#[test]
fn multi_table_all_route_fast_lane() {
    let schema = test_schema();
    // All tables → FastLane in v0.25.0 (ZkSlowLane removed)
    assert!(matches!(
        decide_route_multi(&["payroll", "aws_spend"], &schema),
        Route::FastLane
    ));
    assert!(matches!(
        decide_route_multi(&["aws_spend"], &schema),
        Route::FastLane
    ));
}
