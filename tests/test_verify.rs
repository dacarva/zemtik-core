/// Smoke tests for the verify subcommand stub introduced in v0.25.0.
///
/// The ZK circuit pipeline and proof bundle verification were removed in v0.25.0
/// (`verify_bundle`, `read_verify_timeout`, and the prover module are gone).
/// These tests confirm that the public surface compiles and the module exists.

/// Confirm the verify module is accessible (compilation check only).
/// The actual `run_verify_cli` calls `process::exit(1)` — not directly testable.
#[test]
fn test_verify_module_exists() {
    // If this test compiles, the module is present and accessible.
    let _: fn(&std::path::Path) -> anyhow::Result<()> = zemtik::verify::run_verify_cli;
}
