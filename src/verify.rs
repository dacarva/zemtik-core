/// CLI entry point for `zemtik verify <bundle.zip>`.
///
/// The ZK circuit pipeline and proof bundle verification were removed in v0.25.0.
/// All routes now use FastLane Ed25519 attestation.
/// See CHANGELOG.md for migration guidance.
pub fn run_verify_cli(_zip_path: &std::path::Path) -> anyhow::Result<()> {
    eprintln!(
        "zemtik verify: this subcommand was removed in v0.25.0 — \
         ZK circuits deprecated. See CHANGELOG for details."
    );
    std::process::exit(1);
}
