use zemtik::{audit, bundle, config, db, keys, mcp_proxy, openai, prover, proxy, receipt_mode, receipts, types, verify};
use zemtik::config::AggFn;

use std::path::PathBuf;
use std::time::Instant;

use anyhow::Context;
use chrono::Utc;
use clap::{Parser, Subcommand};
use config::Command;
use types::{OpenAiResponseLog, QueryParams};

#[derive(Parser)]
#[command(name = "zemtik", version, about = "ZK middleware for enterprise AI")]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,
    /// Override the proxy port
    #[arg(long)]
    port: Option<u16>,
    /// Override the circuit directory
    #[arg(long)]
    circuit_dir: Option<PathBuf>,
}

#[derive(Subcommand)]
enum Commands {
    /// Run in OpenAI-compatible proxy mode on :4000
    Proxy,
    /// Verify a proof bundle offline
    Verify {
        /// Path to the bundle zip file
        path: PathBuf,
    },
    /// List recent receipts
    List,
    /// List recent tunnel audit records (requires ZEMTIK_MODE=tunnel history)
    ListTunnel {
        /// Maximum number of records to show (default: 20)
        #[arg(long, default_value = "20")]
        limit: usize,
    },
    /// Run as MCP stdio subprocess (Claude Desktop integration)
    Mcp {
        /// Validate key + create test audit record, then exit 0/1
        #[arg(long)]
        dry_run: bool,
    },
    /// Run MCP HTTP server on :4001 (Streamable HTTP transport)
    McpServe,
    /// List recent MCP audit records (use --id <uuid> to inspect a single receipt)
    ListMcp {
        /// Maximum number of records to show (default: 20)
        #[arg(long, default_value = "20")]
        limit: usize,
        /// Show full detail for a single receipt by UUID
        #[arg(long)]
        id: Option<String>,
    },
    /// Manage HTTP proxy session receipts
    Receipt {
        #[command(subcommand)]
        action: ReceiptAction,
    },
    /// Show ZemtiK proxy status
    Status,
}

#[derive(Subcommand)]
enum ReceiptAction {
    /// Configure Claude Desktop to use ZemtiK proxy (macOS)
    Setup {
        /// Print what would be done without doing it
        #[arg(long)]
        dry_run: bool,
    },
    /// Show a session receipt
    Show {
        /// Session to show: "last" (default)
        #[arg(long, default_value = "last")]
        session: String,
    },
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // Load .env if present (never fails if the file doesn't exist)
    let _ = dotenvy::dotenv();

    let cli = Cli::parse();

    // Build the config::CliArgs from clap output
    let config_cli = config::CliArgs {
        port: cli.port,
        circuit_dir: cli.circuit_dir.clone(),
        command: match &cli.command {
            Some(Commands::Proxy) => Command::Proxy,
            Some(Commands::Verify { path }) => Command::Verify(path.clone()),
            Some(Commands::List) => Command::List,
            Some(Commands::ListTunnel { .. }) => Command::ListTunnel,
            Some(Commands::Mcp { .. }) => Command::Pipeline,
            Some(Commands::McpServe) => Command::Pipeline,
            Some(Commands::ListMcp { .. }) => Command::Pipeline,
            Some(Commands::Receipt { .. }) => Command::Pipeline,
            Some(Commands::Status) => Command::Pipeline,
            None => Command::Pipeline,
        },
    };

    let app_config = config::AppConfig::load(&config_cli)?;

    // Receipt and Status commands — handled before the proxy/pipeline dispatch
    match &cli.command {
        Some(Commands::Receipt { action }) => match action {
            ReceiptAction::Setup { dry_run } => return receipt_mode::run_receipt_setup(*dry_run),
            ReceiptAction::Show { session } => return receipt_mode::run_receipt_show(app_config, session),
        },
        Some(Commands::Status) => return receipt_mode::run_status(app_config),
        _ => {}
    }

    match &config_cli.command {
        Command::Proxy => {
            // Receipt mode: bypass standard proxy, use receipt proxy instead
            if app_config.mode == zemtik::config::ZemtikMode::Receipt {
                return receipt_mode::run_receipt_proxy(app_config).await;
            }

            // ZEMTIK_VALIDATE_ONLY=1: run startup validation, print results, exit.
            // Enables pre-demo validation without starting the server:
            //   docker compose run --rm zemtik-proxy env ZEMTIK_VALIDATE_ONLY=1
            let validate_only = std::env::var("ZEMTIK_VALIDATE_ONLY")
                .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on"))
                .unwrap_or(false);

            if validate_only {
                if app_config.schema_config.is_none() {
                    eprintln!("[VALIDATE] ERROR: schema_config.json not found at {}. Cannot validate.", app_config.schema_config_path.display());
                    std::process::exit(1);
                }
                // Mirror the provider key checks from build_proxy_router so validate-only catches
                // missing keys before the real server would fail to start.
                if app_config.llm_provider == "anthropic" {
                    if app_config.anthropic_api_key.as_deref().map(|k| k.is_empty()).unwrap_or(true) {
                        eprintln!("[VALIDATE] ERROR: ZEMTIK_ANTHROPIC_API_KEY is required when ZEMTIK_LLM_PROVIDER=anthropic.");
                        std::process::exit(1);
                    }
                    if app_config.proxy_api_key.as_deref().map(|k| k.is_empty()).unwrap_or(true) {
                        eprintln!("[VALIDATE] ERROR: ZEMTIK_PROXY_API_KEY is required when ZEMTIK_LLM_PROVIDER=anthropic.");
                        std::process::exit(1);
                    }
                }
                if app_config.llm_provider == "gemini" {
                    if app_config.gemini_api_key.as_deref().map(|k| k.is_empty()).unwrap_or(true) {
                        eprintln!("[VALIDATE] ERROR: ZEMTIK_GEMINI_API_KEY is required when ZEMTIK_LLM_PROVIDER=gemini.");
                        std::process::exit(1);
                    }
                    if app_config.proxy_api_key.as_deref().map(|k| k.is_empty()).unwrap_or(true) {
                        eprintln!("[VALIDATE] ERROR: ZEMTIK_PROXY_API_KEY is required when ZEMTIK_LLM_PROVIDER=gemini.");
                        std::process::exit(1);
                    }
                    if app_config.mode == zemtik::config::ZemtikMode::Tunnel {
                        eprintln!("[VALIDATE] ERROR: ZEMTIK_MODE=tunnel is not supported with ZEMTIK_LLM_PROVIDER=gemini in v1.");
                        std::process::exit(1);
                    }
                }
                let schema = app_config.schema_config.clone().unwrap();
                let config = std::sync::Arc::new(app_config);
                let result = zemtik::startup::run_startup_validation(&config, &schema).await;
                let zk_missing = !config.skip_circuit_validation
                    && (!result.zk_tools.nargo || !result.zk_tools.bb);
                let has_warnings = result.tables.iter().any(|t| !t.warnings.is_empty())
                    || zk_missing;
                if has_warnings {
                    eprintln!("[VALIDATE] Schema validation completed with warnings. Fix the issues above before starting the proxy.");
                    std::process::exit(1);
                } else {
                    println!("[VALIDATE] Schema validation passed. Ready to start.");
                    std::process::exit(0);
                }
            }

            return proxy::run_proxy(app_config).await;
        }
        Command::Verify(path) => {
            return verify::run_verify_cli(path);
        }
        Command::List => {
            return run_list(app_config);
        }
        Command::ListTunnel => {
            let limit = match &cli.command {
                Some(Commands::ListTunnel { limit }) => *limit,
                _ => 20,
            };
            return run_list_tunnel(app_config, limit);
        }
        Command::Pipeline => {} // fall through to default pipeline
    }

    // MCP commands are handled before the ZK pipeline
    match &cli.command {
        Some(Commands::Mcp { dry_run }) => {
            if *dry_run {
                return mcp_proxy::run_dry_run(&app_config).map_err(|e| {
                    eprintln!("Error: {}", e);
                    std::process::exit(1);
                    #[allow(unreachable_code)]
                    e
                });
            }
            return mcp_proxy::run_mcp_stdio(app_config).await;
        }
        Some(Commands::McpServe) => {
            return mcp_proxy::run_mcp_serve(app_config).await;
        }
        Some(Commands::ListMcp { limit, id }) => {
            if let Some(receipt_id) = id {
                return run_show_mcp_receipt(app_config, receipt_id);
            }
            return run_list_mcp(app_config, *limit);
        }
        _ => {}
    }

    // Fail fast: verify circuit directory before starting the pipeline.
    prover::validate_circuit_dir(&app_config.circuit_dir)
        .context("circuit directory validation")?;

    println!("╔══════════════════════════════════════════════════╗");
    println!("║   Zemtik: ZK Middleware POC (Rust + Noir + AI)   ║");
    println!("╚══════════════════════════════════════════════════╝\n");

    let total_start = Instant::now();

    // -----------------------------------------------------------------------
    // Step 1: Initialize the ledger and fetch transactions
    // -----------------------------------------------------------------------
    let db_start = Instant::now();
    let backend = db::init_db().await?;
    print!("[DB] Initializing {} ledger... ", backend.label());
    let batch = db::query_transactions(&backend, 123).await?;
    let txns = batch.transactions;
    anyhow::ensure!(
        txns.len() == db::MAX_ZK_TX_COUNT,
        "Expected exactly {} transactions, got {}. The circuit requires 10 batches of 50.",
        db::MAX_ZK_TX_COUNT,
        txns.len()
    );
    let batch_count = txns.len() / db::BATCH_SIZE;
    let db_secs = db_start.elapsed().as_secs_f32();
    println!("OK ({} transactions for client 123) ({:.2}s)", txns.len(), db_secs);

    // Query: client 123's AWS spend in Q1 2024
    let category_hash_fr = db::poseidon_of_string("aws_spend")
        .context("compute target_category_hash for aws_spend")?;
    let params = QueryParams {
        client_id: 123,
        target_category_hash: db::fr_to_decimal(&category_hash_fr),
        category_name: "aws_spend".to_owned(),
        start_time: db::Q1_START,
        end_time: db::Q1_END,
    };

    // -----------------------------------------------------------------------
    // Step 2: Load (or generate) the installation-specific bank signing key
    // -----------------------------------------------------------------------
    let bank_key = keys::load_or_generate_key(&app_config.keys_dir)?;

    // -----------------------------------------------------------------------
    // Step 3: Bank KMS signs each batch independently with BabyJubJub EdDSA
    // -----------------------------------------------------------------------
    let sign_start = Instant::now();
    print!(
        "[KMS] Signing {} batches of {} transactions with BabyJubJub EdDSA... ",
        batch_count,
        db::BATCH_SIZE
    );
    let batches = db::sign_transaction_batches(&txns, &bank_key)?;
    let sign_secs = sign_start.elapsed().as_secs_f32();
    println!("OK ({:.2}s)", sign_secs);
    let first_sig = &batches[0].1;
    println!(
        "      pub_key_x = {}...{}",
        &first_sig.pub_key_x[..8],
        &first_sig.pub_key_x[first_sig.pub_key_x.len().saturating_sub(8)..]
    );

    // -----------------------------------------------------------------------
    // Step 4: Generate the Prover.toml input file for the Noir circuit
    // -----------------------------------------------------------------------
    let toml_start = Instant::now();
    // The CLI pipeline hardcodes a SUM query (aws_spend). Use the sum/ sub-circuit.
    let pipeline_circuit_dir = prover::circuit_dir_for(&AggFn::Sum, &app_config.circuit_dir);

    // Compute a canonical OPH for the hardcoded CLI query so v3 circuits
    // don't trip the assert(outgoing_prompt_hash != 0) gate.
    let cli_oph = proxy::compute_prompt_hash_field("aws_spend Q1 2024 client 123");
    print!("[NOIR] Writing Prover.toml ({} batches)... ", batch_count);
    prover::generate_batched_prover_toml(
        &batches,
        &params,
        &pipeline_circuit_dir,
        &cli_oph,
    )?;
    let toml_secs = toml_start.elapsed().as_secs_f32();
    println!("OK ({:.2}s)", toml_secs);

    // -----------------------------------------------------------------------
    // Step 5: Compile the Noir circuit (cached after first run)
    // -----------------------------------------------------------------------
    let circuit_json = pipeline_circuit_dir.join("target/zemtik_circuit.json");
    if !circuit_json.exists() {
        print!("[NOIR] Compiling circuit (first run only)... ");
        prover::compile_circuit(&pipeline_circuit_dir)?;
    } else {
        println!("[NOIR] Circuit already compiled, skipping nargo compile");
    }

    // -----------------------------------------------------------------------
    // Step 6: Execute the circuit
    // -----------------------------------------------------------------------
    println!(
        "[NOIR] Executing circuit ({} batches x EdDSA + aggregation)...",
        batch_count
    );
    let circuit_exec_start = Instant::now();
    let hex_output = prover::execute_circuit(&pipeline_circuit_dir)?;
    let circuit_execution_secs = circuit_exec_start.elapsed().as_secs_f32();
    let aggregate = prover::hex_output_to_u64(&hex_output)?;
    println!("[NOIR] Verified aggregate {} spend = ${}", params.category_name, aggregate);

    // -----------------------------------------------------------------------
    // Step 7: Prepare per-run work directory and generate UltraHonk ZK proof
    // -----------------------------------------------------------------------
    println!("[NOIR] Generating UltraHonk proof (bb v4, CRS auto-download)...");
    let run_dir = prover::prepare_run_dir(&app_config.runs_dir, &pipeline_circuit_dir)?;
    struct RunDirGuard(std::path::PathBuf);
    impl Drop for RunDirGuard { fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); } }
    let _run_dir_guard = RunDirGuard(run_dir.clone());
    let proof_generated = prover::generate_proof(&run_dir)?;

    // -----------------------------------------------------------------------
    // Step 8: Verify the proof
    // -----------------------------------------------------------------------
    let proof_status = if proof_generated {
        match prover::verify_proof(&run_dir)? {
            Some(true) => "VALID (ZK proof generated and verified)",
            Some(false) => {
                anyhow::bail!("Proof verification failed -- aborting OpenAI call");
            }
            None => "VERIFIED (nargo execute - circuit constraints satisfied)",
        }
    } else {
        println!("[NOIR] Proof generation failed -- falling back to nargo execute verification.");
        println!("[NOIR] Circuit constraints verified by nargo execute ({} batches x EdDSA + aggregation).", batch_count);
        "VERIFIED (nargo execute - all constraints including EdDSA satisfied)"
    };

    let proof_artifacts = prover::read_proof_artifacts(&run_dir)?;
    let fully_verifiable = proof_artifacts.is_some() && proof_generated;
    let (proof_hex, vk_hex) = match proof_artifacts {
        Some((p, v)) => (Some(p), Some(v)),
        None => (None, None),
    };

    // -----------------------------------------------------------------------
    // Step 8b: Generate proof bundle
    // -----------------------------------------------------------------------
    let bundle_start = Instant::now();
    let bundle_result = if fully_verifiable {
        println!("[BUNDLE] Generating proof bundle...");
        match bundle::generate_bundle(
            &params,
            aggregate,
            proof_status,
            first_sig,
            None,
            None,
            None, // outgoing_prompt_hash: CLI pipeline uses ai_result.outgoing_request_hash (logged, not in bundle)
            &run_dir,
            &app_config.circuit_dir,
            &app_config.receipts_dir,
            "SUM", // CLI pipeline is hardcoded SUM
            None,  // actual_row_count: CLI pipeline uses exactly 500 seeded rows
            bank_key.key.as_ref(),
        ) {
            Ok(br) => {
                println!("[BUNDLE] Receipt: {}", br.bundle_path.display());
                println!("[BUNDLE] ID: {}", br.bundle_id);

                let conn = receipts::open_receipts_db(&app_config.receipts_db_path)?;
                receipts::insert_receipt(
                    &conn,
                    &receipts::Receipt {
                        id: br.bundle_id.clone(),
                        bundle_path: br.bundle_path.display().to_string(),
                        proof_status: proof_status.to_owned(),
                        circuit_hash: br.circuit_hash.clone(),
                        bb_version: br.bb_version.clone(),
                        prompt_hash: String::new(),
                        request_hash: String::new(),
                        created_at: Utc::now().to_rfc3339(),
                        engine_used: "zk_slow_lane".to_owned(),
                        proof_hash: proof_hex.clone(),
                        data_exfiltrated: 0,
                        intent_confidence: None,  // CLI pipeline has no intent extraction
                        outgoing_prompt_hash: None, // CLI pipeline: hash computed from query_openai result
                        signing_version: None,
                        actual_row_count: None,    // CLI pipeline uses exactly 500 seeded rows
                        rewrite_method: None,      // CLI pipeline has no query rewriting
                        rewritten_query: None,
                        manifest_key_id: None,     // CLI pipeline: no ed25519 key fingerprint
                        evidence_json: None,       // CLI pipeline: evidence in audit/ JSON file
                        llm_provider: Some("openai".to_owned()),
                    },
                )?;
                Some(br)
            }
            Err(e) => {
                eprintln!("[BUNDLE] Warning: bundle generation failed: {}", e);
                None
            }
        }
    } else {
        None
    };

    let bundle_secs = bundle_start.elapsed().as_secs_f32();

    // -----------------------------------------------------------------------
    // Step 9: Send ONLY the verified aggregate to OpenAI
    // -----------------------------------------------------------------------
    let ai_start = Instant::now();
    println!("\n[AI] Querying gpt-5.4-nano with ZK-verified payload...");
    println!(
        "     Payload: {{ category: \"{}\", total_spend_usd: {}, provenance: \"ZEMTIK_VALID_ZK_PROOF\" }}",
        params.category_name, aggregate
    );

    let ai_result = openai::query_openai(
        aggregate,
        &params.category_name,
        "total_spend_usd",
        "2024-01-01",
        "2024-03-31",
        app_config.openai_api_key.as_deref(),
        None,
    )
    .await?;
    let ai_secs = ai_start.elapsed().as_secs_f32();

    // -----------------------------------------------------------------------
    // Step 10: Write the audit record
    // -----------------------------------------------------------------------
    let elapsed = total_start.elapsed();

    let audit_record = types::AuditRecord::build(
        bundle_result.as_ref().map(|b| b.bundle_id.clone()),
        txns.len(),
        batch_count,
        db::BATCH_SIZE,
        &params,
        aggregate,
        proof_status.to_owned(),
        circuit_execution_secs,
        first_sig,
        proof_hex,
        vk_hex,
        fully_verifiable,
        ai_result.request_log,
        OpenAiResponseLog {
            content: ai_result.content.clone(),
            model: ai_result.model,
            usage: ai_result.usage,
        },
        elapsed.as_secs_f32(),
    );

    let audit_path = audit::write_audit_record(&audit_record)?;

    // -----------------------------------------------------------------------
    // Results
    // -----------------------------------------------------------------------
    println!("\n══════════════════════════════════════════════════════");
    println!("  ZEMTIK RESULT (total time: {:.2}s)", elapsed.as_secs_f32());
    println!("══════════════════════════════════════════════════════");
    println!("  Category : {}", params.category_name);
    println!("  Period   : Q1 2024");
    println!("  Aggregate: ${}", aggregate);
    println!("  ZK Proof : {}", proof_status);
    println!("  Raw rows sent to OpenAI: 0");

    let accounted = db_secs + sign_secs + toml_secs + circuit_execution_secs + bundle_secs + ai_secs;
    println!("\n  ── Timing breakdown ──────────────────────────────");
    println!("  DB init + query  : {:7.2}s", db_secs);
    println!("  EdDSA signing    : {:7.2}s  (Poseidon commitment x10 batches + BabyJubJub sign)", sign_secs);
    println!("  Prover.toml      : {:7.2}s  (500 tx category hashes → Field encoding)", toml_secs);
    println!("  nargo execute    : {:7.2}s  (circuit witness + EdDSA constraint check)", circuit_execution_secs);
    println!("  bb prove+verify  : {:7.2}s  (UltraHonk proof generation + local verify)", elapsed.as_secs_f32() - accounted);
    println!("  Bundle + receipt : {:7.2}s", bundle_secs);
    println!("  OpenAI query     : {:7.2}s", ai_secs);
    println!("  ─────────────────────────");
    println!("  Total            : {:7.2}s", elapsed.as_secs_f32());

    if let Some(ref br) = bundle_result {
        println!("  Bundle   : {}", br.bundle_path.display());
        println!("  Verify   : zemtik verify {}", br.bundle_path.display());
    }

    println!("\n  AI Advisory (gpt-5.4-nano):");
    for line in ai_result.content.lines() {
        println!("  {}", line);
    }
    println!("\n  Audit record: {}", audit_path.display());
    println!("══════════════════════════════════════════════════════\n");

    Ok(())
}

/// `zemtik list` — print receipts from the local receipts DB.
fn run_list(config: config::AppConfig) -> anyhow::Result<()> {
    let conn = receipts::open_receipts_db(&config.receipts_db_path)
        .context("open receipts DB")?;
    let list = receipts::list_receipts(&conn, 50).context("list receipts")?;

    if list.is_empty() {
        println!("No receipts found. Run zemtik (pipeline) or zemtik proxy to generate receipts.");
        return Ok(());
    }

    println!(
        "{:<38}  {:<20}  {:<22}  {:<8}  Created At",
        "Receipt ID", "Engine", "Status", "Conf"
    );
    println!("{}", "-".repeat(120));

    for r in &list {
        let conf = match r.intent_confidence {
            Some(c) => format!("{:.2}", c),
            None => "-".to_owned(),
        };
        println!(
            "{:<38}  {:<20}  {:<22}  {:<8}  {}",
            r.id,
            r.engine_used,
            r.proof_status,
            conf,
            r.created_at,
        );
    }
    println!("\n{} receipt(s) total.", list.len());

    // Rewriting summary — only shown when at least one rewritten request exists.
    let det_count = list.iter().filter(|r| r.rewrite_method.as_deref() == Some("deterministic")).count();
    let llm_count = list.iter().filter(|r| r.rewrite_method.as_deref() == Some("llm")).count();
    let direct_count = list.len() - det_count - llm_count;
    if det_count > 0 || llm_count > 0 {
        println!(
            "Rewriting summary: {} direct/other | {} deterministic | {} llm (total: {} requests)",
            direct_count, det_count, llm_count, list.len()
        );
    }
    Ok(())
}

/// Strip ANSI escape sequences and replace control characters with safe placeholders
/// so terminal preview output cannot be spoofed or corrupted by embedded escapes.
fn sanitize_preview(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            // ESC — swallow the escape sequence (CSI, OSC, or bare ESC)
            '\x1b' => {
                match chars.peek() {
                    Some('[') => {
                        // CSI sequence: ESC [ ... final-byte (0x40–0x7E)
                        chars.next(); // consume '['
                        for c2 in chars.by_ref() {
                            if ('\x40'..='\x7e').contains(&c2) { break; }
                        }
                    }
                    Some(']') => {
                        // OSC sequence: ESC ] ... ST (BEL or ESC \)
                        chars.next(); // consume ']'
                        for c2 in chars.by_ref() {
                            if c2 == '\x07' || c2 == '\x1b' { break; }
                        }
                    }
                    _ => {} // bare ESC — drop it
                }
            }
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            // Other C0/C1 control bytes — replace with placeholder
            c if (c as u32) < 0x20 || (c as u32 >= 0x7f && c as u32 <= 0x9f) => {
                out.push('\u{FFFD}');
            }
            c => out.push(c),
        }
    }
    out
}

fn run_show_mcp_receipt(config: config::AppConfig, receipt_id: &str) -> anyhow::Result<()> {
    let record = mcp_proxy::get_mcp_audit_record(&config.mcp_audit_db_path, receipt_id)
        .context("query MCP audit DB")?;

    let r = match record {
        Some(r) => r,
        None => {
            eprintln!("Receipt not found: {}", receipt_id);
            std::process::exit(1);
        }
    };

    let sig_verified = if r.attestation_sig.contains(':') { "present" } else { "missing" };
    let format_str = r.file_format.as_deref().unwrap_or("—");

    println!("┌─────────────────────────────────────────────────────────────────┐");
    println!("│  MCP Audit Receipt                                              │");
    println!("├─────────────────────────────────────────────────────────────────┤");
    println!("│  ID          {}  │", r.receipt_id);
    println!("│  Tool        {:<52} │", r.tool_name);
    println!("│  Timestamp   {:<52} │", r.ts);
    println!("│  Duration    {:<52} │", format!("{}ms", r.duration_ms));
    println!("│  Mode        {:<52} │", r.mode);
    println!("│  Format      {:<52} │", format_str);
    println!("├─────────────────────────────────────────────────────────────────┤");
    println!("│  Hashes                                                         │");
    println!("│  input   {}  │", r.input_hash);
    println!("│  output  {}  │", r.output_hash);
    println!("├─────────────────────────────────────────────────────────────────┤");
    println!("│  Attestation   {}                                              │", sig_verified);
    if !r.attestation_sig.is_empty() {
        let sig_parts: Vec<&str> = r.attestation_sig.splitn(2, ':').collect();
        if sig_parts.len() == 2 {
            println!("│  pubkey  {:<58} │", &r.public_key_hex[..r.public_key_hex.len().min(60)]);
            println!("│  sig     {:<58} │", &sig_parts[1][..sig_parts[1].len().min(60)]);
        }
    }
    println!("├─────────────────────────────────────────────────────────────────┤");
    println!("│  Preview input                                                  │");
    if r.preview_input.is_empty() {
        println!("│  (none)                                                         │");
    } else {
        let safe_in = sanitize_preview(&r.preview_input);
        for chunk in safe_in.chars().collect::<Vec<_>>().chunks(65) {
            println!("│  {:<65} │", chunk.iter().collect::<String>());
        }
    }
    println!("├─────────────────────────────────────────────────────────────────┤");
    println!("│  Preview output                                                 │");
    if r.preview_output.is_empty() {
        println!("│  (none)                                                         │");
    } else {
        let safe_out = sanitize_preview(&r.preview_output);
        for chunk in safe_out.chars().collect::<Vec<_>>().chunks(65) {
            println!("│  {:<65} │", chunk.iter().collect::<String>());
        }
    }
    println!("└─────────────────────────────────────────────────────────────────┘");
    Ok(())
}

fn run_list_mcp(config: config::AppConfig, limit: usize) -> anyhow::Result<()> {
    let records = mcp_proxy::list_mcp_audit_records(&config.mcp_audit_db_path, limit)
        .context("list MCP audit records")?;

    if records.is_empty() {
        println!("No MCP audit records found. Run `zemtik mcp` with Claude Desktop to generate records.");
        return Ok(());
    }

    println!(
        "{:<38}  {:<25}  {:<18}  {:<8}  Mode",
        "Receipt ID", "Timestamp", "Tool", "Duration"
    );
    println!("{}", "-".repeat(120));

    for r in &records {
        let id_short = &r.receipt_id;
        println!(
            "{:<38}  {:<25}  {:<18}  {:>6}ms  {}",
            id_short,
            r.ts,
            r.tool_name,
            r.duration_ms,
            r.mode,
        );
    }
    println!("\n{} MCP audit record(s) shown (limit: {}).", records.len(), limit);
    Ok(())
}

fn run_list_tunnel(config: config::AppConfig, limit: usize) -> anyhow::Result<()> {
    let conn = receipts::open_tunnel_audit_db(&config.tunnel_audit_db_path)
        .context("open tunnel audit DB")?;
    let list = receipts::list_tunnel_audits(&conn, limit).context("list tunnel audits")?;

    if list.is_empty() {
        println!("No tunnel audit records found. Run zemtik with ZEMTIK_MODE=tunnel to generate records.");
        return Ok(());
    }

    println!(
        "{:<10}  {:<10}  {:<25}  {:<12}  {:<20}  {:<6}  Summary",
        "ID", "Receipt", "Created At", "Status", "Table", "Diff"
    );
    println!("{}", "-".repeat(120));

    for r in &list {
        let id_short = if r.id.len() >= 8 { &r.id[..8] } else { &r.id };
        let receipt_short = r.receipt_id.as_deref()
            .map(|s| if s.len() >= 8 { &s[..8] } else { s })
            .unwrap_or("-");
        let table = r.matched_table.as_deref().unwrap_or("-");
        let diff = if r.diff_detected { "yes" } else { "no" };
        let summary = r.diff_summary.as_deref().unwrap_or("-");
        println!(
            "{:<10}  {:<10}  {:<25}  {:<12}  {:<20}  {:<6}  {}",
            id_short, receipt_short, r.created_at, r.match_status, table, diff, summary,
        );
    }
    println!("\n{} tunnel audit record(s) shown (limit: {}).", list.len(), limit);
    Ok(())
}
