use anvarea::enterprise::payments::STRIPE_API_BASE_URL;
use anvarea::enterprise::{
    admin_adjust_credits, admin_backup, admin_create_api_key, admin_delete_tenant,
    admin_export_audit_ndjson, admin_list_allowlist, admin_list_seats, admin_list_tenants,
    admin_record_dispute, admin_remove_allowlist, admin_renew_license, admin_restore,
    admin_resume_tenant, admin_revoke_seat, admin_rotate_admin_key, admin_rotate_signing_key,
    admin_suspend_tenant, admin_update_plan, send_signed_webhook_raw,
    serve_enterprise_with_options, validate_stripe_keys, verify_offline_license_with_grace,
    Currency, PaymentMode, ProviderConfig, ServerOptions,
};
use anvarea::gui::{serve_gui_with_options, GuiOptionsExtended};
use anvarea::mcp_reports::verify_report_integrity_with_signature;
use anvarea::platform::{default_config_dir, harden_process_startup, write_file_atomic_secure};
use anvarea::{
    admin_add_allowlist, admin_add_credits, admin_create_tenant, admin_get_ledger,
    admin_list_alerts, admin_revoke_license, apply_baseline, build_baseline, build_rules_checked,
    build_support_bundle, collect_telemetry, discover_files, ed25519_keypair_from_seed,
    embed_watermark, enforce_anti_re, estimate_scan_quote, export_rules_ndjson, format_compact,
    format_markdown, format_pretty, format_sarif, format_security_audit_markdown,
    format_security_audit_pretty, format_security_audit_sarif, format_support_bundle_markdown,
    generate_compliance_report, generate_diff_report, hex_decode, hex_encode, hmac_sha256,
    open_rule_pack_v2, parse_usd_to_micro_usd, run_security_audit, sanitize_json_secrets,
    seal_rule_pack_v2, sha256_hex, should_use_color, try_now_epoch_s, verify_scan_receipt,
    AuditEngine, BaselineFile, BuildOptions, Category, CategoryStats, ClientConfig,
    ComplianceFramework, EncryptedRulePack, EnterpriseClient, GuiOptions, LangGroup, LicenseRecord,
    McpServer, OutputFormat, PlanTier, ReportFormat, ReportOptions, ScanCompletionPayload,
    ScanConfig, ScanMeta, ScanOperation, ScanReport, SecretBytes, SecurityAuditReport,
    ServerConfig, Severity, SignedScanReceipt, Tier, TierFilter, TriggeredRule,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::{self, Read, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Instant;

static GLOBAL_SHUTDOWN: OnceLock<Arc<AtomicBool>> = OnceLock::new();

#[cfg(unix)]
extern "C" fn unix_signal_handler(_sig: i32) {
    if let Some(flag) = GLOBAL_SHUTDOWN.get() {
        flag.store(true, Ordering::SeqCst);
    }
}

#[cfg(windows)]
extern "system" fn windows_ctrl_handler(_ctrl_type: u32) -> i32 {
    if let Some(flag) = GLOBAL_SHUTDOWN.get() {
        flag.store(true, Ordering::SeqCst);
        return 1;
    }
    0
}

fn install_shutdown_handler() -> Arc<AtomicBool> {
    let flag = GLOBAL_SHUTDOWN
        .get_or_init(|| Arc::new(AtomicBool::new(false)))
        .clone();
    flag.store(false, Ordering::SeqCst);

    #[cfg(unix)]
    {
        extern "C" {
            fn signal(sig: i32, handler: extern "C" fn(i32)) -> usize;
        }
        const SIGINT: i32 = 2;
        const SIGTERM: i32 = 15;
        const SIG_ERR: usize = usize::MAX;
        unsafe {
            if signal(SIGINT, unix_signal_handler) == SIG_ERR {
                eprintln!("Warning: failed to register SIGINT handler");
            }
            if signal(SIGTERM, unix_signal_handler) == SIG_ERR {
                eprintln!("Warning: failed to register SIGTERM handler");
            }
        }
    }
    #[cfg(windows)]
    {
        #[link(name = "kernel32")]
        extern "system" {
            fn SetConsoleCtrlHandler(
                handler: Option<extern "system" fn(u32) -> i32>,
                add: i32,
            ) -> i32;
        }
        unsafe {
            if SetConsoleCtrlHandler(Some(windows_ctrl_handler), 1) == 0 {
                eprintln!("Warning: failed to register Windows console Ctrl handler");
            }
        }
    }
    flag
}

fn print_help() {
    println!(
        "anvarea v{} — Enterprise 160,000-pattern multi-language Rust static & security audit framework

USAGE:
  anvarea <COMMAND> [OPTIONS]

COMMANDS:
  scan [PATH]               Scan a repository, directory, or single file (default: current directory)
  security-audit [PATH]     Run OWASP Top 10 + CWE security audit & repository posture report
  report [PATH]             Generate compliance report (11 frameworks incl. SOC 2, ISO 27001, GDPR, DORA, EU CRA, FedRAMP, OWASP ASVS)
  diff                      Compare two JSON scan reports (--before <PATH> --after <PATH>)
  verify-report             Verify report SHA-256 seal, watermark, and optional Ed25519 signature
  rule-pack <seal|open>     Seal or open an encrypted/signed EncryptedRulePack v2 NDJSON pack
  snippet <FILENAME>        Audit code from --code or stdin using language for FILENAME
  explain <RULE-ID>         Inspect a rule's full regex, scope, language, and rationale
  search <QUERY>            Search across all 160,000 rules by keyword/category/language
  mcp                       Start native Model Context Protocol (MCP) JSON-RPC stdio server
  gui [PATH]                Launch modernized interactive web GUI (default: 127.0.0.1:8765)
  server                    Run Enterprise Ed25519 billing, licensing & anti-piracy server
  enterprise <SUBCOMMAND>   Manage tenants, payments, keys, seats, allowlist, ledger & receipts
  integrity                 Collect Anti-RE telemetry, binary SHA-256 & rule Merkle root
  support-bundle            Generate sanitized diagnostic support bundle (JSON or Markdown)
  init [PATH]               Create starter .anvareaignore and print CI / MCP quickstart
  validate                  Compile all 160,000 linear-time regex rules to verify validity
  export <OUT.ndjson>       Stream all generated rules to NDJSON
  stats                     Print rule distribution by category, severity, and language
  list-languages            List all 44 supported language groups

ENTERPRISE SUBCOMMANDS:
  enterprise init-tenant            --server <url> --admin-key <key> --name <org> --plan <plan> --credits-usd <amt> --max-seats <n>
  enterprise add-credits | credits  --server <url> --admin-key <key> --tenant-id <id> --credits-usd <amt>
  enterprise activate               --server <url> --api-key <key> --license-id <id> --server-pubkey <hex> [--tenant-id <id>] [--label <lbl>] [--config <path>]
  enterprise status                 [--config <path>]
  enterprise quote                  --operation <op> --files <n> --loc <n> [--categories <n>] [--plan <plan>] [--server <url>]
  enterprise usage                  [--config <path>]
  enterprise invoice                [--config <path>] [--out <path>]
  enterprise invoices               [--config <path>]
  enterprise credit-notes           [--config <path>]
  enterprise alerts                 --server <url> --admin-key <key>
  enterprise ledger                 --server <url> --admin-key <key>
  enterprise audit-export           --server <url> --admin-key <key> [--tenant-id <id>] [--out <path>]
  enterprise allowlist-add          --server <url> --admin-key <key> --sha256 <hex> [--label <lbl>]
  enterprise allowlist <list|add|remove>  --server <url> --admin-key <key> [--sha256 <hex>] [--label <lbl>]
  enterprise revoke                 --server <url> --admin-key <key> --license-id <id> [--reason <text>]
  enterprise renew-license          --server <url> --admin-key <key> --license-id <id> [--extend-s <n>]
  enterprise verify-receipt         --receipt <path> --server-pubkey <hex>
  enterprise offline-verify         --license-json <path> --server-pubkey <hex> [--grace-s <n>]
  enterprise scan-cancel            --permit-id <id> [--config <path>]
  enterprise jwks                   [--server <url>] [--config <path>]
  enterprise rotate-keys            --server <url> --admin-key <key> [--grace-s <n>]
  enterprise rotate-admin-key       --server <url> --admin-key <key> [--new-admin-key <key>] [--grace-s <n>]
  enterprise api-keys <create|list|revoke>  [--config <path> | --server <url> --admin-key <key>] ...
  enterprise tenants <list|suspend|resume|delete|set-plan|adjust-credits>  --server <url> --admin-key <key> ...
  enterprise seats <list|revoke|upgrade>  ...
  enterprise payments <checkout|scan-checkout|history|entitlements|auto-recharge|refund|dispute|webhook-test> ...
  enterprise backup                 --server <url> --admin-key <key> [--label <lbl>] [--out <path>]
  enterprise restore                --server <url> --admin-key <key> --in <snapshot-name> [--verify-only]

COMMON OPTIONS:
  --tier <all|core|expanded>    Rule tier filter (default: all)
  --category <name>             Filter category (security-secrets, logic-bugs-flaws, error-swallowing,
                                  suppressions-allows, performance-resources,
                                  code-quality-maintainability, concurrency-memory-safety, i18n-text-patterns)
  --lang <group>                Filter to a language group (repeatable)
  --min-severity <level>        Minimum severity: critical | high | medium | low | info
  --fail-on <level>             Exit with code 2 if any match meets severity threshold (CI gate)
  --format <fmt>                scan/audit/snippet: pretty|compact|json|sarif|markdown
                                report/diff: markdown|html|json|sarif|csv | support-bundle: json|markdown
  --framework <fw>              soc2|iso27001|pci-dss|hipaa|nist|gdpr|dora|eu-cra|fedramp|owasp-asvs|executive
  --baseline <PATH>             Apply saved baseline JSON to suppress known findings
  --write-baseline <PATH>       Write current scan findings as a baseline JSON file
  --org <NAME>                  Organization name embedded in compliance report
  --watermark <ID>              Forensic watermark ID for compliance/diff report
  --out <PATH>                  Write formatted report/invoice/bundle/diff to file
  --json [PATH]                 Write JSON to file (if PATH given) or JSON stdout (if omitted)
  --sarif <PATH>                Write SARIF 2.1.0 report to file
  --exclude <PATTERN>           Exclude path/glob pattern (repeatable; also reads .anvareaignore)
  --custom-rules <FILE.ndjson>  Load additional user-defined NDJSON rules
  --max-samples <N>             Max file:line samples kept per rule (default: 5)
  --max-file-kb <N>             Skip files larger than N KB (default: 512)
  --cache-limit <N>             Bounded compiled Regex cache size (default: 1024)
  --top <N>                     Max core findings shown in pretty output (default: 25)
  --code <STRING>               Inline source string for `snippet` command
  --host <ADDR>                 Bind address for `gui` (default: 127.0.0.1)
  --port <PORT>                 Port for `gui` (default: 8765)
  --no-open                     Do not auto-open browser on `gui` start
  --allow-root <DIR>            Allowed workspace root for `gui` (repeatable; env: ANVAREA_GUI_ALLOW_ROOTS)
  --auth-token <TOKEN>          Auth token for `gui` API (env: ANVAREA_GUI_AUTH_TOKEN; auto-generated on non-loopback)
  --enterprise-server <URL>     Enterprise server URL for `gui`
  --enterprise-config <PATH>    Enterprise client config for metered scan/audit/report/gui/support-bundle
  --receipt-out <PATH>          Persist Ed25519-signed ScanReceipt JSON from metered scan/audit/report
  --strict-anti-re              Enforce strict Anti-RE policy (block on debugger/preload/tamper)
  --strict                      Strict mode flag for `integrity`
  --bind <ADDR>                 Bind address for `server` (default: 127.0.0.1:8890)
  --data-dir <DIR>              Data directory for `server` (default: ./anvarea-server-data)
  --require-binary-allowlist    Enforce SHA-256 binary allowlist on `server`
  --public-metrics              Allow unauthenticated GET /v1/metrics on `server`
  --trusted-proxy <IP>          Trusted reverse-proxy IP for X-Forwarded-For (repeatable)
  --cors-origin <ORIGIN>        Allowed CORS origin on `server` (repeatable)
  --hsts                        Send Strict-Transport-Security header on `server`
  --structured-logs             Emit JSON request logs on `server`
  --payment-mode <test|live>    Payment mode on `server` (live requires ANVAREA_STRIPE_* env vars)
  --currency <CODE>             Currency code (USD|EUR|GBP|CAD|AUD|JPY, default: USD)
  --tax-bps <BPS>               Tax rate in basis points (0..=10000)
  --no-git                      Walk filesystem directly instead of using git ls-files
  --no-color                    Disable ANSI colors
  -h, --help                    Show this help
  -V, --version                 Show version",
        env!("CARGO_PKG_VERSION")
    );
}

#[derive(Default, Debug)]
struct CliOpts {
    build_opts: BuildOptions,
    scan_cfg: ScanConfig,
    raw_format: Option<String>,
    out_path: Option<PathBuf>,
    json_out: Option<PathBuf>,
    json_flag: bool,
    sarif_out: Option<PathBuf>,
    baseline_path: Option<PathBuf>,
    write_baseline_path: Option<PathBuf>,
    fail_on: Option<Severity>,
    inline_code: Option<String>,
    no_color: bool,
    top_n: usize,
    gui_host: String,
    gui_port: u16,
    gui_open: bool,
    gui_allow_roots: Vec<PathBuf>,
    gui_auth_token: Option<String>,
    enterprise_server_url: Option<String>,
    enterprise_config_path: Option<PathBuf>,
    receipt_out: Option<PathBuf>,
    strict_anti_re: bool,
    // Server options
    bind_addr: String,
    data_dir: PathBuf,
    admin_key: Option<String>,
    require_binary_allowlist: bool,
    public_metrics: bool,
    trusted_proxies: Vec<IpAddr>,
    cors_origins: Vec<String>,
    enable_hsts: bool,
    structured_logs: bool,
    payment_mode: Option<PaymentMode>,
    currency: Option<Currency>,
    tax_bps: Option<u32>,
    // Enterprise / admin / client options
    server_url: Option<String>,
    tenant_name: Option<String>,
    tenant_id: Option<String>,
    plan: Option<String>,
    credits_usd: Option<String>,
    amount_usd: Option<String>,
    amount_micro: Option<u64>,
    delta_micro: Option<i64>,
    max_seats: Option<usize>,
    included_scans: Option<u64>,
    api_key: Option<String>,
    new_admin_key: Option<String>,
    license_id: Option<String>,
    license_json_path: Option<PathBuf>,
    seat_id: Option<String>,
    key_id: Option<String>,
    role: Option<String>,
    scopes: Vec<String>,
    ttl_s: Option<u64>,
    grace_s: Option<u64>,
    extend_s: Option<u64>,
    server_pubkey: Option<String>,
    pubkey: Option<String>,
    signature: Option<String>,
    label: Option<String>,
    config_path: Option<PathBuf>,
    operation: Option<String>,
    files: Option<usize>,
    loc: Option<usize>,
    categories: Option<usize>,
    sha256: Option<String>,
    reason: Option<String>,
    receipt_path: Option<PathBuf>,
    permit_id: Option<String>,
    payment_id: Option<String>,
    action: Option<String>,
    idempotency_key: Option<String>,
    success_url: Option<String>,
    cancel_url: Option<String>,
    limit: Option<usize>,
    enabled: Option<bool>,
    threshold_micro: Option<u64>,
    recharge_micro: Option<u64>,
    max_monthly_micro: Option<u64>,
    payment_method_id: Option<String>,
    payload_file: Option<PathBuf>,
    secret: Option<String>,
    url: Option<String>,
    verify_only: bool,
    // Report / diff / rule-pack / verify-report options
    framework: Option<String>,
    watermark: Option<String>,
    org: Option<String>,
    notes: Option<String>,
    report_path: Option<PathBuf>,
    report_id: Option<String>,
    before_path: Option<PathBuf>,
    after_path: Option<PathBuf>,
    in_path: Option<PathBuf>,
    key_hex: Option<String>,
    aad: Option<String>,
    signing_key_path: Option<PathBuf>,
}

enum ParseOutcome {
    Help,
    Version,
    Run {
        command: String,
        positional: Vec<String>,
        opts: Box<CliOpts>,
    },
}

fn default_enterprise_config_path() -> PathBuf {
    if let Some(dir) = default_config_dir() {
        dir.join("enterprise.json")
    } else {
        PathBuf::from(".anvarea").join("enterprise.json")
    }
}

fn require_arg<'a>(args: &'a [String], i: &mut usize, flag: &str) -> Result<&'a str, String> {
    *i += 1;
    args.get(*i)
        .map(String::as_str)
        .ok_or_else(|| format!("Missing value for {flag}"))
}

fn parse_usize_flag(raw: &str, flag: &str) -> Result<usize, String> {
    raw.parse::<usize>()
        .map_err(|_| format!("Invalid integer value '{raw}' for {flag}"))
}

fn parse_u64_flag(raw: &str, flag: &str) -> Result<u64, String> {
    raw.parse::<u64>()
        .map_err(|_| format!("Invalid unsigned integer value '{raw}' for {flag}"))
}

fn parse_i64_flag(raw: &str, flag: &str) -> Result<i64, String> {
    raw.parse::<i64>()
        .map_err(|_| format!("Invalid signed integer value '{raw}' for {flag}"))
}

fn parse_bool_flag(raw: &str, flag: &str) -> Result<bool, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" => Ok(true),
        "false" | "0" | "no" => Ok(false),
        _ => Err(format!(
            "Invalid boolean '{raw}' for {flag} (use true|false)"
        )),
    }
}

fn parse_signed_usd_to_micro(raw: &str) -> Result<i64, String> {
    let trimmed = raw.trim();
    if let Some(unsigned) = trimmed.strip_prefix('-') {
        let mag = parse_usd_to_micro_usd(unsigned)?;
        if mag > i64::MAX as u64 {
            return Err("amount exceeds i64 range".to_string());
        }
        Ok(-(mag as i64))
    } else {
        let mag = parse_usd_to_micro_usd(trimmed)?;
        if mag > i64::MAX as u64 {
            return Err("amount exceeds i64 range".to_string());
        }
        Ok(mag as i64)
    }
}

fn parse_args(args: &[String]) -> Result<ParseOutcome, String> {
    if args.is_empty() {
        return Ok(ParseOutcome::Help);
    }
    if args[0] == "-h" || args[0] == "--help" {
        return Ok(ParseOutcome::Help);
    }
    if args[0] == "-V" || args[0] == "--version" {
        return Ok(ParseOutcome::Version);
    }

    let command = args[0].clone();
    let mut positional: Vec<String> = Vec::new();
    let mut opts = CliOpts {
        top_n: 25,
        gui_host: "127.0.0.1".to_string(),
        gui_port: 8765,
        gui_open: true,
        bind_addr: "127.0.0.1:8890".to_string(),
        data_dir: PathBuf::from("./anvarea-server-data"),
        ..Default::default()
    };

    let mut after_double_dash = false;
    let mut i = 1usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if after_double_dash {
            positional.push(arg.to_string());
            i += 1;
            continue;
        }
        match arg {
            "--" => after_double_dash = true,
            "-h" | "--help" => return Ok(ParseOutcome::Help),
            "-V" | "--version" => return Ok(ParseOutcome::Version),
            "--tier" => {
                let val = require_arg(args, &mut i, "--tier")?;
                opts.build_opts.tier = TierFilter::parse(val).ok_or_else(|| {
                    "Invalid value for --tier (use all|core|expanded)".to_string()
                })?;
            }
            "--category" => {
                let val = require_arg(args, &mut i, "--category")?;
                opts.build_opts.category = Some(
                    Category::parse(val)
                        .ok_or_else(|| format!("Invalid value for --category: {val}"))?,
                );
            }
            "--lang" => {
                let val = require_arg(args, &mut i, "--lang")?;
                let lg = LangGroup::parse(val).ok_or_else(|| {
                    format!("Unknown language group '{val}' (run `anvarea list-languages`)")
                })?;
                opts.scan_cfg.lang_filter.push(lg);
            }
            "--min-severity" => {
                let val = require_arg(args, &mut i, "--min-severity")?;
                opts.scan_cfg.min_severity = Severity::parse(val).ok_or_else(|| {
                    "Invalid value for --min-severity (critical|high|medium|low|info)".to_string()
                })?;
            }
            "--fail-on" => {
                let val = require_arg(args, &mut i, "--fail-on")?;
                opts.fail_on = Some(Severity::parse(val).ok_or_else(|| {
                    "Invalid value for --fail-on (critical|high|medium|low|info)".to_string()
                })?);
            }
            "--format" => {
                opts.raw_format = Some(require_arg(args, &mut i, "--format")?.to_string());
            }
            "--out" => {
                opts.out_path = Some(PathBuf::from(require_arg(args, &mut i, "--out")?));
            }
            "--json" => {
                if let Some(next) = args.get(i + 1) {
                    if !next.starts_with('-') {
                        i += 1;
                        opts.json_out = Some(PathBuf::from(next));
                        i += 1;
                        continue;
                    }
                }
                opts.json_flag = true;
            }
            "--sarif" => {
                opts.sarif_out = Some(PathBuf::from(require_arg(args, &mut i, "--sarif")?));
            }
            "--baseline" => {
                opts.baseline_path = Some(PathBuf::from(require_arg(args, &mut i, "--baseline")?));
            }
            "--write-baseline" => {
                opts.write_baseline_path = Some(PathBuf::from(require_arg(
                    args,
                    &mut i,
                    "--write-baseline",
                )?));
            }
            "--exclude" => {
                opts.scan_cfg
                    .exclude_patterns
                    .push(require_arg(args, &mut i, "--exclude")?.to_string());
            }
            "--custom-rules" => {
                opts.build_opts.custom_rules_path =
                    Some(PathBuf::from(require_arg(args, &mut i, "--custom-rules")?));
            }
            "--max-samples" => {
                let val =
                    parse_usize_flag(require_arg(args, &mut i, "--max-samples")?, "--max-samples")?;
                if val == 0 {
                    return Err("--max-samples must be >= 1".to_string());
                }
                opts.scan_cfg.max_samples_per_rule = val;
            }
            "--max-file-kb" => {
                let val =
                    parse_u64_flag(require_arg(args, &mut i, "--max-file-kb")?, "--max-file-kb")?;
                if val == 0 {
                    return Err("--max-file-kb must be >= 1".to_string());
                }
                opts.scan_cfg.max_file_bytes = val.saturating_mul(1024);
            }
            "--cache-limit" => {
                let val =
                    parse_usize_flag(require_arg(args, &mut i, "--cache-limit")?, "--cache-limit")?;
                if val < 64 {
                    return Err("--cache-limit must be >= 64".to_string());
                }
                opts.scan_cfg.regex_cache_limit = val;
            }
            "--top" => {
                let val = parse_usize_flag(require_arg(args, &mut i, "--top")?, "--top")?;
                if val == 0 {
                    return Err("--top must be >= 1".to_string());
                }
                opts.top_n = val;
            }
            "--code" => {
                opts.inline_code = Some(require_arg(args, &mut i, "--code")?.to_string());
            }
            "--host" => {
                let val = require_arg(args, &mut i, "--host")?;
                if val.trim().is_empty() {
                    return Err("--host must not be empty".to_string());
                }
                opts.gui_host = val.to_string();
            }
            "--port" => {
                let raw = require_arg(args, &mut i, "--port")?;
                opts.gui_port = raw
                    .parse::<u16>()
                    .map_err(|_| format!("Invalid port '{raw}' for --port (0..=65535)"))?;
            }
            "--no-open" => opts.gui_open = false,
            "--allow-root" => {
                opts.gui_allow_roots.push(PathBuf::from(require_arg(
                    args,
                    &mut i,
                    "--allow-root",
                )?));
            }
            "--auth-token" => {
                let val = require_arg(args, &mut i, "--auth-token")?
                    .trim()
                    .to_string();
                if val.is_empty() {
                    return Err("--auth-token must not be empty".to_string());
                }
                opts.gui_auth_token = Some(val);
            }
            "--no-git" => opts.scan_cfg.use_git_ls_files = false,
            "--no-color" => opts.no_color = true,
            "--strict" | "--strict-anti-re" => opts.strict_anti_re = true,
            "--require-binary-allowlist" => opts.require_binary_allowlist = true,
            "--public-metrics" => opts.public_metrics = true,
            "--hsts" => opts.enable_hsts = true,
            "--structured-logs" => opts.structured_logs = true,
            "--verify-only" => opts.verify_only = true,
            "--trusted-proxy" => {
                let raw = require_arg(args, &mut i, "--trusted-proxy")?;
                let ip: IpAddr = raw
                    .parse()
                    .map_err(|_| format!("Invalid IP address '{raw}' for --trusted-proxy"))?;
                opts.trusted_proxies.push(ip);
            }
            "--cors-origin" => {
                opts.cors_origins
                    .push(require_arg(args, &mut i, "--cors-origin")?.to_string());
            }
            "--payment-mode" => {
                let raw = require_arg(args, &mut i, "--payment-mode")?;
                opts.payment_mode =
                    Some(PaymentMode::from_str(raw).ok_or_else(|| {
                        format!("Invalid --payment-mode '{raw}' (use test|live)")
                    })?);
            }
            "--currency" => {
                let raw = require_arg(args, &mut i, "--currency")?;
                opts.currency = Some(Currency::from_str(raw).ok_or_else(|| {
                    format!("Unsupported --currency '{raw}' (use USD|EUR|GBP|CAD|AUD|JPY)")
                })?);
            }
            "--tax-bps" => {
                let raw = require_arg(args, &mut i, "--tax-bps")?;
                let bps: u32 = raw
                    .parse()
                    .map_err(|_| format!("Invalid integer '{raw}' for --tax-bps"))?;
                if bps > 10_000 {
                    return Err("--tax-bps must be between 0 and 10000".to_string());
                }
                opts.tax_bps = Some(bps);
            }
            "--bind" => opts.bind_addr = require_arg(args, &mut i, "--bind")?.to_string(),
            "--data-dir" => {
                opts.data_dir = PathBuf::from(require_arg(args, &mut i, "--data-dir")?);
            }
            "--admin-key" => {
                opts.admin_key = Some(require_arg(args, &mut i, "--admin-key")?.to_string())
            }
            "--new-admin-key" => {
                opts.new_admin_key =
                    Some(require_arg(args, &mut i, "--new-admin-key")?.to_string());
            }
            "--server" => {
                opts.server_url = Some(require_arg(args, &mut i, "--server")?.to_string())
            }
            "--enterprise-server" => {
                opts.enterprise_server_url =
                    Some(require_arg(args, &mut i, "--enterprise-server")?.to_string());
            }
            "--enterprise-config" => {
                opts.enterprise_config_path = Some(PathBuf::from(require_arg(
                    args,
                    &mut i,
                    "--enterprise-config",
                )?));
            }
            "--config" => {
                opts.config_path = Some(PathBuf::from(require_arg(args, &mut i, "--config")?));
            }
            "--receipt-out" => {
                opts.receipt_out = Some(PathBuf::from(require_arg(args, &mut i, "--receipt-out")?));
            }
            "--receipt" => {
                opts.receipt_path = Some(PathBuf::from(require_arg(args, &mut i, "--receipt")?));
            }
            "--name" => opts.tenant_name = Some(require_arg(args, &mut i, "--name")?.to_string()),
            "--tenant-id" => {
                opts.tenant_id = Some(require_arg(args, &mut i, "--tenant-id")?.to_string())
            }
            "--plan" => opts.plan = Some(require_arg(args, &mut i, "--plan")?.to_string()),
            "--credits-usd" => {
                opts.credits_usd = Some(require_arg(args, &mut i, "--credits-usd")?.to_string());
            }
            "--amount-usd" => {
                opts.amount_usd = Some(require_arg(args, &mut i, "--amount-usd")?.to_string());
            }
            "--amount-micro" => {
                opts.amount_micro = Some(parse_u64_flag(
                    require_arg(args, &mut i, "--amount-micro")?,
                    "--amount-micro",
                )?);
            }
            "--delta-micro" => {
                opts.delta_micro = Some(parse_i64_flag(
                    require_arg(args, &mut i, "--delta-micro")?,
                    "--delta-micro",
                )?);
            }
            "--max-seats" => {
                opts.max_seats = Some(parse_usize_flag(
                    require_arg(args, &mut i, "--max-seats")?,
                    "--max-seats",
                )?);
            }
            "--included-scans" => {
                opts.included_scans = Some(parse_u64_flag(
                    require_arg(args, &mut i, "--included-scans")?,
                    "--included-scans",
                )?);
            }
            "--api-key" => opts.api_key = Some(require_arg(args, &mut i, "--api-key")?.to_string()),
            "--license-id" => {
                opts.license_id = Some(require_arg(args, &mut i, "--license-id")?.to_string());
            }
            "--license-json" => {
                opts.license_json_path =
                    Some(PathBuf::from(require_arg(args, &mut i, "--license-json")?));
            }
            "--seat-id" => opts.seat_id = Some(require_arg(args, &mut i, "--seat-id")?.to_string()),
            "--key-id" => opts.key_id = Some(require_arg(args, &mut i, "--key-id")?.to_string()),
            "--role" => opts.role = Some(require_arg(args, &mut i, "--role")?.to_string()),
            "--scope" => opts
                .scopes
                .push(require_arg(args, &mut i, "--scope")?.to_string()),
            "--ttl-s" => {
                opts.ttl_s = Some(parse_u64_flag(
                    require_arg(args, &mut i, "--ttl-s")?,
                    "--ttl-s",
                )?);
            }
            "--grace-s" => {
                opts.grace_s = Some(parse_u64_flag(
                    require_arg(args, &mut i, "--grace-s")?,
                    "--grace-s",
                )?);
            }
            "--extend-s" => {
                opts.extend_s = Some(parse_u64_flag(
                    require_arg(args, &mut i, "--extend-s")?,
                    "--extend-s",
                )?);
            }
            "--server-pubkey" => {
                opts.server_pubkey =
                    Some(require_arg(args, &mut i, "--server-pubkey")?.to_string());
            }
            "--pubkey" => opts.pubkey = Some(require_arg(args, &mut i, "--pubkey")?.to_string()),
            "--signature" => {
                opts.signature = Some(require_arg(args, &mut i, "--signature")?.to_string());
            }
            "--label" => opts.label = Some(require_arg(args, &mut i, "--label")?.to_string()),
            "--operation" => {
                opts.operation = Some(require_arg(args, &mut i, "--operation")?.to_string());
            }
            "--files" => {
                opts.files = Some(parse_usize_flag(
                    require_arg(args, &mut i, "--files")?,
                    "--files",
                )?);
            }
            "--loc" => {
                opts.loc = Some(parse_usize_flag(
                    require_arg(args, &mut i, "--loc")?,
                    "--loc",
                )?);
            }
            "--categories" => {
                opts.categories = Some(parse_usize_flag(
                    require_arg(args, &mut i, "--categories")?,
                    "--categories",
                )?);
            }
            "--sha256" => opts.sha256 = Some(require_arg(args, &mut i, "--sha256")?.to_string()),
            "--reason" => opts.reason = Some(require_arg(args, &mut i, "--reason")?.to_string()),
            "--permit-id" => {
                opts.permit_id = Some(require_arg(args, &mut i, "--permit-id")?.to_string());
            }
            "--payment-id" => {
                opts.payment_id = Some(require_arg(args, &mut i, "--payment-id")?.to_string());
            }
            "--action" => opts.action = Some(require_arg(args, &mut i, "--action")?.to_string()),
            "--idempotency-key" => {
                opts.idempotency_key =
                    Some(require_arg(args, &mut i, "--idempotency-key")?.to_string());
            }
            "--success-url" => {
                opts.success_url = Some(require_arg(args, &mut i, "--success-url")?.to_string());
            }
            "--cancel-url" => {
                opts.cancel_url = Some(require_arg(args, &mut i, "--cancel-url")?.to_string());
            }
            "--limit" => {
                opts.limit = Some(parse_usize_flag(
                    require_arg(args, &mut i, "--limit")?,
                    "--limit",
                )?);
            }
            "--enabled" => {
                opts.enabled = Some(parse_bool_flag(
                    require_arg(args, &mut i, "--enabled")?,
                    "--enabled",
                )?);
            }
            "--threshold-micro" => {
                opts.threshold_micro = Some(parse_u64_flag(
                    require_arg(args, &mut i, "--threshold-micro")?,
                    "--threshold-micro",
                )?);
            }
            "--recharge-micro" => {
                opts.recharge_micro = Some(parse_u64_flag(
                    require_arg(args, &mut i, "--recharge-micro")?,
                    "--recharge-micro",
                )?);
            }
            "--max-monthly-micro" => {
                opts.max_monthly_micro = Some(parse_u64_flag(
                    require_arg(args, &mut i, "--max-monthly-micro")?,
                    "--max-monthly-micro",
                )?);
            }
            "--payment-method-id" => {
                opts.payment_method_id =
                    Some(require_arg(args, &mut i, "--payment-method-id")?.to_string());
            }
            "--payload-file" => {
                opts.payload_file =
                    Some(PathBuf::from(require_arg(args, &mut i, "--payload-file")?));
            }
            "--secret" => opts.secret = Some(require_arg(args, &mut i, "--secret")?.to_string()),
            "--url" => opts.url = Some(require_arg(args, &mut i, "--url")?.to_string()),
            "--framework" => {
                opts.framework = Some(require_arg(args, &mut i, "--framework")?.to_string());
            }
            "--watermark" => {
                opts.watermark = Some(require_arg(args, &mut i, "--watermark")?.to_string());
            }
            "--org" => opts.org = Some(require_arg(args, &mut i, "--org")?.to_string()),
            "--notes" => opts.notes = Some(require_arg(args, &mut i, "--notes")?.to_string()),
            "--report" => {
                opts.report_path = Some(PathBuf::from(require_arg(args, &mut i, "--report")?));
            }
            "--report-id" => {
                opts.report_id = Some(require_arg(args, &mut i, "--report-id")?.to_string());
            }
            "--before" => {
                opts.before_path = Some(PathBuf::from(require_arg(args, &mut i, "--before")?));
            }
            "--after" => {
                opts.after_path = Some(PathBuf::from(require_arg(args, &mut i, "--after")?));
            }
            "--in" | "--file-name" => {
                opts.in_path = Some(PathBuf::from(require_arg(args, &mut i, arg)?));
            }
            "--key-hex" => opts.key_hex = Some(require_arg(args, &mut i, "--key-hex")?.to_string()),
            "--aad" => opts.aad = Some(require_arg(args, &mut i, "--aad")?.to_string()),
            "--signing-key" => {
                opts.signing_key_path =
                    Some(PathBuf::from(require_arg(args, &mut i, "--signing-key")?));
            }
            other if other.starts_with("--") => {
                return Err(format!("Unknown option: {other}"));
            }
            pos => positional.push(pos.to_string()),
        }
        i += 1;
    }

    Ok(ParseOutcome::Run {
        command,
        positional,
        opts: Box::new(opts),
    })
}

fn warn_startup_hardening() {
    if let Err(err) = harden_process_startup() {
        eprintln!("Warning: process startup hardening incomplete: {err}");
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let (command, positional, opts) = match parse_args(&args) {
        Ok(ParseOutcome::Help) => {
            print_help();
            return ExitCode::SUCCESS;
        }
        Ok(ParseOutcome::Version) => {
            println!("anvarea {}", env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        Ok(ParseOutcome::Run {
            command,
            positional,
            opts,
        }) => (command, positional, *opts),
        Err(err) => {
            eprintln!("{err}");
            return ExitCode::FAILURE;
        }
    };

    // Fast commands that do not need the 160,000-rule engine built.
    match command.as_str() {
        "list-languages" => {
            println!(
                "Supported language groups ({}):",
                LangGroup::ALL_GROUPS.len()
            );
            for lg in LangGroup::ALL_GROUPS {
                println!("  - {}", lg.as_str());
            }
            return ExitCode::SUCCESS;
        }
        "init" => {
            let dir = positional
                .first()
                .map(PathBuf::from)
                .unwrap_or_else(|| env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
            if let Err(err) = fs::create_dir_all(&dir) {
                eprintln!("Failed to prepare directory {}: {err}", dir.display());
                return ExitCode::FAILURE;
            }
            let ignore_path = dir.join(".anvareaignore");
            if ignore_path.exists() {
                println!(".anvareaignore already exists at {}", ignore_path.display());
            } else {
                let starter = "# Anvarea ignore patterns (normalized across Windows and Linux)\nnode_modules/\ntarget/\ndist/\nbuild/\ncoverage/\nvendor/\n";
                if let Err(err) = fs::write(&ignore_path, starter) {
                    eprintln!("Failed to create {}: {err}", ignore_path.display());
                    return ExitCode::FAILURE;
                }
                println!("Created {}", ignore_path.display());
            }
            println!("\nNext steps:");
            println!("  1. Full audit:      anvarea scan {}", dir.display());
            println!("  2. Security audit:  anvarea security-audit {} --format sarif --out security.sarif", dir.display());
            println!("  3. Launch GUI:      anvarea gui {}", dir.display());
            println!("  4. MCP config:      {{\"mcpServers\":{{\"anvarea\":{{\"command\":\"anvarea\",\"args\":[\"mcp\"]}}}}}}");
            return ExitCode::SUCCESS;
        }
        "server" => {
            return handle_server(&opts);
        }
        "integrity" => {
            return handle_integrity(opts.strict_anti_re, opts.json_flag);
        }
        "support-bundle" => {
            return handle_support_bundle(&opts);
        }
        "diff" => {
            return handle_diff(&opts);
        }
        "verify-report" => {
            return handle_verify_report(&opts);
        }
        "rule-pack" => {
            return handle_rule_pack(&positional, &opts);
        }
        "enterprise" => {
            return handle_enterprise(&positional, &opts);
        }
        _ => {}
    }

    // Parse OutputFormat for scan/snippet/security-audit.
    let format = if command == "report" {
        OutputFormat::Pretty
    } else if opts.json_flag && opts.raw_format.is_none() {
        OutputFormat::Json
    } else {
        match opts.raw_format.as_deref() {
            None => OutputFormat::Pretty,
            Some(v) => match OutputFormat::parse(v) {
                Some(f) => f,
                None => {
                    eprintln!("Invalid value for --format (pretty|compact|json|sarif|markdown)");
                    return ExitCode::FAILURE;
                }
            },
        }
    };

    if command == "mcp" {
        let built = match build_rules_checked(&opts.build_opts) {
            Ok(b) => b,
            Err(err) => {
                eprintln!("anvarea mcp failed to load rules: {err}");
                return ExitCode::FAILURE;
            }
        };
        let server = McpServer::new(AuditEngine::new(built.rules));
        if let Err(err) = server.run_stdio() {
            eprintln!("anvarea mcp error: {err}");
            return ExitCode::FAILURE;
        }
        return ExitCode::SUCCESS;
    }

    let build_start = Instant::now();
    let built = match build_rules_checked(&opts.build_opts) {
        Ok(b) => b,
        Err(err) => {
            eprintln!("Failed to load rules: {err}");
            return ExitCode::FAILURE;
        }
    };
    let build_ms = build_start.elapsed().as_millis();
    let quiet_stdout = (matches!(
        format,
        OutputFormat::Json | OutputFormat::Sarif | OutputFormat::Compact | OutputFormat::Markdown
    ) && matches!(command.as_str(), "scan" | "snippet" | "security-audit"))
        || command == "report";

    if !quiet_stdout && command != "gui" {
        println!(
            "anvarea v{}: built {} unique rules in {}ms (custom: {})",
            env!("CARGO_PKG_VERSION"),
            built.rules.len(),
            build_ms,
            built.custom_loaded
        );
    }

    match command.as_str() {
        "gui" => {
            let default_path = positional
                .first()
                .map(PathBuf::from)
                .unwrap_or_else(|| env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
            let engine = AuditEngine::new(built.rules);
            let gui_opts = GuiOptions {
                host: opts.gui_host,
                port: opts.gui_port,
                default_path,
                open_browser: opts.gui_open,
                enterprise_server_url: opts.enterprise_server_url.or(opts.server_url),
                enterprise_config_path: opts.enterprise_config_path.or(opts.config_path),
            };
            let auth_token = opts.gui_auth_token.or_else(|| {
                env::var("ANVAREA_GUI_AUTH_TOKEN")
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
            });
            let gui_ext = GuiOptionsExtended {
                base: gui_opts,
                auth_token,
                allow_roots: opts.gui_allow_roots,
            };
            if let Err(err) = serve_gui_with_options(engine, gui_ext) {
                eprintln!("GUI server failed: {err}");
                return ExitCode::FAILURE;
            }
            ExitCode::SUCCESS
        }
        "stats" => {
            for (cat, c) in &built.counts {
                println!(
                    "  - {cat}: {} ({} core + {} expanded)",
                    c.total, c.core, c.expanded
                );
            }
            let mut by_lang: BTreeMap<&str, usize> = BTreeMap::new();
            let mut by_sev: BTreeMap<&str, usize> = BTreeMap::new();
            for r in &built.rules {
                *by_lang.entry(r.lang_group.as_str()).or_insert(0) += 1;
                *by_sev.entry(r.severity.as_str()).or_insert(0) += 1;
            }
            println!("\nBy severity:");
            for (sev, count) in by_sev {
                println!("  - {sev}: {count}");
            }
            println!("\nBy language group ({} groups):", by_lang.len());
            for (lg, count) in by_lang {
                println!("  - {lg}: {count}");
            }
            ExitCode::SUCCESS
        }
        "explain" => {
            let Some(rule_id) = positional.first() else {
                eprintln!("Usage: anvarea explain <RULE-ID>");
                return ExitCode::FAILURE;
            };
            let engine = AuditEngine::new(built.rules);
            match engine.find_rule(rule_id) {
                Some(rule) => {
                    println!("{}", serde_json::to_string_pretty(rule).unwrap_or_default());
                    ExitCode::SUCCESS
                }
                None => {
                    eprintln!("Rule not found: {rule_id}");
                    ExitCode::FAILURE
                }
            }
        }
        "search" => {
            let query = positional.first().map(String::as_str).unwrap_or("");
            let lang = opts.scan_cfg.lang_filter.first().copied();
            let tier = match opts.build_opts.tier {
                TierFilter::Core => Some(Tier::Core),
                TierFilter::Expanded => Some(Tier::Expanded),
                TierFilter::All => None,
            };
            let engine = AuditEngine::new(built.rules);
            let hits = engine.search_rules(query, opts.build_opts.category, lang, tier, opts.top_n);
            println!(
                "Found {} matching rules (limit {}):",
                hits.len(),
                opts.top_n
            );
            for r in hits {
                println!(
                    "  [{}] {} ({} / {}) — {} | /{}/",
                    r.severity.as_str().to_ascii_uppercase(),
                    r.id,
                    r.category.as_str(),
                    r.lang_group.as_str(),
                    r.message,
                    r.pattern
                );
            }
            ExitCode::SUCCESS
        }
        "validate" => {
            let engine = AuditEngine::new(built.rules);
            let v = engine.validate_all();
            println!(
                "Validated {} patterns in {}ms -> invalid: {}",
                v.total, v.elapsed_ms, v.invalid
            );
            if v.invalid > 0 {
                for err in v.errors {
                    eprintln!("  INVALID: {err}");
                }
                return ExitCode::FAILURE;
            }
            ExitCode::SUCCESS
        }
        "export" => {
            let Some(path_str) = positional.first() else {
                eprintln!("Usage: anvarea export <OUT.ndjson>");
                return ExitCode::FAILURE;
            };
            let t0 = Instant::now();
            if let Err(err) = export_rules_ndjson(&built.rules, Path::new(path_str)) {
                eprintln!("Export failed: {err}");
                return ExitCode::FAILURE;
            }
            println!(
                "Exported {} rules to {path_str} in {}ms",
                built.rules.len(),
                t0.elapsed().as_millis()
            );
            ExitCode::SUCCESS
        }
        "snippet" => {
            let Some(filename) = positional.first() else {
                eprintln!("Usage: anvarea snippet <FILENAME> [--code \"...\"]");
                return ExitCode::FAILURE;
            };
            let code = match opts.inline_code {
                Some(c) => c,
                None => {
                    let mut buf = String::new();
                    if let Err(err) = io::stdin().read_to_string(&mut buf) {
                        eprintln!("Failed to read stdin: {err}");
                        return ExitCode::FAILURE;
                    }
                    buf
                }
            };
            let t0 = Instant::now();
            let engine = AuditEngine::new(built.rules);
            let hits = engine.scan_text(filename, &code, &opts.scan_cfg);
            let total_rules = engine.rules().len();
            let elapsed_ms = t0.elapsed().as_millis();
            let color = should_use_color(opts.no_color);
            let report = build_snippet_report(filename, total_rules, elapsed_ms, &hits);

            let rendered = match format {
                OutputFormat::Json => {
                    serde_json::to_string_pretty(&hits).unwrap_or_else(|_| "[]".to_string())
                }
                OutputFormat::Sarif => format_sarif(&report).unwrap_or_else(|_| "{}".to_string()),
                OutputFormat::Compact => format_compact(&report),
                OutputFormat::Markdown => format_markdown(&report),
                OutputFormat::Pretty => format_snippet_pretty(filename, &hits, color),
            };
            print!("{rendered}");
            if !rendered.is_empty() && !rendered.ends_with('\n') {
                println!();
            }
            if let Some(ref p) = opts.out_path {
                if let Err(err) = write_output_file(p, &rendered) {
                    eprintln!("Failed to write --out {}: {err}", p.display());
                    return ExitCode::FAILURE;
                }
            }
            if let Some(ref p) = opts.json_out {
                let json_str =
                    serde_json::to_string_pretty(&hits).unwrap_or_else(|_| "[]".to_string());
                if let Err(err) = write_output_file(p, &json_str) {
                    eprintln!("Failed to write --json {}: {err}", p.display());
                    return ExitCode::FAILURE;
                }
            }
            if let Some(ref p) = opts.sarif_out {
                let sarif_str = format_sarif(&report).unwrap_or_else(|_| "{}".to_string());
                if let Err(err) = write_output_file(p, &sarif_str) {
                    eprintln!("Failed to write --sarif {}: {err}", p.display());
                    return ExitCode::FAILURE;
                }
            }
            if let Some(thresh) = opts.fail_on {
                if hits.iter().any(|h| h.severity.meets_threshold(thresh)) {
                    return ExitCode::from(2);
                }
            }
            ExitCode::SUCCESS
        }
        "report" => handle_report(&positional, &opts, built.rules),
        "security-audit" => handle_security_audit(&positional, &opts, format, built.rules),
        "scan" => handle_scan(&positional, &opts, format, built.rules),
        other => {
            eprintln!("Unknown command: {other}");
            print_help();
            ExitCode::FAILURE
        }
    }
}

fn build_snippet_report(
    filename: &str,
    total_rules: usize,
    elapsed_ms: u128,
    hits: &[TriggeredRule],
) -> ScanReport {
    let mut category_stats: BTreeMap<String, CategoryStats> = BTreeMap::new();
    for cat in Category::ALL {
        category_stats.insert(cat.as_str().to_string(), CategoryStats::default());
    }
    let mut severity_counts: BTreeMap<String, usize> = BTreeMap::new();
    for sev in [
        Severity::Critical,
        Severity::High,
        Severity::Medium,
        Severity::Low,
        Severity::Info,
    ] {
        severity_counts.insert(sev.as_str().to_string(), 0);
    }
    let mut total_matches = 0usize;
    for r in hits {
        total_matches += r.count;
        *severity_counts
            .entry(r.severity.as_str().to_string())
            .or_insert(0) += r.count;
        if let Some(st) = category_stats.get_mut(r.category.as_str()) {
            st.rules_triggered += 1;
            st.total_matches += r.count;
            match r.tier {
                Tier::Core => {
                    st.core_triggered += 1;
                    st.core_matches += r.count;
                }
                Tier::Expanded => {
                    st.expanded_triggered += 1;
                    st.expanded_matches += r.count;
                }
            }
        }
    }
    ScanReport {
        meta: ScanMeta {
            target: filename.to_string(),
            total_rules,
            scanned_files: 1,
            elapsed_ms,
            ..Default::default()
        },
        category_stats,
        severity_counts,
        lang_file_counts: BTreeMap::new(),
        lang_match_counts: BTreeMap::new(),
        triggered_rules_count: hits.len(),
        total_matches,
        triggered_rules: hits.to_vec(),
    }
}

fn format_snippet_pretty(filename: &str, hits: &[TriggeredRule], _color: bool) -> String {
    if hits.is_empty() {
        return format!("Clean! No findings in {filename}.");
    }
    let mut out = format!("{} rule(s) triggered in {filename}:\n", hits.len());
    for r in hits {
        out.push_str(&format!(
            "  [{}] {} ({}) x{} — {}\n",
            r.severity.as_str().to_ascii_uppercase(),
            r.id,
            r.lang_group.as_str(),
            r.count,
            r.message
        ));
        for s in &r.samples {
            out.push_str(&format!("      {}:{} {}\n", s.file, s.line, s.snippet));
        }
    }
    out
}

fn load_baseline_file(path: &Path) -> Result<BaselineFile, String> {
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("failed to read baseline {}: {e}", path.display()))?;
    serde_json::from_str(&raw).map_err(|e| format!("invalid baseline JSON {}: {e}", path.display()))
}

fn save_baseline_file(path: &Path, baseline: &BaselineFile) -> Result<(), String> {
    let body = serde_json::to_string_pretty(baseline)
        .map_err(|e| format!("failed to encode baseline JSON: {e}"))?;
    write_output_file(path, &body)
        .map_err(|e| format!("failed to write baseline {}: {e}", path.display()))
}

fn apply_baseline_to_security_audit(
    audit: &mut SecurityAuditReport,
    baseline: &BaselineFile,
) -> usize {
    if baseline.entries.is_empty() {
        return 0;
    }
    let known: rustc_hash::FxHashSet<(String, String, String)> = baseline
        .entries
        .iter()
        .map(|e| {
            (
                e.rule_id.to_ascii_uppercase(),
                anvarea::lang::normalize_rel_path(&e.file),
                e.snippet_sha256.to_ascii_lowercase(),
            )
        })
        .collect();
    let mut removed_total = 0usize;
    for rule in &mut audit.code_findings {
        let rid = rule.id.to_ascii_uppercase();
        let before = rule.samples.len();
        rule.samples.retain(|sample| {
            let key = (
                rid.clone(),
                anvarea::lang::normalize_rel_path(&sample.file),
                anvarea::sample_fingerprint(&sample.snippet),
            );
            !known.contains(&key)
        });
        let removed = before.saturating_sub(rule.samples.len());
        if removed > 0 {
            removed_total += removed;
            rule.count = rule.count.saturating_sub(removed);
        }
    }
    if removed_total > 0 {
        audit.code_findings.retain(|r| r.count > 0);
        for v in audit.severity_summary.values_mut() {
            *v = 0;
        }
        for pf in &audit.posture_findings {
            *audit
                .severity_summary
                .entry(pf.severity.as_str().to_string())
                .or_insert(0) += 1;
        }
        for r in audit
            .code_findings
            .iter()
            .chain(audit.security_suppressions.iter())
        {
            *audit
                .severity_summary
                .entry(r.severity.as_str().to_string())
                .or_insert(0) += r.count;
        }
    }
    removed_total
}

fn handle_report(positional: &[String], opts: &CliOpts, rules: Vec<anvarea::Rule>) -> ExitCode {
    let target = positional
        .first()
        .map(PathBuf::from)
        .unwrap_or_else(|| env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
    if !target.exists() {
        eprintln!("Target path does not exist: {}", target.display());
        return ExitCode::FAILURE;
    }
    let fw_raw = opts.framework.as_deref().unwrap_or("executive");
    let Some(framework) = ComplianceFramework::from_str(fw_raw) else {
        eprintln!(
            "Invalid --framework '{fw_raw}' (use soc2|iso27001|pci-dss|hipaa|nist|gdpr|dora|eu-cra|fedramp|owasp-asvs|executive)"
        );
        return ExitCode::FAILURE;
    };
    let fmt_raw = if opts.json_flag && opts.raw_format.is_none() {
        "json"
    } else {
        opts.raw_format.as_deref().unwrap_or("markdown")
    };
    let Some(rep_format) = ReportFormat::from_str(fmt_raw) else {
        eprintln!("Invalid --format '{fmt_raw}' (use markdown|html|json|sarif|csv)");
        return ExitCode::FAILURE;
    };

    let cat_count = if opts.build_opts.category.is_some() {
        1
    } else {
        8
    };
    let meter = match begin_metered_session(
        &target,
        &opts.scan_cfg,
        opts.enterprise_config_path.as_deref(),
        opts.strict_anti_re,
        ScanOperation::ComplianceReport,
        cat_count,
    ) {
        Ok(m) => m,
        Err(err) => {
            eprintln!("Enterprise authorization failed: {err}");
            return ExitCode::FAILURE;
        }
    };

    let watermark_id = opts
        .watermark
        .clone()
        .or_else(|| meter.as_ref().map(|m| m.watermark_id.clone()));

    let t0 = Instant::now();
    let engine = AuditEngine::new(rules);
    let mut audit = run_security_audit(&engine, &target, &opts.scan_cfg);
    let duration_ms = t0.elapsed().as_millis() as u64;

    if let Some(ref bpath) = opts.baseline_path {
        let baseline = match load_baseline_file(bpath) {
            Ok(b) => b,
            Err(e) => return print_err(&e),
        };
        let _removed = apply_baseline_to_security_audit(&mut audit, &baseline);
    }

    let rep_opts = ReportOptions {
        framework,
        format: rep_format,
        organization: opts.org.clone(),
        watermark_id: watermark_id.clone(),
        receipt_id: meter.as_ref().map(|m| m.permit_id.clone()),
        include_remediation: true,
        max_findings: 100,
    };
    let generated = generate_compliance_report(&audit, &rep_opts);

    if let Some(m) = meter {
        let critical_count = audit.severity_summary.get("critical").copied().unwrap_or(0);
        let high_count = audit.severity_summary.get("high").copied().unwrap_or(0);
        let actual_loc = m.est_loc;
        let payload = ScanCompletionPayload {
            findings_count: generated.findings_count,
            critical_count,
            high_count,
            actual_files: audit.scanned_files,
            actual_loc,
            duration_ms,
            report_sha256: generated.sha256_seal.clone(),
            report_format: rep_format.as_str().to_string(),
            report_excerpt: truncate_excerpt(&generated.content, 2048),
        };
        if let Err(err) = finish_metered_session(m, payload, opts.receipt_out.as_deref()) {
            eprintln!("Enterprise completion failed: {err}");
            return ExitCode::FAILURE;
        }
    }

    if let Some(ref p) = opts.out_path {
        if let Err(err) = write_output_file(p, &generated.content) {
            eprintln!("Failed to write --out {}: {err}", p.display());
            return ExitCode::FAILURE;
        }
    }
    if let Some(ref p) = opts.json_out {
        let json_rep = if rep_format == ReportFormat::Json {
            generated.content.clone()
        } else {
            let mut jo = rep_opts.clone();
            jo.format = ReportFormat::Json;
            generate_compliance_report(&audit, &jo).content
        };
        if let Err(err) = write_output_file(p, &json_rep) {
            eprintln!("Failed to write --json {}: {err}", p.display());
            return ExitCode::FAILURE;
        }
    }
    if let Some(ref p) = opts.sarif_out {
        let sarif_rep = if rep_format == ReportFormat::Sarif {
            generated.content.clone()
        } else {
            let mut so = rep_opts.clone();
            so.format = ReportFormat::Sarif;
            generate_compliance_report(&audit, &so).content
        };
        if let Err(err) = write_output_file(p, &sarif_rep) {
            eprintln!("Failed to write --sarif {}: {err}", p.display());
            return ExitCode::FAILURE;
        }
    }
    print!("{}", generated.content);
    if !generated.content.ends_with('\n') {
        println!();
    }
    if let Some(thresh) = opts.fail_on {
        let posture_fail = audit
            .posture_findings
            .iter()
            .any(|f| f.severity.meets_threshold(thresh));
        let code_fail = audit
            .code_findings
            .iter()
            .any(|r| r.severity.meets_threshold(thresh));
        if posture_fail || code_fail {
            return ExitCode::from(2);
        }
    }
    ExitCode::SUCCESS
}

fn handle_security_audit(
    positional: &[String],
    opts: &CliOpts,
    format: OutputFormat,
    rules: Vec<anvarea::Rule>,
) -> ExitCode {
    let target = positional
        .first()
        .map(PathBuf::from)
        .unwrap_or_else(|| env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
    if !target.exists() {
        eprintln!("Target path does not exist: {}", target.display());
        return ExitCode::FAILURE;
    }

    let cat_count = if opts.build_opts.category.is_some() {
        1
    } else {
        8
    };
    let meter = match begin_metered_session(
        &target,
        &opts.scan_cfg,
        opts.enterprise_config_path.as_deref(),
        opts.strict_anti_re,
        ScanOperation::SecurityAudit,
        cat_count,
    ) {
        Ok(m) => m,
        Err(err) => {
            eprintln!("Enterprise authorization failed: {err}");
            return ExitCode::FAILURE;
        }
    };

    let engine = AuditEngine::new(rules);
    let mut report = run_security_audit(&engine, &target, &opts.scan_cfg);
    if let Some(ref bpath) = opts.baseline_path {
        let baseline = match load_baseline_file(bpath) {
            Ok(b) => b,
            Err(e) => return print_err(&e),
        };
        let _removed = apply_baseline_to_security_audit(&mut report, &baseline);
    }
    if let Some(ref wb) = opts.write_baseline_path {
        let mut entries = Vec::new();
        for rule in &report.code_findings {
            for sample in &rule.samples {
                entries.push(anvarea::BaselineEntry {
                    rule_id: rule.id.to_ascii_uppercase(),
                    file: anvarea::lang::normalize_rel_path(&sample.file),
                    snippet_sha256: anvarea::sample_fingerprint(&sample.snippet),
                });
            }
        }
        let bf = BaselineFile {
            version: 1,
            entries,
        };
        if let Err(e) = save_baseline_file(wb, &bf) {
            return print_err(&e);
        }
    }

    let color = should_use_color(opts.no_color);
    let wm_fmt = match format {
        OutputFormat::Json => "json",
        OutputFormat::Sarif => "sarif",
        OutputFormat::Markdown => "markdown",
        _ => "text",
    };
    let wm_opt = meter.as_ref().map(|m| m.watermark_id.as_str());
    let mut rendered = match format {
        OutputFormat::Json => {
            serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".to_string())
        }
        OutputFormat::Sarif => {
            format_security_audit_sarif(&report).unwrap_or_else(|_| "{}".to_string())
        }
        OutputFormat::Markdown => format_security_audit_markdown(&report),
        _ => format_security_audit_pretty(&report, color),
    };
    if let Some(wm) = wm_opt {
        rendered = embed_watermark(&rendered, wm, wm_fmt);
    }

    let mut json_sidecar = opts.json_out.as_ref().map(|_| {
        let s = serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".to_string());
        match wm_opt {
            Some(wm) => embed_watermark(&s, wm, "json"),
            None => s,
        }
    });
    let mut sarif_sidecar = opts.sarif_out.as_ref().map(|_| {
        let s = format_security_audit_sarif(&report).unwrap_or_else(|_| "{}".to_string());
        match wm_opt {
            Some(wm) => embed_watermark(&s, wm, "sarif"),
            None => s,
        }
    });

    if let Some(m) = meter {
        let critical_count = report
            .severity_summary
            .get("critical")
            .copied()
            .unwrap_or(0);
        let high_count = report.severity_summary.get("high").copied().unwrap_or(0);
        let findings_count = report.posture_findings.len() + report.code_findings.len();
        let actual_loc = m.est_loc;
        let payload = ScanCompletionPayload {
            findings_count,
            critical_count,
            high_count,
            actual_files: report.scanned_files,
            actual_loc,
            duration_ms: report.elapsed_ms as u64,
            report_sha256: sha256_hex(rendered.as_bytes()),
            report_format: wm_fmt.to_string(),
            report_excerpt: truncate_excerpt(&rendered, 2048),
        };
        if let Err(err) = finish_metered_session(m, payload, opts.receipt_out.as_deref()) {
            eprintln!("Enterprise completion failed: {err}");
            return ExitCode::FAILURE;
        }
    }

    print!("{rendered}");
    if !rendered.ends_with('\n') {
        println!();
    }
    if let Some(ref p) = opts.out_path {
        if let Err(err) = write_output_file(p, &rendered) {
            eprintln!("Failed to write --out {}: {err}", p.display());
            return ExitCode::FAILURE;
        }
    }
    if let (Some(ref p), Some(content)) = (&opts.json_out, json_sidecar.take()) {
        if let Err(err) = write_output_file(p, &content) {
            eprintln!("Failed to write --json {}: {err}", p.display());
            return ExitCode::FAILURE;
        }
    }
    if let (Some(ref p), Some(content)) = (&opts.sarif_out, sarif_sidecar.take()) {
        if let Err(err) = write_output_file(p, &content) {
            eprintln!("Failed to write --sarif {}: {err}", p.display());
            return ExitCode::FAILURE;
        }
    }
    if let Some(thresh) = opts.fail_on {
        let posture_fail = report
            .posture_findings
            .iter()
            .any(|f| f.severity.meets_threshold(thresh));
        let code_fail = report
            .code_findings
            .iter()
            .any(|r| r.severity.meets_threshold(thresh));
        if posture_fail || code_fail {
            return ExitCode::from(2);
        }
    }
    ExitCode::SUCCESS
}

fn handle_scan(
    positional: &[String],
    opts: &CliOpts,
    format: OutputFormat,
    rules: Vec<anvarea::Rule>,
) -> ExitCode {
    let target = positional
        .first()
        .map(PathBuf::from)
        .unwrap_or_else(|| env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
    if !target.exists() {
        eprintln!("Target path does not exist: {}", target.display());
        return ExitCode::FAILURE;
    }

    let cat_count = if opts.build_opts.category.is_some() {
        1
    } else {
        8
    };
    let meter = match begin_metered_session(
        &target,
        &opts.scan_cfg,
        opts.enterprise_config_path.as_deref(),
        opts.strict_anti_re,
        ScanOperation::StandardScan,
        cat_count,
    ) {
        Ok(m) => m,
        Err(err) => {
            eprintln!("Enterprise authorization failed: {err}");
            return ExitCode::FAILURE;
        }
    };

    let engine = AuditEngine::new(rules);
    let mut report = engine.scan_directory(&target, &opts.scan_cfg);
    if let Some(ref bpath) = opts.baseline_path {
        let baseline = match load_baseline_file(bpath) {
            Ok(b) => b,
            Err(e) => return print_err(&e),
        };
        let _removed = apply_baseline(&mut report, &baseline);
    }
    if let Some(ref wb) = opts.write_baseline_path {
        let baseline = build_baseline(&report);
        if let Err(e) = save_baseline_file(wb, &baseline) {
            return print_err(&e);
        }
    }

    let color = should_use_color(opts.no_color);
    let wm_fmt = match format {
        OutputFormat::Json => "json",
        OutputFormat::Sarif => "sarif",
        OutputFormat::Markdown => "markdown",
        _ => "text",
    };
    let wm_opt = meter.as_ref().map(|m| m.watermark_id.as_str());

    let mut rendered = match format {
        OutputFormat::Pretty => format_pretty(&report, color, opts.top_n),
        OutputFormat::Compact => format_compact(&report),
        OutputFormat::Markdown => format_markdown(&report),
        OutputFormat::Json => {
            serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".to_string())
        }
        OutputFormat::Sarif => format_sarif(&report).unwrap_or_else(|_| "{}".to_string()),
    };
    if let Some(wm) = wm_opt {
        rendered = embed_watermark(&rendered, wm, wm_fmt);
    }

    let mut json_sidecar = opts.json_out.as_ref().map(|_| {
        let s = serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".to_string());
        match wm_opt {
            Some(wm) => embed_watermark(&s, wm, "json"),
            None => s,
        }
    });
    let mut sarif_sidecar = opts.sarif_out.as_ref().map(|_| {
        let s = format_sarif(&report).unwrap_or_else(|_| "{}".to_string());
        match wm_opt {
            Some(wm) => embed_watermark(&s, wm, "sarif"),
            None => s,
        }
    });

    if let Some(m) = meter {
        let critical_count = report.severity_counts.get("critical").copied().unwrap_or(0);
        let high_count = report.severity_counts.get("high").copied().unwrap_or(0);
        let actual_loc = m.est_loc;
        let payload = ScanCompletionPayload {
            findings_count: report.triggered_rules_count,
            critical_count,
            high_count,
            actual_files: report.meta.scanned_files,
            actual_loc,
            duration_ms: report.meta.elapsed_ms as u64,
            report_sha256: sha256_hex(rendered.as_bytes()),
            report_format: wm_fmt.to_string(),
            report_excerpt: truncate_excerpt(&rendered, 2048),
        };
        if let Err(err) = finish_metered_session(m, payload, opts.receipt_out.as_deref()) {
            eprintln!("Enterprise completion failed: {err}");
            return ExitCode::FAILURE;
        }
    }

    print!("{rendered}");
    if !rendered.ends_with('\n') {
        println!();
    }
    if let Some(ref p) = opts.out_path {
        if let Err(err) = write_output_file(p, &rendered) {
            eprintln!("Failed to write --out {}: {err}", p.display());
            return ExitCode::FAILURE;
        }
    }
    if let (Some(ref p), Some(content)) = (&opts.json_out, json_sidecar.take()) {
        if let Err(err) = write_output_file(p, &content) {
            eprintln!("Failed to write --json {}: {err}", p.display());
            return ExitCode::FAILURE;
        }
    }
    if let (Some(ref p), Some(content)) = (&opts.sarif_out, sarif_sidecar.take()) {
        if let Err(err) = write_output_file(p, &content) {
            eprintln!("Failed to write --sarif {}: {err}", p.display());
            return ExitCode::FAILURE;
        }
    }
    if let Some(thresh) = opts.fail_on {
        if report
            .triggered_rules
            .iter()
            .any(|r| r.severity.meets_threshold(thresh))
        {
            return ExitCode::from(2);
        }
    }
    ExitCode::SUCCESS
}

fn handle_server(opts: &CliOpts) -> ExitCode {
    warn_startup_hardening();
    let mode = opts.payment_mode.unwrap_or(PaymentMode::Test);
    let stripe_sk = env::var("ANVAREA_STRIPE_SECRET_KEY")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let stripe_wh = env::var("ANVAREA_STRIPE_WEBHOOK_SECRET")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let payment_provider = match (mode, stripe_sk, stripe_wh) {
        (PaymentMode::Live, None, _) | (PaymentMode::Live, _, None) => {
            eprintln!("Live payment mode requires ANVAREA_STRIPE_SECRET_KEY and ANVAREA_STRIPE_WEBHOOK_SECRET environment variables.");
            return ExitCode::FAILURE;
        }
        (m, Some(sk), Some(wh)) => {
            if let Err(err) = validate_stripe_keys(m, &sk, &wh) {
                eprintln!(
                    "Invalid Stripe configuration for mode {}: {err}",
                    m.as_str()
                );
                return ExitCode::FAILURE;
            }
            let api_base_url = env::var("ANVAREA_STRIPE_API_BASE")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| STRIPE_API_BASE_URL.to_string());
            let ca_cert_path = env::var("ANVAREA_STRIPE_CA_CERT")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .map(PathBuf::from);
            Some(ProviderConfig::Stripe {
                mode: m,
                secret_key: sk,
                webhook_secret: wh,
                api_base_url,
                ca_cert_path,
            })
        }
        (PaymentMode::Test, Some(_), None) => {
            eprintln!(
                "ANVAREA_STRIPE_WEBHOOK_SECRET is required when ANVAREA_STRIPE_SECRET_KEY is set."
            );
            return ExitCode::FAILURE;
        }
        (PaymentMode::Test, None, _) => Some(ProviderConfig::Mock),
    };

    let webhook_secret_override = if matches!(payment_provider, Some(ProviderConfig::Mock)) {
        env::var("ANVAREA_STRIPE_WEBHOOK_SECRET")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    } else {
        None
    };

    if let Some(cur) = opts.currency {
        eprintln!("Configured default CLI currency hint: {}", cur.code());
    }
    if let Some(bps) = opts.tax_bps {
        eprintln!("Configured default CLI tax rate hint: {bps} bps");
    }

    let shutdown_signal = install_shutdown_handler();
    let cfg = ServerConfig {
        bind_addr: opts.bind_addr.clone(),
        data_dir: opts.data_dir.clone(),
        admin_key: opts.admin_key.clone(),
        strict_anti_re: opts.strict_anti_re,
        require_binary_allowlist: opts.require_binary_allowlist,
    };
    let srv_opts = ServerOptions {
        trusted_proxies: opts.trusted_proxies.clone(),
        public_metrics: opts.public_metrics,
        cors_allowed_origins: opts.cors_origins.clone(),
        enable_hsts: opts.enable_hsts,
        payment_provider,
        webhook_secret_override,
        shutdown_signal: Some(shutdown_signal),
        structured_logs: opts.structured_logs,
    };
    if let Err(err) = serve_enterprise_with_options(cfg, srv_opts) {
        eprintln!("Enterprise server failed: {err}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

fn handle_diff(opts: &CliOpts) -> ExitCode {
    let Some(before_path) = opts.before_path.as_ref() else {
        return print_err("Missing --before <PATH>");
    };
    let Some(after_path) = opts.after_path.as_ref() else {
        return print_err("Missing --after <PATH>");
    };
    let fmt_raw = if opts.json_flag && opts.raw_format.is_none() {
        "json"
    } else {
        opts.raw_format.as_deref().unwrap_or("markdown")
    };
    let Some(fmt) = ReportFormat::from_str(fmt_raw) else {
        return print_err("Invalid --format for diff (use markdown|html|json|sarif|csv)");
    };
    let before_raw = match fs::read_to_string(before_path) {
        Ok(s) => s,
        Err(e) => return print_err(&format!("failed to read {}: {e}", before_path.display())),
    };
    let after_raw = match fs::read_to_string(after_path) {
        Ok(s) => s,
        Err(e) => return print_err(&format!("failed to read {}: {e}", after_path.display())),
    };
    let before: ScanReport = match serde_json::from_str(&before_raw) {
        Ok(r) => r,
        Err(e) => return print_err(&format!("invalid JSON in {}: {e}", before_path.display())),
    };
    let after: ScanReport = match serde_json::from_str(&after_raw) {
        Ok(r) => r,
        Err(e) => return print_err(&format!("invalid JSON in {}: {e}", after_path.display())),
    };
    let generated = generate_diff_report(&before, &after, fmt, opts.watermark.as_deref());
    if let Some(ref p) = opts.out_path {
        if let Err(err) = write_output_file(p, &generated.content) {
            return print_err(&format!("failed to write --out {}: {err}", p.display()));
        }
    }
    print!("{}", generated.content);
    if !generated.content.ends_with('\n') {
        println!();
    }
    ExitCode::SUCCESS
}

fn handle_verify_report(opts: &CliOpts) -> ExitCode {
    let Some(report_path) = opts.report_path.as_ref() else {
        return print_err("Missing --report <PATH>");
    };
    let raw = match fs::read_to_string(report_path) {
        Ok(s) => s,
        Err(e) => return print_err(&format!("failed to read {}: {e}", report_path.display())),
    };
    let result = verify_report_integrity_with_signature(
        &raw,
        opts.sha256.as_deref(),
        opts.watermark.as_deref(),
        opts.report_id.as_deref(),
        opts.signature.as_deref(),
        opts.pubkey.as_deref().or(opts.server_pubkey.as_deref()),
    );
    let ok = result
        .get("integrity_ok")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    println!(
        "{}",
        serde_json::to_string_pretty(&result).unwrap_or_else(|_| "{}".to_string())
    );
    if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn decode_32_byte_key_hex(hex_str: &str, label: &str) -> Result<SecretBytes, String> {
    let decoded = hex_decode(hex_str.trim()).map_err(|e| format!("invalid {label} hex: {e}"))?;
    if decoded.len() != 32 {
        return Err(format!("{label} must be exactly 32 bytes (64 hex chars)"));
    }
    Ok(SecretBytes::new(decoded))
}

fn load_ed25519_signing_key_file(path: &Path) -> Result<anvarea::Ed25519Keypair, String> {
    let bytes = fs::read(path)
        .map_err(|e| format!("failed to read signing key {}: {e}", path.display()))?;
    let seed_secret = if bytes.len() == 32 {
        SecretBytes::new(bytes)
    } else {
        let text = String::from_utf8(bytes)
            .map_err(|_| "signing key file must be 32 raw bytes or 64-char hex".to_string())?;
        decode_32_byte_key_hex(text.trim(), "signing key")?
    };
    let seed: [u8; 32] = seed_secret
        .as_bytes()
        .try_into()
        .map_err(|_| "signing key seed must be exactly 32 bytes".to_string())?;
    Ok(ed25519_keypair_from_seed(&seed))
}

fn handle_rule_pack(positional: &[String], opts: &CliOpts) -> ExitCode {
    let Some(sub) = positional.first().map(String::as_str) else {
        return print_err("Usage: anvarea rule-pack <seal|open> [OPTIONS]");
    };
    let Some(in_path) = opts.in_path.as_ref() else {
        return print_err("Missing --in <PATH>");
    };
    let Some(out_path) = opts.out_path.as_ref() else {
        return print_err("Missing --out <PATH>");
    };
    let Some(key_hex) = opts.key_hex.as_deref() else {
        return print_err("Missing --key-hex <HEX>");
    };
    let key_secret = match decode_32_byte_key_hex(key_hex, "key") {
        Ok(k) => k,
        Err(e) => return print_err(&e),
    };
    let Ok(key_arr): Result<[u8; 32], _> = key_secret.as_bytes().try_into() else {
        return print_err("key must be 32 bytes");
    };

    match sub {
        "seal" => {
            let plaintext = match fs::read(in_path) {
                Ok(b) => b,
                Err(e) => return print_err(&format!("failed to read {}: {e}", in_path.display())),
            };
            let signer = match opts.signing_key_path.as_ref() {
                Some(p) => match load_ed25519_signing_key_file(p) {
                    Ok(kp) => Some(kp),
                    Err(e) => return print_err(&e),
                },
                None => None,
            };
            let key_id = opts.key_id.as_deref().unwrap_or("default");
            let aad = opts.aad.as_deref().unwrap_or("").as_bytes();
            let pack = match seal_rule_pack_v2(&key_arr, key_id, aad, &plaintext, signer.as_ref()) {
                Ok(p) => p,
                Err(e) => return print_err(&e),
            };
            let encoded = match serde_json::to_string_pretty(&pack) {
                Ok(s) => s,
                Err(e) => return print_err(&format!("failed to encode rule pack JSON: {e}")),
            };
            if let Err(e) = write_output_file(out_path, &encoded) {
                return print_err(&format!("failed to write {}: {e}", out_path.display()));
            }
            print_json_ok(&json!({
                "ok": true,
                "version": pack.version,
                "key_id": pack.key_id,
                "signed": pack.signature_hex.is_some(),
                "out": out_path.display().to_string(),
            }))
        }
        "open" => {
            let raw = match fs::read_to_string(in_path) {
                Ok(s) => s,
                Err(e) => return print_err(&format!("failed to read {}: {e}", in_path.display())),
            };
            let pack: EncryptedRulePack = match serde_json::from_str(&raw) {
                Ok(p) => p,
                Err(e) => return print_err(&format!("invalid EncryptedRulePack JSON: {e}")),
            };
            if let Some(expected_aad) = opts.aad.as_deref() {
                let expected_hex = hex_encode(expected_aad.as_bytes());
                if !pack.aad_hex.eq_ignore_ascii_case(&expected_hex) {
                    return print_err("rule pack AAD mismatch");
                }
            }
            let pubkey_opt = match opts.pubkey.as_deref().or(opts.server_pubkey.as_deref()) {
                Some(pk_hex) => {
                    let secret = match decode_32_byte_key_hex(pk_hex, "pubkey") {
                        Ok(s) => s,
                        Err(e) => return print_err(&e),
                    };
                    let Ok(arr): Result<[u8; 32], _> = secret.as_bytes().try_into() else {
                        return print_err("pubkey must be 32 bytes");
                    };
                    Some(arr)
                }
                None => None,
            };
            let plaintext = match open_rule_pack_v2(&key_arr, &pack, pubkey_opt.as_ref()) {
                Ok(pt) => pt,
                Err(e) => return print_err(&e),
            };
            if let Err(e) = write_file_atomic_secure(out_path, plaintext.as_bytes()) {
                return print_err(&format!("failed to write {}: {e}", out_path.display()));
            }
            print_json_ok(&json!({
                "ok": true,
                "version": pack.version,
                "key_id": pack.key_id,
                "bytes_written": plaintext.len(),
                "out": out_path.display().to_string(),
            }))
        }
        other => print_err(&format!(
            "Unknown rule-pack subcommand '{other}' (use seal|open)"
        )),
    }
}

struct MeteredHandle {
    client: EnterpriseClient,
    permit_id: String,
    watermark_id: String,
    est_loc: usize,
}

fn begin_metered_session(
    target: &Path,
    scan_cfg: &ScanConfig,
    enterprise_cfg_path: Option<&Path>,
    strict_anti_re: bool,
    op: ScanOperation,
    category_count: usize,
) -> Result<Option<MeteredHandle>, String> {
    if strict_anti_re {
        warn_startup_hardening();
    }
    let Some(cfg_path) = enterprise_cfg_path else {
        if strict_anti_re {
            let tel = collect_telemetry(true);
            enforce_anti_re(&tel)?;
        }
        return Ok(None);
    };

    let mut cfg = ClientConfig::load(cfg_path)?;
    if strict_anti_re {
        cfg.strict_anti_re = true;
    }
    let client = EnterpriseClient::new(cfg)?;
    let (est_files, est_loc) = estimate_target_size(target, scan_cfg);
    let session = client.authorize_scan(op, est_files.max(1), est_loc, category_count.max(1))?;
    Ok(Some(MeteredHandle {
        client,
        permit_id: session.permit.permit_id,
        watermark_id: session.watermark_id,
        est_loc,
    }))
}

fn finish_metered_session(
    handle: MeteredHandle,
    payload: ScanCompletionPayload,
    receipt_out: Option<&Path>,
) -> Result<SignedScanReceipt, String> {
    let receipt = handle.client.complete_scan(&handle.permit_id, &payload)?;
    if let Some(out) = receipt_out {
        let content = serde_json::to_string_pretty(&receipt)
            .map_err(|e| format!("failed to encode receipt JSON: {e}"))?;
        write_file_atomic_secure(out, content.as_bytes())
            .map_err(|e| format!("failed to write receipt {}: {e}", out.display()))?;
    }
    Ok(receipt)
}

fn estimate_target_size(target: &Path, scan_cfg: &ScanConfig) -> (usize, usize) {
    if target.is_file() {
        let loc = fs::read(target)
            .map(|bytes| {
                bytes.iter().filter(|&&b| b == b'\n').count() + usize::from(!bytes.is_empty())
            })
            .unwrap_or(0);
        return (1, loc);
    }
    let files = discover_files(
        target,
        scan_cfg.use_git_ls_files,
        &scan_cfg.exclude_patterns,
    );
    let mut count = 0usize;
    let mut total_loc = 0usize;
    for rel in files {
        let full = target.join(&rel);
        let Ok(meta) = fs::metadata(&full) else {
            continue;
        };
        if !meta.is_file() || meta.len() > scan_cfg.max_file_bytes {
            continue;
        }
        count += 1;
        if let Ok(bytes) = fs::read(&full) {
            total_loc +=
                bytes.iter().filter(|&&b| b == b'\n').count() + usize::from(!bytes.is_empty());
        }
    }
    (count, total_loc)
}

fn truncate_excerpt(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

fn handle_integrity(strict: bool, json_out: bool) -> ExitCode {
    if strict {
        warn_startup_hardening();
    }
    let telemetry = collect_telemetry(strict);
    let check = enforce_anti_re(&telemetry);
    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&telemetry).unwrap_or_else(|_| "{}".to_string())
        );
    } else {
        println!("Anvarea Integrity & Anti-RE Telemetry");
        println!("  Binary path:          {}", telemetry.binary_path);
        println!("  Binary path source:   {}", telemetry.binary_path_source);
        println!("  Binary SHA-256:       {}", telemetry.binary_sha256);
        println!("  Machine fingerprint:  {}", telemetry.machine_fingerprint);
        println!("  Rule Merkle root:     {}", telemetry.rule_merkle_root);
        println!("  TracerPid:            {}", telemetry.tracer_pid);
        println!("  Debugger detected:    {}", telemetry.debugger_detected);
        println!("  Hardware BP detected: {}", telemetry.hardware_bp_detected);
        println!("  Software BP detected: {}", telemetry.software_bp_detected);
        println!("  Preload detected:     {}", telemetry.preload_detected);
        println!("  Timing anomaly:       {}", telemetry.timing_anomaly);
        println!("  Clock drift anomaly:  {}", telemetry.clock_drift_anomaly);
        println!("  Dumpable hardened:    {}", telemetry.dumpable_hardened);
        println!("  Integrity OK:         {}", telemetry.integrity_ok);
        println!("  Strict mode:          {}", telemetry.strict_mode);
        if !telemetry.findings.is_empty() {
            println!("  Findings:");
            for f in &telemetry.findings {
                println!("    - {f}");
            }
        }
    }
    if let Err(err) = check {
        eprintln!("Integrity check failed (strict mode): {err}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

fn handle_support_bundle(opts: &CliOpts) -> ExitCode {
    let fmt = if opts.json_flag && opts.raw_format.is_none() {
        "json".to_string()
    } else {
        opts.raw_format
            .as_deref()
            .unwrap_or("json")
            .to_ascii_lowercase()
    };
    if fmt != "json" && fmt != "markdown" && fmt != "md" {
        eprintln!("Invalid --format for support-bundle (use json|markdown)");
        return ExitCode::FAILURE;
    }
    let cfg_path = opts
        .enterprise_config_path
        .as_deref()
        .or(opts.config_path.as_deref());
    let server_url = opts
        .enterprise_server_url
        .as_deref()
        .or(opts.server_url.as_deref());
    let bundle = build_support_bundle(cfg_path, server_url, opts.notes.as_deref());
    let rendered = if fmt == "markdown" || fmt == "md" {
        format_support_bundle_markdown(&bundle)
    } else {
        serde_json::to_string_pretty(&bundle).unwrap_or_else(|_| "{}".to_string())
    };
    if let Some(ref p) = opts.out_path {
        if let Err(err) = write_output_file(p, &rendered) {
            eprintln!("Failed to write --out {}: {err}", p.display());
            return ExitCode::FAILURE;
        }
    }
    print!("{rendered}");
    if !rendered.ends_with('\n') {
        println!();
    }
    ExitCode::SUCCESS
}

fn require_admin_creds(opts: &CliOpts) -> Result<(&str, &str), String> {
    let server = opts
        .server_url
        .as_deref()
        .ok_or_else(|| "Missing --server <url>".to_string())?;
    let admin_key = opts
        .admin_key
        .as_deref()
        .ok_or_else(|| "Missing --admin-key <key>".to_string())?;
    Ok((server, admin_key))
}

fn build_public_client(server_url: &str) -> Result<EnterpriseClient, String> {
    EnterpriseClient::new(ClientConfig {
        server_url: server_url.to_string(),
        server_public_key_hex: "0".repeat(64),
        api_key: String::new(),
        license_id: String::new(),
        tenant_id: String::new(),
        strict_anti_re: false,
        clock_state_path: None,
    })
}

fn handle_enterprise(positional: &[String], opts: &CliOpts) -> ExitCode {
    let Some(sub) = positional.first().map(String::as_str) else {
        return print_err(
            "Usage: anvarea enterprise <init-tenant|add-credits|credits|activate|status|quote|usage|invoice|invoices|credit-notes|alerts|ledger|audit-export|allowlist|allowlist-add|revoke|renew-license|verify-receipt|offline-verify|scan-cancel|jwks|rotate-keys|rotate-admin-key|api-keys|tenants|seats|payments|backup|restore> [OPTIONS]",
        );
    };

    match sub {
        "init-tenant" => {
            let (server, admin_key) = match require_admin_creds(opts) {
                Ok(v) => v,
                Err(e) => return print_err(&e),
            };
            let Some(name) = opts.tenant_name.as_deref() else {
                return print_err("Missing --name <org>");
            };
            let plan_str = opts.plan.as_deref().unwrap_or("pay_as_you_go");
            let Some(plan) = PlanTier::from_str(plan_str) else {
                return print_err(&format!(
                    "Invalid --plan '{plan_str}' (use pay_as_you_go|starter|growth|enterprise)"
                ));
            };
            let credits_str = opts.credits_usd.as_deref().unwrap_or("0");
            let credits_micro = match parse_usd_to_micro_usd(credits_str) {
                Ok(v) => v,
                Err(e) => return print_err(&format!("Invalid --credits-usd '{credits_str}': {e}")),
            };
            let max_seats = opts.max_seats.unwrap_or(5);
            match admin_create_tenant(server, admin_key, name, plan, credits_micro, max_seats) {
                Ok(val) => print_json_ok(&val),
                Err(e) => print_err(&e),
            }
        }
        "add-credits" | "credits" => {
            let (server, admin_key) = match require_admin_creds(opts) {
                Ok(v) => v,
                Err(e) => return print_err(&e),
            };
            let Some(tenant_id) = opts.tenant_id.as_deref() else {
                return print_err("Missing --tenant-id <id>");
            };
            let Some(credits_str) = opts.credits_usd.as_deref() else {
                return print_err("Missing --credits-usd <amount>");
            };
            let amount_micro = match parse_usd_to_micro_usd(credits_str) {
                Ok(v) => v,
                Err(e) => return print_err(&format!("Invalid --credits-usd '{credits_str}': {e}")),
            };
            match admin_add_credits(
                server,
                admin_key,
                tenant_id,
                amount_micro,
                opts.reason.as_deref(),
            ) {
                Ok(val) => print_json_ok(&val),
                Err(e) => print_err(&e),
            }
        }
        "activate" => {
            let Some(server) = opts.server_url.as_deref() else {
                return print_err("Missing --server <url>");
            };
            let Some(api_key) = opts.api_key.as_deref() else {
                return print_err("Missing --api-key <key>");
            };
            let Some(license_id) = opts.license_id.as_deref() else {
                return print_err("Missing --license-id <id>");
            };
            let Some(server_pubkey) = opts.server_pubkey.as_deref() else {
                return print_err("Missing --server-pubkey <hex>");
            };
            let cfg_path = opts
                .config_path
                .clone()
                .or_else(|| opts.enterprise_config_path.clone())
                .unwrap_or_else(default_enterprise_config_path);
            let label = opts.label.as_deref().unwrap_or("cli-seat");
            let mut cfg = ClientConfig {
                server_url: server.to_string(),
                server_public_key_hex: server_pubkey.to_string(),
                api_key: api_key.to_string(),
                license_id: license_id.to_string(),
                tenant_id: opts.tenant_id.clone().unwrap_or_default(),
                strict_anti_re: opts.strict_anti_re,
                clock_state_path: cfg_path.parent().map(|p| p.join("clock_state.json")),
            };
            let client = match EnterpriseClient::new(cfg.clone()) {
                Ok(c) => c,
                Err(e) => return print_err(&e),
            };
            match client.activate_seat(label) {
                Ok(val) => {
                    if cfg.tenant_id.is_empty() {
                        if let Some(tid) = val
                            .get("license")
                            .and_then(|l| l.get("tenant_id"))
                            .and_then(Value::as_str)
                        {
                            cfg.tenant_id = tid.to_string();
                        }
                    }
                    if let Err(e) = cfg.save(&cfg_path) {
                        return print_err(&format!(
                            "seat activated but failed to save config: {e}"
                        ));
                    }
                    let mut out = val;
                    if let Some(obj) = out.as_object_mut() {
                        obj.insert(
                            "config_path".to_string(),
                            json!(cfg_path.display().to_string()),
                        );
                    }
                    print_json_ok(&out)
                }
                Err(e) => print_err(&e),
            }
        }
        "status" => {
            let cfg_path = opts
                .config_path
                .clone()
                .or_else(|| opts.enterprise_config_path.clone())
                .unwrap_or_else(default_enterprise_config_path);
            let telemetry = collect_telemetry(opts.strict_anti_re);
            let mut out = json!({
                "version": env!("CARGO_PKG_VERSION"),
                "config_path": cfg_path.display().to_string(),
                "configured": cfg_path.exists(),
                "telemetry": telemetry,
            });
            if cfg_path.exists() {
                match ClientConfig::load(&cfg_path) {
                    Ok(cfg) => {
                        let cfg_json = serde_json::to_value(&cfg).unwrap_or(Value::Null);
                        out["config"] = sanitize_json_secrets(&cfg_json);
                        match EnterpriseClient::new(cfg) {
                            Ok(client) => match client.usage() {
                                Ok(usage) => {
                                    out["server_reachable"] = json!(true);
                                    out["usage"] = usage;
                                }
                                Err(e) => {
                                    out["server_reachable"] = json!(false);
                                    out["server_error"] = json!(e);
                                }
                            },
                            Err(e) => {
                                out["server_reachable"] = json!(false);
                                out["config_error"] = json!(e);
                            }
                        }
                    }
                    Err(e) => {
                        out["config_error"] = json!(e);
                    }
                }
            }
            print_json_ok(&out)
        }
        "quote" => {
            let Some(op_str) = opts.operation.as_deref() else {
                return print_err("Missing --operation <snippet|standard_scan|security_audit|compliance_report|mcp_report>");
            };
            let Some(op) = ScanOperation::from_str(op_str) else {
                return print_err(&format!("Invalid --operation '{op_str}'"));
            };
            let plan_str = opts.plan.as_deref().unwrap_or("pay_as_you_go");
            let Some(plan) = PlanTier::from_str(plan_str) else {
                return print_err(&format!("Invalid --plan '{plan_str}'"));
            };
            let files = opts.files.unwrap_or(0);
            let loc = opts.loc.unwrap_or(0);
            let categories = opts.categories.unwrap_or(1);
            if let Some(server) = opts.server_url.as_deref() {
                let client = match build_public_client(server) {
                    Ok(c) => c,
                    Err(e) => return print_err(&e),
                };
                match client.request_quote(plan, op, files, loc, categories) {
                    Ok(q) => print_json_ok(&serde_json::to_value(&q).unwrap_or(Value::Null)),
                    Err(e) => print_err(&e),
                }
            } else {
                let q = estimate_scan_quote(plan, op, files, loc, categories);
                print_json_ok(&serde_json::to_value(&q).unwrap_or(Value::Null))
            }
        }
        "usage" => {
            let client = match load_enterprise_client(opts) {
                Ok(c) => c,
                Err(e) => return print_err(&e),
            };
            match client.usage() {
                Ok(val) => print_json_ok(&val),
                Err(e) => print_err(&e),
            }
        }
        "invoice" => {
            let client = match load_enterprise_client(opts) {
                Ok(c) => c,
                Err(e) => return print_err(&e),
            };
            match client.invoice() {
                Ok(val) => write_optional_json_out(&val, opts.out_path.as_deref()),
                Err(e) => print_err(&e),
            }
        }
        "invoices" => {
            let client = match load_enterprise_client(opts) {
                Ok(c) => c,
                Err(e) => return print_err(&e),
            };
            match client.list_invoices() {
                Ok(val) => write_optional_json_out(&val, opts.out_path.as_deref()),
                Err(e) => print_err(&e),
            }
        }
        "credit-notes" => {
            let client = match load_enterprise_client(opts) {
                Ok(c) => c,
                Err(e) => return print_err(&e),
            };
            match client.list_credit_notes() {
                Ok(val) => write_optional_json_out(&val, opts.out_path.as_deref()),
                Err(e) => print_err(&e),
            }
        }
        "alerts" => {
            let (server, admin_key) = match require_admin_creds(opts) {
                Ok(v) => v,
                Err(e) => return print_err(&e),
            };
            match admin_list_alerts(server, admin_key) {
                Ok(val) => print_json_ok(&val),
                Err(e) => print_err(&e),
            }
        }
        "ledger" => {
            let (server, admin_key) = match require_admin_creds(opts) {
                Ok(v) => v,
                Err(e) => return print_err(&e),
            };
            match admin_get_ledger(server, admin_key) {
                Ok(val) => print_json_ok(&val),
                Err(e) => print_err(&e),
            }
        }
        "audit-export" => {
            let (server, admin_key) = match require_admin_creds(opts) {
                Ok(v) => v,
                Err(e) => return print_err(&e),
            };
            match admin_export_audit_ndjson(server, admin_key, opts.tenant_id.as_deref()) {
                Ok(ndjson) => {
                    if let Some(ref p) = opts.out_path {
                        if let Err(e) = write_file_atomic_secure(p, ndjson.as_bytes()) {
                            return print_err(&format!("failed to write {}: {e}", p.display()));
                        }
                    }
                    print!("{ndjson}");
                    if !ndjson.is_empty() && !ndjson.ends_with('\n') {
                        println!();
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => print_err(&e),
            }
        }
        "allowlist-add" => {
            let (server, admin_key) = match require_admin_creds(opts) {
                Ok(v) => v,
                Err(e) => return print_err(&e),
            };
            let Some(sha) = opts.sha256.as_deref() else {
                return print_err("Missing --sha256 <hex>");
            };
            match admin_add_allowlist(server, admin_key, sha, opts.label.as_deref()) {
                Ok(val) => print_json_ok(&val),
                Err(e) => print_err(&e),
            }
        }
        "allowlist" => handle_allowlist(positional, opts),
        "revoke" => {
            let (server, admin_key) = match require_admin_creds(opts) {
                Ok(v) => v,
                Err(e) => return print_err(&e),
            };
            let Some(license_id) = opts.license_id.as_deref() else {
                return print_err("Missing --license-id <id>");
            };
            match admin_revoke_license(server, admin_key, license_id, opts.reason.as_deref()) {
                Ok(val) => print_json_ok(&val),
                Err(e) => print_err(&e),
            }
        }
        "renew-license" => {
            let (server, admin_key) = match require_admin_creds(opts) {
                Ok(v) => v,
                Err(e) => return print_err(&e),
            };
            let Some(license_id) = opts.license_id.as_deref() else {
                return print_err("Missing --license-id <id>");
            };
            let extend_s = opts.extend_s.unwrap_or(30 * 24 * 3600);
            match admin_renew_license(server, admin_key, license_id, extend_s) {
                Ok(val) => print_json_ok(&val),
                Err(e) => print_err(&e),
            }
        }
        "verify-receipt" => {
            let Some(receipt_path) = opts.receipt_path.as_ref() else {
                return print_err("Missing --receipt <path>");
            };
            let Some(pubkey) = opts.server_pubkey.as_deref().or(opts.pubkey.as_deref()) else {
                return print_err("Missing --server-pubkey <hex>");
            };
            let raw = match fs::read_to_string(receipt_path) {
                Ok(s) => s,
                Err(e) => {
                    return print_err(&format!(
                        "failed to read receipt {}: {e}",
                        receipt_path.display()
                    ))
                }
            };
            let receipt: SignedScanReceipt = match serde_json::from_str(&raw) {
                Ok(r) => r,
                Err(e) => return print_err(&format!("invalid receipt JSON: {e}")),
            };
            match verify_scan_receipt(&receipt, pubkey) {
                Ok(valid) => {
                    let out = json!({
                        "valid": valid,
                        "receipt_id": receipt.receipt_id,
                        "permit_id": receipt.permit_id,
                        "tenant_id": receipt.tenant_id,
                        "operation": receipt.operation,
                        "billed_micro_usd": receipt.billed_micro_usd,
                        "watermark_id": receipt.watermark_id,
                        "report_sha256": receipt.report_sha256,
                    });
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&out).unwrap_or_else(|_| "{}".to_string())
                    );
                    if valid {
                        ExitCode::SUCCESS
                    } else {
                        ExitCode::FAILURE
                    }
                }
                Err(e) => print_err(&e),
            }
        }
        "offline-verify" => {
            let Some(license_path) = opts.license_json_path.as_ref() else {
                return print_err("Missing --license-json <path>");
            };
            let Some(pubkey) = opts.server_pubkey.as_deref().or(opts.pubkey.as_deref()) else {
                return print_err("Missing --server-pubkey <hex>");
            };
            let raw = match fs::read_to_string(license_path) {
                Ok(s) => s,
                Err(e) => {
                    return print_err(&format!(
                        "failed to read license {}: {e}",
                        license_path.display()
                    ))
                }
            };
            let license: LicenseRecord = match serde_json::from_str(&raw) {
                Ok(l) => l,
                Err(e) => return print_err(&format!("invalid license JSON: {e}")),
            };
            let now_s = match try_now_epoch_s() {
                Ok(t) => t,
                Err(e) => return print_err(&e),
            };
            let grace_s = opts.grace_s.unwrap_or(0);
            match verify_offline_license_with_grace(&license, pubkey, now_s, grace_s) {
                Ok(valid) => {
                    let out = json!({
                        "valid": valid,
                        "license_id": license.license_id,
                        "tenant_id": license.tenant_id,
                        "plan": license.plan,
                        "expires_at": license.expires_at,
                        "grace_s": grace_s,
                        "revoked": license.revoked,
                        "checked_at_epoch_s": now_s,
                    });
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&out).unwrap_or_else(|_| "{}".to_string())
                    );
                    if valid {
                        ExitCode::SUCCESS
                    } else {
                        ExitCode::FAILURE
                    }
                }
                Err(e) => print_err(&e),
            }
        }
        "scan-cancel" => {
            let Some(permit_id) = opts.permit_id.as_deref() else {
                return print_err("Missing --permit-id <id>");
            };
            let client = match load_enterprise_client(opts) {
                Ok(c) => c,
                Err(e) => return print_err(&e),
            };
            match client.cancel_scan(permit_id) {
                Ok(val) => print_json_ok(&val),
                Err(e) => print_err(&e),
            }
        }
        "jwks" => {
            let res = if let Some(server) = opts.server_url.as_deref() {
                build_public_client(server).and_then(|c| c.fetch_jwks())
            } else {
                load_enterprise_client(opts).and_then(|c| c.fetch_jwks())
            };
            match res {
                Ok(val) => print_json_ok(&val),
                Err(e) => print_err(&e),
            }
        }
        "rotate-keys" => {
            let (server, admin_key) = match require_admin_creds(opts) {
                Ok(v) => v,
                Err(e) => return print_err(&e),
            };
            let grace_s = opts.grace_s.unwrap_or(24 * 3600);
            match admin_rotate_signing_key(server, admin_key, grace_s) {
                Ok(val) => print_json_ok(&val),
                Err(e) => print_err(&e),
            }
        }
        "rotate-admin-key" => {
            let (server, admin_key) = match require_admin_creds(opts) {
                Ok(v) => v,
                Err(e) => return print_err(&e),
            };
            let grace_s = opts.grace_s.unwrap_or(0);
            match admin_rotate_admin_key(server, admin_key, opts.new_admin_key.as_deref(), grace_s)
            {
                Ok(val) => print_json_ok(&val),
                Err(e) => print_err(&e),
            }
        }
        "api-keys" => handle_api_keys(positional, opts),
        "tenants" => handle_tenants(positional, opts),
        "seats" => handle_seats(positional, opts),
        "payments" => handle_payments(positional, opts),
        "backup" => {
            let (server, admin_key) = match require_admin_creds(opts) {
                Ok(v) => v,
                Err(e) => return print_err(&e),
            };
            match admin_backup(server, admin_key, opts.label.as_deref()) {
                Ok(val) => write_optional_json_out(&val, opts.out_path.as_deref()),
                Err(e) => print_err(&e),
            }
        }
        "restore" => {
            let (server, admin_key) = match require_admin_creds(opts) {
                Ok(v) => v,
                Err(e) => return print_err(&e),
            };
            let Some(in_path) = opts.in_path.as_ref() else {
                return print_err("Missing --in <snapshot-name>");
            };
            let file_name = in_path.to_string_lossy();
            if file_name.contains('/') || file_name.contains('\\') || file_name.contains("..") {
                return print_err("Invalid backup snapshot filename (must be a plain filename)");
            }
            match admin_restore(server, admin_key, &file_name, opts.verify_only) {
                Ok(val) => print_json_ok(&val),
                Err(e) => print_err(&e),
            }
        }
        other => print_err(&format!("Unknown enterprise subcommand: {other}")),
    }
}

fn handle_allowlist(positional: &[String], opts: &CliOpts) -> ExitCode {
    let (server, admin_key) = match require_admin_creds(opts) {
        Ok(v) => v,
        Err(e) => return print_err(&e),
    };
    let action = positional.get(1).map(String::as_str).unwrap_or("list");
    match action {
        "list" => match admin_list_allowlist(server, admin_key) {
            Ok(val) => print_json_ok(&val),
            Err(e) => print_err(&e),
        },
        "add" => {
            let Some(sha) = opts.sha256.as_deref() else {
                return print_err("Missing --sha256 <hex>");
            };
            match admin_add_allowlist(server, admin_key, sha, opts.label.as_deref()) {
                Ok(val) => print_json_ok(&val),
                Err(e) => print_err(&e),
            }
        }
        "remove" | "rm" | "delete" => {
            let Some(sha) = opts.sha256.as_deref() else {
                return print_err("Missing --sha256 <hex>");
            };
            match admin_remove_allowlist(server, admin_key, sha) {
                Ok(val) => print_json_ok(&val),
                Err(e) => print_err(&e),
            }
        }
        other => print_err(&format!(
            "Unknown allowlist action '{other}' (use list|add|remove)"
        )),
    }
}

fn handle_api_keys(positional: &[String], opts: &CliOpts) -> ExitCode {
    let action = positional.get(1).map(String::as_str).unwrap_or("list");
    match action {
        "create" => {
            let role = opts.role.as_deref().unwrap_or("scanner");
            let label = opts.label.as_deref().unwrap_or("cli-api-key");
            if let (Some(server), Some(admin_key)) =
                (opts.server_url.as_deref(), opts.admin_key.as_deref())
            {
                match admin_create_api_key(
                    server,
                    admin_key,
                    opts.tenant_id.as_deref(),
                    role,
                    &opts.scopes,
                    label,
                    opts.ttl_s,
                ) {
                    Ok(val) => print_json_ok(&val),
                    Err(e) => print_err(&e),
                }
            } else {
                let client = match load_enterprise_client(opts) {
                    Ok(c) => c,
                    Err(e) => return print_err(&e),
                };
                match client.create_api_key(role, &opts.scopes, label, opts.ttl_s) {
                    Ok(val) => print_json_ok(&val),
                    Err(e) => print_err(&e),
                }
            }
        }
        "list" => {
            let client = match load_enterprise_client(opts) {
                Ok(c) => c,
                Err(e) => return print_err(&e),
            };
            match client.list_api_keys() {
                Ok(val) => print_json_ok(&val),
                Err(e) => print_err(&e),
            }
        }
        "revoke" | "delete" => {
            let Some(key_id) = opts.key_id.as_deref() else {
                return print_err("Missing --key-id <id>");
            };
            let client = match load_enterprise_client(opts) {
                Ok(c) => c,
                Err(e) => return print_err(&e),
            };
            match client.revoke_api_key(key_id) {
                Ok(val) => print_json_ok(&val),
                Err(e) => print_err(&e),
            }
        }
        other => print_err(&format!(
            "Unknown api-keys action '{other}' (use create|list|revoke)"
        )),
    }
}

fn handle_tenants(positional: &[String], opts: &CliOpts) -> ExitCode {
    let (server, admin_key) = match require_admin_creds(opts) {
        Ok(v) => v,
        Err(e) => return print_err(&e),
    };
    let action = positional.get(1).map(String::as_str).unwrap_or("list");
    match action {
        "list" => match admin_list_tenants(server, admin_key) {
            Ok(val) => print_json_ok(&val),
            Err(e) => print_err(&e),
        },
        "suspend" => {
            let Some(tid) = opts.tenant_id.as_deref() else {
                return print_err("Missing --tenant-id <id>");
            };
            match admin_suspend_tenant(server, admin_key, tid, opts.reason.as_deref()) {
                Ok(val) => print_json_ok(&val),
                Err(e) => print_err(&e),
            }
        }
        "resume" => {
            let Some(tid) = opts.tenant_id.as_deref() else {
                return print_err("Missing --tenant-id <id>");
            };
            match admin_resume_tenant(server, admin_key, tid) {
                Ok(val) => print_json_ok(&val),
                Err(e) => print_err(&e),
            }
        }
        "delete" => {
            let Some(tid) = opts.tenant_id.as_deref() else {
                return print_err("Missing --tenant-id <id>");
            };
            match admin_delete_tenant(server, admin_key, tid) {
                Ok(val) => print_json_ok(&val),
                Err(e) => print_err(&e),
            }
        }
        "set-plan" => {
            let Some(tid) = opts.tenant_id.as_deref() else {
                return print_err("Missing --tenant-id <id>");
            };
            let Some(plan_str) = opts.plan.as_deref() else {
                return print_err("Missing --plan <pay_as_you_go|starter|growth|enterprise>");
            };
            let Some(plan) = PlanTier::from_str(plan_str) else {
                return print_err(&format!("Invalid --plan '{plan_str}'"));
            };
            match admin_update_plan(
                server,
                admin_key,
                tid,
                plan,
                opts.max_seats,
                opts.included_scans,
            ) {
                Ok(val) => print_json_ok(&val),
                Err(e) => print_err(&e),
            }
        }
        "adjust-credits" => {
            let Some(tid) = opts.tenant_id.as_deref() else {
                return print_err("Missing --tenant-id <id>");
            };
            let delta = if let Some(d) = opts.delta_micro {
                d
            } else if let Some(usd) = opts.credits_usd.as_deref() {
                match parse_signed_usd_to_micro(usd) {
                    Ok(v) => v,
                    Err(e) => return print_err(&format!("Invalid --credits-usd '{usd}': {e}")),
                }
            } else {
                return print_err("Missing --delta-micro <n> or --credits-usd <amount>");
            };
            match admin_adjust_credits(
                server,
                admin_key,
                tid,
                delta,
                opts.reason.as_deref(),
                opts.idempotency_key.as_deref(),
            ) {
                Ok(val) => print_json_ok(&val),
                Err(e) => print_err(&e),
            }
        }
        other => print_err(&format!(
            "Unknown tenants action '{other}' (use list|suspend|resume|delete|set-plan|adjust-credits)"
        )),
    }
}

fn handle_seats(positional: &[String], opts: &CliOpts) -> ExitCode {
    let action = positional.get(1).map(String::as_str).unwrap_or("list");
    match action {
        "list" => {
            let (server, admin_key) = match require_admin_creds(opts) {
                Ok(v) => v,
                Err(e) => return print_err(&e),
            };
            match admin_list_seats(server, admin_key, opts.tenant_id.as_deref()) {
                Ok(val) => print_json_ok(&val),
                Err(e) => print_err(&e),
            }
        }
        "revoke" => {
            let Some(seat_id) = opts.seat_id.as_deref() else {
                return print_err("Missing --seat-id <id>");
            };
            if let (Some(server), Some(admin_key)) =
                (opts.server_url.as_deref(), opts.admin_key.as_deref())
            {
                match admin_revoke_seat(server, admin_key, seat_id, opts.reason.as_deref()) {
                    Ok(val) => print_json_ok(&val),
                    Err(e) => print_err(&e),
                }
            } else {
                let client = match load_enterprise_client(opts) {
                    Ok(c) => c,
                    Err(e) => return print_err(&e),
                };
                match client.revoke_own_seat(seat_id, opts.reason.as_deref()) {
                    Ok(val) => print_json_ok(&val),
                    Err(e) => print_err(&e),
                }
            }
        }
        "upgrade" => {
            let Some(sha) = opts.sha256.as_deref() else {
                return print_err("Missing --sha256 <new-binary-sha256>");
            };
            let client = match load_enterprise_client(opts) {
                Ok(c) => c,
                Err(e) => return print_err(&e),
            };
            match client.upgrade_seat_binary(sha) {
                Ok(val) => print_json_ok(&val),
                Err(e) => print_err(&e),
            }
        }
        other => print_err(&format!(
            "Unknown seats action '{other}' (use list|revoke|upgrade)"
        )),
    }
}

fn handle_payments(positional: &[String], opts: &CliOpts) -> ExitCode {
    let action = positional.get(1).map(String::as_str).unwrap_or("history");
    let currency = opts.currency.unwrap_or(Currency::Usd);
    let default_success = "https://example.com/anvarea/success";
    let default_cancel = "https://example.com/anvarea/cancel";

    match action {
        "checkout" => {
            let amount_micro = if let Some(m) = opts.amount_micro {
                m
            } else if let Some(usd) = opts.amount_usd.as_deref() {
                match parse_usd_to_micro_usd(usd) {
                    Ok(v) => v,
                    Err(e) => return print_err(&format!("Invalid --amount-usd '{usd}': {e}")),
                }
            } else {
                return print_err("Missing --amount-usd <amount> or --amount-micro <n>");
            };
            let client = match load_enterprise_client(opts) {
                Ok(c) => c,
                Err(e) => return print_err(&e),
            };
            match client.create_wallet_checkout(
                amount_micro,
                currency,
                opts.success_url.as_deref().unwrap_or(default_success),
                opts.cancel_url.as_deref().unwrap_or(default_cancel),
                opts.idempotency_key.as_deref(),
            ) {
                Ok(val) => print_json_ok(&val),
                Err(e) => print_err(&e),
            }
        }
        "scan-checkout" => {
            let Some(op_str) = opts.operation.as_deref() else {
                return print_err("Missing --operation <op>");
            };
            let Some(op) = ScanOperation::from_str(op_str) else {
                return print_err(&format!("Invalid --operation '{op_str}'"));
            };
            let files = opts.files.unwrap_or(1);
            let loc = opts.loc.unwrap_or(0);
            let categories = opts.categories.unwrap_or(8);
            let client = match load_enterprise_client(opts) {
                Ok(c) => c,
                Err(e) => return print_err(&e),
            };
            match client.create_scan_checkout(
                op,
                files,
                loc,
                categories,
                currency,
                opts.success_url.as_deref().unwrap_or(default_success),
                opts.cancel_url.as_deref().unwrap_or(default_cancel),
                opts.idempotency_key.as_deref(),
            ) {
                Ok(val) => print_json_ok(&val),
                Err(e) => print_err(&e),
            }
        }
        "history" => {
            let client = match load_enterprise_client(opts) {
                Ok(c) => c,
                Err(e) => return print_err(&e),
            };
            match client.payment_history() {
                Ok(mut val) => {
                    if let Some(lim) = opts.limit {
                        if let Some(arr) = val.get_mut("payments").and_then(Value::as_array_mut) {
                            arr.truncate(lim);
                        }
                    }
                    print_json_ok(&val)
                }
                Err(e) => print_err(&e),
            }
        }
        "entitlements" => {
            let client = match load_enterprise_client(opts) {
                Ok(c) => c,
                Err(e) => return print_err(&e),
            };
            match client.list_entitlements() {
                Ok(val) => print_json_ok(&val),
                Err(e) => print_err(&e),
            }
        }
        "auto-recharge" => {
            let sub = positional.get(2).map(String::as_str).unwrap_or("get");
            let client = match load_enterprise_client(opts) {
                Ok(c) => c,
                Err(e) => return print_err(&e),
            };
            match sub {
                "get" => match client.get_auto_recharge() {
                    Ok(val) => print_json_ok(&val),
                    Err(e) => print_err(&e),
                },
                "set" => {
                    let body = json!({
                        "enabled": opts.enabled.unwrap_or(false),
                        "threshold_micro_usd": opts.threshold_micro.unwrap_or(0),
                        "recharge_amount_micro_usd": opts.recharge_micro.unwrap_or(0),
                        "max_monthly_micro_usd": opts.max_monthly_micro.unwrap_or(0),
                        "payment_method_id": opts.payment_method_id.clone(),
                    });
                    match client.set_auto_recharge(&body) {
                        Ok(val) => print_json_ok(&val),
                        Err(e) => print_err(&e),
                    }
                }
                "trigger" => match client.trigger_auto_recharge(opts.idempotency_key.as_deref()) {
                    Ok(val) => print_json_ok(&val),
                    Err(e) => print_err(&e),
                },
                other => print_err(&format!(
                    "Unknown auto-recharge action '{other}' (use get|set|trigger)"
                )),
            }
        }
        "refund" => {
            let Some(payment_id) = opts.payment_id.as_deref() else {
                return print_err("Missing --payment-id <id>");
            };
            let client = match load_enterprise_client(opts) {
                Ok(c) => c,
                Err(e) => return print_err(&e),
            };
            match client.request_refund(
                payment_id,
                opts.amount_micro,
                opts.reason.as_deref().unwrap_or("customer_request"),
                opts.idempotency_key.as_deref(),
            ) {
                Ok(val) => print_json_ok(&val),
                Err(e) => print_err(&e),
            }
        }
        "dispute" => {
            let (server, admin_key) = match require_admin_creds(opts) {
                Ok(v) => v,
                Err(e) => return print_err(&e),
            };
            let Some(payment_id) = opts.payment_id.as_deref() else {
                return print_err("Missing --payment-id <id>");
            };
            let resolve_won = match opts.action.as_deref().unwrap_or("open") {
                "open" => None,
                "win" => Some(true),
                "lose" => Some(false),
                other => {
                    return print_err(&format!(
                        "Invalid --action '{other}' (use open|win|lose)"
                    ))
                }
            };
            match admin_record_dispute(
                server,
                admin_key,
                payment_id,
                opts.reason.as_deref(),
                resolve_won,
            ) {
                Ok(val) => print_json_ok(&val),
                Err(e) => print_err(&e),
            }
        }
        "webhook-test" => {
            let Some(payload_file) = opts.payload_file.as_ref() else {
                return print_err("Missing --payload-file <path>");
            };
            let Some(secret) = opts.secret.as_deref() else {
                return print_err("Missing --secret <webhook-secret>");
            };
            let raw_body = match fs::read(payload_file) {
                Ok(b) => b,
                Err(e) => {
                    return print_err(&format!(
                        "failed to read {}: {e}",
                        payload_file.display()
                    ))
                }
            };
            let ts = match try_now_epoch_s() {
                Ok(t) => t,
                Err(e) => return print_err(&e),
            };
            let mut signed_msg = format!("{ts}.").into_bytes();
            signed_msg.extend_from_slice(&raw_body);
            let sig_hex = hex_encode(&hmac_sha256(secret.as_bytes(), &signed_msg));
            let header = format!("t={ts},v1={sig_hex}");
            if let Some(target_url) = opts.url.as_deref().or(opts.server_url.as_deref()) {
                match send_signed_webhook_raw(target_url, &header, &raw_body) {
                    Ok((status, resp_bytes)) => {
                        let parsed: Value = serde_json::from_slice(&resp_bytes)
                            .unwrap_or_else(|_| json!({ "raw": String::from_utf8_lossy(&resp_bytes) }));
                        print_json_ok(&json!({
                            "status": status,
                            "timestamp": ts,
                            "response": parsed,
                        }))
                    }
                    Err(e) => print_err(&e),
                }
            } else {
                print_json_ok(&json!({
                    "timestamp": ts,
                    "stripe_signature": header,
                    "payload_bytes": raw_body.len(),
                }))
            }
        }
        other => print_err(&format!(
            "Unknown payments action '{other}' (use checkout|scan-checkout|history|entitlements|auto-recharge|refund|dispute|webhook-test)"
        )),
    }
}

fn load_enterprise_client(opts: &CliOpts) -> Result<EnterpriseClient, String> {
    let cfg_path = opts
        .config_path
        .clone()
        .or_else(|| opts.enterprise_config_path.clone())
        .unwrap_or_else(default_enterprise_config_path);
    let mut cfg = ClientConfig::load(&cfg_path)?;
    if opts.strict_anti_re {
        cfg.strict_anti_re = true;
    }
    EnterpriseClient::new(cfg)
}

fn write_optional_json_out(val: &Value, out_path: Option<&Path>) -> ExitCode {
    let rendered = serde_json::to_string_pretty(val).unwrap_or_else(|_| "{}".to_string());
    if let Some(p) = out_path {
        if let Err(err) = write_output_file(p, &rendered) {
            return print_err(&format!("Failed to write --out {}: {err}", p.display()));
        }
    }
    println!("{rendered}");
    ExitCode::SUCCESS
}

fn print_json_ok(val: &Value) -> ExitCode {
    println!(
        "{}",
        serde_json::to_string_pretty(val).unwrap_or_else(|_| "{}".to_string())
    );
    ExitCode::SUCCESS
}

fn print_err(msg: &str) -> ExitCode {
    eprintln!("Error: {msg}");
    ExitCode::FAILURE
}

fn write_output_file(path: &Path, content: &str) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let mut file = fs::File::create(path)?;
    file.write_all(content.as_bytes())?;
    file.flush()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|v| (*v).to_string()).collect()
    }

    #[test]
    fn help_and_version_not_hijacked_by_values_or_double_dash() {
        assert!(matches!(parse_args(&s(&[])), Ok(ParseOutcome::Help)));
        assert!(matches!(
            parse_args(&s(&["--help"])),
            Ok(ParseOutcome::Help)
        ));
        assert!(matches!(parse_args(&s(&["-V"])), Ok(ParseOutcome::Version)));

        let parsed =
            parse_args(&s(&["snippet", "a.rs", "--code", "--help"])).expect("parse snippet");
        match parsed {
            ParseOutcome::Run {
                command,
                positional,
                opts,
            } => {
                assert_eq!(command, "snippet");
                assert_eq!(positional, vec!["a.rs"]);
                assert_eq!(opts.inline_code.as_deref(), Some("--help"));
            }
            _ => panic!("expected Run"),
        }

        let after_dd = parse_args(&s(&["scan", "--", "-V"])).expect("parse after --");
        match after_dd {
            ParseOutcome::Run {
                command,
                positional,
                ..
            } => {
                assert_eq!(command, "scan");
                assert_eq!(positional, vec!["-V"]);
            }
            _ => panic!("expected Run"),
        }
    }

    #[test]
    fn json_optional_path_and_strict_numeric_validation() {
        let j_stdout = parse_args(&s(&["scan", ".", "--json"])).expect("json flag");
        match j_stdout {
            ParseOutcome::Run { opts, .. } => {
                assert!(opts.json_flag);
                assert!(opts.json_out.is_none());
            }
            _ => panic!("expected Run"),
        }

        let j_file = parse_args(&s(&["scan", ".", "--json", "out.json"])).expect("json file");
        match j_file {
            ParseOutcome::Run { opts, .. } => {
                assert!(!opts.json_flag);
                assert_eq!(opts.json_out, Some(PathBuf::from("out.json")));
            }
            _ => panic!("expected Run"),
        }

        assert!(parse_args(&s(&["scan", ".", "--port", "99999"])).is_err());
        assert!(parse_args(&s(&["scan", ".", "--max-samples", "0"])).is_err());
        assert!(parse_args(&s(&["scan", ".", "--max-file-kb", "abc"])).is_err());
        assert!(parse_args(&s(&["scan", ".", "--cache-limit", "10"])).is_err());
        assert!(parse_args(&s(&["server", "--tax-bps", "10001"])).is_err());

        let huge_kb = parse_args(&s(&["scan", ".", "--max-file-kb", "18446744073709551615"]))
            .expect("saturating mul");
        match huge_kb {
            ParseOutcome::Run { opts, .. } => {
                assert_eq!(opts.scan_cfg.max_file_bytes, u64::MAX);
            }
            _ => panic!("expected Run"),
        }
    }

    #[test]
    fn parses_new_server_diff_rulepack_and_signed_usd_flags() {
        let srv = parse_args(&s(&[
            "server",
            "--public-metrics",
            "--trusted-proxy",
            "127.0.0.1",
            "--cors-origin",
            "https://app.example.com",
            "--hsts",
            "--structured-logs",
            "--payment-mode",
            "test",
            "--currency",
            "EUR",
            "--tax-bps",
            "2000",
        ]))
        .expect("parse server");
        match srv {
            ParseOutcome::Run { opts, .. } => {
                assert!(opts.public_metrics);
                assert!(opts.enable_hsts);
                assert!(opts.structured_logs);
                assert_eq!(opts.trusted_proxies.len(), 1);
                assert_eq!(opts.cors_origins, vec!["https://app.example.com"]);
                assert_eq!(opts.payment_mode, Some(PaymentMode::Test));
                assert_eq!(opts.currency, Some(Currency::Eur));
                assert_eq!(opts.tax_bps, Some(2000));
            }
            _ => panic!("expected Run"),
        }

        let gui = parse_args(&s(&[
            "gui",
            ".",
            "--allow-root",
            "/workspace/a",
            "--allow-root",
            "/workspace/b",
            "--auth-token",
            "tok_test_123456",
        ]))
        .expect("parse gui");
        match gui {
            ParseOutcome::Run { command, opts, .. } => {
                assert_eq!(command, "gui");
                assert_eq!(
                    opts.gui_allow_roots,
                    vec![PathBuf::from("/workspace/a"), PathBuf::from("/workspace/b")]
                );
                assert_eq!(opts.gui_auth_token.as_deref(), Some("tok_test_123456"));
            }
            _ => panic!("expected Run"),
        }
        assert!(parse_args(&s(&["gui", ".", "--auth-token", "   "])).is_err());

        assert_eq!(
            parse_signed_usd_to_micro("-2.50").expect("neg usd"),
            -2_500_000
        );
        assert_eq!(
            parse_signed_usd_to_micro("1.25").expect("pos usd"),
            1_250_000
        );
        assert_eq!(truncate_excerpt("hello 世界", 8), "hello ");
    }

    #[test]
    fn baseline_and_snippet_report_helpers_work() {
        let hit = TriggeredRule {
            id: "LOG-CORE-020".to_string(),
            category: Category::LogicBugsFlaws,
            tier: Tier::Core,
            severity: Severity::High,
            lang_group: LangGroup::Rust,
            pattern: r"\.unwrap\(\)".to_string(),
            case_insensitive: false,
            message: "unwrap".to_string(),
            count: 1,
            samples: vec![anvarea::MatchSample {
                file: "src/a.rs".to_string(),
                line: 3,
                snippet: "Some(1).unwrap()".to_string(),
            }],
        };
        let rep = build_snippet_report("src/a.rs", 160_000, 1, &[hit]);
        assert_eq!(rep.triggered_rules_count, 1);
        assert_eq!(rep.total_matches, 1);
        assert_eq!(rep.severity_counts.get("high").copied(), Some(1));
        assert!(format_sarif(&rep).expect("sarif").contains("LOG-CORE-020"));
        assert!(format_compact(&rep).contains("src/a.rs:3"));
        assert!(format_markdown(&rep).contains("LOG-CORE-020"));
    }
}
