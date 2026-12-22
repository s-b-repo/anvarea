use anvarea::{
    admin_add_allowlist, admin_add_credits, admin_create_tenant, admin_get_ledger,
    admin_list_alerts, admin_revoke_license, build_rules_checked, build_support_bundle,
    collect_telemetry, discover_files, embed_watermark, enforce_anti_re, estimate_scan_quote,
    export_rules_ndjson, format_compact, format_markdown, format_pretty, format_sarif,
    format_security_audit_markdown, format_security_audit_pretty, format_security_audit_sarif,
    format_support_bundle_markdown, generate_compliance_report, parse_usd_to_micro_usd,
    run_security_audit, sanitize_json_secrets, serve_enterprise, serve_gui, sha256_hex,
    should_use_color, verify_scan_receipt, AuditEngine, BuildOptions, Category, ClientConfig,
    ComplianceFramework, EnterpriseClient, GuiOptions, LangGroup, McpServer, OutputFormat,
    PlanTier, ReportFormat, ReportOptions, ScanCompletionPayload, ScanConfig, ScanOperation,
    ServerConfig, Severity, SignedScanReceipt, Tier, TierFilter,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

fn print_help() {
    println!(
        "anvarea v{} — Enterprise 160,000-pattern multi-language Rust static & security audit framework

USAGE:
  anvarea <COMMAND> [OPTIONS]

COMMANDS:
  scan [PATH]               Scan a repository or directory (default: current directory)
  security-audit [PATH]     Run OWASP Top 10 + CWE security audit & repository posture report
  report [PATH]             Generate compliance report (SOC 2, ISO 27001, PCI-DSS, HIPAA, NIST, Executive)
  snippet <FILENAME>        Audit code from --code or stdin using language for FILENAME
  explain <RULE-ID>         Inspect a rule's full regex, scope, language, and rationale
  search <QUERY>            Search across all 160,000 rules by keyword/category/language
  mcp                       Start native Model Context Protocol (MCP) JSON-RPC stdio server (14 tools)
  gui [PATH]                Launch modernized interactive web GUI (default: 127.0.0.1:8765)
  server                    Run Enterprise Ed25519 billing, licensing & anti-piracy server
  enterprise <SUBCOMMAND>   Manage tenants, seats, quotes, usage, invoices, ledger & receipts
  integrity                 Collect Anti-RE telemetry, binary SHA-256 & rule Merkle root
  support-bundle            Generate sanitized diagnostic support bundle (JSON or Markdown)
  init [PATH]               Create starter .anvareaignore and print CI / MCP quickstart
  validate                  Compile all 160,000 linear-time regex rules to verify validity
  export <OUT.ndjson>       Stream all generated rules to NDJSON
  stats                     Print rule distribution by category, severity, and language
  list-languages            List all 44 supported language groups

ENTERPRISE SUBCOMMANDS:
  enterprise init-tenant    --server <url> --admin-key <key> --name <org> --plan <plan> --credits-usd <amt> --max-seats <n>
  enterprise add-credits    --server <url> --admin-key <key> --tenant-id <id> --credits-usd <amt>
  enterprise activate       --server <url> --api-key <key> --license-id <id> --server-pubkey <hex> [--tenant-id <id>] [--label <lbl>] [--config <path>]
  enterprise status         [--config <path>]
  enterprise quote          --operation <op> --files <n> --loc <n> [--categories <n>] [--plan <plan>] [--server <url>]
  enterprise usage          [--config <path>]
  enterprise invoice        [--config <path>] [--out <path>]
  enterprise alerts         --server <url> --admin-key <key>
  enterprise ledger         --server <url> --admin-key <key>
  enterprise allowlist-add  --server <url> --admin-key <key> --sha256 <hex> [--label <lbl>]
  enterprise revoke         --server <url> --admin-key <key> --license-id <id> [--reason <text>]
  enterprise verify-receipt --receipt <path> --server-pubkey <hex>

COMMON OPTIONS:
  --tier <all|core|expanded>    Rule tier filter (default: all)
  --category <name>             Filter category:
                                  security-secrets | logic-bugs-flaws | error-swallowing |
                                  suppressions-allows | performance-resources |
                                  code-quality-maintainability | concurrency-memory-safety |
                                  i18n-text-patterns
  --lang <group>                Filter to a language group (repeatable, e.g. --lang rust --lang ts)
  --min-severity <level>        Minimum severity: critical | high | medium | low | info
  --fail-on <level>             Exit with code 2 if any match meets severity threshold (CI gate)
  --format <fmt>                scan/audit: pretty|compact|json|sarif|markdown
                                report: markdown|html|json|sarif|csv | support-bundle: json|markdown
  --framework <fw>              report framework: soc2|iso27001|pci-dss|hipaa|nist|executive
  --org <NAME>                  Organization name embedded in compliance report
  --watermark <ID>              Forensic watermark ID for compliance report
  --out <PATH>                  Write formatted report/invoice/bundle to file
  --json [PATH]                 Write JSON report to file (on scan/audit) or JSON stdout (on integrity)
  --sarif <PATH>                Write SARIF 2.1.0 report to file
  --exclude <PATTERN>           Exclude path substring/directory (repeatable; also reads .anvareaignore)
  --custom-rules <FILE.ndjson>  Load additional user-defined NDJSON rules
  --max-samples <N>             Max file:line samples kept per rule (default: 5)
  --max-file-kb <N>             Skip files larger than N KB (default: 512)
  --cache-limit <N>             Bounded compiled Regex cache size (default: 1024)
  --top <N>                     Max core findings shown in pretty output (default: 25)
  --code <STRING>               Inline source string for `snippet` command
  --host <ADDR>                 Bind address for `gui` (default: 127.0.0.1)
  --port <PORT>                 Port for `gui` (default: 8765)
  --no-open                     Do not auto-open browser on `gui` start
  --enterprise-server <URL>     Enterprise server URL for `gui`
  --enterprise-config <PATH>    Enterprise client config for metered `scan`/`security-audit`/`report`/`gui`/`support-bundle`
  --receipt-out <PATH>          Persist Ed25519-signed ScanReceipt JSON from metered scan/audit/report
  --strict-anti-re              Enforce strict Anti-RE policy (block on debugger/preload/tamper)
  --strict                      Strict mode flag for `integrity`
  --bind <ADDR>                 Bind address for `server` (default: 127.0.0.1:8890)
  --data-dir <DIR>              Data directory for `server` (default: ./anvarea-server-data)
  --require-binary-allowlist    Enforce SHA-256 binary allowlist on `server`
  --no-git                      Walk filesystem directly instead of using git ls-files
  --no-color                    Disable ANSI colors
  -h, --help                    Show this help
  -V, --version                 Show version",
        env!("CARGO_PKG_VERSION")
    );
}

#[derive(Default)]
struct CliOpts {
    build_opts: BuildOptions,
    scan_cfg: ScanConfig,
    raw_format: Option<String>,
    out_path: Option<PathBuf>,
    json_out: Option<PathBuf>,
    json_flag: bool,
    sarif_out: Option<PathBuf>,
    fail_on: Option<Severity>,
    inline_code: Option<String>,
    no_color: bool,
    top_n: usize,
    gui_host: String,
    gui_port: u16,
    gui_open: bool,
    enterprise_server_url: Option<String>,
    enterprise_config_path: Option<PathBuf>,
    receipt_out: Option<PathBuf>,
    strict_anti_re: bool,
    // Enterprise server / admin / client options
    bind_addr: String,
    data_dir: PathBuf,
    admin_key: Option<String>,
    require_binary_allowlist: bool,
    server_url: Option<String>,
    tenant_name: Option<String>,
    tenant_id: Option<String>,
    plan: Option<String>,
    credits_usd: Option<String>,
    max_seats: Option<usize>,
    api_key: Option<String>,
    license_id: Option<String>,
    server_pubkey: Option<String>,
    label: Option<String>,
    config_path: Option<PathBuf>,
    operation: Option<String>,
    files: Option<usize>,
    loc: Option<usize>,
    categories: Option<usize>,
    sha256: Option<String>,
    reason: Option<String>,
    receipt_path: Option<PathBuf>,
    // Report / support bundle options
    framework: Option<String>,
    watermark: Option<String>,
    org: Option<String>,
    notes: Option<String>,
}

fn default_enterprise_config_path() -> PathBuf {
    if let Ok(home) = env::var("HOME") {
        PathBuf::from(home).join(".config/anvarea/enterprise.json")
    } else {
        PathBuf::from(".anvarea/enterprise.json")
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || args.iter().any(|a| a == "-h" || a == "--help") {
        print_help();
        return ExitCode::SUCCESS;
    }
    if args.iter().any(|a| a == "-V" || a == "--version") {
        println!("anvarea {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }

    let command = args[0].as_str();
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

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--tier" => {
                i += 1;
                match args.get(i).and_then(|v| TierFilter::parse(v)) {
                    Some(tf) => opts.build_opts.tier = tf,
                    None => {
                        eprintln!("Invalid or missing value for --tier (use all|core|expanded)");
                        return ExitCode::FAILURE;
                    }
                }
            }
            "--category" => {
                i += 1;
                match args.get(i).and_then(|v| Category::parse(v)) {
                    Some(cat) => opts.build_opts.category = Some(cat),
                    None => {
                        eprintln!("Invalid or missing value for --category");
                        return ExitCode::FAILURE;
                    }
                }
            }
            "--lang" => {
                i += 1;
                match args.get(i).and_then(|v| LangGroup::parse(v)) {
                    Some(lg) => opts.scan_cfg.lang_filter.push(lg),
                    None => {
                        eprintln!("Unknown language group for --lang (run `anvarea list-languages`)");
                        return ExitCode::FAILURE;
                    }
                }
            }
            "--min-severity" => {
                i += 1;
                match args.get(i).and_then(|v| Severity::parse(v)) {
                    Some(sev) => opts.scan_cfg.min_severity = sev,
                    None => {
                        eprintln!("Invalid value for --min-severity (critical|high|medium|low|info)");
                        return ExitCode::FAILURE;
                    }
                }
            }
            "--fail-on" => {
                i += 1;
                match args.get(i).and_then(|v| Severity::parse(v)) {
                    Some(sev) => opts.fail_on = Some(sev),
                    None => {
                        eprintln!("Invalid value for --fail-on (critical|high|medium|low|info)");
                        return ExitCode::FAILURE;
                    }
                }
            }
            "--format" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("Missing value for --format");
                    return ExitCode::FAILURE;
                };
                opts.raw_format = Some(val.clone());
            }
            "--out" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("Missing value for --out");
                    return ExitCode::FAILURE;
                };
                opts.out_path = Some(PathBuf::from(val));
            }
            "--json" => {
                if command == "integrity" {
                    opts.json_flag = true;
                } else {
                    i += 1;
                    let Some(val) = args.get(i) else {
                        eprintln!("Missing value for --json");
                        return ExitCode::FAILURE;
                    };
                    opts.json_out = Some(PathBuf::from(val));
                }
            }
            "--sarif" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("Missing value for --sarif");
                    return ExitCode::FAILURE;
                };
                opts.sarif_out = Some(PathBuf::from(val));
            }
            "--exclude" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("Missing value for --exclude");
                    return ExitCode::FAILURE;
                };
                opts.scan_cfg.exclude_patterns.push(val.clone());
            }
            "--custom-rules" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("Missing value for --custom-rules");
                    return ExitCode::FAILURE;
                };
                opts.build_opts.custom_rules_path = Some(PathBuf::from(val));
            }
            "--max-samples" => {
                i += 1;
                if let Some(val) = args.get(i).and_then(|v| v.parse::<usize>().ok()) {
                    opts.scan_cfg.max_samples_per_rule = val.max(1);
                }
            }
            "--max-file-kb" => {
                i += 1;
                if let Some(val) = args.get(i).and_then(|v| v.parse::<u64>().ok()) {
                    opts.scan_cfg.max_file_bytes = val.max(1) * 1024;
                }
            }
            "--cache-limit" => {
                i += 1;
                if let Some(val) = args.get(i).and_then(|v| v.parse::<usize>().ok()) {
                    opts.scan_cfg.regex_cache_limit = val.max(64);
                }
            }
            "--top" => {
                i += 1;
                if let Some(val) = args.get(i).and_then(|v| v.parse::<usize>().ok()) {
                    opts.top_n = val.max(1);
                }
            }
            "--code" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("Missing value for --code");
                    return ExitCode::FAILURE;
                };
                opts.inline_code = Some(val.clone());
            }
            "--host" => {
                i += 1;
                if let Some(val) = args.get(i) {
                    opts.gui_host = val.clone();
                }
            }
            "--port" => {
                i += 1;
                if let Some(val) = args.get(i).and_then(|v| v.parse::<u16>().ok()) {
                    opts.gui_port = val;
                }
            }
            "--no-open" => opts.gui_open = false,
            "--no-git" => opts.scan_cfg.use_git_ls_files = false,
            "--no-color" => opts.no_color = true,
            "--strict" | "--strict-anti-re" => opts.strict_anti_re = true,
            "--require-binary-allowlist" => opts.require_binary_allowlist = true,
            "--bind" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("Missing value for --bind");
                    return ExitCode::FAILURE;
                };
                opts.bind_addr = val.clone();
            }
            "--data-dir" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("Missing value for --data-dir");
                    return ExitCode::FAILURE;
                };
                opts.data_dir = PathBuf::from(val);
            }
            "--admin-key" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("Missing value for --admin-key");
                    return ExitCode::FAILURE;
                };
                opts.admin_key = Some(val.clone());
            }
            "--server" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("Missing value for --server");
                    return ExitCode::FAILURE;
                };
                opts.server_url = Some(val.clone());
            }
            "--enterprise-server" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("Missing value for --enterprise-server");
                    return ExitCode::FAILURE;
                };
                opts.enterprise_server_url = Some(val.clone());
            }
            "--enterprise-config" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("Missing value for --enterprise-config");
                    return ExitCode::FAILURE;
                };
                opts.enterprise_config_path = Some(PathBuf::from(val));
            }
            "--config" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("Missing value for --config");
                    return ExitCode::FAILURE;
                };
                opts.config_path = Some(PathBuf::from(val));
            }
            "--receipt-out" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("Missing value for --receipt-out");
                    return ExitCode::FAILURE;
                };
                opts.receipt_out = Some(PathBuf::from(val));
            }
            "--receipt" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("Missing value for --receipt");
                    return ExitCode::FAILURE;
                };
                opts.receipt_path = Some(PathBuf::from(val));
            }
            "--name" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("Missing value for --name");
                    return ExitCode::FAILURE;
                };
                opts.tenant_name = Some(val.clone());
            }
            "--tenant-id" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("Missing value for --tenant-id");
                    return ExitCode::FAILURE;
                };
                opts.tenant_id = Some(val.clone());
            }
            "--plan" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("Missing value for --plan");
                    return ExitCode::FAILURE;
                };
                opts.plan = Some(val.clone());
            }
            "--credits-usd" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("Missing value for --credits-usd");
                    return ExitCode::FAILURE;
                };
                opts.credits_usd = Some(val.clone());
            }
            "--max-seats" => {
                i += 1;
                match args.get(i).and_then(|v| v.parse::<usize>().ok()) {
                    Some(n) => opts.max_seats = Some(n),
                    None => {
                        eprintln!("Invalid or missing value for --max-seats");
                        return ExitCode::FAILURE;
                    }
                }
            }
            "--api-key" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("Missing value for --api-key");
                    return ExitCode::FAILURE;
                };
                opts.api_key = Some(val.clone());
            }
            "--license-id" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("Missing value for --license-id");
                    return ExitCode::FAILURE;
                };
                opts.license_id = Some(val.clone());
            }
            "--server-pubkey" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("Missing value for --server-pubkey");
                    return ExitCode::FAILURE;
                };
                opts.server_pubkey = Some(val.clone());
            }
            "--label" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("Missing value for --label");
                    return ExitCode::FAILURE;
                };
                opts.label = Some(val.clone());
            }
            "--operation" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("Missing value for --operation");
                    return ExitCode::FAILURE;
                };
                opts.operation = Some(val.clone());
            }
            "--files" => {
                i += 1;
                match args.get(i).and_then(|v| v.parse::<usize>().ok()) {
                    Some(n) => opts.files = Some(n),
                    None => {
                        eprintln!("Invalid or missing value for --files");
                        return ExitCode::FAILURE;
                    }
                }
            }
            "--loc" => {
                i += 1;
                match args.get(i).and_then(|v| v.parse::<usize>().ok()) {
                    Some(n) => opts.loc = Some(n),
                    None => {
                        eprintln!("Invalid or missing value for --loc");
                        return ExitCode::FAILURE;
                    }
                }
            }
            "--categories" => {
                i += 1;
                match args.get(i).and_then(|v| v.parse::<usize>().ok()) {
                    Some(n) => opts.categories = Some(n),
                    None => {
                        eprintln!("Invalid or missing value for --categories");
                        return ExitCode::FAILURE;
                    }
                }
            }
            "--sha256" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("Missing value for --sha256");
                    return ExitCode::FAILURE;
                };
                opts.sha256 = Some(val.clone());
            }
            "--reason" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("Missing value for --reason");
                    return ExitCode::FAILURE;
                };
                opts.reason = Some(val.clone());
            }
            "--framework" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("Missing value for --framework");
                    return ExitCode::FAILURE;
                };
                opts.framework = Some(val.clone());
            }
            "--watermark" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("Missing value for --watermark");
                    return ExitCode::FAILURE;
                };
                opts.watermark = Some(val.clone());
            }
            "--org" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("Missing value for --org");
                    return ExitCode::FAILURE;
                };
                opts.org = Some(val.clone());
            }
            "--notes" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("Missing value for --notes");
                    return ExitCode::FAILURE;
                };
                opts.notes = Some(val.clone());
            }
            other if other.starts_with("--") => {
                eprintln!("Unknown option: {other}");
                return ExitCode::FAILURE;
            }
            pos => positional.push(pos.to_string()),
        }
        i += 1;
    }

    // Fast commands that do not need the 160,000-rule engine compiled/built.
    match command {
        "list-languages" => {
            println!("Supported language groups ({}):", LangGroup::ALL_GROUPS.len());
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
            let ignore_path = dir.join(".anvareaignore");
            if ignore_path.exists() {
                println!(".anvareaignore already exists at {}", ignore_path.display());
            } else {
                let starter = "# Anvarea ignore patterns (one path/folder substring per line)\nnode_modules/\ntarget/\ndist/\nbuild/\ncoverage/\nvendor/\n";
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
            let cfg = ServerConfig {
                bind_addr: opts.bind_addr,
                data_dir: opts.data_dir,
                admin_key: opts.admin_key,
                strict_anti_re: opts.strict_anti_re,
                require_binary_allowlist: opts.require_binary_allowlist,
            };
            if let Err(err) = serve_enterprise(cfg) {
                eprintln!("Enterprise server failed: {err}");
                return ExitCode::FAILURE;
            }
            return ExitCode::SUCCESS;
        }
        "integrity" => {
            return handle_integrity(opts.strict_anti_re, opts.json_flag);
        }
        "support-bundle" => {
            return handle_support_bundle(&opts);
        }
        "enterprise" => {
            return handle_enterprise(&positional, &opts);
        }
        _ => {}
    }

    // Parse OutputFormat for scan/snippet/security-audit (keep strict compatibility).
    let format = if matches!(command, "report") {
        OutputFormat::Pretty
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

    // MCP stdio transport must keep stdout strictly JSON-RPC (no banner text).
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
    ) && matches!(command, "scan" | "snippet" | "security-audit"))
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

    match command {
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
            if let Err(err) = serve_gui(engine, gui_opts) {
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
                    println!(
                        "{}",
                        serde_json::to_string_pretty(rule).unwrap_or_default()
                    );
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
            println!("Found {} matching rules (limit {}):", hits.len(), opts.top_n);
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
            if let Err(err) = export_rules_ndjson(&built.rules, &PathBuf::from(path_str)) {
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
            let engine = AuditEngine::new(built.rules);
            let hits = engine.scan_text(filename, &code, &opts.scan_cfg);
            if format == OutputFormat::Json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&hits).unwrap_or_else(|_| "[]".to_string())
                );
            } else if hits.is_empty() {
                println!("Clean! No findings in {filename}.");
            } else {
                println!("{} rule(s) triggered in {filename}:", hits.len());
                for r in &hits {
                    println!(
                        "  [{}] {} ({}) x{} — {}",
                        r.severity.as_str().to_ascii_uppercase(),
                        r.id,
                        r.lang_group.as_str(),
                        r.count,
                        r.message
                    );
                    for s in &r.samples {
                        println!("      {}:{} {}", s.file, s.line, s.snippet);
                    }
                }
            }
            if let Some(thresh) = opts.fail_on {
                if hits.iter().any(|h| h.severity.meets_threshold(thresh)) {
                    return ExitCode::from(2);
                }
            }
            ExitCode::SUCCESS
        }
        "report" => {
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
                    "Invalid --framework '{fw_raw}' (use soc2|iso27001|pci-dss|hipaa|nist|executive)"
                );
                return ExitCode::FAILURE;
            };
            let fmt_raw = opts.raw_format.as_deref().unwrap_or("markdown");
            let Some(rep_format) = ReportFormat::from_str(fmt_raw) else {
                eprintln!("Invalid --format '{fmt_raw}' (use markdown|html|json|sarif|csv)");
                return ExitCode::FAILURE;
            };

            let cat_count = if opts.build_opts.category.is_some() { 1 } else { 8 };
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
            let engine = AuditEngine::new(built.rules);
            let audit = run_security_audit(&engine, &target, &opts.scan_cfg);
            let duration_ms = t0.elapsed().as_millis() as u64;

            let rep_opts = ReportOptions {
                framework,
                format: rep_format,
                organization: opts.org.clone(),
                watermark_id,
                receipt_id: meter.as_ref().map(|m| m.permit_id.clone()),
                include_remediation: true,
                max_findings: 100,
            };
            let generated = generate_compliance_report(&audit, &rep_opts);

            if let Some(m) = meter {
                let (actual_files, actual_loc) = estimate_target_size(&target, &opts.scan_cfg);
                let critical_count = audit.severity_summary.get("critical").copied().unwrap_or(0);
                let high_count = audit.severity_summary.get("high").copied().unwrap_or(0);
                let payload = ScanCompletionPayload {
                    findings_count: generated.findings_count,
                    critical_count,
                    high_count,
                    actual_files: audit.scanned_files.max(actual_files.min(audit.scanned_files)),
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
            print!("{}", generated.content);
            if !generated.content.ends_with('\n') {
                println!();
            }
            ExitCode::SUCCESS
        }
        "security-audit" => {
            let target = positional
                .first()
                .map(PathBuf::from)
                .unwrap_or_else(|| env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
            if !target.exists() {
                eprintln!("Target path does not exist: {}", target.display());
                return ExitCode::FAILURE;
            }

            let cat_count = if opts.build_opts.category.is_some() { 1 } else { 8 };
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

            let engine = AuditEngine::new(built.rules);
            let report = run_security_audit(&engine, &target, &opts.scan_cfg);
            let color = should_use_color(opts.no_color);
            let wm_fmt = match format {
                OutputFormat::Json => "json",
                OutputFormat::Sarif => "sarif",
                OutputFormat::Markdown => "markdown",
                _ => "text",
            };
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
            if let Some(ref m) = meter {
                rendered = embed_watermark(&rendered, &m.watermark_id, wm_fmt);
            }

            if let Some(m) = meter {
                let (_, actual_loc) = estimate_target_size(&target, &opts.scan_cfg);
                let critical_count = report.severity_summary.get("critical").copied().unwrap_or(0);
                let high_count = report.severity_summary.get("high").copied().unwrap_or(0);
                let findings_count = report.posture_findings.len() + report.code_findings.len();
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
            if let Some(p) = opts.out_path {
                if let Err(err) = write_output_file(&p, &rendered) {
                    eprintln!("Failed to write --out {}: {err}", p.display());
                    return ExitCode::FAILURE;
                }
            }
            if let Some(p) = opts.json_out {
                let json_str =
                    serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".to_string());
                if let Err(err) = write_output_file(&p, &json_str) {
                    eprintln!("Failed to write --json {}: {err}", p.display());
                    return ExitCode::FAILURE;
                }
            }
            if let Some(p) = opts.sarif_out {
                let sarif_str =
                    format_security_audit_sarif(&report).unwrap_or_else(|_| "{}".to_string());
                if let Err(err) = write_output_file(&p, &sarif_str) {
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
        "scan" => {
            let target = positional
                .first()
                .map(PathBuf::from)
                .unwrap_or_else(|| env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
            if !target.exists() {
                eprintln!("Target path does not exist: {}", target.display());
                return ExitCode::FAILURE;
            }

            let cat_count = if opts.build_opts.category.is_some() { 1 } else { 8 };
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

            let engine = AuditEngine::new(built.rules);
            let report = engine.scan_directory(&target, &opts.scan_cfg);
            let color = should_use_color(opts.no_color);
            let wm_fmt = match format {
                OutputFormat::Json => "json",
                OutputFormat::Sarif => "sarif",
                OutputFormat::Markdown => "markdown",
                _ => "text",
            };

            let mut rendered = match format {
                OutputFormat::Pretty => format_pretty(&report, color, opts.top_n),
                OutputFormat::Compact => format_compact(&report),
                OutputFormat::Markdown => format_markdown(&report),
                OutputFormat::Json => {
                    serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".to_string())
                }
                OutputFormat::Sarif => {
                    format_sarif(&report).unwrap_or_else(|_| "{}".to_string())
                }
            };
            if let Some(ref m) = meter {
                rendered = embed_watermark(&rendered, &m.watermark_id, wm_fmt);
            }

            if let Some(m) = meter {
                let (_, actual_loc) = estimate_target_size(&target, &opts.scan_cfg);
                let critical_count = report.severity_counts.get("critical").copied().unwrap_or(0);
                let high_count = report.severity_counts.get("high").copied().unwrap_or(0);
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

            if let Some(p) = opts.out_path {
                if let Err(err) = write_output_file(&p, &rendered) {
                    eprintln!("Failed to write --out {}: {err}", p.display());
                    return ExitCode::FAILURE;
                }
            }
            if let Some(p) = opts.json_out {
                let json_str =
                    serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".to_string());
                if let Err(err) = write_output_file(&p, &json_str) {
                    eprintln!("Failed to write --json {}: {err}", p.display());
                    return ExitCode::FAILURE;
                }
            }
            if let Some(p) = opts.sarif_out {
                let sarif_str = format_sarif(&report).unwrap_or_else(|_| "{}".to_string());
                if let Err(err) = write_output_file(&p, &sarif_str) {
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
        other => {
            eprintln!("Unknown command: {other}");
            print_help();
            ExitCode::FAILURE
        }
    }
}

struct MeteredHandle {
    client: EnterpriseClient,
    permit_id: String,
    watermark_id: String,
}

fn begin_metered_session(
    target: &Path,
    scan_cfg: &ScanConfig,
    enterprise_cfg_path: Option<&Path>,
    strict_anti_re: bool,
    op: ScanOperation,
    category_count: usize,
) -> Result<Option<MeteredHandle>, String> {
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
        write_output_file(&out.to_path_buf(), &content)
            .map_err(|e| format!("failed to write receipt {}: {e}", out.display()))?;
    }
    Ok(receipt)
}

fn estimate_target_size(target: &Path, scan_cfg: &ScanConfig) -> (usize, usize) {
    if target.is_file() {
        let loc = fs::read_to_string(target)
            .map(|s| s.lines().count())
            .unwrap_or(0);
        return (1, loc);
    }
    let files = discover_files(target, scan_cfg.use_git_ls_files, &scan_cfg.exclude_patterns);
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
            total_loc += bytes.iter().filter(|&&b| b == b'\n').count() + usize::from(!bytes.is_empty());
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
        println!("  Binary SHA-256:       {}", telemetry.binary_sha256);
        println!("  Machine fingerprint:  {}", telemetry.machine_fingerprint);
        println!("  Rule Merkle root:     {}", telemetry.rule_merkle_root);
        println!("  TracerPid:            {}", telemetry.tracer_pid);
        println!("  Debugger detected:    {}", telemetry.debugger_detected);
        println!("  Preload detected:     {}", telemetry.preload_detected);
        println!("  Timing anomaly:       {}", telemetry.timing_anomaly);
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
    let fmt = opts.raw_format.as_deref().unwrap_or("json").to_ascii_lowercase();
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

fn handle_enterprise(positional: &[String], opts: &CliOpts) -> ExitCode {
    let Some(sub) = positional.first().map(String::as_str) else {
        eprintln!(
            "Usage: anvarea enterprise <init-tenant|add-credits|activate|status|quote|usage|invoice|alerts|ledger|allowlist-add|revoke|verify-receipt> [OPTIONS]"
        );
        return ExitCode::FAILURE;
    };

    match sub {
        "init-tenant" => {
            let Some(server) = opts.server_url.as_deref() else {
                eprintln!("Missing --server <url>");
                return ExitCode::FAILURE;
            };
            let Some(admin_key) = opts.admin_key.as_deref() else {
                eprintln!("Missing --admin-key <key>");
                return ExitCode::FAILURE;
            };
            let Some(name) = opts.tenant_name.as_deref() else {
                eprintln!("Missing --name <org>");
                return ExitCode::FAILURE;
            };
            let plan_str = opts.plan.as_deref().unwrap_or("pay_as_you_go");
            let Some(plan) = PlanTier::from_str(plan_str) else {
                eprintln!("Invalid --plan '{plan_str}' (use pay_as_you_go|starter|growth|enterprise)");
                return ExitCode::FAILURE;
            };
            let credits_str = opts.credits_usd.as_deref().unwrap_or("0");
            let credits_micro = match parse_usd_to_micro_usd(credits_str) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("Invalid --credits-usd '{credits_str}': {e}");
                    return ExitCode::FAILURE;
                }
            };
            let max_seats = opts.max_seats.unwrap_or(5);
            match admin_create_tenant(server, admin_key, name, plan, credits_micro, max_seats) {
                Ok(val) => print_json_ok(&val),
                Err(e) => print_err(&e),
            }
        }
        "add-credits" => {
            let Some(server) = opts.server_url.as_deref() else {
                eprintln!("Missing --server <url>");
                return ExitCode::FAILURE;
            };
            let Some(admin_key) = opts.admin_key.as_deref() else {
                eprintln!("Missing --admin-key <key>");
                return ExitCode::FAILURE;
            };
            let Some(tenant_id) = opts.tenant_id.as_deref() else {
                eprintln!("Missing --tenant-id <id>");
                return ExitCode::FAILURE;
            };
            let Some(credits_str) = opts.credits_usd.as_deref() else {
                eprintln!("Missing --credits-usd <amount>");
                return ExitCode::FAILURE;
            };
            let amount_micro = match parse_usd_to_micro_usd(credits_str) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("Invalid --credits-usd '{credits_str}': {e}");
                    return ExitCode::FAILURE;
                }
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
                eprintln!("Missing --server <url>");
                return ExitCode::FAILURE;
            };
            let Some(api_key) = opts.api_key.as_deref() else {
                eprintln!("Missing --api-key <key>");
                return ExitCode::FAILURE;
            };
            let Some(license_id) = opts.license_id.as_deref() else {
                eprintln!("Missing --license-id <id>");
                return ExitCode::FAILURE;
            };
            let Some(server_pubkey) = opts.server_pubkey.as_deref() else {
                eprintln!("Missing --server-pubkey <hex>");
                return ExitCode::FAILURE;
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
                        return print_err(&format!("seat activated but failed to save config: {e}"));
                    }
                    let mut out = val;
                    if let Some(obj) = out.as_object_mut() {
                        obj.insert("config_path".to_string(), json!(cfg_path.display().to_string()));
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
                eprintln!("Missing --operation <snippet|standard_scan|security_audit|compliance_report|mcp_report>");
                return ExitCode::FAILURE;
            };
            let Some(op) = ScanOperation::from_str(op_str) else {
                eprintln!("Invalid --operation '{op_str}'");
                return ExitCode::FAILURE;
            };
            let plan_str = opts.plan.as_deref().unwrap_or("pay_as_you_go");
            let Some(plan) = PlanTier::from_str(plan_str) else {
                eprintln!("Invalid --plan '{plan_str}'");
                return ExitCode::FAILURE;
            };
            let files = opts.files.unwrap_or(0);
            let loc = opts.loc.unwrap_or(0);
            let categories = opts.categories.unwrap_or(1);
            if let Some(server) = opts.server_url.as_deref() {
                let body = json!({
                    "plan": plan.as_str(),
                    "operation": op.as_str(),
                    "file_count": files,
                    "loc_estimate": loc,
                    "category_count": categories,
                });
                match simple_http_post_json(server, "/v1/quote", &body) {
                    Ok(val) => print_json_ok(&val),
                    Err(e) => print_err(&e),
                }
            } else {
                let q = estimate_scan_quote(plan, op, files, loc, categories);
                let val = serde_json::to_value(&q).unwrap_or(Value::Null);
                print_json_ok(&val)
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
                Ok(val) => {
                    let rendered =
                        serde_json::to_string_pretty(&val).unwrap_or_else(|_| "{}".to_string());
                    if let Some(ref p) = opts.out_path {
                        if let Err(err) = write_output_file(p, &rendered) {
                            eprintln!("Failed to write --out {}: {err}", p.display());
                            return ExitCode::FAILURE;
                        }
                    }
                    println!("{rendered}");
                    ExitCode::SUCCESS
                }
                Err(e) => print_err(&e),
            }
        }
        "alerts" => {
            let Some(server) = opts.server_url.as_deref() else {
                eprintln!("Missing --server <url>");
                return ExitCode::FAILURE;
            };
            let Some(admin_key) = opts.admin_key.as_deref() else {
                eprintln!("Missing --admin-key <key>");
                return ExitCode::FAILURE;
            };
            match admin_list_alerts(server, admin_key) {
                Ok(val) => print_json_ok(&val),
                Err(e) => print_err(&e),
            }
        }
        "ledger" => {
            let Some(server) = opts.server_url.as_deref() else {
                eprintln!("Missing --server <url>");
                return ExitCode::FAILURE;
            };
            let Some(admin_key) = opts.admin_key.as_deref() else {
                eprintln!("Missing --admin-key <key>");
                return ExitCode::FAILURE;
            };
            match admin_get_ledger(server, admin_key) {
                Ok(val) => print_json_ok(&val),
                Err(e) => print_err(&e),
            }
        }
        "allowlist-add" => {
            let Some(server) = opts.server_url.as_deref() else {
                eprintln!("Missing --server <url>");
                return ExitCode::FAILURE;
            };
            let Some(admin_key) = opts.admin_key.as_deref() else {
                eprintln!("Missing --admin-key <key>");
                return ExitCode::FAILURE;
            };
            let Some(sha) = opts.sha256.as_deref() else {
                eprintln!("Missing --sha256 <hex>");
                return ExitCode::FAILURE;
            };
            match admin_add_allowlist(server, admin_key, sha, opts.label.as_deref()) {
                Ok(val) => print_json_ok(&val),
                Err(e) => print_err(&e),
            }
        }
        "revoke" => {
            let Some(server) = opts.server_url.as_deref() else {
                eprintln!("Missing --server <url>");
                return ExitCode::FAILURE;
            };
            let Some(admin_key) = opts.admin_key.as_deref() else {
                eprintln!("Missing --admin-key <key>");
                return ExitCode::FAILURE;
            };
            let Some(license_id) = opts.license_id.as_deref() else {
                eprintln!("Missing --license-id <id>");
                return ExitCode::FAILURE;
            };
            match admin_revoke_license(server, admin_key, license_id, opts.reason.as_deref()) {
                Ok(val) => print_json_ok(&val),
                Err(e) => print_err(&e),
            }
        }
        "verify-receipt" => {
            let Some(receipt_path) = opts.receipt_path.as_ref() else {
                eprintln!("Missing --receipt <path>");
                return ExitCode::FAILURE;
            };
            let Some(pubkey) = opts.server_pubkey.as_deref() else {
                eprintln!("Missing --server-pubkey <hex>");
                return ExitCode::FAILURE;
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
        other => {
            eprintln!("Unknown enterprise subcommand: {other}");
            ExitCode::FAILURE
        }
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

/// Minimal pure-std HTTP/1.1 JSON POST helper for unauthenticated `/v1/quote` lookups
/// when `--server <url>` is passed without a pinned config file.
fn simple_http_post_json(server_url: &str, path: &str, body: &Value) -> Result<Value, String> {
    let rest = server_url
        .trim()
        .strip_prefix("http://")
        .ok_or_else(|| "only http:// URLs are supported without a TLS proxy".to_string())?;
    let (authority, base_path) = match rest.split_once('/') {
        Some((a, p)) => (a, format!("/{}", p.trim_end_matches('/'))),
        None => (rest, String::new()),
    };
    if authority.contains('@') || authority.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err("invalid server URL".to_string());
    }
    let (host, port) = if let Some((h, p)) = authority.rsplit_once(':') {
        let port: u16 = p.parse().map_err(|_| "invalid port in server URL".to_string())?;
        (h.trim_matches(|c| c == '[' || c == ']'), port)
    } else {
        (authority, 80u16)
    };
    let addr = (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("failed to resolve {host}:{port}: {e}"))?
        .next()
        .ok_or_else(|| format!("no address for {host}:{port}"))?;
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(5))
        .map_err(|e| format!("failed to connect to {server_url}: {e}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));

    let encoded = serde_json::to_vec(body).map_err(|e| format!("JSON encode error: {e}"))?;
    let full_path = format!("{base_path}{path}");
    let req = format!(
        "POST {full_path} HTTP/1.1\r\nHost: {authority}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        encoded.len()
    );
    stream
        .write_all(req.as_bytes())
        .and_then(|_| stream.write_all(&encoded))
        .and_then(|_| stream.flush())
        .map_err(|e| format!("HTTP send error: {e}"))?;

    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    reader
        .read_line(&mut status_line)
        .map_err(|e| format!("HTTP read error: {e}"))?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| format!("invalid HTTP status line: {}", status_line.trim()))?;

    let mut content_len: Option<usize> = None;
    loop {
        let mut line = String::new();
        let n = reader
            .read_line(&mut line)
            .map_err(|e| format!("HTTP header read error: {e}"))?;
        if n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                content_len = v.trim().parse().ok();
            }
        }
    }
    let mut resp_bytes = Vec::new();
    if let Some(len) = content_len {
        if len > 4 * 1024 * 1024 {
            return Err("response too large".to_string());
        }
        resp_bytes.resize(len, 0);
        reader
            .read_exact(&mut resp_bytes)
            .map_err(|e| format!("HTTP body read error: {e}"))?;
    } else {
        reader
            .take(4 * 1024 * 1024)
            .read_to_end(&mut resp_bytes)
            .map_err(|e| format!("HTTP body read error: {e}"))?;
    }
    if !(200..300).contains(&status) {
        return Err(format!(
            "HTTP {status}: {}",
            String::from_utf8_lossy(&resp_bytes)
        ));
    }
    serde_json::from_slice(&resp_bytes).map_err(|e| format!("invalid JSON response: {e}"))
}

fn write_output_file(path: &PathBuf, content: &str) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    fs::write(path, content)
}
