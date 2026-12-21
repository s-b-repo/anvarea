use anvarea::{
    build_rules_checked, export_rules_ndjson, format_compact, format_markdown, format_pretty,
    format_sarif, format_security_audit_markdown, format_security_audit_pretty,
    format_security_audit_sarif, run_security_audit, serve_gui, should_use_color, AuditEngine,
    BuildOptions, Category, GuiOptions, LangGroup, McpServer, OutputFormat, ScanConfig, Severity,
    Tier, TierFilter,
};
use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::{self, Read};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Instant;

fn print_help() {
    println!(
        "anvarea v{} — 160,000-pattern multi-language Rust static & security audit framework

USAGE:
  anvarea <COMMAND> [OPTIONS]

COMMANDS:
  scan [PATH]               Scan a repository or directory (default: current directory)
  security-audit [PATH]     Run OWASP Top 10 + CWE security audit & repository posture report
  snippet <FILENAME>        Audit code from --code or stdin using language for FILENAME
  explain <RULE-ID>         Inspect a rule's full regex, scope, language, and rationale
  search <QUERY>            Search across all 160,000 rules by keyword/category/language
  mcp                       Start native Model Context Protocol (MCP) JSON-RPC stdio server
  gui [PATH]                Launch modernized interactive web GUI (default: 127.0.0.1:8765)
  init [PATH]               Create starter .anvareaignore and print CI / MCP quickstart
  validate                  Compile all 160,000 linear-time regex rules to verify validity
  export <OUT.ndjson>       Stream all generated rules to NDJSON
  stats                     Print rule distribution by category, severity, and language
  list-languages            List all 44 supported language groups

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
  --format <fmt>                Output format: pretty | compact | json | sarif | markdown
  --out <PATH>                  Write formatted report to file (in addition to stdout)
  --json <PATH>                 Write JSON report to file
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
  --no-git                      Walk filesystem directly instead of using git ls-files
  --no-color                    Disable ANSI colors
  -h, --help                    Show this help
  -V, --version                 Show version",
        env!("CARGO_PKG_VERSION")
    );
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
    let mut build_opts = BuildOptions::default();
    let mut scan_cfg = ScanConfig::default();
    let mut format = OutputFormat::Pretty;
    let mut out_path: Option<PathBuf> = None;
    let mut json_out: Option<PathBuf> = None;
    let mut sarif_out: Option<PathBuf> = None;
    let mut fail_on: Option<Severity> = None;
    let mut inline_code: Option<String> = None;
    let mut no_color = false;
    let mut top_n: usize = 25;
    let mut gui_host = "127.0.0.1".to_string();
    let mut gui_port: u16 = 8765;
    let mut gui_open = true;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--tier" => {
                i += 1;
                match args.get(i).and_then(|v| TierFilter::parse(v)) {
                    Some(tf) => build_opts.tier = tf,
                    None => {
                        eprintln!("Invalid or missing value for --tier (use all|core|expanded)");
                        return ExitCode::FAILURE;
                    }
                }
            }
            "--category" => {
                i += 1;
                match args.get(i).and_then(|v| Category::parse(v)) {
                    Some(cat) => build_opts.category = Some(cat),
                    None => {
                        eprintln!("Invalid or missing value for --category");
                        return ExitCode::FAILURE;
                    }
                }
            }
            "--lang" => {
                i += 1;
                match args.get(i).and_then(|v| LangGroup::parse(v)) {
                    Some(lg) => scan_cfg.lang_filter.push(lg),
                    None => {
                        eprintln!("Unknown language group for --lang (run `anvarea list-languages`)");
                        return ExitCode::FAILURE;
                    }
                }
            }
            "--min-severity" => {
                i += 1;
                match args.get(i).and_then(|v| Severity::parse(v)) {
                    Some(sev) => scan_cfg.min_severity = sev,
                    None => {
                        eprintln!("Invalid value for --min-severity (critical|high|medium|low|info)");
                        return ExitCode::FAILURE;
                    }
                }
            }
            "--fail-on" => {
                i += 1;
                match args.get(i).and_then(|v| Severity::parse(v)) {
                    Some(sev) => fail_on = Some(sev),
                    None => {
                        eprintln!("Invalid value for --fail-on (critical|high|medium|low|info)");
                        return ExitCode::FAILURE;
                    }
                }
            }
            "--format" => {
                i += 1;
                match args.get(i).and_then(|v| OutputFormat::parse(v)) {
                    Some(f) => format = f,
                    None => {
                        eprintln!("Invalid value for --format (pretty|compact|json|sarif|markdown)");
                        return ExitCode::FAILURE;
                    }
                }
            }
            "--out" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("Missing value for --out");
                    return ExitCode::FAILURE;
                };
                out_path = Some(PathBuf::from(val));
            }
            "--json" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("Missing value for --json");
                    return ExitCode::FAILURE;
                };
                json_out = Some(PathBuf::from(val));
            }
            "--sarif" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("Missing value for --sarif");
                    return ExitCode::FAILURE;
                };
                sarif_out = Some(PathBuf::from(val));
            }
            "--exclude" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("Missing value for --exclude");
                    return ExitCode::FAILURE;
                };
                scan_cfg.exclude_patterns.push(val.clone());
            }
            "--custom-rules" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("Missing value for --custom-rules");
                    return ExitCode::FAILURE;
                };
                build_opts.custom_rules_path = Some(PathBuf::from(val));
            }
            "--max-samples" => {
                i += 1;
                if let Some(val) = args.get(i).and_then(|v| v.parse::<usize>().ok()) {
                    scan_cfg.max_samples_per_rule = val.max(1);
                }
            }
            "--max-file-kb" => {
                i += 1;
                if let Some(val) = args.get(i).and_then(|v| v.parse::<u64>().ok()) {
                    scan_cfg.max_file_bytes = val.max(1) * 1024;
                }
            }
            "--cache-limit" => {
                i += 1;
                if let Some(val) = args.get(i).and_then(|v| v.parse::<usize>().ok()) {
                    scan_cfg.regex_cache_limit = val.max(64);
                }
            }
            "--top" => {
                i += 1;
                if let Some(val) = args.get(i).and_then(|v| v.parse::<usize>().ok()) {
                    top_n = val.max(1);
                }
            }
            "--code" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("Missing value for --code");
                    return ExitCode::FAILURE;
                };
                inline_code = Some(val.clone());
            }
            "--host" => {
                i += 1;
                if let Some(val) = args.get(i) {
                    gui_host = val.clone();
                }
            }
            "--port" => {
                i += 1;
                if let Some(val) = args.get(i).and_then(|v| v.parse::<u16>().ok()) {
                    gui_port = val;
                }
            }
            "--no-open" => gui_open = false,
            "--no-git" => scan_cfg.use_git_ls_files = false,
            "--no-color" => no_color = true,
            other if other.starts_with("--") => {
                eprintln!("Unknown option: {other}");
                return ExitCode::FAILURE;
            }
            pos => positional.push(pos.to_string()),
        }
        i += 1;
    }

    if command == "list-languages" {
        println!("Supported language groups ({}):", LangGroup::ALL_GROUPS.len());
        for lg in LangGroup::ALL_GROUPS {
            println!("  - {}", lg.as_str());
        }
        return ExitCode::SUCCESS;
    }

    if command == "init" {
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

    // MCP stdio transport must keep stdout strictly JSON-RPC (no banner text).
    if command == "mcp" {
        let built = match build_rules_checked(&build_opts) {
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
    let built = match build_rules_checked(&build_opts) {
        Ok(b) => b,
        Err(err) => {
            eprintln!("Failed to load rules: {err}");
            return ExitCode::FAILURE;
        }
    };
    let build_ms = build_start.elapsed().as_millis();
    let quiet_stdout = matches!(
        format,
        OutputFormat::Json | OutputFormat::Sarif | OutputFormat::Compact | OutputFormat::Markdown
    ) && matches!(command, "scan" | "snippet" | "security-audit");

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
            let opts = GuiOptions {
                host: gui_host,
                port: gui_port,
                default_path,
                open_browser: gui_open,
            };
            if let Err(err) = serve_gui(engine, opts) {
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
            let lang = scan_cfg.lang_filter.first().copied();
            let tier = match build_opts.tier {
                TierFilter::Core => Some(Tier::Core),
                TierFilter::Expanded => Some(Tier::Expanded),
                TierFilter::All => None,
            };
            let engine = AuditEngine::new(built.rules);
            let hits = engine.search_rules(query, build_opts.category, lang, tier, top_n);
            println!("Found {} matching rules (limit {top_n}):", hits.len());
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
            let code = match inline_code {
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
            let hits = engine.scan_text(filename, &code, &scan_cfg);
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
            if let Some(thresh) = fail_on {
                if hits.iter().any(|h| h.severity.meets_threshold(thresh)) {
                    return ExitCode::from(2);
                }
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
            let engine = AuditEngine::new(built.rules);
            let report = run_security_audit(&engine, &target, &scan_cfg);
            let color = should_use_color(no_color);
            let rendered = match format {
                OutputFormat::Json => {
                    serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".to_string())
                }
                OutputFormat::Sarif => {
                    format_security_audit_sarif(&report).unwrap_or_else(|_| "{}".to_string())
                }
                OutputFormat::Markdown => format_security_audit_markdown(&report),
                _ => format_security_audit_pretty(&report, color),
            };
            print!("{rendered}");
            if !rendered.ends_with('\n') {
                println!();
            }
            if let Some(p) = out_path {
                if let Err(err) = write_output_file(&p, &rendered) {
                    eprintln!("Failed to write --out {}: {err}", p.display());
                    return ExitCode::FAILURE;
                }
            }
            if let Some(p) = json_out {
                let json_str =
                    serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".to_string());
                if let Err(err) = write_output_file(&p, &json_str) {
                    eprintln!("Failed to write --json {}: {err}", p.display());
                    return ExitCode::FAILURE;
                }
            }
            if let Some(p) = sarif_out {
                let sarif_str =
                    format_security_audit_sarif(&report).unwrap_or_else(|_| "{}".to_string());
                if let Err(err) = write_output_file(&p, &sarif_str) {
                    eprintln!("Failed to write --sarif {}: {err}", p.display());
                    return ExitCode::FAILURE;
                }
            }
            if let Some(thresh) = fail_on {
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

            let engine = AuditEngine::new(built.rules);
            let report = engine.scan_directory(&target, &scan_cfg);
            let color = should_use_color(no_color);

            let rendered = match format {
                OutputFormat::Pretty => format_pretty(&report, color, top_n),
                OutputFormat::Compact => format_compact(&report),
                OutputFormat::Markdown => format_markdown(&report),
                OutputFormat::Json => {
                    serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".to_string())
                }
                OutputFormat::Sarif => {
                    format_sarif(&report).unwrap_or_else(|_| "{}".to_string())
                }
            };

            print!("{rendered}");
            if !rendered.ends_with('\n') {
                println!();
            }

            if let Some(p) = out_path {
                if let Err(err) = write_output_file(&p, &rendered) {
                    eprintln!("Failed to write --out {}: {err}", p.display());
                    return ExitCode::FAILURE;
                }
            }
            if let Some(p) = json_out {
                let json_str =
                    serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".to_string());
                if let Err(err) = write_output_file(&p, &json_str) {
                    eprintln!("Failed to write --json {}: {err}", p.display());
                    return ExitCode::FAILURE;
                }
            }
            if let Some(p) = sarif_out {
                let sarif_str = format_sarif(&report).unwrap_or_else(|_| "{}".to_string());
                if let Err(err) = write_output_file(&p, &sarif_str) {
                    eprintln!("Failed to write --sarif {}: {err}", p.display());
                    return ExitCode::FAILURE;
                }
            }

            if let Some(thresh) = fail_on {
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

fn write_output_file(path: &PathBuf, content: &str) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    fs::write(path, content)
}
