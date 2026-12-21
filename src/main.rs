use anvarea::{
    build_rules, export_rules_ndjson, AuditEngine, BuildOptions, Category, ScanConfig, Tier,
    TierFilter,
};
use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Instant;

fn print_help() {
    println!(
        "anvarea — 120,000-pattern multi-language Rust static audit framework

USAGE:
  anvarea <COMMAND> [OPTIONS]

COMMANDS:
  scan [PATH]               Scan a repository/directory (default: current directory)
  validate                  Compile all 120,000 linear-time regex rules to verify validity
  export <OUT.ndjson>       Stream all generated rules to NDJSON
  stats                     Print rule distribution by category, tier, severity, and language

OPTIONS:
  --tier <all|core|expanded>    Rule tier filter (default: all)
  --category <name>             Filter category:
                                  security-secrets | logic-bugs-flaws | error-swallowing |
                                  suppressions-allows | performance-resources | i18n-text-patterns
  --json <PATH>                 Write full JSON scan report to file
  --max-samples <N>             Max file:line samples kept per rule (default: 5)
  --max-file-kb <N>             Skip files larger than N KB (default: 512)
  --cache-limit <N>             Bounded compiled Regex cache size (default: 4096)
  --no-git                      Walk filesystem directly instead of using git ls-files
  -h, --help                    Show this help"
    );
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || args.iter().any(|a| a == "-h" || a == "--help") {
        print_help();
        return ExitCode::SUCCESS;
    }

    let command = args[0].as_str();
    let mut positional: Vec<String> = Vec::new();
    let mut build_opts = BuildOptions::default();
    let mut scan_cfg = ScanConfig::default();
    let mut json_out: Option<PathBuf> = None;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--tier" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("Missing value for --tier");
                    return ExitCode::FAILURE;
                };
                match TierFilter::parse(val) {
                    Some(tf) => build_opts.tier = tf,
                    None => {
                        eprintln!("Invalid --tier: {val}");
                        return ExitCode::FAILURE;
                    }
                }
            }
            "--category" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("Missing value for --category");
                    return ExitCode::FAILURE;
                };
                match Category::parse(val) {
                    Some(cat) => build_opts.category = Some(cat),
                    None => {
                        eprintln!("Invalid --category: {val}");
                        return ExitCode::FAILURE;
                    }
                }
            }
            "--json" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("Missing value for --json");
                    return ExitCode::FAILURE;
                };
                json_out = Some(PathBuf::from(val));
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
            "--no-git" => {
                scan_cfg.use_git_ls_files = false;
            }
            other if other.starts_with("--") => {
                eprintln!("Unknown option: {other}");
                return ExitCode::FAILURE;
            }
            pos => positional.push(pos.to_string()),
        }
        i += 1;
    }

    let build_start = Instant::now();
    let built = build_rules(&build_opts);
    let build_ms = build_start.elapsed().as_millis();

    println!(
        "anvarea: built {} unique regex rules in {}ms:",
        built.rules.len(),
        build_ms
    );
    for (cat, c) in &built.counts {
        println!(
            "  - {cat}: {} ({} core + {} expanded)",
            c.total, c.core, c.expanded
        );
    }

    match command {
        "stats" => {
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
        "validate" => {
            let engine = AuditEngine::new(built.rules);
            let v = engine.validate_all();
            println!(
                "\nValidated {} patterns in {}ms -> invalid: {}",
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
            let Some(out_path) = positional.first() else {
                eprintln!("Usage: anvarea export <OUT.ndjson>");
                return ExitCode::FAILURE;
            };
            let t0 = Instant::now();
            if let Err(err) = export_rules_ndjson(&built.rules, &PathBuf::from(out_path)) {
                eprintln!("Export failed: {err}");
                return ExitCode::FAILURE;
            }
            println!(
                "\nExported {} rules to {out_path} in {}ms",
                built.rules.len(),
                t0.elapsed().as_millis()
            );
            ExitCode::SUCCESS
        }
        "scan" => {
            let target = positional
                .first()
                .map(PathBuf::from)
                .unwrap_or_else(|| env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));

            let engine = AuditEngine::new(built.rules);
            let report = engine.scan_directory(&target, &scan_cfg);

            println!(
                "\nScan complete in {}ms | files: {} (skipped >{}KB: {}) | peak RSS: {}MB",
                report.meta.elapsed_ms,
                report.meta.scanned_files,
                scan_cfg.max_file_bytes / 1024,
                report.meta.skipped_large_files,
                report
                    .meta
                    .peak_rss_mb
                    .map(|m| m.to_string())
                    .unwrap_or_else(|| "n/a".to_string())
            );
            println!(
                "Candidate checks: {} | Regex executions: {}",
                report.meta.candidate_rule_checks, report.meta.regex_executions
            );
            println!(
                "Triggered rules: {} / {} | Total line matches: {}",
                report.triggered_rules_count, report.meta.total_rules, report.total_matches
            );

            println!("\nBy category:");
            for (cat, st) in &report.category_stats {
                println!(
                    "  - {cat}: {}/{} rules triggered ({} core, {} expanded) | {} matches ({} core, {} expanded)",
                    st.rules_triggered,
                    st.rules_total,
                    st.core_triggered,
                    st.expanded_triggered,
                    st.total_matches,
                    st.core_matches,
                    st.expanded_matches
                );
            }

            println!("\nTop 25 core rules by hit count:");
            for r in report
                .triggered_rules
                .iter()
                .filter(|r| r.tier == Tier::Core)
                .take(25)
            {
                println!(
                    "  [{}] {} ({}): {} hits — {}",
                    r.severity.as_str().to_ascii_uppercase(),
                    r.id,
                    r.lang_group.as_str(),
                    r.count,
                    r.message
                );
            }

            if let Some(path) = json_out {
                if let Some(parent) = path.parent() {
                    let _ = fs::create_dir_all(parent);
                }
                match serde_json::to_string_pretty(&report) {
                    Ok(json) => {
                        if let Err(err) = fs::write(&path, json) {
                            eprintln!("Failed to write JSON report: {err}");
                            return ExitCode::FAILURE;
                        }
                        println!("\nWrote JSON report to {}", path.display());
                    }
                    Err(err) => {
                        eprintln!("Failed to serialize JSON report: {err}");
                        return ExitCode::FAILURE;
                    }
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
