use crate::model::{ScanReport, Severity, Tier};
use serde_json::{json, Value};
use std::io::IsTerminal;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputFormat {
    Pretty,
    Compact,
    Json,
    Sarif,
    Markdown,
}

impl OutputFormat {
    pub fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "pretty" | "text" => Some(OutputFormat::Pretty),
            "compact" | "plain" => Some(OutputFormat::Compact),
            "json" => Some(OutputFormat::Json),
            "sarif" => Some(OutputFormat::Sarif),
            "markdown" | "md" => Some(OutputFormat::Markdown),
            _ => None,
        }
    }
}

pub fn should_use_color(no_color_flag: bool) -> bool {
    if no_color_flag || std::env::var_os("NO_COLOR").is_some() {
        return false;
    }
    std::io::stdout().is_terminal()
}

fn color_severity(sev: Severity, color: bool) -> String {
    let tag = sev.as_str().to_ascii_uppercase();
    if !color {
        return format!("[{tag:<8}]");
    }
    let code = match sev {
        Severity::Critical => "1;31", // bold red
        Severity::High => "31",       // red
        Severity::Medium => "33",     // yellow
        Severity::Low => "36",        // cyan
        Severity::Info => "90",       // gray
    };
    format!("\x1b[{code}m[{tag:<8}]\x1b[0m")
}

fn bold(s: &str, color: bool) -> String {
    if color {
        format!("\x1b[1m{s}\x1b[0m")
    } else {
        s.to_string()
    }
}

fn dim(s: &str, color: bool) -> String {
    if color {
        format!("\x1b[2m{s}\x1b[0m")
    } else {
        s.to_string()
    }
}

pub fn format_pretty(report: &ScanReport, color: bool, top_n: usize) -> String {
    let mut out = String::new();
    let rss = report
        .meta
        .peak_rss_mb
        .map(|m| format!("{m} MB"))
        .unwrap_or_else(|| "n/a".to_string());

    out.push_str(&format!(
        "\n{}\n",
        bold("Anvarea Static Audit Summary", color)
    ));
    out.push_str(&format!(
        "  Target:    {}\n  Scanned:   {} files (skipped large: {}) in {}ms | Peak RSS: {}\n  Rules:     {} triggered / {} loaded | Total matches: {}\n  Engine:    {} candidate checks -> {} regex runs\n",
        report.meta.target,
        report.meta.scanned_files,
        report.meta.skipped_large_files,
        report.meta.elapsed_ms,
        rss,
        report.triggered_rules_count,
        report.meta.total_rules,
        report.total_matches,
        report.meta.candidate_rule_checks,
        report.meta.regex_executions,
    ));

    out.push_str(&format!("\n{}\n", bold("Severity Breakdown", color)));
    for sev in [
        Severity::Critical,
        Severity::High,
        Severity::Medium,
        Severity::Low,
        Severity::Info,
    ] {
        let count = report.severity_counts.get(sev.as_str()).copied().unwrap_or(0);
        out.push_str(&format!("  {} {}\n", color_severity(sev, color), count));
    }

    out.push_str(&format!("\n{}\n", bold("Category Breakdown", color)));
    for (cat, st) in &report.category_stats {
        out.push_str(&format!(
            "  - {:<24} {:>4}/{:<5} rules ({:>2} core, {:>3} exp) | {:>5} matches\n",
            cat,
            st.rules_triggered,
            st.rules_total,
            st.core_triggered,
            st.expanded_triggered,
            st.total_matches
        ));
    }

    let core_hits: Vec<_> = report
        .triggered_rules
        .iter()
        .filter(|r| r.tier == Tier::Core)
        .take(top_n)
        .collect();

    if !core_hits.is_empty() {
        out.push_str(&format!(
            "\n{}\n",
            bold(&format!("Top {} Core Findings", core_hits.len()), color)
        ));
        for r in core_hits {
            out.push_str(&format!(
                "  {} {} ({}) x{} — {}\n",
                color_severity(r.severity, color),
                bold(&r.id, color),
                r.lang_group.as_str(),
                r.count,
                r.message
            ));
            for sample in r.samples.iter().take(2) {
                out.push_str(&format!(
                    "      {} {}\n",
                    dim(&format!("{}:{}:", sample.file, sample.line), color),
                    sample.snippet
                ));
            }
        }
    } else if report.triggered_rules.is_empty() {
        out.push_str("\n  No findings matched the active filters.\n");
    }

    out
}

pub fn format_compact(report: &ScanReport) -> String {
    let mut out = String::new();
    for r in &report.triggered_rules {
        for s in &r.samples {
            out.push_str(&format!(
                "{}:{} [{}] {} ({}) {} | {}\n",
                s.file,
                s.line,
                r.severity.as_str().to_ascii_uppercase(),
                r.id,
                r.lang_group.as_str(),
                r.message,
                s.snippet
            ));
        }
    }
    out
}

pub fn format_markdown(report: &ScanReport) -> String {
    let mut out = String::new();
    out.push_str("# Anvarea Static Audit Report\n\n");
    out.push_str(&format!(
        "- **Target**: `{}`\n- **Files scanned**: {} (skipped large: {})\n- **Elapsed**: {} ms\n- **Peak RSS**: {} MB\n- **Triggered rules**: {} / {}\n- **Total matches**: {}\n\n",
        report.meta.target,
        report.meta.scanned_files,
        report.meta.skipped_large_files,
        report.meta.elapsed_ms,
        report.meta.peak_rss_mb.map(|m| m.to_string()).unwrap_or_else(|| "n/a".to_string()),
        report.triggered_rules_count,
        report.meta.total_rules,
        report.total_matches
    ));

    out.push_str("## Category Breakdown\n\n");
    out.push_str("| Category | Rules Triggered | Core | Expanded | Matches |\n");
    out.push_str("| --- | ---: | ---: | ---: | ---: |\n");
    for (cat, st) in &report.category_stats {
        out.push_str(&format!(
            "| `{}` | {} / {} | {} | {} | {} |\n",
            cat, st.rules_triggered, st.rules_total, st.core_triggered, st.expanded_triggered, st.total_matches
        ));
    }

    out.push_str("\n## Top Findings\n\n");
    out.push_str("| Severity | Rule | Lang | Hits | Message | Example |\n");
    out.push_str("| --- | --- | --- | ---: | --- | --- |\n");
    for r in report.triggered_rules.iter().take(50) {
        let ex = r
            .samples
            .first()
            .map(|s| format!("`{}:{}`", s.file, s.line))
            .unwrap_or_default();
        out.push_str(&format!(
            "| `{}` | `{}` | `{}` | {} | {} | {} |\n",
            r.severity.as_str(),
            r.id,
            r.lang_group.as_str(),
            r.count,
            r.message.replace('|', "\\|"),
            ex
        ));
    }
    out
}

pub fn to_sarif_value(report: &ScanReport) -> Value {
    let rules_json: Vec<Value> = report
        .triggered_rules
        .iter()
        .map(|r| {
            json!({
                "id": r.id,
                "shortDescription": { "text": r.message },
                "defaultConfiguration": { "level": r.severity.sarif_level() },
                "properties": {
                    "category": r.category.as_str(),
                    "language": r.lang_group.as_str(),
                    "severity": r.severity.as_str(),
                    "pattern": r.pattern,
                }
            })
        })
        .collect();

    let mut results_json = Vec::new();
    for r in &report.triggered_rules {
        for s in &r.samples {
            results_json.push(json!({
                "ruleId": r.id,
                "level": r.severity.sarif_level(),
                "message": { "text": format!("{} ({})", r.message, s.snippet) },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": s.file },
                        "region": { "startLine": s.line }
                    }
                }]
            }));
        }
    }

    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "anvarea",
                    "version": env!("CARGO_PKG_VERSION"),
                    "informationUri": "https://github.com/s-b-repo/anvarea",
                    "rules": rules_json
                }
            },
            "results": results_json
        }]
    })
}

pub fn format_sarif(report: &ScanReport) -> Result<String, serde_json::Error> {
    serde_json::to_string_pretty(&to_sarif_value(report))
}
