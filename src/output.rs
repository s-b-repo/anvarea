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

/// Enables ANSI Virtual Terminal processing on legacy Windows consoles (no-op on other platforms).
pub(crate) fn enable_windows_vt_color() -> bool {
    #[cfg(windows)]
    {
        use std::sync::OnceLock;
        static VT_ENABLED: OnceLock<bool> = OnceLock::new();
        *VT_ENABLED.get_or_init(|| {
            const STD_OUTPUT_HANDLE: u32 = (-11i32) as u32;
            const ENABLE_VIRTUAL_TERMINAL_PROCESSING: u32 = 0x0004;
            extern "system" {
                fn GetStdHandle(n_std_handle: u32) -> *mut core::ffi::c_void;
                fn GetConsoleMode(
                    h_console_handle: *mut core::ffi::c_void,
                    lp_mode: *mut u32,
                ) -> i32;
                fn SetConsoleMode(h_console_handle: *mut core::ffi::c_void, dw_mode: u32) -> i32;
            }
            // SAFETY: Win32 console handle queries use valid stack pointers and check handle validity.
            unsafe {
                let handle = GetStdHandle(STD_OUTPUT_HANDLE);
                let invalid = (-1isize) as *mut core::ffi::c_void;
                if handle.is_null() || handle == invalid {
                    return false;
                }
                let mut mode: u32 = 0;
                if GetConsoleMode(handle, &mut mode) == 0 {
                    return false;
                }
                if (mode & ENABLE_VIRTUAL_TERMINAL_PROCESSING) != 0 {
                    return true;
                }
                SetConsoleMode(handle, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING) != 0
            }
        })
    }
    #[cfg(not(windows))]
    {
        true
    }
}

pub fn should_use_color(no_color_flag: bool) -> bool {
    if no_color_flag || std::env::var_os("NO_COLOR").is_some() {
        return false;
    }
    std::io::stdout().is_terminal() && enable_windows_vt_color()
}

pub(crate) fn escape_md_cell(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '\r' => {
                if chars.peek() == Some(&'\n') {
                    let _ = chars.next();
                }
                out.push(' ');
            }
            '\n' => out.push(' '),
            '|' => out.push_str("\\|"),
            '`' => out.push_str("\\`"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            other => out.push(other),
        }
    }
    out
}

pub(crate) fn format_md_code(s: &str) -> String {
    let mut cleaned = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    let mut max_run = 0usize;
    let mut cur_run = 0usize;
    while let Some(ch) = chars.next() {
        match ch {
            '\r' => {
                if chars.peek() == Some(&'\n') {
                    let _ = chars.next();
                }
                cleaned.push(' ');
                cur_run = 0;
            }
            '\n' => {
                cleaned.push(' ');
                cur_run = 0;
            }
            '|' => {
                cleaned.push_str("\\|");
                cur_run = 0;
            }
            '`' => {
                cleaned.push('`');
                cur_run += 1;
                if cur_run > max_run {
                    max_run = cur_run;
                }
            }
            other => {
                cleaned.push(other);
                cur_run = 0;
            }
        }
    }
    let fence = "`".repeat(max_run + 1);
    if cleaned.starts_with('`') || cleaned.ends_with('`') {
        format!("{fence} {cleaned} {fence}")
    } else {
        format!("{fence}{cleaned}{fence}")
    }
}

pub(crate) fn normalize_sarif_uri(path: &str) -> String {
    let replaced = path.replace('\\', "/");
    let mut trimmed = replaced.as_str();
    while let Some(rest) = trimmed.strip_prefix("./") {
        trimmed = rest;
    }
    let mut out = String::with_capacity(trimmed.len());
    for b in trimmed.bytes() {
        let is_unreserved = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~');
        if is_unreserved || b == b'/' {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

pub(crate) fn is_relative_sarif_path(path: &str) -> bool {
    let normalized = path.replace('\\', "/");
    if normalized.starts_with('/') {
        return false;
    }
    let bytes = normalized.as_bytes();
    !(bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'/')
}

pub(crate) fn sarif_artifact_location(path: &str) -> Value {
    let uri = normalize_sarif_uri(path);
    if is_relative_sarif_path(path) {
        json!({
            "uri": uri,
            "uriBaseId": "%SRCROOT%"
        })
    } else {
        json!({ "uri": uri })
    }
}

pub(crate) fn security_severity_score(sev: Severity) -> &'static str {
    match sev {
        Severity::Critical => "9.0",
        Severity::High => "7.5",
        Severity::Medium => "5.5",
        Severity::Low => "3.0",
        Severity::Info => "1.0",
    }
}

pub(crate) fn cwe_help_uri(cwe: Option<&str>, rule_id: &str) -> String {
    if let Some(code) = cwe {
        let digits: String = code.chars().filter(|ch| ch.is_ascii_digit()).collect();
        if !digits.is_empty() {
            return format!("https://cwe.mitre.org/data/definitions/{digits}.html");
        }
    }
    format!(
        "https://github.com/s-b-repo/anvarea#{}",
        rule_id.to_ascii_lowercase()
    )
}

pub(crate) fn cwe_tag(cwe: &str) -> String {
    format!("external/cwe/{}", cwe.to_ascii_lowercase())
}

pub(crate) fn location_fingerprint(rule_id: &str, uri: &str, line: usize, snippet: &str) -> String {
    let mut h1: u64 = 0xcbf29ce484222325;
    let mut h2: u64 = 0x84222325cbf29ce4;
    let feed = |h1: &mut u64, h2: &mut u64, bytes: &[u8]| {
        for &b in bytes {
            *h1 ^= u64::from(b);
            *h1 = h1.wrapping_mul(0x100000001b3);
            *h2 = h2.wrapping_add(u64::from(b));
            *h2 = h2.rotate_left(7) ^ 0x9e3779b97f4a7c15;
            *h2 = h2.wrapping_mul(0xbf58476d1ce4e5b9);
        }
    };
    feed(&mut h1, &mut h2, rule_id.as_bytes());
    feed(&mut h1, &mut h2, b"\0");
    feed(&mut h1, &mut h2, uri.as_bytes());
    feed(&mut h1, &mut h2, b"\0");
    feed(&mut h1, &mut h2, line.to_string().as_bytes());
    feed(&mut h1, &mut h2, b"\0");
    feed(&mut h1, &mut h2, snippet.trim().as_bytes());
    format!("{h1:016x}{h2:016x}")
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
        let count = report
            .severity_counts
            .get(sev.as_str())
            .copied()
            .unwrap_or(0);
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
        "- **Target**: {}\n- **Files scanned**: {} (skipped large: {})\n- **Elapsed**: {} ms\n- **Peak RSS**: {} MB\n- **Triggered rules**: {} / {}\n- **Total matches**: {}\n\n",
        format_md_code(&report.meta.target),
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
            "| {} | {} / {} | {} | {} | {} |\n",
            format_md_code(cat),
            st.rules_triggered,
            st.rules_total,
            st.core_triggered,
            st.expanded_triggered,
            st.total_matches
        ));
    }

    out.push_str("\n## Top Findings\n\n");
    out.push_str("| Severity | Rule | Lang | Hits | Message | Example |\n");
    out.push_str("| --- | --- | --- | ---: | --- | --- |\n");
    for r in report.triggered_rules.iter().take(50) {
        let ex = r
            .samples
            .first()
            .map(|s| format_md_code(&format!("{}:{}", s.file, s.line)))
            .unwrap_or_default();
        out.push_str(&format!(
            "| {} | {} | {} | {} | {} | {} |\n",
            format_md_code(r.severity.as_str()),
            format_md_code(&r.id),
            format_md_code(r.lang_group.as_str()),
            r.count,
            escape_md_cell(&r.message),
            ex
        ));
    }
    out
}

pub fn to_sarif_value(report: &ScanReport) -> Value {
    let mut rules_json: Vec<Value> = Vec::with_capacity(report.triggered_rules.len());
    let mut results_json: Vec<Value> = Vec::new();
    let mut truncated_rules = 0usize;

    for (rule_index, r) in report.triggered_rules.iter().enumerate() {
        let cwe = crate::security_audit::infer_rule_cwe_id(r);
        let mut tags = vec![r.category.as_str().to_string()];
        if r.category == crate::model::Category::SecuritySecrets {
            tags.push("security".to_string());
        }
        if let Some(cwe_id) = cwe {
            tags.push(cwe_tag(cwe_id));
        }

        let mut props = json!({
            "category": r.category.as_str(),
            "language": r.lang_group.as_str(),
            "severity": r.severity.as_str(),
            "security-severity": security_severity_score(r.severity),
            "tags": tags,
            "pattern": r.pattern,
            "totalMatches": r.count,
            "samplesEmitted": r.samples.len(),
        });
        if r.count > r.samples.len() {
            truncated_rules += 1;
            if let Some(obj) = props.as_object_mut() {
                obj.insert("truncated".to_string(), json!(true));
            }
        }

        rules_json.push(json!({
            "id": r.id,
            "shortDescription": { "text": r.message },
            "helpUri": cwe_help_uri(cwe, &r.id),
            "defaultConfiguration": { "level": r.severity.sarif_level() },
            "properties": props
        }));

        for s in &r.samples {
            let norm_uri = normalize_sarif_uri(&s.file);
            let fp = location_fingerprint(&r.id, &norm_uri, s.line, &s.snippet);
            results_json.push(json!({
                "ruleId": r.id,
                "ruleIndex": rule_index,
                "level": r.severity.sarif_level(),
                "message": { "text": format!("{} ({})", r.message, s.snippet) },
                "partialFingerprints": {
                    "primaryLocationLineHash": fp
                },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": sarif_artifact_location(&s.file),
                        "region": {
                            "startLine": s.line.max(1),
                            "snippet": { "text": s.snippet }
                        }
                    }
                }]
            }));
        }
    }

    let emitted_results = results_json.len();
    let is_truncated = truncated_rules > 0 || report.total_matches > emitted_results;
    let mut invocation = json!({
        "executionSuccessful": true
    });
    if is_truncated {
        let notice = format!(
            "Results truncated by max_samples_per_rule: emitted {emitted_results} of {} total match(es) across {truncated_rules} truncated rule(s).",
            report.total_matches
        );
        if let Some(obj) = invocation.as_object_mut() {
            obj.insert(
                "toolExecutionNotifications".to_string(),
                json!([{
                    "level": "warning",
                    "descriptor": { "id": "ANVAREA-SAMPLE-TRUNCATION" },
                    "message": { "text": notice }
                }]),
            );
        }
    }

    let mut run = json!({
        "tool": {
            "driver": {
                "name": "anvarea",
                "version": env!("CARGO_PKG_VERSION"),
                "informationUri": "https://github.com/s-b-repo/anvarea",
                "rules": rules_json
            }
        },
        "invocations": [invocation],
        "results": results_json
    });
    if is_truncated {
        if let Some(obj) = run.as_object_mut() {
            obj.insert(
                "properties".to_string(),
                json!({
                    "truncated": true,
                    "emittedResults": emitted_results,
                    "totalMatches": report.total_matches,
                    "truncatedRules": truncated_rules
                }),
            );
        }
    }

    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [run]
    })
}

pub fn format_sarif(report: &ScanReport) -> Result<String, serde_json::Error> {
    serde_json::to_string_pretty(&to_sarif_value(report))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Category, LangGroup, MatchSample, ScanMeta, TriggeredRule};
    use std::collections::BTreeMap;

    #[test]
    fn escapes_markdown_table_cells_safely() {
        assert_eq!(
            escape_md_cell("a|b `code`\nline2\r\n<script>"),
            "a\\|b \\`code\\` line2 &lt;script&gt;"
        );
        assert_eq!(format_md_code("src/a|b`c\nd.rs"), "``src/a\\|b`c d.rs``");
    }

    #[test]
    fn normalizes_sarif_uris_rfc3986() {
        assert_eq!(
            normalize_sarif_uri(r".\src\my file[1]#2%3.rs"),
            "src/my%20file%5B1%5D%232%253.rs"
        );
        assert_eq!(
            normalize_sarif_uri("src/caf\u{00e9}/mod.rs"),
            "src/caf%C3%A9/mod.rs"
        );
        let rel = sarif_artifact_location(r"src\dir name\a.rs");
        assert_eq!(rel["uri"], "src/dir%20name/a.rs");
        assert_eq!(rel["uriBaseId"], "%SRCROOT%");
        let abs_win = sarif_artifact_location(r"C:\repo\a b.rs");
        assert_eq!(abs_win["uri"], "C%3A/repo/a%20b.rs");
        assert!(abs_win.get("uriBaseId").is_none());
    }

    #[test]
    fn sarif_includes_metadata_and_truncation_notice() {
        let report = ScanReport {
            meta: ScanMeta {
                target: ".".to_string(),
                total_rules: 1,
                scanned_files: 1,
                skipped_large_files: 0,
                skipped_binary_files: 0,
                skipped_non_utf8_files: 0,
                suppressed_inline_count: 0,
                candidate_rule_checks: 1,
                regex_executions: 1,
                elapsed_ms: 1,
                peak_rss_mb: None,
            },
            category_stats: BTreeMap::new(),
            severity_counts: BTreeMap::new(),
            lang_file_counts: BTreeMap::new(),
            lang_match_counts: BTreeMap::new(),
            triggered_rules_count: 1,
            total_matches: 10,
            triggered_rules: vec![TriggeredRule {
                id: "SEC-CORE-003".to_string(),
                category: Category::SecuritySecrets,
                tier: Tier::Core,
                severity: Severity::High,
                lang_group: LangGroup::Js,
                pattern: r"\.innerHTML\s*=".to_string(),
                case_insensitive: false,
                message: "Direct innerHTML assignment risks DOM XSS".to_string(),
                count: 10,
                samples: vec![MatchSample {
                    file: r"src\my view\app.js".to_string(),
                    line: 42,
                    snippet: "el.innerHTML = user".to_string(),
                }],
            }],
        };

        let val = to_sarif_value(&report);
        let run = &val["runs"][0];
        let rule = &run["tool"]["driver"]["rules"][0];
        assert_eq!(rule["properties"]["security-severity"], "7.5");
        assert_eq!(
            rule["helpUri"],
            "https://cwe.mitre.org/data/definitions/79.html"
        );
        assert!(rule["properties"]["tags"]
            .as_array()
            .is_some_and(|tags| tags.iter().any(|t| t == "external/cwe/cwe-79")));
        assert_eq!(rule["properties"]["truncated"], true);

        let res = &run["results"][0];
        assert_eq!(res["ruleIndex"], 0);
        assert!(res["partialFingerprints"]["primaryLocationLineHash"]
            .as_str()
            .is_some_and(|s| s.len() == 32));
        let loc = &res["locations"][0]["physicalLocation"];
        assert_eq!(loc["artifactLocation"]["uri"], "src/my%20view/app.js");
        assert_eq!(loc["artifactLocation"]["uriBaseId"], "%SRCROOT%");
        assert_eq!(loc["region"]["snippet"]["text"], "el.innerHTML = user");

        let notices = run["invocations"][0]["toolExecutionNotifications"]
            .as_array()
            .expect("expected truncation notification");
        assert!(notices[0]["message"]["text"]
            .as_str()
            .is_some_and(|m| m.contains("truncated") && m.contains("1 of 10")));
        assert_eq!(run["properties"]["truncated"], true);
    }
}
