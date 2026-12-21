use crate::lang::{classify_file, compute_comment_flags, discover_files};
use crate::model::{
    Category, CategoryStats, IndexKind, LangGroup, LineScope, MatchSample, Rule, ScanConfig,
    ScanMeta, ScanReport, Severity, Tier, TriggeredRule,
};
use aho_corasick::AhoCorasick;
use memchr::memmem;
use regex::bytes::{Regex, RegexBuilder};
use rustc_hash::{FxHashMap, FxHashSet};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::time::Instant;

struct SubstrIndex {
    ac: AhoCorasick,
    buckets: Vec<Vec<usize>>,
}

struct RegexCache {
    limit: usize,
    map: FxHashMap<usize, Regex>,
}

impl RegexCache {
    fn new(limit: usize) -> Self {
        Self {
            limit: limit.max(64),
            map: FxHashMap::default(),
        }
    }

    fn compile_rule(rule: &Rule) -> Result<Regex, regex::Error> {
        RegexBuilder::new(&rule.pattern)
            .case_insensitive(rule.case_insensitive)
            .unicode(rule.needs_unicode())
            .dfa_size_limit(128 * 1024)
            .size_limit(2 * 1024 * 1024)
            .build()
    }

    fn get_or_compile(&mut self, rule_idx: usize, rule: &Rule) -> Option<&Regex> {
        if !self.map.contains_key(&rule_idx) {
            if self.map.len() >= self.limit {
                self.map.clear();
            }
            let compiled = Self::compile_rule(rule).ok()?;
            self.map.insert(rule_idx, compiled);
        }
        self.map.get(&rule_idx)
    }
}

struct ScanState {
    cache: RegexCache,
    candidate_rules: Vec<usize>,
    seen_sub_pats: FxHashSet<usize>,
    rule_hit_counts: Vec<usize>,
    rule_samples: FxHashMap<usize, Vec<MatchSample>>,
    candidate_rule_checks: usize,
    regex_executions: usize,
}

impl ScanState {
    fn new(num_rules: usize, cache_limit: usize) -> Self {
        Self {
            cache: RegexCache::new(cache_limit),
            candidate_rules: Vec::with_capacity(2048),
            seen_sub_pats: FxHashSet::default(),
            rule_hit_counts: vec![0usize; num_rules],
            rule_samples: FxHashMap::default(),
            candidate_rule_checks: 0,
            regex_executions: 0,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ValidationSummary {
    pub total: usize,
    pub invalid: usize,
    pub errors: Vec<String>,
    pub elapsed_ms: u128,
}

pub struct AuditEngine {
    rules: Vec<Rule>,
    word_index: FxHashMap<LangGroup, FxHashMap<String, Vec<usize>>>,
    substr_index: FxHashMap<LangGroup, SubstrIndex>,
}

impl AuditEngine {
    pub fn new(rules: Vec<Rule>) -> Self {
        let mut word_index: FxHashMap<LangGroup, FxHashMap<String, Vec<usize>>> =
            FxHashMap::default();
        let mut substr_raw: FxHashMap<LangGroup, FxHashMap<String, Vec<usize>>> =
            FxHashMap::default();

        for (idx, rule) in rules.iter().enumerate() {
            match rule.index_kind {
                IndexKind::Word => {
                    word_index
                        .entry(rule.lang_group)
                        .or_default()
                        .entry(rule.index_key.clone())
                        .or_default()
                        .push(idx);
                }
                IndexKind::Substr => {
                    substr_raw
                        .entry(rule.lang_group)
                        .or_default()
                        .entry(rule.index_key.clone())
                        .or_default()
                        .push(idx);
                }
            }
        }

        let mut substr_index = FxHashMap::default();
        for (lg, map) in substr_raw {
            let mut patterns = Vec::with_capacity(map.len());
            let mut buckets = Vec::with_capacity(map.len());
            for (pat, bucket) in map {
                patterns.push(pat);
                buckets.push(bucket);
            }
            if let Ok(ac) = AhoCorasick::new(&patterns) {
                substr_index.insert(lg, SubstrIndex { ac, buckets });
            }
        }

        Self {
            rules,
            word_index,
            substr_index,
        }
    }

    pub fn rules(&self) -> &[Rule] {
        &self.rules
    }

    pub fn find_rule(&self, id: &str) -> Option<&Rule> {
        let upper = id.to_ascii_uppercase();
        self.rules.iter().find(|r| r.id.eq_ignore_ascii_case(&upper))
    }

    pub fn search_rules(
        &self,
        query: &str,
        category: Option<Category>,
        lang: Option<LangGroup>,
        tier: Option<Tier>,
        limit: usize,
    ) -> Vec<&Rule> {
        let q = query.to_ascii_lowercase();
        self.rules
            .iter()
            .filter(|r| category.is_none_or(|c| r.category == c))
            .filter(|r| lang.is_none_or(|l| r.lang_group == l))
            .filter(|r| tier.is_none_or(|t| r.tier == t))
            .filter(|r| {
                q.is_empty()
                    || r.id.to_ascii_lowercase().contains(&q)
                    || r.message.to_ascii_lowercase().contains(&q)
                    || r.pattern.to_ascii_lowercase().contains(&q)
                    || r.lang_group.as_str().contains(&q)
            })
            .take(limit)
            .collect()
    }

    /// Compiles every pattern through Rust's linear-time regex engine without retaining
    /// compiled automata in memory so heap stays flat.
    pub fn validate_all(&self) -> ValidationSummary {
        let start = Instant::now();
        let mut invalid = 0usize;
        let mut errors = Vec::new();
        for rule in &self.rules {
            if let Err(err) = RegexCache::compile_rule(rule) {
                invalid += 1;
                if errors.len() < 15 {
                    errors.push(format!("{}: {}", rule.id, err));
                }
            }
        }
        ValidationSummary {
            total: self.rules.len(),
            invalid,
            errors,
            elapsed_ms: start.elapsed().as_millis(),
        }
    }

    /// Scans a single in-memory text buffer as if it lived at `virtual_path`.
    pub fn scan_text(
        &self,
        virtual_path: &str,
        content: &str,
        config: &ScanConfig,
    ) -> Vec<TriggeredRule> {
        let mut state = ScanState::new(self.rules.len(), config.regex_cache_limit);
        let _matched_count = self.scan_buffer(virtual_path, content, config, &mut state);

        let mut triggered = Vec::new();
        for (idx, &count) in state.rule_hit_counts.iter().enumerate() {
            if count == 0 {
                continue;
            }
            let rule = &self.rules[idx];
            triggered.push(TriggeredRule {
                id: rule.id.clone(),
                category: rule.category,
                tier: rule.tier,
                severity: rule.severity,
                lang_group: rule.lang_group,
                pattern: rule.pattern.clone(),
                case_insensitive: rule.case_insensitive,
                message: rule.message.clone(),
                count,
                samples: state.rule_samples.remove(&idx).unwrap_or_default(),
            });
        }
        triggered.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.id.cmp(&b.id)));
        triggered
    }

    fn scan_buffer(
        &self,
        rel_path: &str,
        content: &str,
        config: &ScanConfig,
        state: &mut ScanState,
    ) -> usize {
        let lang_groups = classify_file(rel_path);
        let primary_lang = lang_groups.first().copied().unwrap_or(LangGroup::All);
        if !config.lang_filter.is_empty()
            && !lang_groups.iter().any(|lg| config.lang_filter.contains(lg))
        {
            return 0;
        }

        let lower_content = content.to_lowercase();
        let lower_bytes = lower_content.as_bytes();
        let word_tokens = extract_word_tokens(&lower_content);

        state.candidate_rules.clear();
        for &lg in &lang_groups {
            if let Some(word_map) = self.word_index.get(&lg) {
                for tok in &word_tokens {
                    if let Some(bucket) = word_map.get(*tok) {
                        state.candidate_rules.extend_from_slice(bucket);
                    }
                }
            }
            if let Some(sub_idx) = self.substr_index.get(&lg) {
                state.seen_sub_pats.clear();
                for m in sub_idx.ac.find_iter(lower_bytes) {
                    let pid = m.pattern().as_usize();
                    if state.seen_sub_pats.insert(pid) {
                        state.candidate_rules.extend_from_slice(&sub_idx.buckets[pid]);
                    }
                }
            }
        }

        if state.candidate_rules.is_empty() {
            return 0;
        }

        // Memoize file-level `must_contain` lookups so shared literals are scanned once per file.
        let mut must_contain_memo: FxHashMap<&str, bool> = FxHashMap::default();
        let mut file_lines_opt: Option<(Vec<&str>, Vec<&str>, Vec<bool>)> = None;
        let mut file_matches = 0usize;

        for idx_pos in 0..state.candidate_rules.len() {
            let rule_idx = state.candidate_rules[idx_pos];
            let rule = &self.rules[rule_idx];
            if !rule.severity.meets_threshold(config.min_severity) {
                continue;
            }
            state.candidate_rule_checks += 1;

            if !rule.must_contain.is_empty() {
                let mc = rule.must_contain.as_str();
                let found = *must_contain_memo
                    .entry(mc)
                    .or_insert_with(|| memmem::find(lower_bytes, mc.as_bytes()).is_some());
                if !found {
                    continue;
                }
            }

            let (file_lines, file_lower_lines, comment_flags) = file_lines_opt.get_or_insert_with(|| {
                let raw_lines: Vec<&str> = content.lines().collect();
                let low_lines: Vec<&str> = lower_content.lines().collect();
                let flags = compute_comment_flags(&raw_lines, primary_lang);
                (raw_lines, low_lines, flags)
            });

            let Some(re) = state.cache.get_or_compile(rule_idx, rule) else {
                continue;
            };
            state.regex_executions += 1;

            let line_count = file_lines.len().min(file_lower_lines.len());
            for line_idx in 0..line_count {
                if rule.scope == LineScope::CodeOnly && comment_flags[line_idx] {
                    continue;
                }
                let line = file_lines[line_idx];
                if line.is_empty() || line.len() > config.max_line_length {
                    continue;
                }
                let lower_line = file_lower_lines[line_idx].as_bytes();
                if !rule.must_contain.is_empty()
                    && memmem::find(lower_line, rule.must_contain.as_bytes()).is_none()
                {
                    continue;
                }
                if !rule.exclude_substrings.is_empty()
                    && rule
                        .exclude_substrings
                        .iter()
                        .any(|ex| memmem::find(lower_line, ex.as_bytes()).is_some())
                {
                    continue;
                }

                if re.is_match(line.as_bytes()) {
                    state.rule_hit_counts[rule_idx] += 1;
                    file_matches += 1;
                    let samples = state.rule_samples.entry(rule_idx).or_default();
                    if samples.len() < config.max_samples_per_rule {
                        samples.push(MatchSample {
                            file: rel_path.to_string(),
                            line: line_idx + 1,
                            snippet: truncate_utf8(line.trim(), 140),
                        });
                    }
                }
            }
        }

        file_matches
    }

    pub fn scan_directory(&self, root: &Path, config: &ScanConfig) -> ScanReport {
        let start = Instant::now();
        let files = discover_files(root, config.use_git_ls_files, &config.exclude_patterns);
        let mut state = ScanState::new(self.rules.len(), config.regex_cache_limit);

        let mut lang_file_counts: BTreeMap<String, usize> = BTreeMap::new();
        let mut lang_match_counts: BTreeMap<String, usize> = BTreeMap::new();
        let mut scanned_files = 0usize;
        let mut skipped_large_files = 0usize;

        for rel_path in &files {
            let abs_path = root.join(rel_path);
            let Ok(meta) = fs::metadata(&abs_path) else {
                continue;
            };
            if !meta.is_file() || meta.len() == 0 {
                continue;
            }
            if meta.len() > config.max_file_bytes {
                skipped_large_files += 1;
                continue;
            }

            let Ok(bytes) = fs::read(&abs_path) else {
                continue;
            };
            if memchr::memchr(0, &bytes).is_some() {
                continue;
            }
            let Ok(content) = String::from_utf8(bytes) else {
                continue;
            };

            let lang_groups = classify_file(rel_path);
            if !config.lang_filter.is_empty()
                && !lang_groups.iter().any(|lg| config.lang_filter.contains(lg))
            {
                continue;
            }

            scanned_files += 1;
            let primary_lang = lang_groups
                .first()
                .copied()
                .unwrap_or(LangGroup::All)
                .as_str()
                .to_string();
            *lang_file_counts.entry(primary_lang.clone()).or_insert(0) += 1;

            let matches = self.scan_buffer(rel_path, &content, config, &mut state);
            if matches > 0 {
                *lang_match_counts.entry(primary_lang).or_insert(0) += matches;
            }
        }

        let mut category_stats: BTreeMap<String, CategoryStats> = BTreeMap::new();
        for cat in Category::ALL {
            category_stats.insert(cat.as_str().to_string(), CategoryStats::default());
        }
        for rule in &self.rules {
            if let Some(st) = category_stats.get_mut(rule.category.as_str()) {
                st.rules_total += 1;
            }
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

        let mut triggered_rules = Vec::new();
        let mut total_matches = 0usize;

        for (idx, &count) in state.rule_hit_counts.iter().enumerate() {
            if count == 0 {
                continue;
            }
            let rule = &self.rules[idx];
            total_matches += count;
            *severity_counts
                .entry(rule.severity.as_str().to_string())
                .or_insert(0) += count;

            if let Some(st) = category_stats.get_mut(rule.category.as_str()) {
                st.rules_triggered += 1;
                st.total_matches += count;
                match rule.tier {
                    Tier::Core => {
                        st.core_triggered += 1;
                        st.core_matches += count;
                    }
                    Tier::Expanded => {
                        st.expanded_triggered += 1;
                        st.expanded_matches += count;
                    }
                }
            }
            triggered_rules.push(TriggeredRule {
                id: rule.id.clone(),
                category: rule.category,
                tier: rule.tier,
                severity: rule.severity,
                lang_group: rule.lang_group,
                pattern: rule.pattern.clone(),
                case_insensitive: rule.case_insensitive,
                message: rule.message.clone(),
                count,
                samples: state.rule_samples.remove(&idx).unwrap_or_default(),
            });
        }

        triggered_rules.sort_by(|a, b| {
            a.severity
                .cmp(&b.severity)
                .then_with(|| b.count.cmp(&a.count))
                .then_with(|| a.id.cmp(&b.id))
        });

        ScanReport {
            meta: ScanMeta {
                target: root.display().to_string(),
                total_rules: self.rules.len(),
                scanned_files,
                skipped_large_files,
                candidate_rule_checks: state.candidate_rule_checks,
                regex_executions: state.regex_executions,
                elapsed_ms: start.elapsed().as_millis(),
                peak_rss_mb: read_peak_rss_mb(),
            },
            category_stats,
            severity_counts,
            lang_file_counts,
            lang_match_counts,
            triggered_rules_count: triggered_rules.len(),
            total_matches,
            triggered_rules,
        }
    }
}

/// Applies post-scan category and tier filters while keeping all summary counters synchronized.
pub fn filter_scan_report(
    report: &mut ScanReport,
    cat_filter: Option<Category>,
    tier_filter: crate::model::TierFilter,
) {
    if cat_filter.is_none() && tier_filter == crate::model::TierFilter::All {
        return;
    }
    report.triggered_rules.retain(|r| {
        cat_filter.is_none_or(|c| r.category == c)
            && match tier_filter {
                crate::model::TierFilter::All => true,
                crate::model::TierFilter::Core => r.tier == Tier::Core,
                crate::model::TierFilter::Expanded => r.tier == Tier::Expanded,
            }
    });
    report.triggered_rules_count = report.triggered_rules.len();
    report.total_matches = report.triggered_rules.iter().map(|r| r.count).sum();

    for v in report.severity_counts.values_mut() {
        *v = 0;
    }
    for st in report.category_stats.values_mut() {
        st.rules_triggered = 0;
        st.core_triggered = 0;
        st.expanded_triggered = 0;
        st.total_matches = 0;
        st.core_matches = 0;
        st.expanded_matches = 0;
    }
    for r in &report.triggered_rules {
        *report
            .severity_counts
            .entry(r.severity.as_str().to_string())
            .or_insert(0) += r.count;
        if let Some(st) = report.category_stats.get_mut(r.category.as_str()) {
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
}

fn extract_word_tokens(lower: &str) -> FxHashSet<&str> {
    let mut set = FxHashSet::default();
    let bytes = lower.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && !is_word_byte(bytes[i]) {
            i += 1;
        }
        let start = i;
        while i < bytes.len() && is_word_byte(bytes[i]) {
            i += 1;
        }
        if i > start {
            set.insert(&lower[start..i]);
        }
    }
    set
}

#[inline]
fn is_word_byte(b: u8) -> bool {
    b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'
}

fn truncate_utf8(s: &str, max_chars: usize) -> String {
    s.chars().take(max_chars).collect()
}

fn read_peak_rss_mb() -> Option<usize> {
    let status = fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmHWM:") {
            let kb: usize = rest.split_whitespace().next()?.parse().ok()?;
            return Some(kb / 1024);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{TierFilter, TARGET_PER_CATEGORY};
    use crate::rules::{build_rules, BuildOptions};

    #[test]
    fn builds_and_validates_160k_unique_patterns() {
        let built = build_rules(&BuildOptions {
            category: None,
            tier: TierFilter::All,
            custom_rules_path: None,
        });
        assert_eq!(built.rules.len(), TARGET_PER_CATEGORY * 8);
        assert_eq!(built.rules.len(), 160_000);

        let engine = AuditEngine::new(built.rules);
        let summary = engine.validate_all();
        assert_eq!(summary.total, 160_000);
        assert_eq!(
            summary.invalid, 0,
            "Invalid regexes found: {:?}",
            summary.errors
        );
    }

    #[test]
    fn skips_comments_for_code_only_rules_and_keeps_suppressions() {
        let built = build_rules(&BuildOptions {
            category: None,
            tier: TierFilter::Core,
            custom_rules_path: None,
        });
        let engine = AuditEngine::new(built.rules);
        let cfg = ScanConfig::default();

        // Both single-line and multi-line block comments containing `as any` should NOT
        // trigger CodeOnly LOG-CORE-016, while `// eslint-disable-next-line` MUST trigger AllLines.
        let hits = engine.scan_text(
            "src/sample.ts",
            "/*\n avoid casting as any inside block comment\n*/\n// avoid casting as any here\n// eslint-disable-next-line\nconst x = 1;\n",
            &cfg,
        );
        assert!(!hits.iter().any(|h| h.id == "LOG-CORE-016"));
        assert!(hits.iter().any(|h| h.id == "SUP-CORE-012"));
    }

    #[test]
    fn detects_suppressions_swallowing_and_logic_bugs_across_languages() {
        let built = build_rules(&BuildOptions {
            category: None,
            tier: TierFilter::Core,
            custom_rules_path: None,
        });
        let engine = AuditEngine::new(built.rules);
        let cfg = ScanConfig::default();

        let rs_hits = engine.scan_text(
            "src/demo.rs",
            "#![allow(warnings)]\n#[allow(clippy::all)]\nfn f() { let _ = std::fs::write(\"a\", \"b\"); let x = Some(1).unwrap(); }\n",
            &cfg,
        );
        assert!(rs_hits.iter().any(|h| h.id == "SUP-CORE-001"));
        assert!(rs_hits.iter().any(|h| h.id == "SUP-CORE-003"));
        assert!(rs_hits.iter().any(|h| h.id == "SUP-CORE-004"));
        assert!(rs_hits.iter().any(|h| h.id == "SWL-CORE-006"));
        assert!(rs_hits.iter().any(|h| h.id == "LOG-CORE-020"));

        let py_hits = engine.scan_text(
            "app.py",
            "def f(items=[]): # noqa: B006\n    try:\n        pass\n    except:\n        pass\n",
            &cfg,
        );
        assert!(py_hits.iter().any(|h| h.id == "SUP-CORE-016"));
        assert!(py_hits.iter().any(|h| h.id == "SWL-CORE-012"));
        assert!(py_hits.iter().any(|h| h.id == "LOG-CORE-024"));

        let go_hits = engine.scan_text("main.go", "//nolint:errcheck\n_ = file.Close()\n", &cfg);
        assert!(go_hits.iter().any(|h| h.id == "SUP-CORE-022"));
        assert!(go_hits.iter().any(|h| h.id == "SWL-CORE-015"));

        let sh_hits = engine.scan_text(
            "run.sh",
            "# shellcheck disable=SC2086\nrm -rf $TMPDIR 2>/dev/null || true\n",
            &cfg,
        );
        assert!(sh_hits.iter().any(|h| h.id == "SUP-CORE-041"));
        assert!(sh_hits.iter().any(|h| h.id == "SWL-CORE-035"));
        assert!(sh_hits.iter().any(|h| h.id == "SWL-CORE-036"));
        assert!(sh_hits.iter().any(|h| h.id == "LOG-CORE-048"));
    }
}
