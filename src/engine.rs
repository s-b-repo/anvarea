use crate::crypto::sha256_hex;
use crate::lang::{
    classify_file, compute_comment_flags_and_code, discover_files, match_rust_raw_string_start,
    normalize_rel_path, strip_trailing_comment,
};
use crate::model::{
    Category, CategoryStats, IndexKind, LangGroup, LineScope, MatchSample, Rule, ScanConfig,
    ScanMeta, ScanReport, Severity, Tier, TriggeredRule,
};
use aho_corasick::AhoCorasick;
use memchr::memmem;
use regex::bytes::{Regex, RegexBuilder};
use rustc_hash::{FxHashMap, FxHashSet};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

struct SubstrIndex {
    ac: AhoCorasick,
    buckets: Vec<Vec<usize>>,
}

struct LruNode {
    rule_idx: usize,
    regex: Regex,
    prev: Option<usize>,
    next: Option<usize>,
}

/// Strictly bounded O(1) LRU cache for compiled linear-time regexes (zero `unsafe`).
struct RegexCache {
    limit: usize,
    map: FxHashMap<usize, usize>,
    nodes: Vec<LruNode>,
    free: Vec<usize>,
    head: Option<usize>,
    tail: Option<usize>,
}

impl RegexCache {
    fn new(limit: usize) -> Self {
        let cap = limit.max(64);
        Self {
            limit: cap,
            map: FxHashMap::default(),
            nodes: Vec::with_capacity(cap.min(256)),
            free: Vec::new(),
            head: None,
            tail: None,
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

    fn detach(&mut self, slot: usize) {
        let prev = self.nodes[slot].prev;
        let next = self.nodes[slot].next;
        if let Some(p) = prev {
            self.nodes[p].next = next;
        } else if self.head == Some(slot) {
            self.head = next;
        }
        if let Some(n) = next {
            self.nodes[n].prev = prev;
        } else if self.tail == Some(slot) {
            self.tail = prev;
        }
        self.nodes[slot].prev = None;
        self.nodes[slot].next = None;
    }

    fn push_front(&mut self, slot: usize) {
        self.nodes[slot].prev = None;
        self.nodes[slot].next = self.head;
        if let Some(h) = self.head {
            self.nodes[h].prev = Some(slot);
        } else {
            self.tail = Some(slot);
        }
        self.head = Some(slot);
    }

    fn get_or_compile(&mut self, rule_idx: usize, rule: &Rule) -> Option<&Regex> {
        if let Some(&slot) = self.map.get(&rule_idx) {
            if self.head != Some(slot) {
                self.detach(slot);
                self.push_front(slot);
            }
            return Some(&self.nodes[slot].regex);
        }

        let compiled = Self::compile_rule(rule).ok()?;
        let slot = if self.map.len() >= self.limit {
            if let Some(evict_slot) = self.tail {
                let evicted_key = self.nodes[evict_slot].rule_idx;
                self.detach(evict_slot);
                self.map.remove(&evicted_key);
                self.nodes[evict_slot].rule_idx = rule_idx;
                self.nodes[evict_slot].regex = compiled;
                evict_slot
            } else {
                let s = self.nodes.len();
                self.nodes.push(LruNode {
                    rule_idx,
                    regex: compiled,
                    prev: None,
                    next: None,
                });
                s
            }
        } else if let Some(reuse) = self.free.pop() {
            self.nodes[reuse].rule_idx = rule_idx;
            self.nodes[reuse].regex = compiled;
            reuse
        } else {
            let s = self.nodes.len();
            self.nodes.push(LruNode {
                rule_idx,
                regex: compiled,
                prev: None,
                next: None,
            });
            s
        };

        self.push_front(slot);
        self.map.insert(rule_idx, slot);
        Some(&self.nodes[slot].regex)
    }

    #[cfg(test)]
    fn contains(&self, rule_idx: usize) -> bool {
        self.map.contains_key(&rule_idx)
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.map.len()
    }
}

struct PendingYamlLoad {
    rule_idx: usize,
    rel_path: String,
    line: usize,
    loader_name: String,
    snippet: String,
}

#[derive(Default)]
struct InlineSuppression {
    all_non_security: bool,
    rule_ids: FxHashSet<String>,
}

impl InlineSuppression {
    fn suppresses(&self, rule_id: &str, category: Category) -> bool {
        if self.all_non_security && category != Category::SecuritySecrets {
            return true;
        }
        self.rule_ids.contains(&rule_id.to_ascii_uppercase())
    }
}

struct PreparedFileLines<'a> {
    raw_lines: Vec<&'a str>,
    lower_lines: Vec<&'a str>,
    comment_flags: Vec<bool>,
    code_lines: Vec<String>,
    inline_sups: FxHashMap<usize, InlineSuppression>,
}

struct ScanState {
    cache: RegexCache,
    candidate_rules: Vec<usize>,
    seen_sub_pats: FxHashSet<usize>,
    rule_hit_counts: Vec<usize>,
    rule_samples: FxHashMap<usize, Vec<MatchSample>>,
    candidate_rule_checks: usize,
    regex_executions: usize,
    suppressed_inline_count: usize,
    safe_yaml_loaders: FxHashSet<String>,
    unsafe_yaml_loaders: FxHashSet<String>,
    pending_yaml_loads: Vec<PendingYamlLoad>,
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
            suppressed_inline_count: 0,
            safe_yaml_loaders: FxHashSet::default(),
            unsafe_yaml_loaders: FxHashSet::default(),
            pending_yaml_loads: Vec::new(),
        }
    }

    fn finalize_pending_yaml_loads(&mut self, max_samples_per_rule: usize) -> usize {
        let mut added = 0usize;
        for pending in self.pending_yaml_loads.drain(..) {
            let is_safe = self.safe_yaml_loaders.contains(&pending.loader_name)
                && !self.unsafe_yaml_loaders.contains(&pending.loader_name);
            if is_safe {
                continue;
            }
            self.rule_hit_counts[pending.rule_idx] += 1;
            added += 1;
            let samples = self.rule_samples.entry(pending.rule_idx).or_default();
            if samples.len() < max_samples_per_rule {
                samples.push(MatchSample {
                    file: pending.rel_path,
                    line: pending.line,
                    snippet: pending.snippet,
                });
            }
        }
        added
    }
}

#[derive(Debug, Clone)]
pub struct ValidationSummary {
    pub total: usize,
    pub invalid: usize,
    pub errors: Vec<String>,
    pub elapsed_ms: u128,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaselineEntry {
    pub rule_id: String,
    pub file: String,
    pub snippet_sha256: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BaselineFile {
    pub version: u32,
    pub entries: Vec<BaselineEntry>,
}

pub fn sample_fingerprint(snippet: &str) -> String {
    sha256_hex(snippet.trim().as_bytes())
}

pub fn build_baseline(report: &ScanReport) -> BaselineFile {
    let mut entries = Vec::new();
    for rule in &report.triggered_rules {
        for sample in &rule.samples {
            entries.push(BaselineEntry {
                rule_id: rule.id.to_ascii_uppercase(),
                file: normalize_rel_path(&sample.file),
                snippet_sha256: sample_fingerprint(&sample.snippet),
            });
        }
    }
    BaselineFile {
        version: 1,
        entries,
    }
}

/// Removes findings matching `(rule_id, normalized_path, snippet_sha256)` in `baseline`
/// and keeps report summary counters synchronized. Returns the number of suppressed samples.
pub fn apply_baseline(report: &mut ScanReport, baseline: &BaselineFile) -> usize {
    if baseline.entries.is_empty() {
        return 0;
    }
    let known: FxHashSet<(String, String, String)> = baseline
        .entries
        .iter()
        .map(|e| {
            (
                e.rule_id.to_ascii_uppercase(),
                normalize_rel_path(&e.file),
                e.snippet_sha256.to_ascii_lowercase(),
            )
        })
        .collect();

    let mut suppressed = 0usize;
    for rule in &mut report.triggered_rules {
        let rid = rule.id.to_ascii_uppercase();
        let before = rule.samples.len();
        rule.samples.retain(|sample| {
            let key = (
                rid.clone(),
                normalize_rel_path(&sample.file),
                sample_fingerprint(&sample.snippet),
            );
            !known.contains(&key)
        });
        let removed = before.saturating_sub(rule.samples.len());
        if removed > 0 {
            suppressed += removed;
            rule.count = rule.count.saturating_sub(removed);
        }
    }
    if suppressed > 0 {
        report.triggered_rules.retain(|r| r.count > 0);
        recompute_report_totals(report);
    }
    suppressed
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
        self.rules
            .iter()
            .find(|r| r.id.eq_ignore_ascii_case(&upper))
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
            .filter(|r| category.map_or(true, |c| r.category == c))
            .filter(|r| lang.map_or(true, |l| r.lang_group == l))
            .filter(|r| tier.map_or(true, |t| r.tier == t))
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
        let _matches = self.scan_buffer(virtual_path, content, config, &mut state);
        let _finalized = state.finalize_pending_yaml_loads(config.max_samples_per_rule);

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
        if primary_lang == LangGroup::Python && memmem::find(lower_bytes, b"loader").is_some() {
            record_python_yaml_loaders(
                content,
                &mut state.safe_yaml_loaders,
                &mut state.unsafe_yaml_loaders,
            );
        }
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
                for m in sub_idx.ac.find_overlapping_iter(lower_bytes) {
                    let pid = m.pattern().as_usize();
                    if state.seen_sub_pats.insert(pid) {
                        state
                            .candidate_rules
                            .extend_from_slice(&sub_idx.buckets[pid]);
                    }
                }
            }
        }

        if state.candidate_rules.is_empty() {
            return 0;
        }

        // Memoize file-level `must_contain` lookups so shared literals are scanned once per file.
        let mut must_contain_memo: FxHashMap<&str, bool> = FxHashMap::default();
        let mut file_lines_opt: Option<PreparedFileLines<'_>> = None;
        let mut rust_test_flags_opt: Option<Vec<bool>> = None;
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

            let prepared = file_lines_opt.get_or_insert_with(|| {
                let raw_lines: Vec<&str> = content.lines().collect();
                let lower_lines: Vec<&str> = lower_content.lines().collect();
                let (comment_flags, stripped) =
                    compute_comment_flags_and_code(&raw_lines, primary_lang);
                let code_lines: Vec<String> =
                    stripped.into_iter().map(|c| c.into_owned()).collect();
                let inline_sups = parse_inline_suppressions(&raw_lines);
                PreparedFileLines {
                    raw_lines,
                    lower_lines,
                    comment_flags,
                    code_lines,
                    inline_sups,
                }
            });
            let file_lines = &prepared.raw_lines;
            let file_lower_lines = &prepared.lower_lines;
            let comment_flags = &prepared.comment_flags;
            let code_lines = &prepared.code_lines;
            let inline_sups = &prepared.inline_sups;

            let Some(re) = state.cache.get_or_compile(rule_idx, rule) else {
                continue;
            };
            state.regex_executions += 1;

            let skip_rust_tests = primary_lang == LangGroup::Rust
                && matches!(rule.id.as_str(), "LOG-CORE-020" | "PERF-CORE-023");
            let rust_test_flags = if skip_rust_tests {
                Some(rust_test_flags_opt.get_or_insert_with(|| compute_rust_test_flags(file_lines)))
            } else {
                None
            };

            let line_count = file_lines.len().min(file_lower_lines.len());
            for line_idx in 0..line_count {
                if rule.scope == LineScope::CodeOnly && comment_flags[line_idx] {
                    continue;
                }
                if let Some(flags) = &rust_test_flags {
                    if flags[line_idx] {
                        continue;
                    }
                }
                let line = file_lines[line_idx];
                if line.is_empty() || line.len() > config.max_line_length {
                    continue;
                }
                let target_line = if rule.scope == LineScope::CodeOnly {
                    code_lines[line_idx].as_str()
                } else {
                    line
                };
                if target_line.trim().is_empty() {
                    continue;
                }
                let target_lower_owned;
                let lower_line = if target_line.len() == line.len() {
                    file_lower_lines[line_idx].as_bytes()
                } else {
                    target_lower_owned = target_line.to_lowercase();
                    target_lower_owned.as_bytes()
                };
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

                if re.is_match(target_line.as_bytes()) {
                    if rule.id == "PERF-CORE-027" && python_call_has_timeout(file_lines, line_idx) {
                        continue;
                    }
                    if rule.id == "LOG-CORE-026" && !is_python_tuple_assert(target_line) {
                        continue;
                    }
                    if rule.id == "LOG-CORE-003"
                        && js_loop_only_uses_prev_index(file_lines, line_idx, target_line)
                    {
                        continue;
                    }
                    if inline_sups
                        .get(&line_idx)
                        .is_some_and(|s| s.suppresses(&rule.id, rule.category))
                    {
                        state.suppressed_inline_count += 1;
                        continue;
                    }
                    if rule.id == "SEC-CORE-026" {
                        if let Some(loader_name) = extract_yaml_loader_name(target_line) {
                            state.pending_yaml_loads.push(PendingYamlLoad {
                                rule_idx,
                                rel_path: rel_path.to_string(),
                                line: line_idx + 1,
                                loader_name,
                                snippet: truncate_utf8(line.trim(), 140),
                            });
                            continue;
                        }
                    }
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
        let is_single_file = root.is_file();
        let files: Vec<String> = if is_single_file {
            vec![root
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| root.display().to_string())]
        } else {
            discover_files(root, config.use_git_ls_files, &config.exclude_patterns)
        };
        let canonical_root = if is_single_file {
            None
        } else {
            fs::canonicalize(root)
                .ok()
                .map(|p| normalize_canonical_path(&p))
        };

        let mut state = ScanState::new(self.rules.len(), config.regex_cache_limit);

        let mut lang_file_counts: BTreeMap<String, usize> = BTreeMap::new();
        let mut lang_match_counts: BTreeMap<String, usize> = BTreeMap::new();
        let mut scanned_files = 0usize;
        let mut skipped_large_files = 0usize;
        let mut skipped_binary_files = 0usize;
        let mut skipped_non_utf8_files = 0usize;

        for rel_path in &files {
            let abs_path = if is_single_file {
                root.to_path_buf()
            } else {
                root.join(rel_path)
            };
            if let Some(ref canon_root) = canonical_root {
                if !is_path_within_canonical_root(canon_root, &abs_path) {
                    continue;
                }
            }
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
            let content = match decode_source_bytes(&bytes) {
                Ok(text) => text,
                Err(SkipReason::Binary) => {
                    skipped_binary_files += 1;
                    continue;
                }
                Err(SkipReason::NonUtf8) => {
                    skipped_non_utf8_files += 1;
                    continue;
                }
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

        let finalized_yaml = state.finalize_pending_yaml_loads(config.max_samples_per_rule);
        if finalized_yaml > 0 {
            *lang_match_counts.entry("python".to_string()).or_insert(0) += finalized_yaml;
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
                skipped_binary_files,
                skipped_non_utf8_files,
                suppressed_inline_count: state.suppressed_inline_count,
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

fn recompute_report_totals(report: &mut ScanReport) {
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
        cat_filter.map_or(true, |c| r.category == c)
            && match tier_filter {
                crate::model::TierFilter::All => true,
                crate::model::TierFilter::Core => r.tier == Tier::Core,
                crate::model::TierFilter::Expanded => r.tier == Tier::Expanded,
            }
    });
    recompute_report_totals(report);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SkipReason {
    Binary,
    NonUtf8,
}

fn decode_source_bytes(bytes: &[u8]) -> Result<String, SkipReason> {
    if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        return decode_utf16_bytes(rest, false);
    }
    if let Some(rest) = bytes.strip_prefix(&[0xFE, 0xFF]) {
        return decode_utf16_bytes(rest, true);
    }
    if memchr::memchr(0, bytes).is_some() {
        return Err(SkipReason::Binary);
    }
    let slice = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    String::from_utf8(slice.to_vec()).map_err(|_| SkipReason::NonUtf8)
}

fn decode_utf16_bytes(bytes: &[u8], big_endian: bool) -> Result<String, SkipReason> {
    if bytes.len() % 2 != 0 {
        return Err(SkipReason::NonUtf8);
    }
    let iter = bytes.chunks_exact(2).map(|pair| {
        if big_endian {
            u16::from_be_bytes([pair[0], pair[1]])
        } else {
            u16::from_le_bytes([pair[0], pair[1]])
        }
    });
    let mut out = String::with_capacity(bytes.len() / 2);
    for ch in char::decode_utf16(iter) {
        let c = ch.map_err(|_| SkipReason::NonUtf8)?;
        if c == '\0' {
            return Err(SkipReason::Binary);
        }
        out.push(c);
    }
    Ok(out)
}

fn strip_windows_verbatim_prefix(path_str: &str) -> String {
    if let Some(rest) = path_str.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{rest}")
    } else if let Some(rest) = path_str.strip_prefix(r"\\?\") {
        rest.to_string()
    } else {
        path_str.to_string()
    }
}

fn normalize_canonical_path(path: &Path) -> PathBuf {
    let raw = path.to_string_lossy();
    let stripped = strip_windows_verbatim_prefix(&raw);
    PathBuf::from(stripped)
}

fn is_path_within_canonical_root(canon_root: &Path, candidate: &Path) -> bool {
    let Ok(canon_candidate) = fs::canonicalize(candidate) else {
        return false;
    };
    let norm_cand = normalize_canonical_path(&canon_candidate);
    if cfg!(windows) {
        let r = canon_root
            .to_string_lossy()
            .replace('\\', "/")
            .to_ascii_lowercase();
        let c = norm_cand
            .to_string_lossy()
            .replace('\\', "/")
            .to_ascii_lowercase();
        let r_trim = r.trim_end_matches('/');
        c == r_trim || c.starts_with(&format!("{r_trim}/"))
    } else {
        norm_cand.starts_with(canon_root)
    }
}

fn parse_inline_suppressions(lines: &[&str]) -> FxHashMap<usize, InlineSuppression> {
    let mut map: FxHashMap<usize, InlineSuppression> = FxHashMap::default();
    for (idx, line) in lines.iter().enumerate() {
        let lower = line.to_ascii_lowercase();
        if !lower.contains("anvarea-ignore") {
            continue;
        }
        for (marker, target_idx) in [
            ("anvarea-ignore-next-line:", idx + 1),
            ("anvarea-ignore:", idx),
        ] {
            if let Some(pos) = lower.find(marker) {
                if target_idx >= lines.len() {
                    continue;
                }
                let raw_tail = &line[pos + marker.len()..];
                let cleaned = raw_tail
                    .split("*/")
                    .next()
                    .unwrap_or(raw_tail)
                    .split("-->")
                    .next()
                    .unwrap_or(raw_tail)
                    .split(" -- ")
                    .next()
                    .unwrap_or(raw_tail)
                    .split('#')
                    .next()
                    .unwrap_or(raw_tail)
                    .trim();
                let entry = map.entry(target_idx).or_default();
                for token in cleaned.split([',', ' ', '\t']) {
                    let id = token.trim();
                    if id.is_empty() {
                        continue;
                    }
                    if id.eq_ignore_ascii_case("all") {
                        entry.all_non_security = true;
                        break;
                    }
                    if id
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                    {
                        entry.rule_ids.insert(id.to_ascii_uppercase());
                    } else {
                        break;
                    }
                }
                // Do not let `anvarea-ignore-next-line:` also trigger `anvarea-ignore:`.
                if marker == "anvarea-ignore-next-line:" {
                    break;
                }
            }
        }
    }
    map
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

fn record_python_yaml_loaders(
    content: &str,
    safe: &mut FxHashSet<String>,
    unsafe_set: &mut FxHashSet<String>,
) {
    for line in content.lines() {
        let trimmed = line.trim();
        let Some(rest) = trimmed.strip_prefix("class ") else {
            continue;
        };
        let Some(open) = rest.find('(') else {
            continue;
        };
        let Some(close) = rest[open + 1..].find(')') else {
            continue;
        };
        let name = rest[..open].trim();
        if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            continue;
        }
        let bases = &rest[open + 1..open + 1 + close];
        let mut is_safe = false;
        let mut is_unsafe = false;
        for base in bases.split(',') {
            let short = base.trim().rsplit('.').next().unwrap_or("");
            if matches!(short, "SafeLoader" | "CSafeLoader") {
                is_safe = true;
            } else if matches!(
                short,
                "Loader" | "BaseLoader" | "FullLoader" | "UnsafeLoader"
            ) {
                is_unsafe = true;
            }
        }
        if is_safe && !is_unsafe {
            safe.insert(name.to_string());
        } else if is_unsafe {
            unsafe_set.insert(name.to_string());
        }
    }
}

fn extract_yaml_loader_name(code_line: &str) -> Option<String> {
    let idx = code_line.find("Loader=")?;
    let rest = code_line[idx + "Loader=".len()..].trim_start();
    let token: String = rest
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '.')
        .collect();
    let short = token.rsplit('.').next()?.trim();
    if short.is_empty() {
        None
    } else {
        Some(short.to_string())
    }
}

fn contains_timeout_kwarg(slice: &str) -> bool {
    let bytes = slice.as_bytes();
    let needle = b"timeout";
    let mut start = 0usize;
    while let Some(rel) = memmem::find(&bytes[start..], needle) {
        let pos = start + rel;
        let valid_before =
            pos == 0 || !(bytes[pos - 1].is_ascii_alphanumeric() || bytes[pos - 1] == b'_');
        if valid_before {
            let mut j = pos + needle.len();
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if bytes.get(j) == Some(&b'=') && bytes.get(j + 1) != Some(&b'=') {
                return true;
            }
        }
        start = pos + needle.len();
    }
    false
}

fn python_call_has_timeout(lines: &[&str], start_idx: usize) -> bool {
    let start_line = strip_trailing_comment(lines[start_idx], LangGroup::Python);
    let Some(req_pos) = start_line.find("requests.") else {
        return false;
    };
    let Some(rel_open) = start_line[req_pos..].find('(') else {
        return false;
    };
    let mut depth: i32 = 0;
    let mut started = false;
    let max_end = (start_idx + 12).min(lines.len());
    for (offset, raw) in lines[start_idx..max_end].iter().enumerate() {
        let code = strip_trailing_comment(raw, LangGroup::Python);
        let slice = if offset == 0 {
            &code[req_pos + rel_open..]
        } else {
            code
        };
        if contains_timeout_kwarg(slice) {
            return true;
        }
        for b in slice.bytes() {
            if b == b'(' {
                depth += 1;
                started = true;
            } else if b == b')' {
                depth -= 1;
                if started && depth <= 0 {
                    return false;
                }
            }
        }
    }
    false
}

fn is_python_tuple_assert(code_line: &str) -> bool {
    let trimmed = code_line.trim_start();
    let Some(rest) = trimmed.strip_prefix("assert") else {
        return false;
    };
    let rest = rest.trim_start();
    let Some(inside) = rest.strip_prefix('(') else {
        return false;
    };
    let mut depth: i32 = 1;
    let mut quote: Option<u8> = None;
    let mut escaped = false;
    for b in inside.bytes() {
        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == q {
                quote = None;
            }
            continue;
        }
        match b {
            b'\'' | b'"' => quote = Some(b),
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => {
                depth -= 1;
                if depth == 0 {
                    return false;
                }
            }
            b',' if depth == 1 => return true,
            _ => {}
        }
    }
    false
}

fn js_loop_only_uses_prev_index(lines: &[&str], start_idx: usize, code_line: &str) -> bool {
    let Some(semi1) = code_line.find(';') else {
        return false;
    };
    let rest = &code_line[semi1 + 1..];
    let Some(le_pos) = rest.find("<=") else {
        return false;
    };
    let idx_var = rest[..le_pos].trim();
    let after_le = rest[le_pos + 2..].trim_start();
    let Some(len_pos) = after_le.find(".length") else {
        return false;
    };
    let arr_expr = after_le[..len_pos].trim();
    if idx_var.is_empty()
        || arr_expr.is_empty()
        || !idx_var.bytes().all(is_word_byte)
        || !arr_expr.bytes().all(|b| is_word_byte(b) || b == b'.')
    {
        return false;
    }
    let prev_compact = format!("{arr_expr}[{idx_var}-1]");
    let prev_spaced = format!("{arr_expr}[{idx_var} - 1]");
    let direct = format!("{arr_expr}[{idx_var}]");
    let max_end = (start_idx + 12).min(lines.len());
    let mut saw_prev = false;
    let mut brace_depth: i32 = 0;
    let mut entered = false;
    for (offset, raw) in lines[start_idx..max_end].iter().enumerate() {
        let code = strip_trailing_comment(raw, LangGroup::Js);
        if offset > 0 {
            if code.contains(&direct) {
                return false;
            }
            if code.contains(&prev_compact) || code.contains(&prev_spaced) {
                saw_prev = true;
            }
        }
        for b in code.bytes() {
            if b == b'{' {
                brace_depth += 1;
                entered = true;
            } else if b == b'}' {
                brace_depth -= 1;
                if entered && brace_depth <= 0 {
                    return saw_prev;
                }
            }
        }
    }
    saw_prev
}

fn is_rust_test_attr(trimmed: &str) -> bool {
    if trimmed.starts_with("#[cfg(test)]")
        || trimmed == "#[test]"
        || trimmed.starts_with("#[tokio::test")
        || trimmed.starts_with("#[async_std::test")
        || trimmed.starts_with("#[rstest")
    {
        return true;
    }
    if let Some(rest) = trimmed.strip_prefix("#[cfg(all(") {
        if let Some(close) = rest.find("))") {
            let inner = &rest[..close];
            return inner.split(',').any(|part| part.trim() == "test");
        }
    }
    false
}

fn compute_rust_test_flags(lines: &[&str]) -> Vec<bool> {
    let mut flags = vec![false; lines.len()];
    let mut pending_test_attr = false;
    let mut in_test_depth: Option<i32> = None;
    let mut brace_depth: i32 = 0;
    let mut block_comment_depth: usize = 0;
    let mut raw_hashes: Option<usize> = None;
    let mut in_str = false;
    let mut escaped = false;

    for (idx, raw) in lines.iter().enumerate() {
        let trimmed = raw.trim();
        let in_test_now = in_test_depth.is_some();

        if block_comment_depth == 0 && raw_hashes.is_none() && !in_str {
            if is_rust_test_attr(trimmed) {
                pending_test_attr = true;
                flags[idx] = true;
                continue;
            }
            if pending_test_attr
                && (trimmed.is_empty() || trimmed.starts_with("#[") || trimmed.starts_with("//"))
            {
                flags[idx] = true;
                continue;
            }
        }

        let mut opens = 0i32;
        let mut closes = 0i32;
        let bytes = raw.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            if let Some(hashes) = raw_hashes {
                if bytes[i] == b'"' && (0..hashes).all(|k| bytes.get(i + 1 + k) == Some(&b'#')) {
                    raw_hashes = None;
                    i += 1 + hashes;
                    continue;
                }
                i += 1;
                continue;
            }
            if block_comment_depth > 0 {
                if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
                    block_comment_depth += 1;
                    i += 2;
                    continue;
                }
                if bytes[i] == b'*' && bytes.get(i + 1) == Some(&b'/') {
                    block_comment_depth -= 1;
                    i += 2;
                    continue;
                }
                i += 1;
                continue;
            }
            let b = bytes[i];
            if in_str {
                if escaped {
                    escaped = false;
                } else if b == b'\\' {
                    escaped = true;
                } else if b == b'"' {
                    in_str = false;
                }
                i += 1;
                continue;
            }
            if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
                break;
            }
            if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
                block_comment_depth = 1;
                i += 2;
                continue;
            }
            if let Some((hashes, after_quote)) = match_rust_raw_string_start(bytes, i) {
                raw_hashes = Some(hashes);
                i = after_quote;
                continue;
            }
            if b == b'"' {
                in_str = true;
            } else if b == b'\'' {
                if bytes.get(i + 1) == Some(&b'\\') && bytes.get(i + 3) == Some(&b'\'') {
                    i += 4;
                    continue;
                }
                if bytes.get(i + 2) == Some(&b'\'') {
                    i += 3;
                    continue;
                }
            } else if b == b'{' {
                opens += 1;
            } else if b == b'}' {
                closes += 1;
            }
            i += 1;
        }

        if pending_test_attr {
            flags[idx] = true;
            if opens > 0 {
                in_test_depth = Some(brace_depth);
                pending_test_attr = false;
            } else if trimmed.ends_with(';') && raw_hashes.is_none() && block_comment_depth == 0 {
                pending_test_attr = false;
            }
        } else if in_test_now {
            flags[idx] = true;
        }

        brace_depth += opens - closes;
        if let Some(target_depth) = in_test_depth {
            if brace_depth <= target_depth {
                in_test_depth = None;
            }
        }
    }
    flags
}

fn truncate_utf8(s: &str, max_chars: usize) -> String {
    s.chars().take(max_chars).collect()
}

fn read_peak_rss_mb() -> Option<usize> {
    crate::platform::read_peak_rss_mb().map(|mb| mb.max(0.0) as usize)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lang::{parse_git_ls_files_z, parse_ignore_content};
    use crate::model::{TierFilter, TARGET_PER_CATEGORY};
    use crate::rules::{build_rules, BuildOptions};
    use std::sync::atomic::{AtomicU64, Ordering};

    fn make_temp_dir(tag: &str) -> PathBuf {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let id = SEQ.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "anvarea_engine_test_{}_{}_{}",
            tag,
            std::process::id(),
            id
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp test dir");
        dir
    }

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

    #[test]
    fn suppresses_verified_false_positives_without_losing_real_bugs() {
        let built = build_rules(&BuildOptions {
            category: None,
            tier: TierFilter::Core,
            custom_rules_path: None,
        });
        let engine = AuditEngine::new(built.rules);
        let cfg = ScanConfig::default();

        let py_yaml_safe = engine.scan_text(
            "safe_yaml.py",
            "import yaml\nclass _FrontmatterLoader(yaml.SafeLoader):\n    pass\ndata = yaml.load(raw, Loader=_FrontmatterLoader)\n",
            &cfg,
        );
        assert!(!py_yaml_safe.iter().any(|h| h.id == "SEC-CORE-026"));

        let py_yaml_unsafe = engine.scan_text(
            "unsafe_yaml.py",
            "import yaml\nclass _BadLoader(yaml.UnsafeLoader):\n    pass\ndata = yaml.load(raw, Loader=_BadLoader)\n",
            &cfg,
        );
        assert!(py_yaml_unsafe.iter().any(|h| h.id == "SEC-CORE-026"));

        let py_req_safe = engine.scan_text(
            "req_safe.py",
            "r = requests.get(\n    url,\n    timeout = 5,\n)\n",
            &cfg,
        );
        assert!(!py_req_safe.iter().any(|h| h.id == "PERF-CORE-027"));

        let py_req_bad = engine.scan_text(
            "req_bad.py",
            "r = requests.get(\n    url,\n    headers={},\n)\n",
            &cfg,
        );
        assert!(py_req_bad.iter().any(|h| h.id == "PERF-CORE-027"));

        let py_assert_ok = engine.scan_text(
            "check.py",
            "assert (p / name).read_text() == 'ok', name\n_LIMIT = 2000  # issue #1145: x is 'y'\n",
            &cfg,
        );
        assert!(!py_assert_ok.iter().any(|h| h.id == "LOG-CORE-026"));
        assert!(!py_assert_ok.iter().any(|h| h.id == "LOG-CORE-025"));

        let py_assert_bad = engine.scan_text(
            "bad_assert.py",
            "assert (a == b, 'msg')\nif x is 'y':\n    pass\n",
            &cfg,
        );
        assert!(py_assert_bad.iter().any(|h| h.id == "LOG-CORE-026"));
        assert!(py_assert_bad.iter().any(|h| h.id == "LOG-CORE-025"));

        let js_dp = engine.scan_text(
            "lev.ts",
            "for (let i = 1; i <= a.length; i++) {\n  const c = a[i - 1];\n}\n",
            &cfg,
        );
        assert!(!js_dp.iter().any(|h| h.id == "LOG-CORE-003"));

        let js_oob = engine.scan_text(
            "oob.ts",
            "for (let i = 0; i <= a.length; i++) {\n  const c = a[i];\n}\n",
            &cfg,
        );
        assert!(js_oob.iter().any(|h| h.id == "LOG-CORE-003"));

        let rs_test = engine.scan_text(
            "src/lib.rs",
            "#[cfg(test)]\nmod tests {\n    #[test]\n    fn ok() {\n        let _x = Some(1).unwrap();\n    }\n}\n",
            &cfg,
        );
        assert!(!rs_test.iter().any(|h| h.id == "LOG-CORE-020"));

        let rs_prod = engine.scan_text(
            "src/lib.rs",
            "pub fn f() -> i32 { Some(1).unwrap() }\n#[cfg(test)]\nmod tests { fn t() { Some(1).unwrap(); } }\n",
            &cfg,
        );
        assert_eq!(
            rs_prod
                .iter()
                .find(|h| h.id == "LOG-CORE-020")
                .map(|h| h.count),
            Some(1)
        );
    }

    #[test]
    fn bom_backslash_ignore_and_segment_matching() {
        let parsed = parse_ignore_content(
            "\u{FEFF}out\r\nbuild\\\r\nsrc\\gen\\\r\n# comment\r\n**/generated/**\r\n",
        );
        assert_eq!(parsed, vec!["out", "build/", "src/gen/", "**/generated/**"]);

        let dir = make_temp_dir("ignore_seg");
        fs::create_dir_all(dir.join("src")).expect("mkdir src");
        fs::create_dir_all(dir.join("out")).expect("mkdir out");
        fs::create_dir_all(dir.join("foo/generated/sub")).expect("mkdir gen");
        fs::write(
            dir.join(".anvareaignore"),
            "\u{FEFF}out\r\nsrc\\gen\\\r\n**/generated/**\r\n",
        )
        .expect("write ignore");
        fs::write(dir.join("src/output.rs"), "fn a() {}\n").expect("write output.rs");
        fs::write(dir.join("src/rebuild.rs"), "fn b() {}\n").expect("write rebuild.rs");
        fs::write(dir.join("out/skip.rs"), "fn c() {}\n").expect("write skip.rs");
        fs::write(dir.join("foo/generated/sub/x.rs"), "fn d() {}\n").expect("write x.rs");

        let files = discover_files(&dir, false, &["build".to_string()]);
        assert!(files.contains(&"src/output.rs".to_string()));
        assert!(files.contains(&"src/rebuild.rs".to_string()));
        assert!(!files.contains(&"out/skip.rs".to_string()));
        assert!(!files.contains(&"foo/generated/sub/x.rs".to_string()));

        // Backslash path classification for Windows-formatted paths.
        let langs = classify_file(r"apps\web\src\locales\en.json");
        assert!(langs.contains(&LangGroup::I18n));
        assert!(classify_file("schema.prisma").contains(&LangGroup::Config));
        assert!(classify_file("svc.proto").contains(&LangGroup::Config));
        assert!(classify_file("nb.ipynb").contains(&LangGroup::Python));
        assert!(classify_file("terraform.tfstate").contains(&LangGroup::Iac));
        assert!(classify_file("view.jinja2").contains(&LangGroup::Markup));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn parses_git_ls_files_z_with_spaces_and_unicode() {
        let raw = b"src/main.rs\0docs/my file.md\0i18n/caf\xc3\xa9.json\0vendor/dep.js\0";
        let entries = parse_git_ls_files_z(raw);
        assert_eq!(entries.len(), 4);
        assert_eq!(entries[1], "docs/my file.md");
        assert_eq!(entries[2], "i18n/café.json");
    }

    #[test]
    fn scans_single_file_and_decodes_utf16_and_counts_skips() {
        let built = build_rules(&BuildOptions {
            category: None,
            tier: TierFilter::Core,
            custom_rules_path: None,
        });
        let engine = AuditEngine::new(built.rules);
        let cfg = ScanConfig {
            use_git_ls_files: false,
            ..Default::default()
        };

        let dir = make_temp_dir("single_utf16");
        let rs_file = dir.join("one.rs");
        fs::write(&rs_file, "pub fn f() -> i32 { Some(1).unwrap() }\n").expect("write one.rs");

        // Single-file scan must scan 1 file (not 0).
        let single_rep = engine.scan_directory(&rs_file, &cfg);
        assert_eq!(single_rep.meta.scanned_files, 1);
        assert!(single_rep
            .triggered_rules
            .iter()
            .any(|r| r.id == "LOG-CORE-020"));

        // UTF-16LE file with BOM should decode cleanly and match rules.
        let src = "pub fn g() -> i32 { Some(2).unwrap() }\r\n";
        let mut utf16_le = vec![0xFFu8, 0xFE];
        for cu in src.encode_utf16() {
            utf16_le.extend_from_slice(&cu.to_le_bytes());
        }
        fs::write(dir.join("win_le.rs"), &utf16_le).expect("write utf16le");

        // UTF-16BE file with BOM should decode cleanly.
        let mut utf16_be = vec![0xFEu8, 0xFF];
        for cu in src.encode_utf16() {
            utf16_be.extend_from_slice(&cu.to_be_bytes());
        }
        fs::write(dir.join("win_be.rs"), &utf16_be).expect("write utf16be");

        // Binary and invalid UTF-8 files must be counted.
        fs::write(dir.join("blob.dat"), b"abc\x00def").expect("write binary");
        fs::write(dir.join("bad.rs"), [0xFFu8, 0x80, 0x81]).expect("write bad utf8");

        let dir_rep = engine.scan_directory(&dir, &cfg);
        assert_eq!(dir_rep.meta.scanned_files, 3);
        assert_eq!(dir_rep.meta.skipped_binary_files, 1);
        assert_eq!(dir_rep.meta.skipped_non_utf8_files, 1);
        assert_eq!(
            dir_rep
                .triggered_rules
                .iter()
                .find(|r| r.id == "LOG-CORE-020")
                .map(|r| r.count),
            Some(3)
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlink_escaping_root() {
        let root = make_temp_dir("sym_root");
        let outside = make_temp_dir("sym_out");
        let secret_file = outside.join("secret.rs");
        fs::write(&secret_file, "fn leak() { Some(1).unwrap(); }\n").expect("write secret");
        fs::write(root.join("ok.rs"), "fn ok() {}\n").expect("write ok");
        let link_path = root.join("escape.rs");
        std::os::unix::fs::symlink(&secret_file, &link_path).expect("create symlink");

        let canon_root = normalize_canonical_path(&fs::canonicalize(&root).expect("canon root"));
        assert!(!is_path_within_canonical_root(&canon_root, &link_path));
        assert!(is_path_within_canonical_root(
            &canon_root,
            &root.join("ok.rs")
        ));

        assert_eq!(
            strip_windows_verbatim_prefix(r"\\?\C:\repo\src\main.rs"),
            r"C:\repo\src\main.rs"
        );
        assert_eq!(
            strip_windows_verbatim_prefix(r"\\?\UNC\server\share\file.rs"),
            r"\\server\share\file.rs"
        );

        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&outside);
    }

    #[test]
    fn inline_suppressions_and_baseline_filtering() {
        let built = build_rules(&BuildOptions {
            category: None,
            tier: TierFilter::Core,
            custom_rules_path: None,
        });
        let engine = AuditEngine::new(built.rules);
        let dir = make_temp_dir("sup_base");
        let code = "\
// anvarea-ignore-next-line: LOG-CORE-020
pub fn a() -> i32 { Some(1).unwrap() }
pub fn b() -> i32 { Some(2).unwrap() } // anvarea-ignore: LOG-CORE-020
pub fn c() -> i32 { Some(3).unwrap() }
// anvarea-ignore: all
let bad = reqwest::Client::builder().danger_accept_invalid_certs(true);
";
        fs::write(dir.join("main.rs"), code).expect("write main.rs");

        let cfg = ScanConfig {
            use_git_ls_files: false,
            ..Default::default()
        };
        let mut rep = engine.scan_directory(&dir, &cfg);
        assert_eq!(
            rep.triggered_rules
                .iter()
                .find(|r| r.id == "LOG-CORE-020")
                .map(|r| r.count),
            Some(1)
        );
        // `anvarea-ignore: all` must NOT suppress SecuritySecrets!
        assert!(rep.triggered_rules.iter().any(|r| r.id == "SEC-CORE-030"));
        assert!(rep.meta.suppressed_inline_count >= 2);

        // Baseline removes matched findings and synchronizes counters.
        let baseline = build_baseline(&rep);
        let removed = apply_baseline(&mut rep, &baseline);
        assert!(removed >= 2);
        assert_eq!(rep.total_matches, 0);
        assert_eq!(rep.triggered_rules_count, 0);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn lru_regex_cache_evicts_least_recently_used() {
        let built = build_rules(&BuildOptions {
            category: None,
            tier: TierFilter::Core,
            custom_rules_path: None,
        });
        let mut cache = RegexCache::new(64);
        for (idx, rule) in built.rules.iter().enumerate().take(64) {
            assert!(cache.get_or_compile(idx, rule).is_some());
        }
        assert_eq!(cache.len(), 64);
        // Touch rule 0 so rule 1 becomes LRU.
        assert!(cache.get_or_compile(0, &built.rules[0]).is_some());
        // Insert rule 64 -> must evict rule 1, keeping rule 0!
        assert!(cache.get_or_compile(64, &built.rules[64]).is_some());
        assert_eq!(cache.len(), 64);
        assert!(cache.contains(0));
        assert!(!cache.contains(1));
        assert!(cache.contains(64));
    }

    #[test]
    fn comment_stripping_handles_inline_raw_strings_docstrings_and_templates() {
        // Inline /* ... */ comment stripped while trailing code kept.
        let (flags, stripped) = compute_comment_flags_and_code(
            &[
                "const x = /* as any */ 1;",
                "/* only comment */",
                "const s = `a ${x /* as any */} b`;",
            ],
            LangGroup::Ts,
        );
        assert!(!flags[0]);
        assert!(!stripped[0].contains("as any"));
        assert!(flags[1]);
        assert!(!flags[2]);
        assert!(!stripped[2].contains("as any"));

        // Rust raw string containing braces inside #[cfg(all(test, ...))] does not desync test flags.
        let rs_lines = [
            "#[cfg(all(test, unix))]",
            "mod tests {",
            "    fn t() {",
            "        let s = r#\" } } // not comment \"#;",
            "        let _x = Some(1).unwrap();",
            "    }",
            "}",
            "pub fn prod() -> i32 { Some(2).unwrap() }",
        ];
        let tflags = compute_rust_test_flags(&rs_lines);
        assert!(tflags[4]);
        assert!(!tflags[7]);

        // Python triple-quoted docstring marked as comment while assigned string is preserved.
        let py_flags = compute_comment_flags_and_code(
            &[
                "\"\"\"",
                "eval('docs')",
                "\"\"\"",
                "sql = \"\"\"",
                "DELETE FROM users;",
                "\"\"\"",
            ],
            LangGroup::Python,
        )
        .0;
        assert!(py_flags[1]);
        assert!(!py_flags[4]);

        // Rust nested block comments with braces inside #[cfg(test)].
        let nested_rs = [
            "#[cfg(test)]",
            "mod t {",
            "    /* outer /* inner } } */ still comment */",
            "    fn a() { Some(1).unwrap(); }",
            "}",
            "fn b() { Some(2).unwrap(); }",
        ];
        let nflags = compute_rust_test_flags(&nested_rs);
        assert!(nflags[3]);
        assert!(!nflags[5]);
    }
}
