use crate::model::{Category, IndexKind, LangGroup, Rule, Severity, Tier, EXPANDED_PER_CATEGORY};
use crate::rules::{dedupe_key, make_rule, push_unique, RulePack};
use rustc_hash::FxHashSet;

pub struct SuppressionsRulePack;

impl RulePack for SuppressionsRulePack {
    fn category(&self) -> Category {
        Category::SuppressionsAllows
    }

    fn core_rules(&self) -> Vec<Rule> {
        let c = Category::SuppressionsAllows;
        let r = |n: usize,
                 sev: Severity,
                 lg: LangGroup,
                 ik: IndexKind,
                 key: &str,
                 mc: &str,
                 ex: &[&str],
                 pat: &str,
                 ci: bool,
                 msg: &str| {
            make_rule(
                format!("SUP-CORE-{n:03}"),
                c,
                Tier::Core,
                sev,
                lg,
                ik,
                key,
                mc,
                ex,
                pat.to_string(),
                ci,
                msg.to_string(),
            )
        };

        vec![
            r(1, Severity::High, LangGroup::Rust, IndexKind::Substr, "#![allow(", "#![allow(", &[], r"#!\[\s*allow\s*\(", false, "Rust crate-wide #![allow(...)] silences compiler/clippy diagnostics"),
            r(2, Severity::Medium, LangGroup::Rust, IndexKind::Substr, "#[allow(", "#[allow(", &[], r"#\[\s*allow\s*\(", false, "Rust item-level #[allow(...)] silences compiler/clippy diagnostics"),
            r(3, Severity::Critical, LangGroup::Rust, IndexKind::Word, "allow", "warnings", &[], r"#!?\s*\[\s*allow\s*\([^)]*\bwarnings\b", false, "Rust #[allow(warnings)] blankets all compiler warnings"),
            r(4, Severity::High, LangGroup::Rust, IndexKind::Word, "clippy", "clippy::all", &[], r"#!?\s*\[\s*allow\s*\([^)]*clippy::all\b", false, "Rust #[allow(clippy::all)] disables all Clippy lints"),
            r(5, Severity::High, LangGroup::Rust, IndexKind::Word, "unsafe_code", "unsafe_code", &[], r"#!?\s*\[\s*allow\s*\([^)]*unsafe_code\b", false, "Rust #[allow(unsafe_code)] overrides unsafe prohibition"),
            r(6, Severity::High, LangGroup::Rust, IndexKind::Word, "unused_must_use", "unused_must_use", &[], r"#!?\s*\[\s*allow\s*\([^)]*unused_must_use\b", false, "Rust #[allow(unused_must_use)] hides ignored Result/Error values"),
            r(7, Severity::Medium, LangGroup::Rust, IndexKind::Word, "dead_code", "dead_code", &[], r"#!?\s*\[\s*allow\s*\([^)]*dead_code\b", false, "Rust #[allow(dead_code)] hides unused items"),
            r(8, Severity::Medium, LangGroup::Rust, IndexKind::Word, "unused", "unused", &[], r"#!?\s*\[\s*allow\s*\([^)]*unused(?:_variables|_imports|_mut|_assignments)?\b", false, "Rust #[allow(unused*)] hides unused code"),
            r(9, Severity::High, LangGroup::Ts, IndexKind::Substr, "@ts-ignore", "@ts-ignore", &[], r"@ts-ignore\b", false, "TypeScript @ts-ignore suppresses compiler errors unchecked"),
            r(10, Severity::Critical, LangGroup::Ts, IndexKind::Substr, "@ts-nocheck", "@ts-nocheck", &[], r"@ts-nocheck\b", false, "TypeScript @ts-nocheck disables type checking for entire file"),
            r(11, Severity::Medium, LangGroup::Ts, IndexKind::Substr, "@ts-expect-error", "@ts-expect-error", &[], r"@ts-expect-error\b", false, "TypeScript @ts-expect-error suppresses type error — verify justification"),
            r(12, Severity::High, LangGroup::Js, IndexKind::Substr, "eslint-disable", "eslint-disable", &[], r"eslint-disable(?:-next-line|-line)?\b", false, "ESLint directive suppresses linter diagnostics"),
            r(13, Severity::Medium, LangGroup::Js, IndexKind::Substr, "biome-ignore", "biome-ignore", &[], r"biome-ignore\b", false, "Biome directive suppresses linter/formatter check"),
            r(14, Severity::Medium, LangGroup::Js, IndexKind::Substr, "oxlint-disable", "oxlint-disable", &[], r"oxlint-disable\b", false, "Oxlint directive suppresses linter diagnostics"),
            r(15, Severity::Medium, LangGroup::Js, IndexKind::Word, "ignore", "istanbul ignore", &[], r"(?:istanbul|c8|v8)\s+ignore\b", false, "Code coverage ignore pragma hides untested branch"),
            r(16, Severity::High, LangGroup::Python, IndexKind::Substr, "noqa", "noqa", &[], r"#\s*noqa(?:\s*:|\b)", true, "Python # noqa suppresses flake8/ruff warnings"),
            r(17, Severity::High, LangGroup::Python, IndexKind::Substr, "type: ignore", "type: ignore", &[], r"#\s*type\s*:\s*ignore\b", true, "Python # type: ignore suppresses mypy/pyright type errors"),
            r(18, Severity::Medium, LangGroup::Python, IndexKind::Substr, "pylint: disable", "pylint: disable", &[], r"#\s*pylint\s*:\s*disable\s*=", true, "Python # pylint: disable suppresses Pylint checks"),
            r(19, Severity::Medium, LangGroup::Python, IndexKind::Substr, "pyright: ignore", "pyright: ignore", &[], r"#\s*pyright\s*:\s*ignore\b", true, "Python # pyright: ignore suppresses Pyright checks"),
            r(20, Severity::High, LangGroup::Python, IndexKind::Substr, "nosec", "nosec", &[], r"#\s*nosec\b", true, "Python # nosec suppresses Bandit security checks"),
            r(21, Severity::Medium, LangGroup::Python, IndexKind::Word, "filterwarnings", "ignore", &[], r#"warnings\.filterwarnings\s*\(\s*['"]ignore['"]"#, false, "Python warnings.filterwarnings('ignore') suppresses runtime warnings"),
            r(22, Severity::High, LangGroup::Go, IndexKind::Substr, "nolint", "nolint", &[], r"//\s*nolint(?::[a-z0-9_,-]+)?\b", true, "Go //nolint suppresses golangci-lint diagnostics"),
            r(23, Severity::High, LangGroup::Go, IndexKind::Substr, "#nosec", "#nosec", &[], r"//\s*#nosec\b", true, "Go // #nosec suppresses gosec security checks"),
            r(24, Severity::Medium, LangGroup::Go, IndexKind::Substr, "go:linkname", "go:linkname", &[], r"//go:(?:linkname|nosplit|noescape)\b", false, "Go compiler directive bypasses normal safety/ABI checks"),
            r(25, Severity::High, LangGroup::Java, IndexKind::Word, "suppresswarnings", "suppresswarnings", &[], r"@SuppressWarnings\s*\(", false, "Java @SuppressWarnings silences compiler/static warnings"),
            r(26, Severity::Medium, LangGroup::Java, IndexKind::Substr, "noinspection", "noinspection", &[], r"//\s*noinspection\b", true, "JVM //noinspection silences IDE/inspection warnings"),
            r(27, Severity::High, LangGroup::Kotlin, IndexKind::Word, "suppress", "@suppress", &[], r"@(?:file:)?Suppress\s*\(", false, "Kotlin @Suppress silences compiler/detekt/ktlint warnings"),
            r(28, Severity::Medium, LangGroup::Scala, IndexKind::Word, "nowarn", "@nowarn", &[], r"@nowarn\b|@unchecked\b", false, "Scala @nowarn/@unchecked suppresses compiler checks"),
            r(29, Severity::High, LangGroup::C, IndexKind::Substr, "diagnostic ignored", "diagnostic ignored", &[], r"#pragma\s+(?:GCC|clang)\s+diagnostic\s+ignored\b", false, "C/C++ GCC/Clang #pragma diagnostic ignored suppresses compiler warnings"),
            r(30, Severity::High, LangGroup::Cpp, IndexKind::Substr, "warning(disable", "warning(disable", &[], r"#pragma\s+warning\s*\(\s*disable\b", false, "MSVC #pragma warning(disable: ...) suppresses compiler warnings"),
            r(31, Severity::Medium, LangGroup::Cpp, IndexKind::Word, "nolint", "nolint", &[], r"//\s*NOLINT(?:NEXTLINE|BEGIN)?\b", false, "clang-tidy NOLINT suppresses C/C++ static analysis"),
            r(32, Severity::High, LangGroup::CSharp, IndexKind::Substr, "#pragma warning disable", "#pragma warning disable", &[], r"#pragma\s+warning\s+disable\b", false, "C# #pragma warning disable suppresses compiler/Roslyn warnings"),
            r(33, Severity::High, LangGroup::CSharp, IndexKind::Word, "suppressmessage", "suppressmessage", &[], r"\[\s*SuppressMessage\s*\(", false, "C# [SuppressMessage] suppresses static analyzer diagnostics"),
            r(34, Severity::High, LangGroup::CSharp, IndexKind::Substr, "<nowarn>", "<nowarn>", &[], r"<NoWarn>[^<]+</NoWarn>", true, "MSBuild <NoWarn> disables C# warnings project-wide"),
            r(35, Severity::Medium, LangGroup::FSharp, IndexKind::Substr, "#nowarn", "#nowarn", &[], r#"#nowarn\s+["']?[0-9]+"#, false, "F# #nowarn suppresses compiler warnings"),
            r(36, Severity::Medium, LangGroup::Swift, IndexKind::Substr, "swiftlint:disable", "swiftlint:disable", &[], r"//\s*swiftlint:disable\b", false, "Swift // swiftlint:disable suppresses SwiftLint rules"),
            r(37, Severity::High, LangGroup::Swift, IndexKind::Word, "unchecked", "@unchecked", &[], r"@unchecked\s+Sendable\b", false, "Swift @unchecked Sendable bypasses concurrency safety checks"),
            r(38, Severity::Medium, LangGroup::Dart, IndexKind::Substr, "ignore_for_file:", "ignore_for_file:", &[], r"//\s*ignore(?:_for_file)?\s*:", false, "Dart // ignore suppresses analyzer lints"),
            r(39, Severity::Medium, LangGroup::Ruby, IndexKind::Substr, "rubocop:disable", "rubocop:disable", &[], r"#\s*(?:rubocop|standard):disable\b", false, "Ruby rubocop:disable suppresses linter checks"),
            r(40, Severity::Medium, LangGroup::Php, IndexKind::Substr, "phpstan-ignore", "phpstan-ignore", &[], r"(?:@phpstan-ignore|@psalm-suppress|phpcs:ignore)\b", false, "PHP static analysis suppression directive"),
            r(41, Severity::High, LangGroup::Shell, IndexKind::Substr, "shellcheck disable", "shellcheck disable", &[], r"#\s*shellcheck\s+disable=", false, "ShellCheck disable directive suppresses shell safety warning"),
            r(42, Severity::Medium, LangGroup::Iac, IndexKind::Substr, "hadolint ignore", "hadolint ignore", &[], r"#\s*hadolint\s+ignore=", false, "Hadolint Dockerfile lint suppression"),
            r(43, Severity::High, LangGroup::Iac, IndexKind::Substr, "checkov:skip", "checkov:skip", &[], r"#\s*(?:checkov:skip|tfsec:ignore|trivy:ignore)\b", true, "IaC security scanner suppression (Checkov/tfsec/Trivy)"),
            r(44, Severity::High, LangGroup::Solidity, IndexKind::Substr, "solhint-disable", "solhint-disable", &[], r"//\s*(?:solhint-disable|slither-disable)\b", false, "Solidity security/linter suppression (Solhint/Slither)"),
            r(45, Severity::Medium, LangGroup::Haskell, IndexKind::Substr, "-wno-", "-wno-", &[], r"OPTIONS_GHC[^\n]*-Wno-", false, "Haskell GHC pragma suppresses compiler warnings"),
            r(46, Severity::Medium, LangGroup::Elixir, IndexKind::Substr, "nowarn", "nowarn", &[], r"@dialyzer\s+\{:nowarn|credo:disable", false, "Elixir Dialyzer/Credo suppression"),
            r(47, Severity::Medium, LangGroup::Lua, IndexKind::Substr, "diagnostic disable", "diagnostic disable", &[], r"---@diagnostic\s+disable\b|luacheck:\s*ignore\b", false, "LuaLS/Luacheck diagnostic suppression"),
            r(48, Severity::High, LangGroup::All, IndexKind::Word, "nosonar", "nosonar", &[], r"\bNOSONAR\b", false, "Universal NOSONAR suppresses SonarQube security/bug findings"),
            r(49, Severity::High, LangGroup::All, IndexKind::Word, "nosemgrep", "nosemgrep", &[], r"\bnosemgrep\b", true, "Universal nosemgrep suppresses Semgrep security/bug rules"),
            r(50, Severity::High, LangGroup::All, IndexKind::Substr, "codeql[", "codeql[", &[], r"(?:lgtm\[|codeql\[)", true, "CodeQL/LGTM alert suppression comment"),
        ]
    }

    fn expanded_rules(&self, core: &[Rule]) -> Vec<Rule> {
        let c = Category::SuppressionsAllows;
        let mut out = Vec::with_capacity(EXPANDED_PER_CATEGORY);
        let mut seen: FxHashSet<String> = core.iter().map(dedupe_key).collect();
        let mut seq: usize = 1;

        let mut add = |sev: Severity,
                       lg: LangGroup,
                       ik: IndexKind,
                       key: &str,
                       mc: &str,
                       pat: String,
                       ci: bool,
                       msg: String|
         -> bool {
            let id = format!("SUP-EXP-{seq:05}");
            seq += 1;
            push_unique(
                &mut out,
                &mut seen,
                EXPANDED_PER_CATEGORY,
                make_rule(id, c, Tier::Expanded, sev, lg, ik, key, mc, &[], pat, ci, msg),
            )
        };

        // Matrix 1: Rust #[allow(...)] / #![allow(...)] / #[expect(...)] across 180+ rustc & clippy lints
        let rust_lints = [
            "warnings", "dead_code", "unused", "unused_variables", "unused_imports", "unused_mut",
            "unused_assignments", "unused_must_use", "unused_results", "unused_parens",
            "unused_braces", "unused_macros", "unused_attributes", "unused_qualifications",
            "unused_extern_crates", "unused_lifetimes", "unused_labels", "unused_doc_comments",
            "unreachable_code", "unreachable_patterns", "unreachable_pub", "deprecated",
            "unsafe_code", "unsafe_op_in_unsafe_fn", "non_snake_case", "non_camel_case_types",
            "non_upper_case_globals", "non_shorthand_field_patterns", "missing_docs",
            "missing_debug_implementations", "missing_copy_implementations", "overflowing_literals",
            "arithmetic_overflow", "unconditional_recursion", "while_true", "improper_ctypes",
            "improper_ctypes_definitions", "invalid_value", "unaligned_references",
            "mutable_transmutes", "transmute_null_to_fn", "ambiguous_glob_reexports",
            "clashing_extern_declarations", "confusable_idents", "const_err", "dangling_pointers_from_temporaries",
            "drop_bounds", "dropping_references", "forgetting_references", "function_item_references",
            "hidden_glob_reexports", "incomplete_features", "internal_features", "invalid_nan_comparisons",
            "irrefutable_let_patterns", "late_bound_lifetime_arguments", "legacy_derive_helpers",
            "macro_use_extern_crate", "meta_variable_misuse", "mixed_script_confusables",
            "noop_method_call", "opaque_hidden_inferred_bound", "overlapping_range_endpoints",
            "path_statements", "private_interfaces", "private_bounds", "redundant_imports",
            "redundant_lifetimes", "redundant_semicolons", "semicolon_in_expressions_from_macros",
            "single_use_lifetimes", "suspicious_double_ref_op", "trivial_bounds", "trivial_casts",
            "trivial_numeric_casts", "type_alias_bounds", "uncommon_codepoints", "unconditional_panic",
            "unknown_lints", "unnameable_test_items", "unpredictable_function_pointer_comparisons",
            "variant_size_differences",
            // Clippy lints
            "clippy::all", "clippy::pedantic", "clippy::nursery", "clippy::restriction",
            "clippy::correctness", "clippy::suspicious", "clippy::complexity", "clippy::perf",
            "clippy::style", "clippy::cargo", "clippy::unwrap_used", "clippy::expect_used",
            "clippy::panic", "clippy::todo", "clippy::unimplemented", "clippy::unreachable",
            "clippy::indexing_slicing", "clippy::integer_division", "clippy::arithmetic_side_effects",
            "clippy::as_conversions", "clippy::cast_possible_truncation", "clippy::cast_sign_loss",
            "clippy::cast_possible_wrap", "clippy::cast_precision_loss", "clippy::cast_lossless",
            "clippy::cast_ptr_alignment", "clippy::ptr_as_ptr", "clippy::transmute_ptr_to_ptr",
            "clippy::undocumented_unsafe_blocks", "clippy::multiple_unsafe_ops_per_block",
            "clippy::unsafe_derive_deserialize", "clippy::not_unsafe_ptr_arg_deref",
            "clippy::mut_from_ref", "clippy::mem_forget", "clippy::exit", "clippy::dbg_macro",
            "clippy::print_stdout", "clippy::print_stderr", "clippy::too_many_arguments",
            "clippy::too_many_lines", "clippy::cognitive_complexity", "clippy::type_complexity",
            "clippy::large_enum_variant", "clippy::large_futures", "clippy::large_stack_arrays",
            "clippy::box_collection", "clippy::vec_box", "clippy::needless_collect",
            "clippy::clone_on_copy", "clippy::unnecessary_clone", "clippy::redundant_clone",
            "clippy::await_holding_lock", "clippy::await_holding_refcell_ref",
            "clippy::future_not_send", "clippy::mutex_atomic", "clippy::mutex_integer",
            "clippy::rc_mutex", "clippy::let_underscore_future", "clippy::let_underscore_lock",
            "clippy::let_underscore_must_use", "clippy::map_err_ignore", "clippy::result_unit_err",
            "clippy::missing_errors_doc", "clippy::missing_panics_doc", "clippy::missing_safety_doc",
            "clippy::float_cmp", "clippy::float_equality_without_abs", "clippy::eq_op",
            "clippy::erasing_op", "clippy::almost_swapped", "clippy::bad_bit_mask",
            "clippy::bool_comparison", "clippy::collapsible_if", "clippy::if_same_then_else",
            "clippy::ifs_same_cond", "clippy::logic_bug", "clippy::never_loop",
            "clippy::overly_complex_bool_expr", "clippy::reversed_empty_ranges",
            "clippy::self_assignment", "clippy::suspicious_arithmetic_impl",
            "clippy::suspicious_assignment_formatting", "clippy::suspicious_else_formatting",
            "clippy::suspicious_open_options", "clippy::suspicious_operation_groupings",
            "clippy::wrong_self_convention", "clippy::zero_divided_by_zero",
            "clippy::module_inception", "clippy::module_name_repetitions",
            "clippy::wildcard_imports", "clippy::enum_glob_use", "clippy::shadow_reuse",
            "clippy::shadow_same", "clippy::shadow_unrelated", "clippy::str_to_string",
            "clippy::string_add", "clippy::format_push_string", "clippy::inefficient_to_string",
            "clippy::iter_kv_map", "clippy::manual_memcpy", "clippy::needless_pass_by_value",
            "clippy::trivially_copy_pass_by_ref", "clippy::unnecessary_wraps",
            "clippy::unused_async", "clippy::unused_self", "clippy::disallowed_methods",
            "clippy::disallowed_types", "clippy::disallowed_macros",
        ];

        for lint in rust_lints {
            let escaped = regex::escape(lint);
            let tok = lint.split("::").last().unwrap_or(lint).to_ascii_lowercase();
            let forms = [
                ("#![allow(", format!(r"#!\[\s*allow\s*\([^)]*\b{escaped}\b"), format!("Rust crate-wide #![allow({lint})]")),
                ("#[allow(", format!(r"#\[\s*allow\s*\([^)]*\b{escaped}\b"), format!("Rust item-level #[allow({lint})]")),
                ("cfg_attr", format!(r"cfg_attr\s*\([^)]*allow\s*\([^)]*\b{escaped}\b"), format!("Rust conditional cfg_attr(..., allow({lint}))")),
                ("#[expect(", format!(r"#!?\s*\[\s*expect\s*\([^)]*\b{escaped}\b"), format!("Rust #[expect({lint})] suppression")),
            ];
            for (mc, pat, msg) in forms {
                if !add(Severity::Medium, LangGroup::Rust, IndexKind::Word, &tok, mc, pat, false, msg) {
                    return out;
                }
            }
        }

        // Matrix 2: Every-language linter/compiler/security suppression directives x specific rules
        let lang_directives: Vec<(LangGroup, &[(&str, &str, &str)], &[&str])> = vec![
            (
                LangGroup::Ts,
                &[
                    ("eslint-disable-next-line", r"eslint-disable-next-line[^\n]*", "ESLint next-line disable"),
                    ("eslint-disable-line", r"eslint-disable-line[^\n]*", "ESLint inline disable"),
                    ("eslint-disable", r"/\*\s*eslint-disable[^\n]*", "ESLint block/file disable"),
                    ("biome-ignore", r"biome-ignore[^\n]*", "Biome ignore"),
                    ("oxlint-disable", r"oxlint-disable[^\n]*", "Oxlint disable"),
                    ("@ts-expect-error", r"@ts-expect-error[^\n]*", "TS expect-error"),
                    ("@ts-ignore", r"@ts-ignore[^\n]*", "TS ignore"),
                ],
                &[
                    "no-explicit-any", "no-unsafe-assignment", "no-unsafe-call", "no-unsafe-member-access",
                    "no-unsafe-return", "no-unsafe-argument", "no-floating-promises", "no-misused-promises",
                    "no-unused-vars", "no-empty", "no-console", "no-debugger", "no-eval", "no-implied-eval",
                    "no-new-func", "no-shadow", "no-param-reassign", "no-bitwise", "no-plusplus",
                    "no-await-in-loop", "no-constant-condition", "no-unreachable", "no-fallthrough",
                    "ban-ts-comment", "ban-types", "no-non-null-assertion", "no-var-requires",
                    "require-await", "consistent-return", "eqeqeq", "curly", "complexity", "max-lines",
                    "security/detect-object-injection", "security/detect-non-literal-regexp",
                    "security/detect-child-process", "security/detect-eval-with-expression",
                    "vue/no-v-html", "vue/no-mutating-props", "vue/no-use-v-if-with-v-for",
                    "vue/require-v-for-key", "vue/no-side-effects-in-computed-properties",
                    "react-hooks/exhaustive-deps", "react/no-danger", "import/no-cycle",
                    "unicorn/no-null", "sonarjs/cognitive-complexity", "perfectionist",
                    "suspicious/noExplicitAny", "correctness/noUnusedVariables", "style/noNonNullAssertion",
                    "security/noDangerouslySetInnerHtml", "a11y/noSvgWithoutTitle", "no-empty-function",
                    "no-loss-of-precision", "no-promise-executor-return", "no-unsafe-negation",
                    "prefer-const", "no-var", "no-undef",
                ],
            ),
            (
                LangGroup::Vue,
                &[
                    ("eslint-disable-next-line", r"eslint-disable-next-line[^\n]*", "Vue ESLint next-line disable"),
                    ("eslint-disable", r"eslint-disable[^\n]*", "Vue ESLint disable"),
                    ("@ts-ignore", r"@ts-ignore[^\n]*", "Vue @ts-ignore"),
                    ("@ts-expect-error", r"@ts-expect-error[^\n]*", "Vue @ts-expect-error"),
                    ("biome-ignore", r"biome-ignore[^\n]*", "Vue biome-ignore"),
                ],
                &[
                    "no-explicit-any", "no-v-html", "no-mutating-props", "no-use-v-if-with-v-for",
                    "require-v-for-key", "no-unused-vars", "no-console", "no-empty", "no-floating-promises",
                    "no-non-null-assertion", "ban-ts-comment", "no-side-effects-in-computed-properties",
                    "no-async-in-computed-properties", "no-watch-after-await", "no-lifecycle-after-await",
                    "no-setup-props-reactivity-loss", "no-ref-as-operand", "valid-v-for", "valid-v-model",
                    "no-deprecated-slot-attribute", "no-dupe-keys", "no-duplicate-attributes",
                    "no-template-shadow", "one-component-per-file", "require-prop-types",
                    "no-unsafe-assignment", "no-unsafe-call", "no-unsafe-member-access",
                    "no-unsafe-return", "consistent-return",
                ],
            ),
            (
                LangGroup::Python,
                &[
                    ("noqa:", r"#\s*noqa\s*:[^\n]*", "Python flake8/ruff noqa"),
                    ("pylint: disable=", r"#\s*pylint\s*:\s*disable=[^\n]*", "Python pylint disable"),
                    ("type: ignore[", r"#\s*type\s*:\s*ignore\[[^\n]*", "Python mypy type: ignore"),
                    ("pyright: ignore[", r"#\s*pyright\s*:\s*ignore\[[^\n]*", "Python pyright ignore"),
                    ("nosec", r"#\s*nosec[^\n]*", "Python bandit nosec"),
                ],
                &[
                    "E501", "E711", "E712", "E721", "E722", "E731", "E741", "F401", "F403", "F405",
                    "F811", "F821", "F841", "B001", "B006", "B007", "B008", "B011", "B018", "B023",
                    "B101", "B102", "B104", "B105", "B106", "B107", "B108", "B110", "B112", "B301",
                    "B303", "B307", "B310", "B311", "B324", "B403", "B404", "B501", "B506", "B602",
                    "B603", "B605", "B607", "B608", "S101", "S102", "S104", "S105", "S106", "S108",
                    "S110", "S112", "S301", "S307", "S311", "S324", "S501", "S506", "S602", "S603",
                    "S605", "S608", "BLE001", "C901", "PLR0912", "PLR0913", "PLR0915", "TRY003",
                    "ARG001", "ARG002", "SLF001", "ANN001", "ANN201", "ANN401", "broad-except",
                    "bare-except", "unused-variable", "unused-import", "unused-argument",
                    "protected-access", "too-many-arguments", "too-many-locals", "too-many-branches",
                    "eval-used", "exec-used", "subprocess-run-check", "arg-type", "assignment",
                    "attr-defined", "index", "misc", "override", "return-value", "union-attr",
                    "reportGeneralTypeIssues", "reportOptionalMemberAccess", "reportUnknownMemberType",
                ],
            ),
            (
                LangGroup::Go,
                &[
                    ("nolint:", r"//\s*nolint:[^\n]*", "Go golangci-lint nolint"),
                    ("#nosec", r"//\s*#nosec[^\n]*", "Go gosec #nosec"),
                ],
                &[
                    "errcheck", "govet", "staticcheck", "ineffassign", "unused", "gosimple", "gosec",
                    "bodyclose", "sqlclosecheck", "rowserrcheck", "nilerr", "errorlint", "wrapcheck",
                    "contextcheck", "noctx", "gocyclo", "cyclop", "funlen", "gocognit", "nestif",
                    "exhaustive", "forcetypeassert", "nilnil", "prealloc", "unparam", "unconvert",
                    "goconst", "gocritic", "revive", "stylecheck", "exportloopref", "copyloopvar",
                    "durationcheck", "makezero", "nilnesserr", "reassign", "rowserrcheck",
                    "G101", "G102", "G103", "G104", "G106", "G107", "G108", "G109", "G110", "G112",
                    "G114", "G201", "G202", "G203", "G204", "G301", "G302", "G304", "G305", "G306",
                    "G307", "G401", "G402", "G404", "G501", "G505", "G601", "all",
                ],
            ),
            (
                LangGroup::Java,
                &[
                    ("@suppresswarnings", r"@SuppressWarnings\s*\([^\n]*", "Java @SuppressWarnings"),
                    ("noinspection", r"//\s*noinspection[^\n]*", "Java //noinspection"),
                ],
                &[
                    "all", "unchecked", "rawtypes", "deprecation", "serial", "unused", "fallthrough",
                    "cast", "divzero", "empty", "finally", "overrides", "path", "static", "try",
                    "varargs", "removal", "restricted", "ConstantConditions", "DataFlowIssue",
                    "NullPointerException", "ResultOfMethodCallIgnored", "EmptyCatchBlock",
                    "CatchMayIgnoreException", "ThrowablePrintedToSystemOut", "BusyWait",
                    "SynchronizationOnLocalVariableOrMethodParameter", "SqlNoDataSourceInspection",
                    "Security", "Injection", "HardcodedPassword", "InsecureCrypto",
                ],
            ),
            (
                LangGroup::Kotlin,
                &[
                    ("@suppress", r"@(?:file:)?Suppress\s*\([^\n]*", "Kotlin @Suppress"),
                    ("noinspection", r"//\s*noinspection[^\n]*", "Kotlin //noinspection"),
                ],
                &[
                    "UNCHECKED_CAST", "DEPRECATION", "UNUSED_PARAMETER", "UNUSED_VARIABLE",
                    "UNUSED_VALUE", "UNREACHABLE_CODE", "NOTHING_TO_INLINE", "SENSELESS_COMPARISON",
                    "USELESS_CAST", "CAST_NEVER_SUCCEEDS", "REDUNDANT_NULLABLE", "OPT_IN_USAGE",
                    "EXPERIMENTAL_API_USAGE", "DELICATE_COROUTINES_API", "TooGenericExceptionCaught",
                    "SwallowedException", "EmptyCatchBlock", "MagicNumber", "ComplexMethod",
                    "LongMethod", "NestedBlockDepth", "UnsafeCallOnNullableType", "GlobalCoroutineUsage",
                    "HardcodedStringLiteral", "SetJavaScriptEnabled", "TrustAllX509TrustManager",
                    "AllowAllHostnameVerifier", "JavascriptInterface", "WorldReadableFiles",
                ],
            ),
            (
                LangGroup::CSharp,
                &[
                    ("#pragma warning disable", r"#pragma\s+warning\s+disable[^\n]*", "C# pragma warning disable"),
                    ("suppressmessage", r"SuppressMessage\s*\([^\n]*", "C# SuppressMessage"),
                ],
                &[
                    "CS0162", "CS0168", "CS0169", "CS0219", "CS0414", "CS0618", "CS0649", "CS1591",
                    "CS1998", "CS4014", "CS8600", "CS8601", "CS8602", "CS8603", "CS8604", "CS8618",
                    "CS8625", "CA1031", "CA1062", "CA1303", "CA1822", "CA2000", "CA2007", "CA2100",
                    "CA2200", "CA2201", "CA2227", "CA2300", "CA2301", "CA2310", "CA3001", "CA3002",
                    "CA3003", "CA3004", "CA3006", "CA3007", "CA3008", "CA3012", "CA5350", "CA5351",
                    "CA5358", "CA5359", "CA5364", "CA5372", "CA5384", "CA5394", "CA5397", "CA5400",
                    "IDE0051", "IDE0052", "IDE0059", "IDE0060", "S108", "S1144", "S1172", "S2259",
                    "S2486", "S3776", "S4426", "S4830", "S5122", "all",
                ],
            ),
            (
                LangGroup::Cpp,
                &[
                    ("diagnostic ignored", r"#pragma\s+(?:GCC|clang)\s+diagnostic\s+ignored[^\n]*", "C++ diagnostic ignored"),
                    ("warning(disable", r"#pragma\s+warning\s*\(\s*disable[^\n]*", "MSVC warning disable"),
                    ("nolint", r"//\s*NOLINT(?:NEXTLINE)?[^\n]*", "clang-tidy NOLINT"),
                ],
                &[
                    "-Wall", "-Wextra", "-Werror", "-Wunused", "-Wunused-variable", "-Wunused-parameter",
                    "-Wunused-result", "-Wsign-compare", "-Wsign-conversion", "-Wconversion",
                    "-Wshadow", "-Wuninitialized", "-Wmaybe-uninitialized", "-Wformat",
                    "-Wformat-security", "-Wdeprecated-declarations", "-Wstrict-aliasing",
                    "-Wnull-dereference", "-Warray-bounds", "-Wstringop-overflow", "-Wuse-after-free",
                    "-Wreturn-type", "-Wswitch", "-Wimplicit-fallthrough", "-Wfloat-equal",
                    "-Wcast-qual", "-Wcast-align", "-Wundef", "-Wmissing-field-initializers",
                    "4996", "4244", "4267", "4100", "4101", "4189", "4305", "4700", "4701", "4702",
                    "bugprone-", "cert-", "clang-analyzer-", "concurrency-", "cppcoreguidelines-",
                    "misc-", "modernize-", "performance-", "portability-", "readability-",
                ],
            ),
            (
                LangGroup::C,
                &[
                    ("diagnostic ignored", r"#pragma\s+(?:GCC|clang)\s+diagnostic\s+ignored[^\n]*", "C diagnostic ignored"),
                    ("nolint", r"//\s*NOLINT(?:NEXTLINE)?[^\n]*", "C clang-tidy NOLINT"),
                ],
                &[
                    "-Wall", "-Wextra", "-Werror", "-Wunused", "-Wsign-compare", "-Wconversion",
                    "-Wshadow", "-Wuninitialized", "-Wformat", "-Wformat-security",
                    "-Wdeprecated-declarations", "-Wstrict-aliasing", "-Wnull-dereference",
                    "-Warray-bounds", "-Wstringop-overflow", "-Wuse-after-free", "-Wreturn-type",
                    "-Wswitch", "-Wimplicit-fallthrough", "-Wpointer-sign", "-Wint-conversion",
                    "-Wimplicit-function-declaration", "-Wdiscarded-qualifiers", "bugprone-",
                    "cert-", "clang-analyzer-", "security.",
                ],
            ),
            (
                LangGroup::Shell,
                &[
                    ("shellcheck disable=", r"#\s*shellcheck\s+disable=[^\n]*", "ShellCheck disable"),
                ],
                &[
                    "SC1090", "SC1091", "SC2001", "SC2002", "SC2006", "SC2012", "SC2015", "SC2016",
                    "SC2027", "SC2034", "SC2035", "SC2044", "SC2046", "SC2048", "SC2053", "SC2064",
                    "SC2068", "SC2086", "SC2088", "SC2089", "SC2090", "SC2091", "SC2115", "SC2116",
                    "SC2120", "SC2128", "SC2129", "SC2143", "SC2145", "SC2154", "SC2155", "SC2162",
                    "SC2164", "SC2181", "SC2188", "SC2206", "SC2207", "SC2219", "SC2236", "SC2294",
                ],
            ),
            (
                LangGroup::Ruby,
                &[
                    ("rubocop:disable", r"#\s*rubocop:disable[^\n]*", "Ruby RuboCop disable"),
                    ("standard:disable", r"#\s*standard:disable[^\n]*", "Ruby StandardRB disable"),
                ],
                &[
                    "all", "Security/Eval", "Security/Open", "Security/YAMLLoad", "Security/MarshalLoad",
                    "Security/JSONLoad", "Security/IoMethods", "Lint/SuppressedException",
                    "Lint/RescueException", "Lint/UnusedMethodArgument", "Lint/UnusedBlockArgument",
                    "Lint/ShadowingOuterLocalVariable", "Lint/AssignmentInCondition", "Lint/Debugger",
                    "Lint/DuplicateBranch", "Lint/DuplicateConditions", "Lint/UnreachableCode",
                    "Metrics/AbcSize", "Metrics/CyclomaticComplexity", "Metrics/MethodLength",
                    "Metrics/PerceivedComplexity", "Style/RescueModifier", "Style/EvalWithLocation",
                ],
            ),
            (
                LangGroup::Php,
                &[
                    ("phpstan-ignore", r"@phpstan-ignore[^\n]*", "PHPStan ignore"),
                    ("psalm-suppress", r"@psalm-suppress[^\n]*", "Psalm suppress"),
                    ("phpcs:ignore", r"phpcs:ignore[^\n]*", "PHPCS ignore"),
                ],
                &[
                    "MixedAssignment", "MixedArgument", "MixedReturnStatement", "PossiblyNullReference",
                    "PossiblyUndefinedVariable", "InvalidArgument", "InvalidReturnType",
                    "TaintedInput", "TaintedSql", "TaintedHtml", "TaintedShell", "TaintedFile",
                    "TaintedEval", "TaintedUnserialize", "Generic.CodeAnalysis.EmptyStatement",
                    "Squiz.PHP.Eval", "WordPress.DB.PreparedSQL", "WordPress.Security.EscapeOutput",
                    "WordPress.Security.NonceVerification", "argument.type", "return.type",
                    "method.notFound", "property.notFound", "offsetAccess.notFound",
                ],
            ),
            (
                LangGroup::Swift,
                &[
                    ("swiftlint:disable", r"//\s*swiftlint:disable[^\n]*", "SwiftLint disable"),
                ],
                &[
                    "all", "force_cast", "force_try", "force_unwrapping", "implicitly_unwrapped_optional",
                    "cyclomatic_complexity", "function_body_length", "type_body_length",
                    "file_length", "nesting", "unused_closure_parameter", "unused_optional_binding",
                    "weak_delegate", "unowned_variable_capture", "discarded_notification_center_observer",
                    "block_based_kvo", "class_delegate_protocol", "deployment_target", "todo",
                ],
            ),
            (
                LangGroup::Dart,
                &[
                    ("ignore:", r"//\s*ignore:[^\n]*", "Dart analyzer ignore"),
                    ("ignore_for_file:", r"//\s*ignore_for_file:[^\n]*", "Dart file-level ignore"),
                ],
                &[
                    "avoid_catches_without_on_clauses", "empty_catches", "unawaited_futures",
                    "cancel_subscriptions", "close_sinks", "avoid_dynamic_calls", "invalid_use_of_protected_member",
                    "deprecated_member_use", "unused_local_variable", "unused_element", "unused_import",
                    "dead_code", "must_be_immutable", "use_build_context_synchronously",
                    "avoid_print", "avoid_web_libraries_in_flutter", "unsafe_html", "all",
                ],
            ),
            (
                LangGroup::Solidity,
                &[
                    ("solhint-disable", r"//\s*solhint-disable[^\n]*", "Solhint disable"),
                    ("slither-disable", r"//\s*slither-disable[^\n]*", "Slither security disable"),
                ],
                &[
                    "reentrancy-eth", "reentrancy-no-eth", "reentrancy-benign", "unchecked-transfer",
                    "unchecked-lowlevel", "unchecked-send", "tx-origin", "suicidal", "controlled-delegatecall",
                    "arbitrary-send-eth", "weak-prng", "timestamp", "locked-ether", "divide-before-multiply",
                    "avoid-low-level-calls", "avoid-tx-origin", "avoid-call-value", "no-inline-assembly",
                    "not-rely-on-time", "check-send-result", "compiler-version",
                ],
            ),
        ];

        for (lg, directives, rules) in lang_directives {
            for (mc, dir_re, desc) in directives {
                for rule_name in rules {
                    let escaped = regex::escape(rule_name);
                    let tok = rule_name
                        .split(|ch: char| !ch.is_ascii_alphanumeric() && ch != '_')
                        .filter(|s| s.len() >= 2)
                        .max_by_key(|s| s.len())
                        .unwrap_or(rule_name)
                        .to_ascii_lowercase();
                    let pat = format!(r"{dir_re}{escaped}");
                    let msg = format!("[{}] {desc} suppressing '{rule_name}'", lg.as_str());
                    if !add(Severity::Medium, lg, IndexKind::Word, &tok, mc, pat, true, msg) {
                        return out;
                    }
                }
            }
        }

        // Matrix 3: Cross-language universal suppression comments & pragmas across ALL 38 code languages
        let universal_suppressions: &[(&str, &str, &str, &str)] = &[
            ("allow", "#[allow(", r"#!?\s*\[\s*allow\s*\(", "Attribute #[allow(...)] warning suppression"),
            ("allow", "allow(", r"\ballow\s*\(\s*(?:warnings|dead_code|unused|clippy|all)", "Allow-list diagnostic suppression"),
            ("nolint", "nolint", r"\bnolint\b", "Generic NOLINT linter suppression"),
            ("nosonar", "nosonar", r"\bNOSONAR\b", "SonarQube NOSONAR suppression"),
            ("nosemgrep", "nosemgrep", r"\bnosemgrep\b", "Semgrep nosemgrep suppression"),
            ("nosec", "nosec", r"\bnosec\b", "Security scanner nosec suppression"),
            ("noqa", "noqa", r"\bnoqa\b", "Linter noqa suppression"),
            ("noinspection", "noinspection", r"\bnoinspection\b", "IDE noinspection suppression"),
            ("nowarn", "nowarn", r"\bnowarn\b", "Compiler nowarn suppression"),
            ("suppress", "suppress", r"@Suppress\w*\s*\(", "Annotation @Suppress* warning suppression"),
            ("pragma", "warning", r"#pragma\s+warning\s+(?:disable|push)", "Preprocessor #pragma warning disable"),
            ("pragma", "diagnostic", r"#pragma\s+(?:GCC|clang)\s+diagnostic\s+ignored", "Compiler diagnostic ignored pragma"),
            ("ignore", "type: ignore", r"type\s*:\s*ignore\b", "Type-checker ignore comment"),
            ("ignore", "ignore-next-line", r"ignore[-_]next[-_]line\b", "Next-line linter ignore directive"),
            ("ignore", "ignore-file", r"ignore[-_](?:for[-_])?file\b", "File-wide linter ignore directive"),
            ("disable", "disable-next-line", r"disable[-_]next[-_]line\b", "Next-line linter disable directive"),
            ("disable", "disable-line", r"disable[-_]line\b", "Inline linter disable directive"),
            ("disable", "disable:", r"[a-z]+:disable\b", "Tool-specific :disable linter suppression"),
            ("disable", "disable=", r"[a-z]+\s+disable=", "Tool-specific disable= linter suppression"),
            ("codeql", "codeql[", r"codeql\[", "CodeQL alert suppression"),
            ("lgtm", "lgtm[", r"lgtm\[", "LGTM alert suppression"),
            ("trivy", "trivy:ignore", r"trivy:ignore", "Trivy scanner suppression"),
            ("checkov", "checkov:skip", r"checkov:skip", "Checkov scanner suppression"),
            ("tfsec", "tfsec:ignore", r"tfsec:ignore", "tfsec scanner suppression"),
            ("snyk", "snyk-ignore", r"snyk[-_]ignore", "Snyk security ignore"),
            ("gosec", "gosec", r"gosec\b[^\n]{0,20}ignore", "Gosec ignore directive"),
            ("bandit", "bandit", r"bandit\b[^\n]{0,20}ignore", "Bandit ignore directive"),
            ("cover", "no cover", r"pragma\s*:\s*no\s+cover", "Coverage exclusion pragma"),
            ("istanbul", "istanbul ignore", r"istanbul\s+ignore", "Istanbul coverage exclusion"),
            ("c8", "c8 ignore", r"c8\s+ignore", "c8 coverage exclusion"),
            ("v8", "v8 ignore", r"v8\s+ignore", "V8 coverage exclusion"),
            ("grcov", "grcov-excl", r"grcov-excl", "grcov coverage exclusion"),
            ("lcov", "lcov_excl", r"LCOV_EXCL_", "LCOV coverage exclusion"),
            ("unchecked", "unchecked", r"\bunchecked\s*\{", "Unchecked arithmetic/safety block"),
            ("unsafe", "unsafe", r"\bunsafe\s*\{", "Unsafe block bypassing compiler memory safety"),
            ("deprecated", "deprecated", r"deprecated[^\n]{0,20}(?:ignore|allow|suppress)", "Suppressed deprecation warning"),
            ("ts", "@ts-ignore", r"@ts-ignore\b", "TypeScript @ts-ignore"),
            ("ts", "@ts-nocheck", r"@ts-nocheck\b", "TypeScript @ts-nocheck"),
            ("ts", "@ts-expect-error", r"@ts-expect-error\b", "TypeScript @ts-expect-error"),
            ("eslint", "eslint-disable", r"eslint-disable\b", "ESLint disable"),
            ("biome", "biome-ignore", r"biome-ignore\b", "Biome ignore"),
            ("oxlint", "oxlint-disable", r"oxlint-disable\b", "Oxlint disable"),
            ("prettier", "prettier-ignore", r"prettier-ignore\b", "Prettier ignore"),
            ("rustfmt", "rustfmt::skip", r"rustfmt::skip\b", "rustfmt::skip directive"),
            ("fmt", "fmt: off", r"#\s*fmt:\s*off\b", "Black/Ruff formatter disable"),
            ("stylelint", "stylelint-disable", r"stylelint-disable\b", "Stylelint disable"),
            ("markdownlint", "markdownlint-disable", r"markdownlint-disable\b", "Markdownlint disable"),
            ("cspell", "cspell:disable", r"cspell:disable\b", "Spellchecker disable"),
            ("hadolint", "hadolint ignore", r"hadolint\s+ignore=", "Hadolint ignore"),
            ("shellcheck", "shellcheck disable", r"shellcheck\s+disable=", "ShellCheck disable"),
        ];

        // Context scopes where suppressions are especially risky (auth, crypto, sql, ffi, unsafe, io, net, etc.)
        let risky_contexts = [
            "auth", "token", "secret", "password", "crypto", "hash", "sign", "verify", "tls",
            "ssl", "cert", "jwt", "oauth", "session", "cookie", "csrf", "cors", "sql", "query",
            "exec", "eval", "shell", "cmd", "spawn", "process", "file", "path", "read", "write",
            "delete", "unlink", "net", "http", "fetch", "socket", "rpc", "ipc", "ffi", "ptr",
            "raw", "transmute", "cast", "alloc", "free", "lock", "mutex", "atomic", "thread",
            "async", "await", "parse", "decode", "deserialize", "render", "html", "script",
        ];

        for lg in LangGroup::ALL_CODE {
            for (tok, mc, pat_base, desc) in universal_suppressions {
                if !add(Severity::Medium, lg, IndexKind::Word, tok, mc, (*pat_base).to_string(), true, format!("[{}] {desc}", lg.as_str())) {
                    return out;
                }
            }
        }

        // Matrix 4: Risky context x suppression directive combinations across every language
        for lg in LangGroup::ALL_CODE {
            for ctx in risky_contexts {
                for (sup_mc, sup_re, sup_desc) in [
                    ("allow(", r"#!?\s*\[\s*allow\s*\(", "#[allow(...)]"),
                    ("eslint-disable", r"eslint-disable", "eslint-disable"),
                    ("@ts-ignore", r"@ts-ignore", "@ts-ignore"),
                    ("@ts-expect-error", r"@ts-expect-error", "@ts-expect-error"),
                    ("noqa", r"#\s*noqa", "# noqa"),
                    ("type: ignore", r"type\s*:\s*ignore", "type: ignore"),
                    ("nolint", r"//\s*nolint", "//nolint"),
                    ("nosec", r"nosec", "nosec"),
                    ("nosonar", r"NOSONAR", "NOSONAR"),
                    ("nosemgrep", r"nosemgrep", "nosemgrep"),
                    ("suppress", r"@?Suppress", "Suppress"),
                    ("warning disable", r"warning\s+(?:disable|\(disable)", "warning disable"),
                    ("diagnostic ignored", r"diagnostic\s+ignored", "diagnostic ignored"),
                    ("shellcheck disable", r"shellcheck\s+disable", "shellcheck disable"),
                    ("rubocop:disable", r"rubocop:disable", "rubocop:disable"),
                ] {
                    let pat = format!(r"{sup_re}[^\n]{{0,60}}\b{ctx}\b|\b{ctx}\b[^\n]{{0,60}}{sup_re}");
                    let msg = format!("[{}] {sup_desc} suppression in sensitive '{ctx}' context", lg.as_str());
                    if !add(Severity::High, lg, IndexKind::Word, ctx, sup_mc, pat, true, msg) {
                        return out;
                    }
                }
            }
        }

        out
    }
}
