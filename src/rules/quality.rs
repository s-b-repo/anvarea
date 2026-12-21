use crate::model::{
    Category, IndexKind, LangGroup, LineScope, Rule, Severity, Tier, EXPANDED_PER_CATEGORY,
};
use crate::rules::{dedupe_key, push_unique, RulePack, RuleSpec};
use rustc_hash::FxHashSet;

pub struct CodeQualityRulePack;

impl RulePack for CodeQualityRulePack {
    fn category(&self) -> Category {
        Category::CodeQualityMaintainability
    }

    fn core_rules(&self) -> Vec<Rule> {
        let c = Category::CodeQualityMaintainability;
        let r = |n: usize,
                 sev: Severity,
                 lg: LangGroup,
                 ik: IndexKind,
                 key: &str,
                 mc: &str,
                 ex: &[&str],
                 scope: LineScope,
                 pat: &str,
                 ci: bool,
                 msg: &str| {
            RuleSpec {
                id: format!("QUA-CORE-{n:03}"),
                category: c,
                tier: Tier::Core,
                severity: sev,
                lang_group: lg,
                index_kind: ik,
                index_key: key,
                must_contain: mc,
                exclude_substrings: ex,
                scope,
                pattern: pat.to_string(),
                case_insensitive: ci,
                message: msg.to_string(),
            }
            .build()
        };

        vec![
            r(1, Severity::Low, LangGroup::All, IndexKind::Word, "todo", "todo", &[], LineScope::AllLines, r"(?://|#|/\*|<!--|--)\s*TODO\b", false, "Unresolved TODO comment in source"),
            r(2, Severity::Medium, LangGroup::All, IndexKind::Word, "fixme", "fixme", &[], LineScope::AllLines, r"(?://|#|/\*|<!--|--)\s*FIXME\b", false, "Unresolved FIXME defect marker"),
            r(3, Severity::Medium, LangGroup::All, IndexKind::Word, "hack", "hack", &[], LineScope::AllLines, r"(?://|#|/\*|<!--|--)\s*HACK\b", false, "Unstructured HACK workaround (document root cause & removal condition)"),
            r(4, Severity::Medium, LangGroup::All, IndexKind::Word, "xxx", "xxx", &[], LineScope::AllLines, r"(?://|#|/\*|<!--|--)\s*XXX\b", false, "Unresolved XXX warning marker"),
            r(5, Severity::High, LangGroup::All, IndexKind::Word, "nocommit", "nocommit", &[], LineScope::AllLines, r"\b(?:NOCOMMIT|DO\s+NOT\s+COMMIT)\b", true, "Temporary DO NOT COMMIT / NOCOMMIT marker left in code"),
            r(6, Severity::Low, LangGroup::Js, IndexKind::Word, "log", "console.log(", &[], LineScope::CodeOnly, r"\bconsole\.log\s*\(", false, "Debug console.log() left in production code"),
            r(7, Severity::Low, LangGroup::Js, IndexKind::Word, "debug", "console.debug(", &[], LineScope::CodeOnly, r"\bconsole\.debug\s*\(", false, "Debug console.debug() left in code"),
            r(8, Severity::Medium, LangGroup::Js, IndexKind::Word, "var", "var ", &[], LineScope::CodeOnly, r"^\s*var\s+[a-zA-Z_$]", false, "Legacy var declaration (prefer const/let)"),
            r(9, Severity::Medium, LangGroup::Ts, IndexKind::Word, "any", ": any", &[], LineScope::CodeOnly, r":\s*any\b", false, "Explicit ': any' weakens TypeScript maintainability"),
            r(10, Severity::Medium, LangGroup::Ts, IndexKind::Word, "any", "<any>", &[], LineScope::CodeOnly, r"<\s*any\s*>", false, "Generic <any> argument defeats type checking"),
            r(11, Severity::Medium, LangGroup::Ts, IndexKind::Word, "function", ": function", &[], LineScope::CodeOnly, r":\s*Function\b", false, "Untyped Function annotation (specify signature)"),
            r(12, Severity::Medium, LangGroup::Ts, IndexKind::Word, "object", ": object", &[], LineScope::CodeOnly, r":\s*Object\b", false, "Boxed Object type (prefer Record<string, unknown> or interface)"),
            r(13, Severity::Medium, LangGroup::Ts, IndexKind::Word, "namespace", "namespace ", &[], LineScope::CodeOnly, r"^\s*(?:export\s+)?namespace\s+[A-Z]", false, "Legacy TypeScript namespace (prefer ES modules)"),
            r(14, Severity::Medium, LangGroup::Ts, IndexKind::Word, "require", "require(", &[".require("], LineScope::CodeOnly, r#"(?:^|[^.\w])\brequire\s*\(\s*['"]"#, false, "CommonJS require() in ESM TypeScript"),
            r(15, Severity::Medium, LangGroup::Ts, IndexKind::Word, "from", "from ", &[], LineScope::CodeOnly, r#"\bfrom\s+['"]\.\.?/[^'"]+\.(?:ts|js|mts|cts)['"]"#, false, "Relative import specifies .ts/.js extension"),
            r(16, Severity::Medium, LangGroup::Vue, IndexKind::Word, "key", ":key=", &[], LineScope::CodeOnly, r#":key\s*=\s*['"](?:index|idx|i)['"]"#, false, "Vue v-for uses array index as :key"),
            r(17, Severity::Medium, LangGroup::Vue, IndexKind::Word, "this", "this.$", &[], LineScope::CodeOnly, r"\bthis\.\$[a-zA-Z]+", false, "Legacy Options API this.$ mixed into Vue 3 Composition codebase"),
            r(18, Severity::Medium, LangGroup::Vue, IndexKind::Word, "queryselector", "queryselector", &[], LineScope::CodeOnly, r"\bdocument\.querySelector(?:All)?\s*\(", false, "Direct DOM querySelector inside Vue component (prefer template ref)"),
            r(19, Severity::Medium, LangGroup::Vue, IndexKind::Word, "defineprops", "defineprops(", &[], LineScope::CodeOnly, r"\bdefineProps\s*\(\s*\[", false, "Untyped runtime array defineProps() instead of generic defineProps<...>()"),
            r(20, Severity::Medium, LangGroup::Vue, IndexKind::Word, "apply", "@apply", &[], LineScope::CodeOnly, r"@apply\b", false, "@apply directive in component styles"),
            r(21, Severity::Medium, LangGroup::Style, IndexKind::Word, "important", "!important", &[], LineScope::CodeOnly, r"!important\b", false, "!important CSS override hurts cascade maintainability"),
            r(22, Severity::Medium, LangGroup::Rust, IndexKind::Word, "dbg", "dbg!(", &[], LineScope::CodeOnly, r"\bdbg!\s*\(", false, "Rust dbg!() debug macro left in source"),
            r(23, Severity::Low, LangGroup::Rust, IndexKind::Word, "println", "println!(", &[], LineScope::CodeOnly, r"\bprintln!\s*\(", false, "Rust println!() in library code (prefer tracing/log)"),
            r(24, Severity::Medium, LangGroup::Rust, IndexKind::Substr, "::*;", "::*;", &[], LineScope::CodeOnly, r"^\s*use\s+[a-zA-Z0-9_:]+::\*\s*;", false, "Rust wildcard glob import obscures symbol origins"),
            r(25, Severity::Medium, LangGroup::Python, IndexKind::Word, "import", "import *", &[], LineScope::CodeOnly, r"^\s*from\s+[a-zA-Z0-9_.]+\s+import\s+\*", false, "Python wildcard `from x import *` pollutes module namespace"),
            r(26, Severity::Low, LangGroup::Python, IndexKind::Word, "print", "print(", &[".print("], LineScope::CodeOnly, r"^\s*print\s*\(", false, "Python debug print() statement (prefer logging)"),
            r(27, Severity::High, LangGroup::Python, IndexKind::Word, "breakpoint", "breakpoint(", &[], LineScope::CodeOnly, r"\b(?:breakpoint\s*\(|pdb\.set_trace\s*\()", false, "Python debugger breakpoint() / pdb.set_trace() left in code"),
            r(28, Severity::Medium, LangGroup::Go, IndexKind::Word, "println", "fmt.println(", &[], LineScope::CodeOnly, r"\bfmt\.Print(?:ln|f)?\s*\(", false, "Go fmt.Print* debug output (prefer slog/structured logger)"),
            r(29, Severity::Medium, LangGroup::Go, IndexKind::Word, "init", "func init(", &[], LineScope::CodeOnly, r"^\s*func\s+init\s*\(\s*\)", false, "Go func init() introduces hidden package-import side effects"),
            r(30, Severity::Medium, LangGroup::Java, IndexKind::Word, "out", "system.out.print", &[], LineScope::CodeOnly, r"\bSystem\.(?:out|err)\.print(?:ln)?\s*\(", false, "Java System.out/err.println debug call (prefer SLF4J logger)"),
            r(31, Severity::Medium, LangGroup::Java, IndexKind::Substr, ".*;", ".*;", &[], LineScope::CodeOnly, r"^\s*import\s+[a-zA-Z0-9_.]+\.\*\s*;", false, "Java wildcard import hurts readability and causes symbol collisions"),
            r(32, Severity::Low, LangGroup::Kotlin, IndexKind::Word, "println", "println(", &[".println("], LineScope::CodeOnly, r"(?:^|[^.\w])\bprintln\s*\(", false, "Kotlin debug println() left in source"),
            r(33, Severity::Medium, LangGroup::Kotlin, IndexKind::Word, "any", ": any", &[], LineScope::CodeOnly, r":\s*Any\b", false, "Kotlin overly broad Any type annotation"),
            r(34, Severity::Medium, LangGroup::CSharp, IndexKind::Word, "dynamic", "dynamic ", &[], LineScope::CodeOnly, r"\bdynamic\s+[a-zA-Z_]", false, "C# dynamic typing bypasses static refactoring & compile-time checks"),
            r(35, Severity::Low, LangGroup::CSharp, IndexKind::Word, "writeline", "console.writeline(", &[], LineScope::CodeOnly, r"\bConsole\.WriteLine\s*\(", false, "C# Console.WriteLine debug output"),
            r(36, Severity::Medium, LangGroup::Cpp, IndexKind::Word, "namespace", "using namespace std", &[], LineScope::CodeOnly, r"\busing\s+namespace\s+std\s*;", false, "C++ `using namespace std;` pollutes global/header namespace"),
            r(37, Severity::Medium, LangGroup::Cpp, IndexKind::Word, "goto", "goto ", &[], LineScope::CodeOnly, r"\bgoto\s+[a-zA-Z_]\w*\s*;", false, "C/C++ goto complicates control flow maintainability"),
            r(38, Severity::Low, LangGroup::Swift, IndexKind::Word, "print", "print(", &[".print("], LineScope::CodeOnly, r"(?:^|[^.\w])\bprint\s*\(", false, "Swift debug print() left in source (prefer OSLog)"),
            r(39, Severity::Medium, LangGroup::Swift, IndexKind::Word, "anyobject", "anyobject", &[], LineScope::CodeOnly, r"\bAnyObject\b", false, "Swift loose AnyObject type weakens static guarantees"),
            r(40, Severity::High, LangGroup::Ruby, IndexKind::Word, "binding", "binding.pry", &[], LineScope::CodeOnly, r"\bbinding\.(?:pry|irb)\b|\bbyebug\b", false, "Ruby interactive debugger statement left in code"),
            r(41, Severity::High, LangGroup::Php, IndexKind::Word, "var_dump", "var_dump(", &[], LineScope::CodeOnly, r"\b(?:var_dump|print_r|dd)\s*\(", false, "PHP debug dump function left in code"),
            r(42, Severity::Medium, LangGroup::Php, IndexKind::Word, "global", "global $", &[], LineScope::CodeOnly, r"^\s*global\s+\$[a-zA-Z_]", false, "PHP mutable global state coupling"),
            r(43, Severity::Low, LangGroup::Dart, IndexKind::Word, "print", "print(", &[".print("], LineScope::CodeOnly, r"^\s*print\s*\(", false, "Dart debug print() (prefer logger/debugPrint)"),
            r(44, Severity::Low, LangGroup::GdScript, IndexKind::Word, "print", "print(", &[".print("], LineScope::CodeOnly, r"^\s*print(?:_debug)?\s*\(", false, "GDScript debug print() left in scene script"),
            r(45, Severity::Medium, LangGroup::Lua, IndexKind::Word, "global", "loadstring(", &[], LineScope::CodeOnly, r"\bloadstring\s*\(", false, "Deprecated Lua 5.1 loadstring() (use load())"),
            r(46, Severity::Medium, LangGroup::Elixir, IndexKind::Word, "inspect", "io.inspect(", &[], LineScope::CodeOnly, r"\bIO\.inspect\s*\(", false, "Elixir IO.inspect() debug call left in code"),
            r(47, Severity::Medium, LangGroup::Sql, IndexKind::Word, "select", "select *", &[], LineScope::CodeOnly, r"\bSELECT\s+\*\s+FROM\b", true, "SQL SELECT * couples query consumers to physical table column order"),
            r(48, Severity::Medium, LangGroup::Shell, IndexKind::Substr, "`", "`", &[], LineScope::CodeOnly, r"`[^`\n]+`", false, "Shell legacy backtick command substitution (prefer $())"),
            r(49, Severity::Medium, LangGroup::Iac, IndexKind::Word, "with", "with pkgs;", &[], LineScope::CodeOnly, r"\bwith\s+pkgs\s*;", false, "Nix `with pkgs;` causes ambiguous attribute shadowing"),
            r(50, Severity::Low, LangGroup::Markup, IndexKind::Word, "style", "style=", &[], LineScope::CodeOnly, r#"style\s*=\s*"[^"]*!important"#, false, "Inline HTML style with !important override"),
        ]
    }

    fn expanded_rules(&self, core: &[Rule]) -> Vec<Rule> {
        let c = Category::CodeQualityMaintainability;
        let mut out = Vec::with_capacity(EXPANDED_PER_CATEGORY);
        let mut seen: FxHashSet<String> = core.iter().map(dedupe_key).collect();
        let mut seq: usize = 1;

        let mut add = |sev: Severity,
                       lg: LangGroup,
                       ik: IndexKind,
                       key: &str,
                       mc: &str,
                       scope: LineScope,
                       pat: String,
                       ci: bool,
                       msg: String|
         -> bool {
            let id = format!("QUA-EXP-{seq:05}");
            seq += 1;
            push_unique(
                &mut out,
                &mut seen,
                EXPANDED_PER_CATEGORY,
                RuleSpec {
                    id,
                    category: c,
                    tier: Tier::Expanded,
                    severity: sev,
                    lang_group: lg,
                    index_kind: ik,
                    index_key: key,
                    must_contain: mc,
                    exclude_substrings: &[],
                    scope,
                    pattern: pat,
                    case_insensitive: ci,
                    message: msg,
                }
                .build(),
            )
        };

        // Matrix 1: Maintainability, typing, debug & architecture smells interleaved across ALL 40 code languages
        let constructs = [
            "class", "struct", "interface", "trait", "enum", "module", "package", "namespace",
            "function", "func", "fn", "def", "method", "service", "controller", "handler",
            "manager", "helper", "util", "utils", "common", "misc", "store", "state", "config",
            "settings", "options", "client", "server", "router", "middleware", "plugin", "provider",
            "adapter", "repository", "model", "entity", "schema", "validator", "parser", "renderer",
            "component", "widget", "page", "layout", "hook", "composable", "worker", "runner",
            "pipeline", "factory", "builder", "registry", "cache", "queue", "scheduler", "driver",
        ];

        let quality_smells: &[(&str, LineScope, &str, &str)] = &[
            ("todo", LineScope::AllLines, r"\bTODO\b", "unresolved TODO marker"),
            ("fixme", LineScope::AllLines, r"\bFIXME\b", "unresolved FIXME defect"),
            ("hack", LineScope::AllLines, r"\bHACK\b", "unstructured HACK workaround"),
            ("xxx", LineScope::AllLines, r"\bXXX\b", "unresolved XXX warning"),
            ("deprecated", LineScope::AllLines, r"\bdeprecated\b", "deprecated symbol usage"),
            ("console.log(", LineScope::CodeOnly, r"console\.log\s*\(", "debug console.log() leftover"),
            ("dbg!(", LineScope::CodeOnly, r"dbg!\s*\(", "Rust dbg!() debug leftover"),
            ("breakpoint(", LineScope::CodeOnly, r"breakpoint\s*\(", "debugger breakpoint() leftover"),
            ("debugger", LineScope::CodeOnly, r"\bdebugger\b", "debugger statement leftover"),
            (": any", LineScope::CodeOnly, r":\s*any\b", "untyped ': any' annotation"),
            ("as any", LineScope::CodeOnly, r"\bas\s+any\b", "unsafe 'as any' escape hatch"),
            ("!important", LineScope::CodeOnly, r"!important\b", "!important cascade override"),
            ("global ", LineScope::CodeOnly, r"\bglobal\s+", "global mutable state coupling"),
            ("static mut", LineScope::CodeOnly, r"\bstatic\s+mut\b", "mutable global static state"),
            ("goto ", LineScope::CodeOnly, r"\bgoto\s+", "spaghetti goto jump"),
            ("magic", LineScope::AllLines, r"\bmagic\s+number\b", "documented magic number smell"),
            ("temp", LineScope::AllLines, r"\bTEMP\b", "temporary TEMP code left in tree"),
            ("wip", LineScope::AllLines, r"\bWIP\b", "work-in-progress WIP marker"),
            ("remove me", LineScope::AllLines, r"\bremove\s+me\b", "REMOVE ME marker left in tree"),
            ("nocommit", LineScope::AllLines, r"\bNOCOMMIT\b", "NOCOMMIT marker left in tree"),
        ];

        for sym in constructs {
            for (mc, scope, smell_re, desc) in quality_smells {
                let pat = format!(r"\b{sym}\b[^\n]{{0,55}}{smell_re}");
                for lg in LangGroup::ALL_CODE {
                    let msg = format!("[{}] {sym}: {desc}", lg.as_str());
                    if !add(Severity::Low, lg, IndexKind::Word, sym, mc, *scope, pat.clone(), true, msg) {
                        return out;
                    }
                }
            }
        }

        out
    }
}
