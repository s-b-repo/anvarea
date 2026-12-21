use crate::model::{
    Category, IndexKind, LangGroup, LineScope, Rule, Severity, Tier, EXPANDED_PER_CATEGORY,
};
use crate::rules::{dedupe_key, push_unique, RulePack, RuleSpec};
use rustc_hash::FxHashSet;

pub struct TextI18nRulePack;

impl RulePack for TextI18nRulePack {
    fn category(&self) -> Category {
        Category::I18nTextPatterns
    }

    fn core_rules(&self) -> Vec<Rule> {
        let c = Category::I18nTextPatterns;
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
            RuleSpec {
                id: format!("TXT-CORE-{n:03}"),
                category: c,
                tier: Tier::Core,
                severity: sev,
                lang_group: lg,
                index_kind: ik,
                index_key: key,
                must_contain: mc,
                exclude_substrings: ex,
                scope: LineScope::AllLines,
                pattern: pat.to_string(),
                case_insensitive: ci,
                message: msg.to_string(),
            }
            .build()
        };

        vec![
            r(1, Severity::High, LangGroup::All, IndexKind::Substr, "/users/", "/users/", &["/users/user/", "/users/example/", "/users/your", "/users/<"], r"/Users/[a-zA-Z0-9._-]{2,}/", false, "Possible private macOS local path (/Users/<username>)"),
            r(2, Severity::High, LangGroup::All, IndexKind::Substr, "/home/", "/home/", &["/home/user", "/home/runner", "/home/node", "/home/app", "/home/ubuntu", "/home/<"], r"/home/[a-zA-Z0-9._-]{2,}/", false, "Possible private Linux local path (/home/<username>)"),
            r(3, Severity::High, LangGroup::All, IndexKind::Substr, r"c:\users\", r"c:\users\", &[r"c:\users\user\", r"c:\users\public\", r"c:\users\<"], r"C:\\Users\\[a-zA-Z0-9._-]{2,}\\", true, "Possible private Windows local path (C:\\Users\\<username>)"),
            r(4, Severity::High, LangGroup::All, IndexKind::Substr, "@gmail.com", "@gmail.com", &["example@gmail.com"], r"[a-zA-Z0-9._%+-]+@gmail\.com\b", true, "Possible private personal Gmail address (use user@example.com)"),
            r(5, Severity::High, LangGroup::All, IndexKind::Substr, "@outlook.com", "@outlook.com", &["example@outlook.com"], r"[a-zA-Z0-9._%+-]+@outlook\.com\b", true, "Possible private personal Outlook address"),
            r(6, Severity::High, LangGroup::All, IndexKind::Substr, "@qq.com", "@qq.com", &[], r"[a-zA-Z0-9._%+-]+@qq\.com\b", true, "Possible private personal QQ email address"),
            r(7, Severity::High, LangGroup::All, IndexKind::Substr, "192.168.", "192.168.", &[], r"\b192\.168\.[0-9]{1,3}\.[0-9]{1,3}\b", false, "Private LAN IPv4 address (192.168.x.x — use RFC 5737 192.0.2.x)"),
            r(8, Severity::Medium, LangGroup::All, IndexKind::Substr, "10.0.", "10.0.", &[], r"\b10\.0\.[0-9]{1,3}\.[0-9]{1,3}\b", false, "Private RFC1918 10.0.x.x IPv4 address"),
            r(9, Severity::Medium, LangGroup::Docs, IndexKind::Word, "should", "should", &[], r"\bshould\b", true, "STE writing rule: avoid 'should' (use 'must', 'can', or state the fact)"),
            r(10, Severity::Medium, LangGroup::Docs, IndexKind::Word, "might", "might", &[], r"\bmight\b", true, "STE writing rule: avoid 'might'"),
            r(11, Severity::Medium, LangGroup::Docs, IndexKind::Word, "could", "could", &[], r"\bcould\b", true, "STE writing rule: avoid 'could'"),
            r(12, Severity::Medium, LangGroup::Docs, IndexKind::Word, "would", "would", &[], r"\bwould\b", true, "STE writing rule: avoid 'would'"),
            r(13, Severity::Medium, LangGroup::Docs, IndexKind::Substr, "e.g.", "e.g.", &[], r"\be\.g\.", true, "STE writing rule: write 'for example' instead of 'e.g.'"),
            r(14, Severity::Medium, LangGroup::Docs, IndexKind::Substr, "i.e.", "i.e.", &[], r"\bi\.e\.", true, "STE writing rule: write 'that is' instead of 'i.e.'"),
            r(15, Severity::Medium, LangGroup::Docs, IndexKind::Substr, "etc.", "etc.", &[], r"\betc\.", true, "STE writing rule: avoid 'etc.'"),
            r(16, Severity::Medium, LangGroup::Docs, IndexKind::Substr, "; ", "; ", &["&amp;", "&lt;", "&gt;", "&quot;"], r"[a-zA-Z0-9)];\s+[a-zA-Z]", false, "STE writing rule: avoid semicolons in prose (write two sentences)"),
            r(17, Severity::Medium, LangGroup::Docs, IndexKind::Word, "delve", "delve", &[], r"\bdelve(?:s|d|ing)?\b", true, "AI-tone boilerplate word: 'delve'"),
            r(18, Severity::Medium, LangGroup::Docs, IndexKind::Word, "seamless", "seamless", &[], r"\bseamless(?:ly)?\b", true, "AI-tone boilerplate word: 'seamless(ly)'"),
            r(19, Severity::Medium, LangGroup::Docs, IndexKind::Word, "leverage", "leverage", &[], r"\bleverag(?:e|es|ed|ing)\b", true, "AI-tone boilerplate word: 'leverage'"),
            r(20, Severity::Medium, LangGroup::Docs, IndexKind::Word, "robust", "robust", &[], r"\brobust\b", true, "AI-tone boilerplate word: 'robust'"),
            r(21, Severity::Medium, LangGroup::Docs, IndexKind::Word, "comprehensive", "comprehensive", &[], r"\bcomprehensive\b", true, "AI-tone boilerplate word: 'comprehensive'"),
            r(22, Severity::Medium, LangGroup::Docs, IndexKind::Word, "empower", "empower", &[], r"\bempower(?:s|ed|ing)?\b", true, "AI-tone boilerplate word: 'empower'"),
            r(23, Severity::Medium, LangGroup::Docs, IndexKind::Word, "streamline", "streamline", &[], r"\bstreamlin(?:e|es|ed|ing)\b", true, "AI-tone boilerplate word: 'streamline'"),
            r(24, Severity::Medium, LangGroup::Docs, IndexKind::Word, "tapestry", "tapestry", &[], r"\btapestry\b", true, "AI-tone boilerplate word: 'tapestry'"),
            r(25, Severity::Medium, LangGroup::Docs, IndexKind::Word, "utilize", "utilize", &[], r"\butiliz(?:e|es|ed|ing)\b", true, "AI-tone / non-STE word: 'utilize' (use 'use')"),
            r(26, Severity::Medium, LangGroup::Docs, IndexKind::Word, "furthermore", "furthermore", &[], r"\bfurthermore\b", true, "AI-tone connector: 'furthermore'"),
            r(27, Severity::Medium, LangGroup::Docs, IndexKind::Word, "moreover", "moreover", &[], r"\bmoreover\b", true, "AI-tone connector: 'moreover'"),
            r(28, Severity::Medium, LangGroup::Docs, IndexKind::Word, "holistic", "holistic", &[], r"\bholistic\b", true, "AI-tone boilerplate word: 'holistic'"),
            r(29, Severity::Medium, LangGroup::Docs, IndexKind::Word, "cutting", "cutting", &[], r"\bcutting[- ]edge\b", true, "AI-tone boilerplate phrase: 'cutting-edge'"),
            r(30, Severity::Medium, LangGroup::Docs, IndexKind::Word, "supercharge", "supercharge", &[], r"\bsupercharg(?:e|es|ed|ing)\b", true, "AI-tone boilerplate word: 'supercharge'"),
            r(31, Severity::Medium, LangGroup::All, IndexKind::Substr, "赋能", "赋能", &[], "赋能", false, "Chinese AI-tone buzzword: '赋能'"),
            r(32, Severity::Medium, LangGroup::All, IndexKind::Substr, "抓手", "抓手", &[], "抓手", false, "Chinese AI-tone buzzword: '抓手'"),
            r(33, Severity::Medium, LangGroup::All, IndexKind::Substr, "闭环", "闭环", &[], "闭环", false, "Chinese AI-tone buzzword: '闭环'"),
            r(34, Severity::Medium, LangGroup::All, IndexKind::Substr, "全方位", "全方位", &[], "全方位", false, "Chinese AI-tone buzzword: '全方位'"),
            r(35, Severity::Medium, LangGroup::All, IndexKind::Substr, "一站式", "一站式", &[], "一站式", false, "Chinese AI-tone buzzword: '一站式'"),
            r(36, Severity::Medium, LangGroup::All, IndexKind::Substr, "值得注意的是", "值得注意的是", &[], "值得注意的是", false, "Chinese AI-tone filler: '值得注意的是'"),
            r(37, Severity::Medium, LangGroup::I18n, IndexKind::Substr, r#": """#, r#": """#, &[], r#":\s*""\s*$"#, false, "Empty double-quoted i18n translation value"),
            r(38, Severity::Medium, LangGroup::I18n, IndexKind::Substr, ": ''", ": ''", &[], r":\s*''\s*$", false, "Empty single-quoted i18n translation value"),
            r(39, Severity::High, LangGroup::I18n, IndexKind::Word, "todo", "todo", &[], r#":\s*['"]?[^\n]*\b(?:TODO|TBD|FIXME|WIP)\b"#, false, "Unfinished placeholder marker inside i18n string"),
            r(40, Severity::High, LangGroup::All, IndexKind::Word, "lorem", "lorem ipsum", &[], r"\blorem\s+ipsum\b", true, "Lorem ipsum placeholder copy left in source"),
            r(41, Severity::High, LangGroup::All, IndexKind::Substr, "\u{FFFD}", "\u{FFFD}", &[], "\u{FFFD}", false, "Unicode replacement character (U+FFFD) indicates encoding corruption"),
            r(42, Severity::High, LangGroup::All, IndexKind::Substr, "â€™", "â€™", &[], "â€™|â€œ|Ã©|Ã¨|Ã¼", false, "UTF-8/Latin-1 mojibake encoding corruption"),
            r(43, Severity::Medium, LangGroup::I18n, IndexKind::Substr, "  ", "  ", &[], r#":\s*['"][^'"]*[^\s]  [^\s][^'"]*['"]"#, false, "Double spaces inside i18n UI copy"),
            r(44, Severity::High, LangGroup::I18n, IndexKind::Substr, "{{", "{{", &[], r"\{\{[^}]*$", false, "Unclosed {{ interpolation brace in i18n string"),
            r(45, Severity::Medium, LangGroup::I18n, IndexKind::Word, "undefined", "undefined", &[], r#":\s*['"][^'"]*\bundefined\b[^'"]*['"]"#, false, "Literal 'undefined' inside i18n copy"),
            r(46, Severity::Medium, LangGroup::I18n, IndexKind::Substr, "[object object]", "[object object]", &[], r"\[object Object\]", false, "Stringified '[object Object]' in translation text"),
            r(47, Severity::Medium, LangGroup::Docs, IndexKind::Substr, "]()", "]()", &[], r"\[[^\]]+\]\(\s*\)", false, "Empty Markdown link target []()"),
            r(48, Severity::Low, LangGroup::Docs, IndexKind::Word, "the", "the the", &[], r"\bthe\s+the\b", true, "Duplicate word 'the the' in documentation"),
            r(49, Severity::Medium, LangGroup::I18n, IndexKind::Substr, "&amp;amp;", "&amp;amp;", &[], "&amp;amp;", false, "Double-escaped HTML entity &amp;amp;"),
            r(50, Severity::Medium, LangGroup::I18n, IndexKind::Substr, "%s", "%s", &[], r"%[sdif]\b", false, "Printf-style placeholder (%s/%d) inside i18n message"),
        ]
    }

    fn expanded_rules(&self, core: &[Rule]) -> Vec<Rule> {
        let c = Category::I18nTextPatterns;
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
            let id = format!("TXT-EXP-{seq:05}");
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
                    scope: LineScope::AllLines,
                    pattern: pat,
                    case_insensitive: ci,
                    message: msg,
                }
                .build(),
            )
        };

        // Matrix 1: AI-slop & STE forbidden words with DUAL-LITERAL context anchors
        let slop_words = [
            "delve", "tapestry", "seamless", "seamlessly", "leverage", "leveraging", "robust",
            "comprehensive", "empower", "empowering", "elevate", "streamline", "holistic",
            "synergy", "paradigm", "ecosystem", "supercharge", "revolutionize", "transformative",
            "groundbreaking", "innovative", "bespoke", "meticulous", "meticulously", "paramount",
            "pivotal", "realm", "nuanced", "foster", "spearhead", "orchestrate", "utilize",
            "utilizing", "facilitate", "notably", "furthermore", "moreover", "additionally",
            "consequently", "nevertheless", "nonetheless", "underscores", "testament", "vibrant",
            "intricate", "unleash", "unlock", "harness", "bolster", "catapult", "propel",
            "amplify", "augment", "accelerate", "optimize", "maximize", "reimagine", "redefine",
            "rethink", "next-generation", "state-of-the-art", "best-in-class", "world-class",
            "cutting-edge", "bleeding-edge", "game-changer", "game-changing", "effortless",
            "effortlessly", "intuitive", "unparalleled", "unprecedented", "indispensable",
            "cornerstone", "bedrock", "linchpin", "catalyst", "beacon", "landscape", "frontier",
            "journey", "odyssey", "endeavor", "synergize", "actualize", "operationalize",
            "incentivize", "prioritize", "democratize", "monetize", "productize", "commoditize",
            "contextualize", "should", "would", "could", "might", "may", "shall", "ought",
            "basically", "actually", "literally", "simply", "easily", "obviously", "clearly",
            "naturally", "truly", "really", "very", "extremely", "incredibly", "remarkably",
            "fundamentally", "essentially", "ultimately", "arguably", "seemingly", "presumably",
            "apparently", "undoubtedly", "certainly", "definitely", "absolutely", "totally",
            "completely", "entirely", "wholly", "utterly", "thoroughly", "dramatically",
            "significantly", "substantially", "considerably", "exponentially", "massively",
            "hugely", "tremendously",
        ];

        for word in slop_words {
            let escaped = regex::escape(word);
            let index_key = word.split('-').next().unwrap_or(word).to_ascii_lowercase();
            let contexts: Vec<(LangGroup, &str, String, String)> = vec![
                (LangGroup::Docs, "#", format!(r"^\s*#+\s+[^\n]*\b{escaped}\b"), format!("Heading uses AI-tone/non-STE term '{word}'")),
                (LangGroup::Docs, "> ", format!(r"^\s*>\s+[^\n]*\b{escaped}\b"), format!("Callout uses AI-tone/non-STE term '{word}'")),
                (LangGroup::Docs, "**", format!(r"\*\*[^*\n]*\b{escaped}\b[^*\n]*\*\*"), format!("Bold emphasis on AI-tone/non-STE word '{word}'")),
                (LangGroup::Docs, "!", format!(r"\b{escaped}\b[^.\n]{{0,40}}!"), format!("Exclamatory marketing tone with '{word}'")),
                (LangGroup::Docs, "; ", format!(r"\b{escaped}\b[^\n]{{0,40}};\s+"), format!("Semicolon + '{word}' in docs prose")),
                (LangGroup::Docs, "e.g.", format!(r"\b{escaped}\b[^\n]{{0,40}}e\.g\."), format!("Latin e.g. + '{word}' in docs prose")),
                (LangGroup::Docs, "i.e.", format!(r"\b{escaped}\b[^\n]{{0,40}}i\.e\."), format!("Latin i.e. + '{word}' in docs prose")),
                (LangGroup::Docs, "etc.", format!(r"\b{escaped}\b[^\n]{{0,40}}etc\."), format!("Latin etc. + '{word}' in docs prose")),
                (LangGroup::I18n, "title:", format!(r#"title\s*:\s*['"]?[^\n]*\b{escaped}\b"#), format!("i18n title uses '{word}'")),
                (LangGroup::I18n, "description:", format!(r#"description\s*:\s*['"]?[^\n]*\b{escaped}\b"#), format!("i18n description uses '{word}'")),
                (LangGroup::I18n, "label:", format!(r#"label\s*:\s*['"]?[^\n]*\b{escaped}\b"#), format!("i18n label uses '{word}'")),
                (LangGroup::I18n, "hint:", format!(r#"hint\s*:\s*['"]?[^\n]*\b{escaped}\b"#), format!("i18n hint uses '{word}'")),
                (LangGroup::I18n, "error:", format!(r#"error\s*:\s*['"]?[^\n]*\b{escaped}\b"#), format!("i18n error uses '{word}'")),
                (LangGroup::I18n, "warning:", format!(r#"warning\s*:\s*['"]?[^\n]*\b{escaped}\b"#), format!("i18n warning uses '{word}'")),
                (LangGroup::I18n, "tooltip:", format!(r#"tooltip\s*:\s*['"]?[^\n]*\b{escaped}\b"#), format!("i18n tooltip uses '{word}'")),
                (LangGroup::I18n, "empty:", format!(r#"empty\s*:\s*['"]?[^\n]*\b{escaped}\b"#), format!("i18n empty-state uses '{word}'")),
                (LangGroup::Vue, "placeholder=", format!(r#"placeholder\s*=\s*["'][^"'\n]*\b{escaped}\b"#), format!("Vue placeholder uses '{word}'")),
                (LangGroup::Ts, "throw new error", format!(r#"throw\s+new\s+Error\s*\(\s*['"][^'"\n]*\b{escaped}\b"#), format!("TS Error message uses non-STE word '{word}'")),
                (LangGroup::Rust, "///", format!(r"///[^\n]*\b{escaped}\b"), format!("Rust doc comment uses '{word}'")),
                (LangGroup::Python, "\"\"\"", format!(r#""""[^\n]*\b{escaped}\b"#), format!("Python docstring uses '{word}'")),
                (LangGroup::CSharp, "///", format!(r"///[^\n]*\b{escaped}\b"), format!("C# XML doc uses '{word}'")),
                (LangGroup::Swift, "///", format!(r"///[^\n]*\b{escaped}\b"), format!("Swift doc comment uses '{word}'")),
                (LangGroup::GdScript, "##", format!(r"##[^\n]*\b{escaped}\b"), format!("GDScript doc comment uses '{word}'")),
                (LangGroup::Config, "description:", format!(r#"description\s*:\s*['"]?[^\n]*\b{escaped}\b"#), format!("Config description uses '{word}'")),
            ];
            for (lg, mc, pat, msg) in contexts {
                if !add(Severity::Low, lg, IndexKind::Word, &index_key, mc, pat, true, msg) {
                    return out;
                }
            }
        }

        // Matrix 2: Chinese AI-slop phrases
        let zh_slop = [
            "赋能", "抓手", "闭环", "深度融合", "全方位", "一站式", "值得注意的是", "总而言之",
            "不可或缺", "显而易见", "至关重要", "无缝衔接", "极致体验", "全面提升", "深度解析",
            "轻松实现", "高效便捷", "智能升级", "生态体系", "核心亮点", "开箱即用", "匠心打造",
            "全新升级", "重磅推出", "保驾护航", "降本增效", "提质增效", "精准触达", "多维联动",
            "全链路", "全场景", "痛点", "打通壁垒", "破局", "迭代升级", "持续进化", "无限可能",
            "开启新篇章", "颠覆性", "划时代", "里程碑式", "量身定制", "游刃有余", "得心应手",
            "如虎添翼", "事半功倍", "一目了然", "恰到好处", "综上所述", "不言而喻",
        ];
        for z in zh_slop {
            for (lg, mc, pat, msg) in [
                (LangGroup::I18n, ":", format!(r#":\s*['"]?[^\n]*{z}"#), format!("i18n zh copy contains AI-tone phrase '{z}'")),
                (LangGroup::Docs, "#", format!(r"^\s*#+\s+[^\n]*{z}"), format!("Docs heading contains Chinese AI-tone phrase '{z}'")),
                (LangGroup::Docs, "。", format!(r"[^\n]{{0,20}}{z}[^\n]{{0,20}}[。！!]"), format!("Docs sentence contains Chinese AI-tone phrase '{z}'")),
                (LangGroup::Vue, ">", format!(r">[^<\n]*{z}[^<\n]*<"), format!("Vue template contains Chinese AI-tone phrase '{z}'")),
                (LangGroup::Ts, "//", format!(r"//[^\n]*{z}"), format!("TS comment contains Chinese AI-tone phrase '{z}'")),
            ] {
                if !add(Severity::Medium, lg, IndexKind::Substr, z, mc, pat, false, msg) {
                    return out;
                }
            }
        }

        // Matrix 3: PII / private data leaks INTERLEAVED across ALL 40 languages!
        let private_domains = [
            "gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com", "msn.com",
            "yahoo.com", "icloud.com", "me.com", "mac.com", "proton.me", "protonmail.com", "pm.me",
            "qq.com", "163.com", "126.com", "foxmail.com", "sina.com", "sohu.com", "yeah.net",
            "aliyun.com", "fastmail.com", "hey.com", "zoho.com", "aol.com", "yandex.ru", "mail.ru",
            "naver.com", "daum.net", "gmx.de", "web.de", "orange.fr", "free.fr", "tutanota.com",
            "duck.com", "mailbox.org",
        ];
        let private_suffixes = [
            ".local", ".internal", ".lan", ".corp", ".home.arpa", ".ts.net", ".ngrok.io",
            ".ngrok-free.app", ".trycloudflare.com", ".loca.lt", ".localtunnel.me",
            ".tailscale.net", ".nip.io", ".sslip.io", ".xip.io", ".localdomain", ".intranet",
            ".private", ".corp.local", ".office.local", ".home.local", ".nas.local", ".synology.me",
            ".duckdns.org", ".ddns.net",
        ];

        for dom in private_domains {
            let sub = format!("@{dom}");
            let pat = format!(r"[a-zA-Z0-9._%+-]+@{}\b", regex::escape(dom));
            for lg in LangGroup::ALL_CODE {
                if !add(Severity::High, lg, IndexKind::Substr, &sub, &sub, pat.clone(), true, format!("[{}] Potential private personal email ({dom})", lg.as_str())) {
                    return out;
                }
            }
        }
        for suf in private_suffixes {
            let pat = format!(r"[a-zA-Z0-9-]+{}\b", regex::escape(suf));
            for lg in LangGroup::ALL_CODE {
                if !add(Severity::High, lg, IndexKind::Substr, suf, suf, pat.clone(), true, format!("[{}] Potential private/tunnel hostname ({suf})", lg.as_str())) {
                    return out;
                }
            }
        }

        // Matrix 4: i18n copy quality, placeholders, encoding & brand casing
        let i18n_keys = [
            "title", "subtitle", "description", "label", "placeholder", "hint", "help", "tooltip",
            "error", "warning", "info", "success", "loading", "empty", "confirm", "cancel",
            "submit", "save", "delete", "remove", "edit", "create", "add", "close", "open", "back",
            "next", "retry", "refresh", "search", "filter", "sort", "settings", "profile",
            "account", "login", "logout", "signup", "status", "notice", "prompt", "message",
            "reply", "chat", "voice", "audio", "model", "avatar", "provider", "plugin", "module",
            "memory", "scene", "stage", "window", "theme",
        ];
        let copy_checks: &[(&str, &str, &str)] = &[
            (r#""""#, r#"\s*:\s*""\s*$"#, "Empty double-quoted key"),
            ("''", r"\s*:\s*''\s*$", "Empty single-quoted key"),
            ("todo", r#"\s*:\s*['"]?[^\n]*\bTODO\b"#, "TODO marker inside copy"),
            ("tbd", r#"\s*:\s*['"]?[^\n]*\bTBD\b"#, "TBD marker inside copy"),
            ("fixme", r#"\s*:\s*['"]?[^\n]*\bFIXME\b"#, "FIXME marker inside copy"),
            ("wip", r#"\s*:\s*['"]?[^\n]*\bWIP\b"#, "WIP marker inside copy"),
            ("lorem", r#"\s*:\s*['"]?[^\n]*\blorem\b"#, "Lorem placeholder inside copy"),
            ("undefined", r#"\s*:\s*['"]?[^\n]*\bundefined\b"#, "Literal 'undefined' inside copy"),
            ("nan", r#"\s*:\s*['"]?[^\n]*\bNaN\b"#, "Literal 'NaN' inside copy"),
            ("[object object]", r#"\s*:\s*['"]?[^\n]*\[object Object\]"#, "'[object Object]' inside copy"),
            ("%s", r#"\s*:\s*['"]?[^\n]*%[sdif]\b"#, "Printf placeholder inside i18n copy"),
            ("${", r#"\s*:\s*['"]?[^\n]*\$\{[^}]+\}"#, "JS template literal ${...} inside copy"),
            ("{{", r#"\s*:\s*['"]?[^\n]*\{\{\s*\}\}"#, "Empty interpolation {{}} inside copy"),
            ("!!", r#"\s*:\s*['"]?[^\n]*!!+"#, "Multiple exclamation marks"),
            ("??", r#"\s*:\s*['"]?[^\n]*\?\?+"#, "Multiple question marks"),
            (",,", r#"\s*:\s*['"]?[^\n]*,,+"#, "Duplicate commas"),
            ("&amp;amp;", r#"\s*:\s*['"]?[^\n]*&amp;amp;"#, "Double-escaped HTML entity"),
            ("<script", r#"\s*:\s*['"]?[^\n]*<script"#, "Raw <script> tag inside copy"),
            ("<br", r#"\s*:\s*['"]?[^\n]*<br\s*/?>"#, "Raw HTML <br> tag inside copy"),
            ("click here", r#"\s*:\s*['"]?[^\n]*\bclick here\b"#, "Vague 'click here' link text"),
            ("coming soon", r#"\s*:\s*['"]?[^\n]*\bcoming soon\b"#, "Placeholder 'coming soon'"),
            ("unknown error", r#"\s*:\s*['"]?[^\n]*\bunknown error\b"#, "Unhelpful 'unknown error'"),
            ("something went wrong", r#"\s*:\s*['"]?[^\n]*\bsomething went wrong\b"#, "Generic 'something went wrong'"),
            ("e.g.", r#"\s*:\s*['"]?[^\n]*\be\.g\."#, "Latin 'e.g.' in copy"),
            ("i.e.", r#"\s*:\s*['"]?[^\n]*\bi\.e\."#, "Latin 'i.e.' in copy"),
            ("etc.", r#"\s*:\s*['"]?[^\n]*\betc\."#, "Latin 'etc.' in copy"),
            ("\u{FFFD}", r#"\s*:\s*['"]?[^\n]*\u{FFFD}"#, "Corrupted Unicode U+FFFD"),
            ("http://", r#"\s*:\s*['"]?[^\n]*http://"#, "Plaintext http:// link inside copy"),
            ("localhost", r#"\s*:\s*['"]?[^\n]*localhost"#, "Hardcoded localhost inside copy"),
            ("127.0.0.1", r#"\s*:\s*['"]?[^\n]*127\.0\.0\.1"#, "Hardcoded 127.0.0.1 inside copy"),
            ("test123", r#"\s*:\s*['"]?[^\n]*\btest123\b"#, "Test placeholder text"),
            ("asdf", r#"\s*:\s*['"]?[^\n]*\basdf\b"#, "Keyboard-mash placeholder"),
            ("foo bar", r#"\s*:\s*['"]?[^\n]*\bfoo\s+bar\b"#, "Metasyntactic 'foo bar'"),
            ("github", r#"\s*:\s*['"]?[^\n]*\bGithub\b"#, "Brand casing 'Github' (use 'GitHub')"),
            ("openai", r#"\s*:\s*['"]?[^\n]*\bOpenai\b"#, "Brand casing 'Openai' (use 'OpenAI')"),
            ("typescript", r#"\s*:\s*['"]?[^\n]*\bTypescript\b"#, "Brand casing 'Typescript' (use 'TypeScript')"),
            ("javascript", r#"\s*:\s*['"]?[^\n]*\bJavascript\b"#, "Brand casing 'Javascript' (use 'JavaScript')"),
            ("macos", r#"\s*:\s*['"]?[^\n]*\bMacos\b"#, "Brand casing 'Macos' (use 'macOS')"),
            ("iphone", r#"\s*:\s*['"]?[^\n]*\bIphone\b"#, "Brand casing 'Iphone' (use 'iPhone')"),
            ("nodejs", r#"\s*:\s*['"]?[^\n]*\bNodejs\b"#, "Brand casing 'Nodejs' (use 'Node.js')"),
            ("websocket", r#"\s*:\s*['"]?[^\n]*\bWebsocket\b"#, "Brand casing 'Websocket' (use 'WebSocket')"),
            ("live2d", r#"\s*:\s*['"]?[^\n]*\bLive2d\b"#, "Brand casing 'Live2d' (use 'Live2D')"),
            ("chatgpt", r#"\s*:\s*['"]?[^\n]*\bChatgpt\b"#, "Brand casing 'Chatgpt' (use 'ChatGPT')"),
            ("oauth", r#"\s*:\s*['"]?[^\n]*\bOauth\b"#, "Brand casing 'Oauth' (use 'OAuth')"),
            ("postgresql", r#"\s*:\s*['"]?[^\n]*\bPostgresql\b"#, "Brand casing 'Postgresql' (use 'PostgreSQL')"),
        ];

        for key in i18n_keys {
            let tok = key.to_ascii_lowercase();
            for (mc, suf, desc) in copy_checks {
                let pat = format!(r"\b{key}{suf}");
                for lg in [LangGroup::I18n, LangGroup::Config, LangGroup::Docs, LangGroup::Vue, LangGroup::Ts, LangGroup::Svelte, LangGroup::Astro] {
                    let msg = format!("[{}] {desc} on '{key}'", lg.as_str());
                    if !add(Severity::Low, lg, IndexKind::Word, &tok, mc, pat.clone(), false, msg) {
                        return out;
                    }
                }
            }
        }

        out
    }
}
