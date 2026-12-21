use crate::model::{Category, IndexKind, LangGroup, Rule, Severity, Tier, EXPANDED_PER_CATEGORY};
use crate::rules::{dedupe_key, make_rule, push_unique, RulePack};
use rustc_hash::FxHashSet;

pub struct SecurityRulePack;

impl RulePack for SecurityRulePack {
    fn category(&self) -> Category {
        Category::SecuritySecrets
    }

    fn core_rules(&self) -> Vec<Rule> {
        let c = Category::SecuritySecrets;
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
                format!("SEC-CORE-{n:03}"),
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
            r(1, Severity::Critical, LangGroup::Js, IndexKind::Word, "eval", "eval(", &[], r"\beval\s*\(", false, "JS/TS dynamic eval() risks code injection"),
            r(2, Severity::Critical, LangGroup::Js, IndexKind::Word, "function", "new function(", &[], r"\bnew\s+Function\s*\(", false, "Dynamic Function constructor risks code injection"),
            r(3, Severity::High, LangGroup::Js, IndexKind::Word, "innerhtml", "innerhtml", &[], r"\.innerHTML\s*\+?=", false, "Direct innerHTML assignment risks DOM XSS"),
            r(4, Severity::High, LangGroup::Js, IndexKind::Word, "outerhtml", "outerhtml", &[], r"\.outerHTML\s*\+?=", false, "Direct outerHTML assignment risks DOM XSS"),
            r(5, Severity::High, LangGroup::Js, IndexKind::Word, "write", "document.write", &[], r"\bdocument\.write(?:ln)?\s*\(", false, "document.write() risks DOM XSS"),
            r(6, Severity::High, LangGroup::Vue, IndexKind::Word, "html", "v-html", &[], r"\bv-html\s*=", false, "Vue v-html renders unescaped HTML and risks XSS"),
            r(7, Severity::High, LangGroup::Js, IndexKind::Word, "dangerouslysetinnerhtml", "dangerouslysetinnerhtml", &[], r"\bdangerouslySetInnerHTML\b", false, "React dangerouslySetInnerHTML unescaped HTML sink"),
            r(8, Severity::High, LangGroup::Svelte, IndexKind::Substr, "{@html", "{@html", &[], r"\{@html\s+", false, "Svelte {@html} renders unescaped HTML and risks XSS"),
            r(9, Severity::Critical, LangGroup::Js, IndexKind::Word, "exec", "exec", &[], r"\bexec(?:Sync)?\s*\(\s*`[^`]*\$\{", false, "Template interpolation in child_process exec/execSync risks command injection"),
            r(10, Severity::High, LangGroup::Js, IndexKind::Word, "shell", "shell:", &[], r"\bshell\s*:\s*true\b", false, "Spawning child process with shell: true widens command injection"),
            r(11, Severity::Critical, LangGroup::Js, IndexKind::Word, "rejectunauthorized", "rejectunauthorized", &[], r"\brejectUnauthorized\s*:\s*false\b", false, "TLS certificate verification disabled (rejectUnauthorized: false)"),
            r(12, Severity::Critical, LangGroup::All, IndexKind::Word, "node_tls_reject_unauthorized", "node_tls_reject_unauthorized", &[], r#"NODE_TLS_REJECT_UNAUTHORIZED\s*[=:]\s*['"]?0"#, false, "Global Node TLS verification disabled"),
            r(13, Severity::Critical, LangGroup::Js, IndexKind::Word, "nodeintegration", "nodeintegration", &[], r"\bnodeIntegration\s*:\s*true\b", false, "Electron nodeIntegration: true exposes Node APIs to renderer"),
            r(14, Severity::Critical, LangGroup::Js, IndexKind::Word, "contextisolation", "contextisolation", &[], r"\bcontextIsolation\s*:\s*false\b", false, "Electron contextIsolation: false weakens renderer isolation"),
            r(15, Severity::Critical, LangGroup::Js, IndexKind::Word, "websecurity", "websecurity", &[], r"\bwebSecurity\s*:\s*false\b", false, "Electron webSecurity: false disables same-origin policy"),
            r(16, Severity::High, LangGroup::Js, IndexKind::Word, "sandbox", "sandbox:", &[], r"\bsandbox\s*:\s*false\b", false, "Electron renderer sandbox explicitly disabled"),
            r(17, Severity::Critical, LangGroup::All, IndexKind::Substr, "akia", "akia", &["example"], r"\bAKIA[0-9A-Z]{16}\b", false, "Potential hardcoded AWS Access Key ID"),
            r(18, Severity::Critical, LangGroup::All, IndexKind::Substr, "ghp_", "ghp_", &["example"], r"\bghp_[A-Za-z0-9]{30,}\b", false, "Potential hardcoded GitHub personal access token"),
            r(19, Severity::Critical, LangGroup::All, IndexKind::Substr, "github_pat_", "github_pat_", &["example"], r"\bgithub_pat_[A-Za-z0-9_]{30,}\b", false, "Potential hardcoded GitHub fine-grained token"),
            r(20, Severity::Critical, LangGroup::All, IndexKind::Substr, "sk-", "sk-", &["example", "sk-test", "sk-xxx", "sk-your"], r"\bsk-(?:proj-|live-)?[A-Za-z0-9_-]{24,}\b", false, "Potential hardcoded OpenAI/Stripe secret key"),
            r(21, Severity::Critical, LangGroup::All, IndexKind::Substr, "xox", "xox", &["example"], r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b", false, "Potential hardcoded Slack token"),
            r(22, Severity::Critical, LangGroup::All, IndexKind::Substr, "aiza", "aiza", &["example"], r"\bAIza[0-9A-Za-z_-]{35}\b", false, "Potential hardcoded Google API key"),
            r(23, Severity::Critical, LangGroup::All, IndexKind::Substr, "private key-----", "private key-----", &[], r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----", false, "Embedded PEM private key material"),
            r(24, Severity::High, LangGroup::All, IndexKind::Substr, "eyjhbg", "eyjhbg", &[], r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b", false, "Hardcoded JWT token literal"),
            r(25, Severity::Critical, LangGroup::Python, IndexKind::Word, "pickle", "pickle.load", &[], r"\bpickle\.loads?\s*\(", false, "Python pickle deserialization allows arbitrary code execution"),
            r(26, Severity::Critical, LangGroup::Python, IndexKind::Word, "yaml", "yaml.load(", &["safeloader", "csafeloader"], r"\byaml\.load\s*\(", false, "Python yaml.load() without SafeLoader risks arbitrary code execution"),
            r(27, Severity::Critical, LangGroup::Python, IndexKind::Word, "shell", "shell=true", &[], r"\bshell\s*=\s*True\b", false, "Python subprocess with shell=True risks command injection"),
            r(28, Severity::Critical, LangGroup::Python, IndexKind::Word, "verify", "verify=false", &[], r"\bverify\s*=\s*False\b", false, "Python requests with verify=False disables TLS verification"),
            r(29, Severity::Critical, LangGroup::Go, IndexKind::Word, "insecureskipverify", "insecureskipverify", &[], r"\bInsecureSkipVerify\s*:\s*true\b", false, "Go TLS InsecureSkipVerify: true disables certificate validation"),
            r(30, Severity::Critical, LangGroup::Rust, IndexKind::Word, "danger_accept_invalid_certs", "danger_accept_invalid_certs", &[], r"\bdanger_accept_invalid_certs\s*\(\s*true\s*\)", false, "Rust reqwest danger_accept_invalid_certs(true) disables TLS checks"),
            r(31, Severity::Critical, LangGroup::C, IndexKind::Word, "strcpy", "strcpy(", &[], r"\b(?:strcpy|strcat|gets|sprintf)\s*\(", false, "C/C++ unbounded buffer copy risks stack/heap overflow"),
            r(32, Severity::Critical, LangGroup::CSharp, IndexKind::Word, "binaryformatter", "binaryformatter", &[], r"\bBinaryFormatter\b", false, "C# BinaryFormatter is insecure for deserialization"),
            r(33, Severity::Critical, LangGroup::Java, IndexKind::Word, "objectinputstream", "objectinputstream", &[], r"\bObjectInputStream\b", false, "Java ObjectInputStream deserialization risks RCE"),
            r(34, Severity::Critical, LangGroup::Php, IndexKind::Word, "unserialize", "unserialize(", &[], r"\bunserialize\s*\(\s*\$", false, "PHP unserialize() on dynamic input risks object injection/RCE"),
            r(35, Severity::Critical, LangGroup::Ruby, IndexKind::Word, "marshal", "marshal.load", &[], r"\bMarshal\.load\s*\(", false, "Ruby Marshal.load risks arbitrary code execution"),
            r(36, Severity::Critical, LangGroup::Solidity, IndexKind::Word, "delegatecall", "delegatecall", &[], r"\.delegatecall\s*\(", false, "Solidity delegatecall executes untrusted code in caller storage context"),
            r(37, Severity::Critical, LangGroup::Solidity, IndexKind::Word, "selfdestruct", "selfdestruct", &[], r"\bselfdestruct\s*\(", false, "Solidity selfdestruct destroys contract and forces ETH transfer"),
            r(38, Severity::High, LangGroup::Kotlin, IndexKind::Word, "addjavascriptinterface", "addjavascriptinterface", &[], r"\baddJavascriptInterface\s*\(", false, "Android WebView JS bridge exposure"),
            r(39, Severity::High, LangGroup::Markup, IndexKind::Word, "nsallowsarbitraryloads", "nsallowsarbitraryloads", &[], r"NSAllowsArbitraryLoads", false, "iOS/macOS App Transport Security disabled"),
            r(40, Severity::Critical, LangGroup::Shell, IndexKind::Word, "curl", "| sh", &[], r"\bcurl\b[^\n|]*\|\s*(?:ba)?sh\b", false, "Piping remote curl output directly into shell"),
            r(41, Severity::High, LangGroup::Shell, IndexKind::Word, "chmod", "777", &[], r"\bchmod\s+(?:-R\s+)?(?:777|0777|a\+rwx)\b", false, "World-writable chmod 777 permissions"),
            r(42, Severity::High, LangGroup::Iac, IndexKind::Word, "root", "user root", &[], r"^\s*USER\s+root\b", true, "Dockerfile explicitly switches to root user"),
            r(43, Severity::High, LangGroup::Iac, IndexKind::Substr, "0.0.0.0/0", "0.0.0.0/0", &[], r#"['"]0\.0\.0\.0/0['"]"#, false, "IaC security group open to entire internet (0.0.0.0/0)"),
            r(44, Severity::High, LangGroup::Js, IndexKind::Word, "origin", "access-control-allow-origin", &[], r#"Access-Control-Allow-Origin['"]?\s*[:,]\s*['"]\*['"]"#, true, "Wildcard CORS Access-Control-Allow-Origin: *"),
            r(45, Severity::High, LangGroup::Js, IndexKind::Word, "postmessage", "postmessage(", &[], r#"\.postMessage\s*\([^,]+,\s*['"]\*['"]"#, false, "postMessage with wildcard targetOrigin '*'"),
            r(46, Severity::High, LangGroup::All, IndexKind::Substr, "javascript:", "javascript:", &[], r#"['"]javascript:"#, true, "javascript: URI scheme risks XSS"),
            r(47, Severity::High, LangGroup::Js, IndexKind::Word, "createhash", "createhash(", &[], r#"\bcreateHash\s*\(\s*['"](?:md5|sha1)['"]"#, true, "Weak cryptographic hash (MD5/SHA1)"),
            r(48, Severity::High, LangGroup::Js, IndexKind::Word, "__proto__", "__proto__", &[], r"\b__proto__\b", false, "Direct __proto__ access risks prototype pollution"),
            r(49, Severity::Medium, LangGroup::All, IndexKind::Substr, "http://", "http://", &["localhost", "127.0.0.1", "0.0.0.0", "::1", "example.com", "w3.org", "schemas.", "adobe.com", "purl.org", "apache.org", "192.0.2.", "198.51.100."], r"http://[a-z0-9.-]+\.[a-z]{2,}", true, "Plaintext HTTP external URL (prefer HTTPS)"),
            r(50, Severity::High, LangGroup::GdScript, IndexKind::Word, "execute", "os.execute(", &[], r"\bOS\.execute\s*\(", false, "Godot OS.execute runs external command — validate args"),
        ]
    }

    fn expanded_rules(&self, core: &[Rule]) -> Vec<Rule> {
        let c = Category::SecuritySecrets;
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
            let id = format!("SEC-EXP-{seq:05}");
            seq += 1;
            push_unique(
                &mut out,
                &mut seen,
                EXPANDED_PER_CATEGORY,
                make_rule(id, c, Tier::Expanded, sev, lg, ik, key, mc, &[], pat, ci, msg),
            )
        };

        // Matrix 1: Hardcoded secret identifiers across EVERY language (dual-literal: key + syntax literal)
        let secret_keys = [
            "api_key", "apiKey", "secret_key", "secretKey", "access_token", "accessToken",
            "refresh_token", "refreshToken", "private_key", "privateKey", "client_secret",
            "clientSecret", "auth_token", "authToken", "bearer_token", "bearerToken",
            "jwt_secret", "jwtSecret", "session_secret", "sessionSecret", "signing_key",
            "signingKey", "encryption_key", "encryptionKey", "webhook_secret", "webhookSecret",
            "db_password", "dbPassword", "database_password", "postgres_password",
            "redis_password", "admin_password", "root_password", "master_key", "openai_api_key",
            "anthropic_api_key", "elevenlabs_api_key", "gemini_api_key", "huggingface_token",
            "github_token", "gitlab_token", "discord_token", "telegram_token", "slack_token",
            "stripe_secret", "aws_secret_access_key", "aws_access_key_id", "azure_client_secret",
            "gcp_api_key", "cloudflare_api_token", "sentry_dsn", "smtp_password", "oauth_secret",
            "cookie_secret", "csrf_secret", "hmac_secret", "ssh_key", "pem_key",
            "keystore_password", "cert_password", "twilio_auth_token", "sendgrid_api_key",
            "firebase_api_key", "supabase_service_role", "vercel_token", "npm_token", "pypi_token",
            "docker_password", "bot_token", "app_secret", "service_token", "license_key",
        ];

        for lg in LangGroup::ALL_CODE {
            for key in secret_keys {
                let kl = key.to_ascii_lowercase();
                let forms = [
                    ("=", format!(r#"\b{key}\s*=\s*['"][^'"\s${{]{{12,}}['"]"#), format!("hardcoded literal assignment to {key}")),
                    ("bearer ", format!(r"\b{key}\b[^\n]{{0,30}}Bearer\s+[A-Za-z0-9._-]{{16,}}"), format!("hardcoded Bearer token for {key}")),
                    ("://", format!(r#"\b{key}\b[^\n]{{0,20}}['"][a-z]+://[^:/\s'"]+:[^@/\s'"]{{6,}}@"#), format!("embedded URL credentials in {key}")),
                ];
                for (mc, pat, desc) in forms {
                    if !add(Severity::High, lg, IndexKind::Word, &kl, mc, pat, true, format!("[{}] {desc}", lg.as_str())) {
                        return out;
                    }
                }
            }
        }

        // Matrix 2: Dangerous sinks x tainted input sources (dual-literal: sink + source literal!)
        let js_sinks = [
            "innerHTML", "outerHTML", "insertAdjacentHTML", "eval", "exec", "execSync", "spawn",
            "spawnSync", "execFile", "fork", "dangerouslySetInnerHTML", "postMessage",
            "executeJavaScript", "loadURL", "openExternal", "query", "execute", "raw", "compile",
            "render", "writeFile", "readFile", "unlink", "redirect", "sendFile", "fetch",
        ];
        let taint_sources: &[(&str, &str)] = &[
            ("req.body", r"req\.body"),
            ("req.query", r"req\.query"),
            ("req.params", r"req\.params"),
            ("req.headers", r"req\.headers"),
            ("req.cookies", r"req\.cookies"),
            ("location.search", r"location\.search"),
            ("location.hash", r"location\.hash"),
            ("location.href", r"location\.href"),
            ("document.url", r"document\.URL"),
            ("window.name", r"window\.name"),
            ("localstorage", "localStorage"),
            ("sessionstorage", "sessionStorage"),
            ("event.data", r"event\.data"),
            ("searchparams", "searchParams"),
            ("route.query", r"route\.query"),
            ("route.params", r"route\.params"),
            ("userinput", "userInput"),
            ("rawhtml", "rawHtml"),
            ("untrusted", "untrusted"),
            ("clipboarddata", "clipboardData"),
            ("toolargs", "toolArgs"),
            ("filepath", "filePath"),
            ("targeturl", "targetUrl"),
            ("redirecturl", "redirectUrl"),
            ("shellcmd", "shellCmd"),
        ];

        for lg in [LangGroup::Ts, LangGroup::Js, LangGroup::Vue, LangGroup::Svelte, LangGroup::Astro] {
            for sink in js_sinks {
                let tok = sink.to_ascii_lowercase();
                for (mc, src_re) in taint_sources {
                    let shapes = [
                        (Severity::Critical, format!(r"\b{sink}\s*\([^\n]{{0,80}}{src_re}"), format!("tainted {mc} passed to {sink}()")),
                        (Severity::High, format!(r"\b{sink}\s*=\s*[^\n;]{{0,60}}{src_re}"), format!("tainted {mc} assigned to {sink}")),
                    ];
                    for (sev, pat, desc) in shapes {
                        if !add(sev, lg, IndexKind::Word, &tok, mc, pat, false, format!("[{}] {desc}", lg.as_str())) {
                            return out;
                        }
                    }
                }
            }
        }

        // Matrix 3: Security misconfiguration properties x bad values across languages
        let sec_props = [
            "nodeIntegration", "contextIsolation", "webSecurity", "allowRunningInsecureContent",
            "sandbox", "rejectUnauthorized", "strictSSL", "sslVerify", "tlsVerify", "httpOnly",
            "sameSite", "cors", "csrf", "contentSecurityPolicy", "allowEval", "unsafeInline",
            "unsafeEval", "allowOrigin", "trustProxy", "exposeErrors", "allowAnonymous",
            "skipAuth", "bypassAuth", "disableAuth", "allowAnyOrigin", "disableCsrf",
            "disableCors", "disableTls", "allowInsecure", "autoLogin",
        ];
        let sec_bad_vals: &[(&str, &str, &str)] = &[
            ("false", r"\s*[:=]\s*false\b", "set to false"),
            ("true", r"\s*[:=]\s*true\b", "set to true"),
            ("*", r#"\s*[:=]\s*['"]\*['"]"#, "set to wildcard '*'"),
            ("unsafe-inline", r"\b[^\n]{0,60}unsafe-inline", "permits unsafe-inline"),
            ("unsafe-eval", r"\b[^\n]{0,60}unsafe-eval", "permits unsafe-eval"),
            ("md5", r#"\b[^\n]{0,40}['"]md5['"]"#, "weak MD5 hash"),
            ("sha1", r#"\b[^\n]{0,40}['"]sha-?1['"]"#, "weak SHA-1 hash"),
            ("rc4", r#"\b[^\n]{0,40}['"]rc4['"]"#, "broken RC4 cipher"),
            ("ecb", r#"\b[^\n]{0,40}['"][a-z0-9-]*ecb['"]"#, "insecure ECB mode"),
            ("http://", r#"\b[^\n]{0,40}['"]http://"#, "plaintext HTTP URL"),
            ("ws://", r#"\b[^\n]{0,40}['"]ws://"#, "unencrypted WebSocket ws://"),
        ];

        for lg in LangGroup::ALL_CODE {
            for prop in sec_props {
                let tok = prop.to_ascii_lowercase();
                for (mc, suf, desc) in sec_bad_vals {
                    let pat = format!(r"\b{prop}{suf}");
                    let msg = format!("[{}] Security option {prop} {desc}", lg.as_str());
                    if !add(Severity::Medium, lg, IndexKind::Word, &tok, mc, pat, true, msg) {
                        return out;
                    }
                }
            }
        }

        out
    }
}
