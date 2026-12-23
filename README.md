# Anvarea

A bounded-memory, cross-platform (**Linux & Windows**) Rust static & security audit framework with **160,000 linear-time regex rules** across **44 language groups** and **8 audit categories** — shipping with a colored CLI (including legacy Windows VT console support), **SARIF 2.1.0**, OWASP/CWE security audits, **11 compliance frameworks**, a zero-dependency **MCP server (35 tools)**, an embedded **hardened Web GUI**, and a full **Enterprise Edition** with pay-per-scan metering and Stripe-compatible webhooks in a single binary.

## Highlights

- **160,000 O(n) linear-time rules** (8 categories × 20,000 = 400 core + 159,600 expanded) compiled with Rust's `regex` crate (zero ReDoS backtracking).
- **Polarity-accurate security rules**: Matrix 3 splits `bad_when_true` vs `bad_when_false` properties so secure configurations (`nodeIntegration: false`, `contextIsolation: true`, `webSecurity: true`, `sandbox: true`, `rejectUnauthorized: true`, `httpOnly: true`, `strictSSL: true`) are never flagged, alongside expanded coverage for SSRF, path traversal, XXE, SSTI, open redirect, weak PRNG, SQLi, CSRF, ReDoS, PowerShell/Batch hazards, and modern secret prefixes (`sk-ant-`, `xai-`, `hf_`, `npm_`, `pypi-`, `glpat-`, `dop_v1_`, `SG.`).
- **44 language groups**: Rust, TypeScript, JavaScript, Vue, Svelte, Astro, Python, Go, Java, Kotlin, Scala, C, C++, C#, F#, ObjC/ObjC++, Swift, Zig, Nim, Dart, Ruby, PHP, Perl, Lua, Elixir, Erlang, Haskell, OCaml, Clojure, R, Julia, Solidity, GDScript, GLSL/WGSL/HLSL/GDShader, SQL, GraphQL, Shell/PowerShell/Batch/Make, Dockerfile/Nix/Terraform/HCL, CSS/SCSS/Less, HTML/XML/SVG, Config (`.ipynb`, `.tfstate`, `.proto`, `.prisma`, `.cmake`, templates), i18n, and Docs.
- **Cross-platform Linux & Windows engine**: Single-file target scanning, `git ls-files -z` discovery, canonical symlink-escape containment (handling Windows `\\?\` verbatim prefixes), UTF-16LE/BE BOM decoding, skip/suppression counters in `ScanMeta`, bounded O(1) LRU regex cache, cross-platform peak RSS (`/proc/self/status`, `getrusage`, `K32GetProcessMemoryInfo`), and OS-aware config directories (`XDG_CONFIG_HOME` / `HOME` on Unix; `APPDATA` / `LOCALAPPDATA` / `USERPROFILE` on Windows).
- **Structure-aware matching**: Tracks loops, async functions and blocks that span lines, so an `except:` followed by `pass` is found and a `defer` outside a loop is not reported. Each problem is reported once per line, scripts without an extension are recognized by their `#!` line, and hand-written `*-EXT-*` rules cover common bugs in 16 languages.
- **Comment-aware precision, suppressions & baselines**: Handles inline `/* ... */`, nested block comments, Python triple-quoted docstrings, Rust raw strings `r#"..."#`, and JS template `${}` nesting. Supports `anvarea-ignore:` / `anvarea-ignore-next-line:` directives (transparently counted in `suppressed_inline_count`; `all` never silences `security-secrets`) and `--baseline` / `--write-baseline` filtering.
- **Full Security Audits (`anvarea security-audit`)**: Tightened OWASP Top 10 (2021) + CWE mapping (including CWE-918 SSRF, CWE-22 path traversal, CWE-611 XXE, CWE-1336 SSTI, CWE-601 open redirect, CWE-330 weak PRNG, CWE-352 CSRF, CWE-1333 ReDoS), 0–100 score & A+–F grade, and expanded posture checks (`.env*`/`.envrc`/`.npmrc`/`.pypirc`/`.netrc`/`kubeconfig`/`*.tfstate`/`*.jks`/`*.p8`/`service-account*.json`, CA bundle vs private-key distinction, multi-stage Dockerfile `USER` tracking, `Info.plist` `<true/>` check, `package.json` dependency URLs & risky install scripts, unpinned `Cargo.toml` git deps, GitHub Actions `POSTURE-002`/`002B`/`003`, Terraform, Kubernetes/Helm, `.gitignore` secret protection, GitLab CI, Azure Pipelines, and Jenkinsfile).
- **SARIF 2.1.0 & safe Markdown**: RFC 3986 percent-encoded forward-slash URIs with `uriBaseId: "%SRCROOT%"`, `ruleIndex`, `partialFingerprints`, `helpUri`, `security-severity`, CWE tags, `region.snippet.text`, `invocations`, explicit sample-truncation notices, and escaped Markdown table cells.
- **11 Compliance Frameworks (`anvarea report`)**: SOC 2 Type II, ISO/IEC 27001:2022, PCI-DSS v4.0, HIPAA, NIST SSDF/800-53, **GDPR**, **DORA**, **EU CRA**, **FedRAMP Rev. 5**, **OWASP ASVS**, and Executive Risk Scorecard — in Markdown, print-ready (`@media print`) HTML, JSON, SARIF 2.1.0, and formula-safe CSV with SHA-256 seals, optional Ed25519 signatures, attestation metadata, and forensic watermarks.
- **Enterprise Edition (`anvarea server`, `anvarea enterprise`)**: Zero new external crates, pure-Rust RFC-verified cryptography (`getrandom`/`BCryptGenRandom`, strict cofactorless Ed25519, HKDF-SHA256, ChaCha20-Poly1305 AEAD, `zeroize_slice`), multi-`kid` JWKS rotation, RBAC (`Owner`/`Admin`/`Billing`/`Auditor`/`Scanner`), multi-API keys, Stripe-compatible payments & webhooks (wallet top-ups, direct pay-per-scan checkout entitlements, auto-recharge, multi-currency integer tax/VAT, sequential `INV-YYYY-NNNNNN` invoices & `CN-YYYY-NNNNNN` credit notes, escrow/cancel/forfeit anti-free-scan), hardened `https://` OS TLS transport (`curl --config -`), transactional hash-chained ledger, and cross-platform Anti-RE telemetry. See [docs/ENTERPRISE.md](docs/ENTERPRISE.md).
- **Zero-dependency MCP server (`anvarea mcp`)**: Exposes **35 tools**, **6 resources**, and **7 prompts** over hardened JSON-RPC 2.0 stdio (bounded headers, `Content-Type`-before-`Content-Length`, oversized drain, `-32700` invalid UTF-8 recovery, batch support, SSRF guards, allowed-roots containment, secret redaction).
- **Embedded Hardened Web GUI (`anvarea gui`)**: Non-loopback bearer/session auth, per-response CSP nonces (no `'unsafe-inline'` in `script-src`), strict `Host`/`Origin`/`Sec-Fetch-Site` CSRF defense, `--allow-root` path containment, safe DOM rendering (no `innerHTML` sinks), plus Payments & Billing, Report Diff & Verify, Enterprise Admin, and Linux+Windows Anti-RE tabs.

## Categories (20,000 rules each = 160,000 total)

| Category | Core | Expanded | Coverage |
| --- | ---: | ---: | --- |
| `security-secrets` | 50 | 19,950 | Polarity-accurate misconfigs, SSRF, path traversal, XXE, SSTI, open redirect, weak PRNG, SQLi, CSRF, ReDoS, PowerShell/Batch hazards, modern secret prefixes (`sk-ant-`, `xai-`, `hf_`, `npm_`, `pypi-`, `glpat-`, `dop_v1_`, `SG.`), Electron/WebView/mobile/Solidity/IaC |
| `logic-bugs-flaws` | 50 | 19,950 | Off-by-one loops, assignment in conditions, NaN/float equality, unchecked unwraps/casts, race/deadlock hazards, SQL DML flaws |
| `error-swallowing` | 50 | 19,950 | Empty `catch`/`except`/`rescue`, Rust `let _ =`/`.ok();`, Go `_ = err`, Swift `try?`, Zig `catch {}`, PHP `@`, Shell `2>/dev/null`/`\|\| true` |
| `suppressions-allows` | 50 | 19,950 | `#[allow(...)]`, `#![allow(...)]`, `#[expect(...)]`, `@ts-ignore`, `eslint-disable`, `# noqa`, `//nolint`, `#pragma warning disable`, `@SuppressWarnings`, `shellcheck disable`, `rubocop:disable`, `NOSONAR`, `nosemgrep` |
| `performance-resources` | 50 | 19,950 | Blocking sync I/O, O(n²) allocations, render-loop stalls, GPU/audio/DOM/socket/goroutine leaks, SQL full-table scans, shader hazards |
| `code-quality-maintainability` | 50 | 19,950 | Debug leftovers, wildcard imports, TODO/FIXME/HACK markers, deprecated APIs, global state, typing & framework maintainability smells |
| `concurrency-memory-safety` | 50 | 19,950 | Data races, deadlocks, lock-ordering hazards, detached tasks/goroutines, raw pointers/FFI/unsafe UB, memory & handle leaks |
| `i18n-text-patterns` | 50 | 19,950 | Private paths/emails/LAN hosts, AI-tone boilerplate (EN & ZH), STE copy rules, broken i18n placeholders and mojibake |

## Install & Build (Linux & Windows)

```sh
# Standard release build
cargo build --release

# Hardened Enterprise build (fat LTO, panic=abort, overflow-checks=true, debug=none, stripped)
# + target hardening flags from .cargo/config.toml (Linux RELRO/NOW/noexecstack/PIC, Windows CFG/NX/ASLR/CET)
cargo build --profile release-hardened

# Cross-compile Windows GNU binary from Linux (requires mingw-w64)
cargo build --profile release-hardened --target x86_64-pc-windows-gnu --locked

# Optional: install globally
cargo install --path .
```

## Enterprise End-to-End Demo (Bash & PowerShell)

Run the self-contained **13-stage live demo** (real Ed25519 billing server, Mock sandbox payment provider with real HMAC-SHA256 webhook delivery & replay dedup, direct pay-per-scan checkout entitlement, invoice & refund credit note, escrow/cancel/overage checks, JWKS key rotation, allowlist & API-key CRUD, all 11 compliance frameworks, 6 live anti-piracy attack blocks, ledger verification, auth-gated Prometheus metrics, all **35 MCP tools**, and sanitized support bundles):

```sh
# Linux / macOS / Git Bash
./demo/run_demo.sh
```

```powershell
# Windows PowerShell 5.1+ / PowerShell 7+
.\demo\run_demo.ps1
```

Full architecture, threat model, payments/webhooks specification, pricing math, and operational runbooks: [docs/ENTERPRISE.md](docs/ENTERPRISE.md) and [SECURITY.md](SECURITY.md).

## CLI Quick Start

```sh
# Scan a repository or single file
anvarea scan /path/to/repo
anvarea scan src/main.rs

# Baselines: record existing findings and suppress them on subsequent runs
anvarea scan /path/to/repo --write-baseline anvarea.baseline.json
anvarea scan /path/to/repo --baseline anvarea.baseline.json

# Scans use up to 8 threads by default; results are identical for any --jobs value
anvarea scan /path/to/repo --jobs 4

# Run a full OWASP Top 10 + CWE security audit with A+-F score and posture checks
anvarea security-audit /path/to/repo
anvarea security-audit /path/to/repo --format markdown --out security-audit.md --fail-on high

# Generate compliance & executive reports (11 frameworks)
# soc2 | iso27001 | pci-dss | hipaa | nist | gdpr | dora | eu-cra | fedramp | owasp-asvs | executive
anvarea report /path/to/repo --framework soc2 --format html --org "Acme Corp" --out soc2.html
anvarea report /path/to/repo --framework dora --format json --org "Acme Corp" --out dora.json --fail-on high

# Diff two reports and verify integrity seals / watermarks / Ed25519 signatures
anvarea diff --before before.json --after after.json --format markdown --out diff.md
anvarea verify-report --report dora.json --pubkey <HEX> --signature <HEX>

# CI gate: fail with exit code 2 on High or Critical findings and write SARIF 2.1.0
anvarea scan /path/to/repo --min-severity high --fail-on high --sarif results.sarif

# Rule packs (EncryptedRulePack v2: HKDF subkey + ChaCha20-Poly1305 + optional Ed25519 signature)
anvarea rule-pack seal --in rules-160k.ndjson --out rules.anvp --key-hex <64-HEX>
anvarea rule-pack open --in rules.anvp --out rules-out.ndjson --key-hex <64-HEX>

# Enterprise server, payments, governance & metered scans
anvarea integrity --json
anvarea server --bind 127.0.0.1:8890 --data-dir ./anvarea-server-data --require-binary-allowlist --payment-mode test --currency USD --tax-bps 0  # defaults for new tenants; add --fx-rate EUR=0.92 to accept other currencies
anvarea enterprise quote --operation security_audit --files 50 --loc 12000 --plan growth
anvarea enterprise payments checkout --amount-usd 25.00                  # currency follows your time zone
anvarea enterprise payments checkout --amount-usd 25.00 --currency USD   # or pick one explicitly
anvarea enterprise payments scan-checkout --operation security_audit --files 50 --loc 12000 --currency USD
anvarea enterprise jwks --server http://127.0.0.1:8890
anvarea enterprise rotate-keys --server http://127.0.0.1:8890 --admin-key "$ANVAREA_ADMIN_KEY"
anvarea enterprise api-keys list --server http://127.0.0.1:8890 --admin-key "$ANVAREA_ADMIN_KEY"
anvarea enterprise allowlist list --server http://127.0.0.1:8890 --admin-key "$ANVAREA_ADMIN_KEY"
anvarea enterprise seats list --server http://127.0.0.1:8890 --admin-key "$ANVAREA_ADMIN_KEY"
anvarea scan /path/to/repo --enterprise-config ~/.config/anvarea/enterprise.json --receipt-out receipt.json
anvarea enterprise verify-receipt --receipt receipt.json --server-pubkey <PUBKEY_HEX>
anvarea support-bundle --format markdown --out support-bundle.md

# Audit an inline snippet, search rules, validate, or export NDJSON
anvarea snippet src/main.rs --code '#[allow(warnings)] fn f() {}' --format sarif
anvarea search "allow(" --lang rust
anvarea explain SUP-CORE-001
anvarea validate
anvarea export rules-160k.ndjson
```

Create a `.anvareaignore` file in any repository root (UTF-8 BOM and `\` path separators normalized; supports anchored `/`, directory-only `dist/`, exact segment matching where `out` keeps `src/output.rs`, and `*`/`?`/`**` globs) or pass `--exclude <pattern>`.

## Modernized Hardened GUI

```sh
anvarea gui /path/to/repo --port 8765 --enterprise-server http://127.0.0.1:8890 --allow-root /path/to/repo
```

Pass `--no-open` on headless servers or over SSH. When binding to a non-loopback address, supply `--auth-token <TOKEN>` (or `ANVAREA_GUI_AUTH_TOKEN`), or Anvarea auto-generates a 32-byte CSPRNG session token printed once at startup.

## MCP Server (Claude Desktop / Cursor / Windsurf / Antigravity)

```json
{
  "mcpServers": {
    "anvarea": {
      "command": "anvarea",
      "args": ["mcp"]
    }
  }
}
```

### Exposed MCP Tools (35)
- **Core (6)**: `scan_directory`, `scan_snippet`, `security_audit`, `explain_rule`, `search_rules`, `get_stats`
- **Reports, Compliance & Support (14)**: `scan_diff`, `generate_report`, `compliance_audit`, `estimate_scan_cost`, `enterprise_status`, `get_usage`, `get_invoice`, `get_server_report`, `verify_receipt_remote`, `list_compliance_frameworks`, `verify_report`, `support_bundle`, `export_sarif_report`, `list_server_reports`
- **Payments, Billing & Governance (15)**: `create_payment_checkout`, `create_scan_checkout`, `get_payment_history`, `list_entitlements`, `list_invoices`, `list_credit_notes`, `get_auto_recharge`, `set_auto_recharge`, `request_refund`, `fetch_jwks`, `list_api_keys`, `manage_api_key`, `list_seats`, `manage_seat`, `cancel_scan`

### Exposed MCP Resources (6)
- `anvarea://stats`, `anvarea://categories`, `anvarea://pricing`, `anvarea://compliance-frameworks`, `anvarea://enterprise/status`, `anvarea://support/guide`

### Exposed MCP Prompts (7)
- `full-security-audit`, `audit-suppressions`, `pr-review-checklist`, `executive_security_brief`, `compliance_gap_remediation`, `enterprise_onboarding_checklist`, `incident_triage_report`

## License

MIT
