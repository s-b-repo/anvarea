# Anvarea

A bounded-memory Rust static & security audit framework with **160,000 linear-time regex rules** across **44 language groups** and **8 audit categories** — shipping with a colored CLI, **SARIF 2.1.0**, OWASP/CWE security audits, a native **MCP server**, and an embedded **modernized Web GUI** in a single binary.

## Highlights

- **160,000 O(n) linear-time rules** (8 categories × 20,000 = 400 core + 159,600 expanded) compiled with Rust's `regex` crate (zero ReDoS backtracking).
- **44 language groups**: Rust, TypeScript, JavaScript, Vue, Svelte, Astro, Python, Go, Java, Kotlin, Scala, C, C++, C#, F#, ObjC/ObjC++, Swift, Zig, Nim, Dart, Ruby, PHP, Perl, Lua, Elixir, Erlang, Haskell, OCaml, Clojure, R, Julia, Solidity, GDScript, GLSL/WGSL/HLSL/GDShader, SQL, GraphQL, Shell/PowerShell/Batch/Make, Dockerfile/Nix/Terraform/HCL, CSS/SCSS/Less, HTML/XML/SVG, Config, i18n, and Docs.
- **Comment-aware precision**: `CodeOnly` rules skip pure comment lines, while `AllLines` rules always inspect comments and attributes (`#[allow(...)]`, `#![allow(...)]`, `@ts-ignore`, `eslint-disable`, `# noqa`, `//nolint`, `NOSONAR`, etc.).
- **Dual-literal SIMD prefilter + low memory**: Language-partitioned `FxHashMap` word index + `aho-corasick` substring automaton + per-file memoized `memchr::memmem` checks + bounded ASCII/Unicode `regex::bytes::Regex` cache (~85–110 MB RSS across ~7,000 files).
- **Full Security Audits (`anvarea security-audit`)**: OWASP Top 10 (2021) + CWE mapping, 0–100 security score & A+–F grade, prioritized remediation checklist, security-suppression auditing (`nosec`, `nosemgrep`, `#[allow(unsafe_code)]`), and repository posture checks (tracked `.env`/keys, GitHub Actions script injection/unpinned actions/`write-all`, Dockerfiles/Compose privileges, Android/iOS manifests, and supply-chain URLs).
- **Zero-dependency Enterprise Edition (`anvarea server`, `anvarea enterprise`)**: Pure-Rust RFC-verified cryptography (SHA-256, HMAC-SHA256, HKDF-SHA256, ChaCha20-Poly1305, Ed25519), two-phase challenge-response scan authorization, integer micro-USD metered billing, hash-chained append-only ledger, Prometheus `/v1/metrics`, hardware-bound seat licensing, binary SHA-256 allowlist, Anti-RE telemetry, forensic watermarking, and `release-hardened` build profile. See [docs/ENTERPRISE.md](docs/ENTERPRISE.md).
- **Compliance & Executive Reports (`anvarea report`)**: Maps findings to SOC 2 Type II, ISO/IEC 27001:2022, PCI-DSS v4.0, HIPAA, NIST SSDF/800-53, and Executive Risk Scorecards in Markdown, dark-mode HTML, JSON, SARIF 2.1.0, and formula-safe CSV with SHA-256 seals and forensic watermarks.
- **Zero-dependency MCP server (`anvarea mcp`)**: Exposes **14 tools**, **6 resources**, and **7 prompts** over JSON-RPC 2.0 stdio (newline & `Content-Length` framing).
- **Embedded Modernized GUI (`anvarea gui`)**: Interactive dark-mode audit studio with repository scanner, OWASP/CWE dashboard, live code playground, 160k rule explorer, plus Enterprise & Pricing, Anti-Piracy & Integrity, and Compliance/MCP/Support tabs.

## Categories (20,000 rules each = 160,000 total)

| Category | Core | Expanded | Coverage |
| --- | ---: | ---: | --- |
| `security-secrets` | 50 | 19,950 | Injection sinks, hardcoded credentials/keys, weak crypto/TLS, Electron/WebView/mobile/Solidity/IaC security flaws |
| `logic-bugs-flaws` | 50 | 19,950 | Off-by-one loops, assignment in conditions, NaN/float equality, unchecked unwraps/casts, race/deadlock hazards, SQL DML flaws |
| `error-swallowing` | 50 | 19,950 | Empty `catch`/`except`/`rescue`, Rust `let _ =`/`.ok();`, Go `_ = err`, Swift `try?`, Zig `catch {}`, PHP `@`, Shell `2>/dev/null`/`\|\| true` |
| `suppressions-allows` | 50 | 19,950 | `#[allow(...)]`, `#![allow(...)]`, `#[expect(...)]`, `@ts-ignore`, `eslint-disable`, `# noqa`, `//nolint`, `#pragma warning disable`, `@SuppressWarnings`, `shellcheck disable`, `rubocop:disable`, `NOSONAR`, `nosemgrep` |
| `performance-resources` | 50 | 19,950 | Blocking sync I/O, O(n²) allocations, render-loop stalls, GPU/audio/DOM/socket/goroutine leaks, SQL full-table scans, shader hazards |
| `code-quality-maintainability` | 50 | 19,950 | Debug leftovers, wildcard imports, TODO/FIXME/HACK markers, deprecated APIs, global state, typing & framework maintainability smells |
| `concurrency-memory-safety` | 50 | 19,950 | Data races, deadlocks, lock-ordering hazards, detached tasks/goroutines, raw pointers/FFI/unsafe UB, memory & handle leaks |
| `i18n-text-patterns` | 50 | 19,950 | Private paths/emails/LAN hosts, AI-tone boilerplate (EN & ZH), STE copy rules, broken i18n placeholders and mojibake |

## Install & Build

```sh
# Standard release build
cargo build --release

# Hardened Enterprise build (fat LTO, panic=abort, stripped symbols)
cargo build --profile release-hardened

# Optional: install globally to ~/.cargo/bin/anvarea
cargo install --path .
```

## Enterprise End-to-End Demo

Run the self-contained 10-stage live demo (zero mocks — exercises real Ed25519 billing server, metered scans, compliance reports, 6 live anti-piracy attack blocks, ledger verification, Prometheus metrics, and all 14 MCP tools):

```sh
./demo/run_demo.sh
```

Full architecture, threat model, pricing math, and operational runbook: [docs/ENTERPRISE.md](docs/ENTERPRISE.md).

## CLI Quick Start

```sh
# Scan a repository with pretty colored output
anvarea scan /path/to/repo

# Run a full OWASP Top 10 + CWE security audit with A-F score and posture checks
anvarea security-audit /path/to/repo
anvarea security-audit /path/to/repo --format markdown --out security-audit.md --fail-on high

# Generate compliance & executive reports (soc2 | iso27001 | pci-dss | hipaa | nist | executive)
anvarea report /path/to/repo --framework soc2 --format html --org "Acme Corp" --out soc2.html
anvarea report /path/to/repo --framework executive --format markdown --out executive.md

# CI gate: fail with exit code 2 on High or Critical findings and write SARIF 2.1.0
anvarea scan /path/to/repo --min-severity high --fail-on high --sarif results.sarif

# Enterprise server, integrity telemetry & metered scans
anvarea integrity --json
anvarea server --bind 127.0.0.1:8890 --data-dir ./anvarea-server-data --require-binary-allowlist
anvarea enterprise quote --operation security_audit --files 50 --loc 12000 --plan growth
anvarea scan /path/to/repo --enterprise-config ~/.config/anvarea/enterprise.json --receipt-out receipt.json
anvarea enterprise verify-receipt --receipt receipt.json --server-pubkey <PUBKEY_HEX>
anvarea support-bundle --format markdown --out support-bundle.md

# Focus on specific categories (suppressions, security, speed, quality, concurrency)
anvarea scan /path/to/repo --category suppressions-allows
anvarea scan /path/to/repo --category concurrency-memory-safety

# Audit an inline snippet or piped file
anvarea snippet src/main.rs --code '#[allow(warnings)] fn f() { let _ = std::fs::write("a","b"); }'

# Search or explain any of the 160,000 rules
anvarea search "allow(" --lang rust
anvarea explain SUP-CORE-001

# Validate all 160,000 regex rules compile cleanly
anvarea validate

# Export all 160,000 rules to NDJSON
anvarea export rules-160k.ndjson
```

Create a `.anvareaignore` file in any repository root (one directory/path substring per line) or pass `--exclude <pattern>` to skip generated folders.

## Modernized GUI

Launch the built-in interactive web dashboard:

```sh
anvarea gui /path/to/repo --port 8765 --enterprise-server http://127.0.0.1:8890
```

Pass `--no-open` on headless servers or over SSH.

## MCP Server (Claude Desktop / Cursor / Windsurf / Antigravity)

Add Anvarea to your MCP client configuration:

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

### Exposed MCP Tools (14)
- Core: `scan_directory`, `scan_snippet`, `security_audit`, `explain_rule`, `search_rules`, `get_stats`
- Enterprise & Reports: `generate_report`, `compliance_audit`, `estimate_scan_cost`, `enterprise_status`, `verify_report`, `support_bundle`, `export_sarif_report`, `list_server_reports`

### Exposed MCP Resources (6)
- `anvarea://stats`, `anvarea://categories`, `anvarea://pricing`, `anvarea://compliance-frameworks`, `anvarea://enterprise/status`, `anvarea://support/guide`

### Exposed MCP Prompts (7)
- `full-security-audit`, `audit-suppressions`, `pr-review-checklist`, `executive_security_brief`, `compliance_gap_remediation`, `enterprise_onboarding_checklist`, `incident_triage_report`

## License

MIT
