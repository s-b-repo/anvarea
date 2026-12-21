# Anvarea

A bounded-memory Rust static & security audit framework with **160,000 linear-time regex rules** across **44 language groups** and **8 audit categories** — shipping with a colored CLI, **SARIF 2.1.0**, OWASP/CWE security audits, a native **MCP server**, and an embedded **modernized Web GUI** in a single binary.

## Highlights

- **160,000 O(n) linear-time rules** (8 categories × 20,000 = 400 core + 159,600 expanded) compiled with Rust's `regex` crate (zero ReDoS backtracking).
- **44 language groups**: Rust, TypeScript, JavaScript, Vue, Svelte, Astro, Python, Go, Java, Kotlin, Scala, C, C++, C#, F#, ObjC/ObjC++, Swift, Zig, Nim, Dart, Ruby, PHP, Perl, Lua, Elixir, Erlang, Haskell, OCaml, Clojure, R, Julia, Solidity, GDScript, GLSL/WGSL/HLSL/GDShader, SQL, GraphQL, Shell/PowerShell/Batch/Make, Dockerfile/Nix/Terraform/HCL, CSS/SCSS/Less, HTML/XML/SVG, Config, i18n, and Docs.
- **Comment-aware precision**: `CodeOnly` rules skip pure comment lines, while `AllLines` rules always inspect comments and attributes (`#[allow(...)]`, `#![allow(...)]`, `@ts-ignore`, `eslint-disable`, `# noqa`, `//nolint`, `NOSONAR`, etc.).
- **Dual-literal SIMD prefilter + low memory**: Language-partitioned `FxHashMap` word index + `aho-corasick` substring automaton + per-file memoized `memchr::memmem` checks + bounded ASCII/Unicode `regex::bytes::Regex` cache (~85–110 MB RSS across ~7,000 files).
- **Full Security Audits (`anvarea security-audit`)**: OWASP Top 10 (2021) + CWE mapping, 0–100 security score & A+–F grade, prioritized remediation checklist, security-suppression auditing (`nosec`, `nosemgrep`, `#[allow(unsafe_code)]`), and repository posture checks (tracked `.env`/keys, GitHub Actions script injection/unpinned actions/`write-all`, Dockerfiles/Compose privileges, Android/iOS manifests, and supply-chain URLs).
- **Zero-dependency MCP server (`anvarea mcp`)**: Exposes `scan_directory`, `scan_snippet`, `security_audit`, `explain_rule`, `search_rules`, and `get_stats` tools over JSON-RPC 2.0 stdio.
- **Embedded Modernized GUI (`anvarea gui`)**: Interactive dark-mode audit studio with repository scanner, OWASP/CWE security audit dashboard, live multi-language code playground, 160k rule explorer, SARIF/JSON/Markdown exports, and MCP setup helper.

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
cargo build --release
# Optional: install globally to ~/.cargo/bin/anvarea
cargo install --path .
```

## CLI Quick Start

```sh
# Scan a repository with pretty colored output
anvarea scan /path/to/repo

# Run a full OWASP Top 10 + CWE security audit with A-F score and posture checks
anvarea security-audit /path/to/repo
anvarea security-audit /path/to/repo --format markdown --out security-audit.md --fail-on high

# CI gate: fail with exit code 2 on High or Critical findings and write SARIF 2.1.0
anvarea scan /path/to/repo --min-severity high --fail-on high --sarif results.sarif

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
anvarea gui /path/to/repo --port 8765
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

### Exposed MCP Tools
- `scan_directory` — Audit a local directory/repo with category, tier, severity, and language filters.
- `scan_snippet` — Audit code in memory before saving or committing.
- `security_audit` — Run a full OWASP Top 10 + CWE security audit with repository posture checks and 0–100 score.
- `explain_rule` — Inspect a rule by ID (e.g. `SUP-CORE-001`).
- `search_rules` — Search across all 160,000 rules.
- `get_stats` — Framework rule counts and supported language groups.

### Exposed MCP Resources
- `anvarea://stats`
- `anvarea://categories`

## License

MIT
