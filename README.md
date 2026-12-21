# Anvarea

A bounded-memory Rust static audit framework with **120,000 linear-time regex rules** across **44 language groups** and **6 audit categories**.

## Categories (20,000 rules each = 120,000 total)

| Category | Core | Expanded | Coverage |
| --- | ---: | ---: | --- |
| `security-secrets` | 50 | 19,950 | Injection sinks, hardcoded credentials/keys, weak crypto/TLS, Electron/WebView/mobile/Solidity/IaC security flaws |
| `logic-bugs-flaws` | 50 | 19,950 | Off-by-one loops, assignment in conditions, NaN/float equality, unchecked unwraps/casts, race/deadlock hazards, SQL DML flaws |
| `error-swallowing` | 50 | 19,950 | Empty `catch`/`except`/`rescue`, Rust `let _ =`/`.ok();`, Go `_ = err`, Swift `try?`, Zig `catch {}`, PHP `@`, Shell `2>/dev/null`/`\|\| true` |
| `suppressions-allows` | 50 | 19,950 | `#[allow(...)]`, `#![allow(...)]`, `@ts-ignore`, `@ts-nocheck`, `eslint-disable`, `# noqa`, `# type: ignore`, `//nolint`, `#pragma warning disable`, `@SuppressWarnings`, `shellcheck disable`, `rubocop:disable`, `swiftlint:disable`, `NOSONAR`, `nosemgrep`, `codeql[` |
| `performance-resources` | 50 | 19,950 | Blocking sync I/O, O(n²) allocations, render-loop stalls, GPU/audio/DOM/socket/goroutine leaks, SQL full-table scans, shader hazards |
| `i18n-text-patterns` | 50 | 19,950 | Private paths/emails/LAN hosts, AI-tone boilerplate (EN & ZH), STE copy issues, broken i18n placeholders and mojibake |

## Supported Languages (44 Groups)

Rust, TypeScript, JavaScript, Vue, Svelte, Astro, Python, Go, Java, Kotlin, Scala, C, C++, C#, F#, Objective-C/ObjC++, Swift, Zig, Nim, Dart, Ruby, PHP, Perl, Lua, Elixir, Erlang, Haskell, OCaml, Clojure, R, Julia, Solidity, GDScript, GLSL/WGSL/HLSL/GDShader, SQL, GraphQL, Shell/Bash/Zsh/PowerShell/Batch/Make, Dockerfile/Nix/Terraform/HCL, CSS/SCSS/Less, HTML/XML/SVG, YAML/JSON/TOML/ENV, i18n locales, and Markdown/Docs.

## Architecture

- **Linear-time guarantee**: Every rule compiles with Rust's `regex` crate (DFA/NFA finite automata, zero catastrophic backtracking).
- **Dual-literal prefilter**: Stage 1 uses a language-partitioned `FxHashMap` word-token index and SIMD `aho-corasick` substring automaton. Stage 2 checks a second required literal with `memchr::memmem` before compiling or running any regex.
- **Bounded memory**: Single-threaded streaming file scan with a capped `Regex` cache (`--cache-limit`, default `4096`) and file-size guard (`--max-file-kb`, default `512`).
- **Extensible library**: Implement `anvarea::RulePack` to register custom rule packs and run them through `anvarea::AuditEngine`.

## Quick Start

```sh
cargo build --release

# Validate all 120,000 rules compile cleanly
./target/release/anvarea validate

# Show rule counts by category, severity, and language
./target/release/anvarea stats

# Export all 120,000 rules to NDJSON
./target/release/anvarea export rules-120k.ndjson

# Scan any repository and write a JSON report
./target/release/anvarea scan /path/to/repo --json report.json

# Filter to a single category or core tier
./target/release/anvarea scan /path/to/repo --category suppressions-allows
./target/release/anvarea scan /path/to/repo --tier core
```

## License

MIT
