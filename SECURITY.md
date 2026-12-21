# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| 0.2.x | Yes |

## Reporting a Vulnerability

Open a private GitHub Security Advisory on the repository or contact the maintainers directly. Do not disclose unpatched vulnerabilities in public issues.

## Design Safeguards

- All regex rules compile through Rust's `regex` crate (guaranteed linear-time O(n) execution, preventing ReDoS).
- The embedded GUI binds to `127.0.0.1` by default and never executes scanned source files.
- The MCP stdio server operates read-only on local files and never modifies repository state.
