# Anvarea Enterprise Edition — Architecture, Security & Operations Guide

Anvarea Enterprise layers cryptographically verified metering, anti-piracy telemetry, compliance reporting, and sanitized diagnostics on top of Anvarea's bounded-memory O(n) static and security audit engine — **with zero new external Rust dependencies** and **source code never leaving the customer host**.

---

## 1. Architecture Overview

```mermaid
flowchart LR
    subgraph ClientHost["Customer Host (Source Code Never Leaves Host)"]
        CLI["anvarea CLI / GUI / MCP"]
        Engine["Bounded-Memory O(n) Audit Engine"]
        AntiRE["Anti-RE Telemetry & ClockGuard"]
        Reports["Compliance Reports & Watermarking"]
        CryptoC["Pure-Rust Crypto (Ed25519 / AEAD / SHA-256)"]
        CLI --> Engine
        CLI --> AntiRE
        CLI --> Reports
        CLI --> CryptoC
    end

    subgraph Proxy["TLS 1.3 Reverse Proxy (Production)"]
        TLS["Caddy / nginx / Envoy"]
    end

    subgraph EntServer["anvarea server (Billing & Verification Plane)"]
        API["HTTP/1.1 API + Rate Limiter"]
        Auth["Key Auth (SHA-256 + ct_eq) & Allowlist"]
        EdKey["Server Ed25519 Signing Key (0600)"]
        Store["Atomic LedgerStore (Hash-Chained)"]
        Metrics["Prometheus /v1/metrics"]
        API --> Auth
        API --> EdKey
        API --> Store
        API --> Metrics
    end

    CLI <-->|"Challenge / Permit / Receipt (HTTPS via proxy)"| TLS
    TLS <-->|"Loopback HTTP/1.1"| API
```

### Core Separation of Planes

| Plane | Component | Responsibility |
| --- | --- | --- |
| **Execution Plane (Local)** | `src/engine.rs`, `src/security_audit.rs`, `src/mcp_reports.rs` | Scans repositories in bounded memory, computes OWASP/CWE posture, generates watermarked compliance reports. Source code stays on disk locally. |
| **Integrity Plane (Local)** | `src/anti_re.rs`, `src/crypto.rs` | Measures binary SHA-256, `TracerPid`, preload env vars, rule Merkle root, timing jitter, machine fingerprint, `ClockGuard`, and verifies pinned Ed25519 signatures. |
| **Verification & Billing Plane (Server)** | `src/enterprise/server.rs`, `src/enterprise/store.rs`, `src/enterprise/pricing.rs` | Manages tenants, SHA-256 hashed API keys, device seats, single-use challenges, binary allowlists, integer micro-USD credits, hash-chained ledger, anti-piracy alerts, archived receipts/reports, and Prometheus metrics. |
| **Operator UI & Agent Plane** | `src/gui.rs`, `src/gui_assets.html`, `src/mcp.rs` | Localhost dark-mode studio (with zero-SSRF enterprise proxies) and read-only MCP stdio server exposing 14 tools, 6 resources, and 7 prompts. |

---

## 2. Two-Phase Ed25519 Server-Client Verification Protocol

Anvarea Enterprise uses a two-phase challenge-response authorization protocol so that scans cannot be replayed, forged offline, or executed on revoked or unapproved binaries.

```mermaid
sequenceDiagram
    participant C as "EnterpriseClient (Local)"
    participant S as "anvarea server (Pinned Ed25519)"
    participant L as "Hash-Chained LedgerStore"

    C->>S: "POST /v1/license/activate (fp, binary_sha256)"
    S->>L: "Verify max_seats & bind seat"
    S-->>C: "Ed25519-signed License & Seat Confirmation"

    C->>S: "POST /v1/auth/challenge"
    S-->>C: "nonce (single-use) + server_ts + expires_at + server_sig"
    Note over C: "Verify server_sig against pinned server_public_key_hex"

    C->>S: "POST /v1/scan/authorize (nonce, fp, binary_sha256, telemetry, quote params)"
    S->>L: "Verify API key (ct_eq), license, nonce unused, allowlist, anti-RE"
    S->>L: "Atomically reserve included scan or prepaid micro-USD credit"
    S-->>C: "SignedScanPermit (Ed25519) + HKDF-derived wrapped session key"
    Note over C: "Verify permit sig, fp match, ClockGuard monotonic check, unwrap key"

    Note over C: "Run local bounded-memory scan (code stays local)"

    C->>S: "POST /v1/scan/complete (permit_id, findings, actual files/LOC, report_sha256)"
    S->>L: "Mark permit consumed, reconcile final cost, archive report, append chained entry"
    S-->>C: "SignedScanReceipt (Ed25519)"
    Note over C: "Verify receipt sig & embed forensic watermark in exported report"
```

### Enforcement Failure Modes

| Condition | HTTP Status | Server Action |
| --- | --- | --- |
| Insufficient prepaid credits / exhausted included scans | `402 Payment Required` | Rejects authorization before local metered execution begins |
| Revoked or expired license | `403 Forbidden` | Rejects authorization and logs a `SecurityAlert` |
| Seat cloning overflow (exceeds `max_seats`) | `403 Forbidden` | Rejects activation and logs `seat_limit_exceeded` alert |
| Replayed or expired single-use challenge nonce | `403 Forbidden` | Rejects authorization and logs a replay `SecurityAlert` |
| Unapproved binary SHA-256 (`--require-binary-allowlist`) | `403 Forbidden` | Rejects authorization and logs a binary-tamper `SecurityAlert` |
| Debugger / preload / timing / integrity telemetry flag | `403 Forbidden` | Rejects authorization and logs an anti-RE `SecurityAlert` |
| Mismatched pinned `server_public_key_hex` | Client error | Client aborts before trusting challenge, permit, or receipt |
| System clock rolled back > 300 seconds | Client error | `ClockGuard` rejects execution locally |

---

## 3. Anti-RE & Anti-Piracy Threat Model

### What Software-Side Anti-RE Defends Against

- **Casual patching / redistributed cracks:** `/proc/self/exe` SHA-256 measurement paired with server-side `--require-binary-allowlist` blocks modified binaries from obtaining signed permits.
- **License sharing / seat cloning:** Device binding (`machine_fingerprint`) combined with server-enforced `max_seats` blocks unauthorized third-device activations.
- **Dynamic hooking & debugging attempts:** Inspects Linux `TracerPid` (`/proc/self/status`), hook environment variables (`LD_PRELOAD`, `LD_AUDIT`, `LD_DEBUG`, `DYLD_INSERT_LIBRARIES`), and timing-jitter anomalies.
- **Replay & clock-rollback abuse:** Single-use expiring challenge nonces (server-side) and monotonic `ClockGuard` high-water timestamps (client-side, rejecting rollbacks > 300s).
- **Offline rule-pack extraction:** `EncryptedRulePack` protects NDJSON rule packs with ChaCha20-Poly1305 AEAD (`seal_rule_pack` / `open_rule_pack`) and verifies plaintext SHA-256 into zeroized `SecretBytes`.
- **Report leakage & attribution:** Forensic watermarks (`derive_watermark_id`, `embed_watermark`, `extract_watermark`, `verify_watermark`) tie leaked Markdown, HTML, JSON, SARIF, CSV, or text reports back to a tenant, license, and device fingerprint without corrupting structured syntax.
- **Static string scraping:** XOR deobfuscation and checksummed shard splitting/reassembly discourage trivial `strings` inspection.
- **Billing-ledger tampering:** Append-only hash-chained ledger entries (`prev_hash` → `entry_hash`) allow instant tamper detection via `GET /v1/admin/ledger`.

### Honest Security Boundaries (What Software-Side Anti-RE Cannot Guarantee)

No purely software-based protection running on attacker-controlled hardware can defeat an adversary with full kernel or hardware privileges:

- A modified Linux kernel or hypervisor can spoof `/proc/self/status` (`TracerPid: 0`), `/proc/self/exe`, `/etc/machine-id`, and wall-clock timestamps.
- A patient reverse engineer with local root access can still observe CPU instructions, memory pages, or static logic executed on their own machine.
- Timing-jitter checks are heuristic signals and may experience occasional variance under extreme host CPU contention or virtualization; use `--strict-anti-re` deliberately for high-assurance environments.

**Design consequence:** Anvarea treats client-side anti-RE as **defense-in-depth telemetry**, never as the sole trust boundary. Authoritative billing, credit balance, seat enforcement, revocation, nonce consumption, and Ed25519 permit/receipt signing are strictly enforced **server-side**.

---

## 4. Per-Scan Pricing Formula & Plans

All money math in `src/enterprise/pricing.rs` uses **unsigned integer micro-USD** (`1 USD = 1_000_000 micro-USD`) with **zero floating-point arithmetic**, eliminating rounding drift.

### Pricing Formula

For a given `PlanTier`, `ScanOperation`, `file_count`, `loc_estimate`, and `category_count`:

```text
effective_cats = max(category_count, 1)
loc_blocks_1k  = 0 if loc_estimate == 0 else ((loc_estimate - 1) / 1000) + 1
cat_surcharge  = (effective_cats - 1) * 5_000   # $0.005 per extra category

raw_subtotal   = op.base_micro_usd
               + file_count * op.per_file_micro_usd
               + loc_blocks_1k * op.per_1k_loc_micro_usd
               + cat_surcharge

multiplied     = raw_subtotal * op.multiplier_bps / 10_000
discount       = multiplied * plan.discount_bps / 10_000
total          = multiplied - discount
```

Query live pricing programmatically via CLI (`anvarea enterprise quote`), server (`GET /v1/pricing`, `POST /v1/quote`), GUI (`GET /api/enterprise/pricing`, `POST /api/enterprise/quote`), or MCP (`estimate_scan_cost`, `anvarea://pricing`).

### Plan Tiers

| Plan Tier (`id`) | Monthly Base | Included Scans | Discount |
| --- | --- | --- | --- |
| `PayAsYouGo` (`pay_as_you_go`) | `$0.00` | `0` | `0%` (`0 bps`) |
| `Starter` (`starter`) | `$29.00` | `100` | `10%` (`1,000 bps`) |
| `Growth` (`growth`) | `$149.00` | `750` | `25%` (`2,500 bps`) |
| `Enterprise` (`enterprise`) | `$999.00` | `10,000` | `40%` (`4,000 bps`) |

### Metered Operation Unit Rates

| Operation (`id`) | Base Fee | Per File | Per 1k LOC Block | Multiplier |
| --- | --- | --- | --- | --- |
| `Snippet` (`snippet`) | `$0.002` (`2,000 µUSD`) | `500 µUSD` | `1,000 µUSD` | `1.00x` (`10,000 bps`) |
| `StandardScan` (`standard_scan`) | `$0.025` (`25,000 µUSD`) | `1,500 µUSD` | `5,000 µUSD` | `1.00x` (`10,000 bps`) |
| `SecurityAudit` (`security_audit`) | `$0.10` (`100,000 µUSD`) | `3,000 µUSD` | `10,000 µUSD` | `1.50x` (`15,000 bps`) |
| `ComplianceReport` (`compliance_report`) | `$0.25` (`250,000 µUSD`) | `4,000 µUSD` | `12,000 µUSD` | `2.00x` (`20,000 bps`) |
| `McpReport` (`mcp_report`) | `$0.05` (`50,000 µUSD`) | `2,000 µUSD` | `6,000 µUSD` | `1.25x` (`12,500 bps`) |

---

## 5. Compliance Frameworks

Generated by `src/mcp_reports.rs` from real `SecurityAuditReport` CWEs, OWASP Top 10 mappings, severities, and repository posture checks.

| Framework (`id`) | Display Name | Mapped Controls / Scope |
| --- | --- | --- |
| `soc2` | SOC 2 Type II | CC6.1, CC6.6, CC6.7, CC7.1, CC7.2, CC8.1 |
| `iso27001` | ISO/IEC 27001:2022 | A.8.25, A.8.28, A.8.24, A.8.9, A.8.26, A.5.14 |
| `pci-dss` | PCI-DSS v4.0 | Req 3.5, 4.2, 6.2, 6.3, 6.4, 8.2, 11.3 |
| `hipaa` | HIPAA Security Rule | §164.312(a)(1), §164.312(a)(2)(iv), §164.312(b), §164.312(c)(1), §164.312(e)(1) |
| `nist` | NIST SSDF / 800-53 | SA-11, SI-2, SC-12, SC-13, AC-3, AU-6 |
| `executive` | Executive Risk Scorecard | 0–100 score, letter grade, SLA remediation windows, prioritized executive summary |

### Output Formats & Integrity Controls

- **Formats:** `markdown` (`.md`), `html` (`.html`, self-contained dark-mode executive report with strict HTML escaping), `json` (`.json`), `sarif` (`.sarif`, SARIF 2.1.0 with compliance tags), `csv` (`.csv`, neutralizing formula prefixes `=`, `+`, `-`, `@`).
- **SHA-256 Seal:** Computed alongside report metadata and verifiable via `anvarea gui` (`POST /api/enterprise/verify-report`) or MCP `verify_report`.
- **Forensic Watermark:** Embedded cleanly per format without breaking JSON or SARIF parsing.

---

## 6. MCP Server Integration Guide

Anvarea's read-only stdio MCP server supports both **newline-delimited JSON-RPC 2.0** and **`Content-Length` framed JSON-RPC 2.0** (stdout carries strictly protocol messages).

### Client Configuration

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

### Exposed MCP Tools (14 Total)

#### Core Static & Security Tools (6)

| Tool | Description |
| --- | --- |
| `scan_directory` | Scan a local repository/directory with category, tier, severity, and language filters |
| `scan_snippet` | Audit an in-memory code snippet before writing or committing it |
| `security_audit` | Run OWASP Top 10 + CWE audit with CI/CD, Docker, manifest, and secret posture checks |
| `explain_rule` | Inspect a rule's regex pattern, scope, language group, and rationale |
| `search_rules` | Search built-in rules by keyword, category, language, or tier |
| `get_stats` | Return rule counts by category, severity, and language group |

#### Enterprise, Compliance & Support Tools (8)

| Tool | Description |
| --- | --- |
| `generate_report` | Generate a compliance or executive report (Markdown/HTML/JSON/SARIF/CSV) with optional watermark & SHA-256 seal |
| `compliance_audit` | Evaluate repository posture against SOC 2, ISO 27001, PCI-DSS, HIPAA, NIST, or Executive controls |
| `estimate_scan_cost` | Estimate exact integer micro-USD cost for a plan, operation, file count, LOC, and category count |
| `enterprise_status` | Return local anti-RE telemetry and sanitized enterprise configuration/connection status |
| `verify_report` | Verify a report's SHA-256 integrity seal and embedded forensic watermark |
| `support_bundle` | Generate a secret-redacted diagnostic support bundle (JSON or Markdown) |
| `export_sarif_report` | Export compliance-tagged SARIF 2.1.0 output for GitHub/GitLab code scanning |
| `list_server_reports` | List archived reports from the configured enterprise server |

### Exposed MCP Resources (6 Total)

| URI | Purpose |
| --- | --- |
| `anvarea://stats` | Engine rule statistics |
| `anvarea://categories` | All 8 audit categories and counts |
| `anvarea://pricing` | Live micro-USD pricing catalog |
| `anvarea://compliance-frameworks` | Control catalog for all 6 compliance frameworks |
| `anvarea://enterprise/status` | Local integrity telemetry and sanitized enterprise connection state |
| `anvarea://support/guide` | Diagnostics and support bundle workflow reference |

### Exposed MCP Prompts (7 Total)

- **Core (3):** `full-security-audit`, `audit-suppressions`, `pr-review-checklist`
- **Enterprise (4):** `executive_security_brief`, `compliance_gap_remediation`, `enterprise_onboarding_checklist`, `incident_triage_report`

---

## 7. Hardened Release Profile Build

For production customer distribution, build with the hardened release profile defined in `Cargo.toml`:

```bash
cargo build --profile release-hardened
```

Profile settings:

- `inherits = "release"`
- `opt-level = 3`
- `lto = "fat"` (cross-crate link-time optimization)
- `codegen-units = 1` (single compilation unit)
- `panic = "abort"` (smaller surface, removes unwinding tables)
- `strip = "symbols"` (strips symbol tables from the shipped binary)

Measure and allowlist the resulting artifact before rollout:

```bash
./target/release-hardened/anvarea integrity --json
```

---

## 8. Operational Runbook

### 8.1 Start the Enterprise Server

Bind to loopback behind a TLS 1.3 reverse proxy in production:

```bash
anvarea server \
  --bind 127.0.0.1:8890 \
  --data-dir /var/lib/anvarea-server \
  --admin-key "$ANVAREA_ADMIN_KEY" \
  --strict-anti-re \
  --require-binary-allowlist
```

If `--admin-key` is omitted, the server generates a cryptographically random admin key via `/dev/urandom` at initialization and prints it once at startup.

> **TLS Requirement:** `anvarea server` speaks plain HTTP/1.1 by design to avoid external TLS dependencies. Never expose port `8890` directly on untrusted networks; terminate TLS 1.3 at Caddy, nginx, or Envoy and restrict `anvarea server` to `127.0.0.1`.

### 8.2 Register Approved Binary Hashes

```bash
anvarea enterprise allowlist-add \
  --server http://127.0.0.1:8890 \
  --admin-key "$ANVAREA_ADMIN_KEY" \
  --sha256 "$BINARY_SHA256" \
  --label "anvarea-v0.2.1-release-hardened"
```

### 8.3 Onboard a Tenant & Activate a Seat

```bash
anvarea enterprise init-tenant \
  --server http://127.0.0.1:8890 \
  --admin-key "$ANVAREA_ADMIN_KEY" \
  --name "Acme Corp" \
  --plan growth \
  --credits-usd 50 \
  --max-seats 5

anvarea enterprise activate \
  --server http://127.0.0.1:8890 \
  --api-key "$TENANT_API_KEY" \
  --license-id "$LICENSE_ID" \
  --server-pubkey "$SERVER_PUBKEY_HEX" \
  --tenant-id "$TENANT_ID" \
  --label "ci-runner-01" \
  --config ~/.config/anvarea/enterprise.json
```

### 8.4 Run Metered Scans, Reports & Verify Receipts

```bash
anvarea scan ./repo \
  --enterprise-config ~/.config/anvarea/enterprise.json \
  --receipt-out ./scan-receipt.json

anvarea report ./repo \
  --framework soc2 \
  --format html \
  --org "Acme Corp" \
  --enterprise-config ~/.config/anvarea/enterprise.json \
  --receipt-out ./report-receipt.json \
  --out ./soc2-report.html

anvarea enterprise verify-receipt \
  --receipt ./scan-receipt.json \
  --server-pubkey "$SERVER_PUBKEY_HEX"
```

### 8.5 Launch the Enterprise GUI

```bash
anvarea gui ./repo \
  --enterprise-config ~/.config/anvarea/enterprise.json \
  --no-open
```

The GUI adds three enterprise tabs (**Enterprise & Pricing**, **Anti-Piracy & Integrity**, **Compliance, MCP & Support**) while keeping all proxy endpoints strictly locked to the CLI-configured server URL (zero SSRF) and enforcing `Host`/`Origin`/`Sec-Fetch-Site` checks.

### 8.6 Routine Monitoring & Auditing

- **Health:** `GET /health`
- **Prometheus metrics:** `GET /v1/metrics`
- **Hash-chained ledger integrity:** `anvarea enterprise ledger --server http://127.0.0.1:8890 --admin-key "$ANVAREA_ADMIN_KEY"` (verify `integrity_ok: true` and `broken_at: null`)
- **Anti-piracy alerts:** `anvarea enterprise alerts --server http://127.0.0.1:8890 --admin-key "$ANVAREA_ADMIN_KEY"`
- **Tenant usage & invoice:** `anvarea enterprise usage` and `anvarea enterprise invoice --out invoice.json`
- **Backups:** Snapshot `--data-dir` atomically (state files are already written via temp file + rename); store backups encrypted at rest because they hold the server Ed25519 seed (`0600`).
- **Key rotation & revocation:** See [SECURITY.md](../SECURITY.md).

---

## 9. Support Bundle Workflow

When escalating an issue to enterprise support without leaking credentials or customer source code:

1. **Generate via CLI, GUI, or MCP:**
   - CLI: `anvarea support-bundle --enterprise-config ~/.config/anvarea/enterprise.json --format markdown --out support-bundle.md`
   - GUI: **Compliance, MCP & Support** tab → **Generate Support Bundle** → download Markdown or JSON
   - MCP: `support_bundle` tool
2. **Verify contents:** The bundle collects version metadata, rule counts, OS/arch diagnostics, local anti-RE telemetry, server reachability, and sanitized enterprise config fields — **API keys and secret tokens are strictly redacted**.
3. **Attach to your private support ticket** along with any relevant receipt IDs (never attach raw client config JSON files, plaintext API keys, or Ed25519 seeds).
