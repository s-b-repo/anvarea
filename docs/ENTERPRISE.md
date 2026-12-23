# Anvarea Enterprise Edition — Architecture, Payments, Security & Operations Guide

Anvarea Enterprise layers cryptographically verified metering, Stripe-compatible payments & webhooks, RBAC governance, cross-platform anti-RE telemetry, **11 compliance frameworks**, and sanitized diagnostics on top of Anvarea's bounded-memory O(n) static and security audit engine — **with zero new external Rust dependencies** and **source code never leaving the customer host**.

---

## 1. Architecture Overview

```mermaid
flowchart LR
    subgraph ClientHost["Customer Host — Linux & Windows (Source Never Leaves Host)"]
        CLI["anvarea CLI / GUI / MCP"]
        Engine["Bounded-Memory O(n) Audit Engine"]
        AntiRE["Anti-RE Telemetry & ClockGuard"]
        Reports["11 Compliance Frameworks & Watermarking"]
        CryptoC["Pure-Rust Crypto (Ed25519 / AEAD / SHA-256)"]
        OSPlat["src/platform.rs (getrandom / BCrypt / ACLs / TLS curl)"]
        CLI --> Engine
        CLI --> AntiRE
        CLI --> Reports
        CLI --> CryptoC
        CLI --> OSPlat
    end

    subgraph Proxy["TLS 1.3 Reverse Proxy (Production)"]
        TLS["Caddy / nginx / Envoy"]
    end

    subgraph Stripe["Stripe API / Webhook Plane"]
        PayGW["Checkout / PaymentIntents / Refunds / HMAC Webhooks"]
    end

    subgraph EntServer["anvarea server (Verification, Billing & Governance Plane)"]
        API["Strict RFC 9112 HTTP/1.1 + Tiered Rate Limiter"]
        Auth["API Key Hash Index + RBAC + Binary Allowlist"]
        Keyring["Multi-kid Ed25519 Keyring (JWKS Rotation)"]
        Store["Transactional Atomic LedgerStore (Hash-Chained v2)"]
        Metrics["Auth-Gated Prometheus /v1/metrics"]
        API --> Auth
        API --> Keyring
        API --> Store
        API --> Metrics
    end

    CLI <-->|"Challenge / Permit / Receipt (HTTPS via OS TLS curl --config -)"| TLS
    TLS <-->|"Loopback HTTP/1.1"| API
    API <-->|"Idempotent HTTPS (Mock in test sandbox)"| PayGW
    PayGW -->|"POST /v1/webhooks/stripe (raw-body HMAC-SHA256)"| TLS
```

### Core Separation of Planes

| Plane | Components | Responsibility |
| --- | --- | --- |
| **Execution Plane (Local)** | `src/engine.rs`, `src/lang.rs`, `src/security_audit.rs`, `src/mcp_reports.rs`, `src/output.rs` | Single-file & repo scans, UTF-16LE/BE decode, symlink containment, inline suppressions, baselines, OWASP/CWE posture, SARIF 2.1.0, and 11 compliance frameworks. Source stays local. |
| **Integrity & OS Plane (Local)** | `src/platform.rs`, `src/anti_re.rs`, `src/crypto.rs` | CSPRNG (`getrandom` / `BCryptGenRandom`), `FileLock`, `0600`/SDDL ACLs, strict cofactorless Ed25519, `zeroize_slice`, real rule Merkle roots, `BinaryManifest`, `EncryptedRulePack` v2, Linux & Windows anti-RE telemetry, and HMAC-authenticated `ClockGuard`. |
| **Verification & Billing Plane (Server)** | `src/enterprise/{server,store,pricing,payments,client}.rs` | Transactional ledger persistence, multi-`kid` JWKS rotation, RBAC (`Owner`/`Admin`/`Billing`/`Auditor`/`Scanner`), API-key CRUD, Stripe Checkout / PaymentIntents / Refunds / Webhooks, upfront escrow & overage reconciliation, sequential invoices (`INV-YYYY-NNNNNN`) & credit notes (`CN-YYYY-NNNNNN`), backup/restore, and auth-gated `/v1/metrics`. |
| **Operator UI & Agent Plane** | `src/gui.rs`, `src/gui_assets.html`, `src/mcp.rs` | Non-loopback-authenticated CSP-nonce Web Studio (Payments, Diff/Verify, Admin, Anti-RE tabs) and hardened JSON-RPC 2.0 MCP stdio server (**35 tools**, **6 resources**, **7 prompts**). |

---

## 2. Two-Phase Ed25519 Verification & Escrow Protocol

```mermaid
sequenceDiagram
    participant C as "EnterpriseClient (Local)"
    participant S as "anvarea server (Pinned Ed25519 / JWKS)"
    participant L as "Transactional LedgerStore"

    C->>S: "POST /v1/license/activate (fp, binary_sha256)"
    S->>L: "Check tenant/license active, max_seats & allowlist"
    S-->>C: "Ed25519-signed License & Seat Confirmation"

    C->>S: "POST /v1/auth/challenge"
    S-->>C: "single-use nonce + server_ts + expires_at + server_sig (kid)"
    Note over C: "Verify server_sig against pinned keyset / JWKS"

    C->>S: "POST /v1/scan/authorize (nonce, fp, binary_sha256, telemetry, optional entitlement_id)"
    S->>L: "Verify API key (O(1) + ct_eq), revocation, nonce unused, allowlist, anti-RE"
    S->>L: "Upfront escrow: deduct credits, consume included scan, or lock single-use ScanEntitlement"
    S-->>C: "SignedScanPermit (Ed25519) + HKDF-wrapped session key"
    Note over C: "Verify permit sig, fp match, ClockGuard monotonic & server drift check"

    alt Cancel before scan starts (within 60s grace)
        C->>S: "POST /v1/scan/cancel (permit_id)"
        S->>L: "Refund escrowed credit / included scan / entitlement once (409 on repeat)"
    else Complete scan (code stays local)
        C->>S: "POST /v1/scan/complete (permit_id, findings, actual files/LOC, report_sha256)"
        S->>L: "Re-check revocation/seat/tenant, reconcile final quote vs escrow (refund excess or bill overage)"
        S-->>C: "SignedScanReceipt (Ed25519) + archived report ID"
    end
```

### Enforcement Failure Modes

| Condition | HTTP Status | Server Action |
| --- | --- | --- |
| Insufficient credits / exhausted included scans / outstanding overage | `402 Payment Required` | Rejects authorization (`outstanding_balance` blocks further scans until settled) |
| Revoked/expired license, revoked seat, or suspended tenant | `403 Forbidden` | Checked on `activate`, `challenge`, `authorize`, AND `complete`; revocation invalidates open permits |
| Seat cloning overflow (exceeds `max_seats`) | `403 Forbidden` | Rejects activation and logs `seat_limit_exceeded` alert |
| Replayed or expired single-use challenge nonce | `403 Forbidden` | Rejects authorization (capped at 64 live challenges/license, 10k global) |
| Abandoned uncompleted permit past expiry | — | **Forfeited** (`permit_forfeited`), never auto-refunded (blocks free-scan abuse) |
| Double cancel or cancel after 60s grace (`PERMIT_CANCEL_GRACE_S=60`) | `409` / `403` | Prevents repeated refunds or post-execution cancellations |
| Unapproved binary SHA-256 (`--require-binary-allowlist`) | `403 Forbidden` | Rejects authorization and records alert |
| Debugger / preload / maps / module / BP / drift anomaly | `403 Forbidden` | Rejects authorization and records alert |
| Unauthenticated `/v1/metrics` (unless `--public-metrics`) | `401 Unauthorized` | Protects operational gauges |
| Degraded `/health` (`!ledger_integrity_ok`) | `503 Service Unavailable` | Signals load balancers/orchestrators immediately |
| Tampered or mismatched `livemode` webhook | `400 Bad Request` | Rejects before mutating ledger |

---

## 3. Payment-per-Scan, Wallet Top-Ups & Stripe Webhooks

All money math in `src/enterprise/pricing.rs` and `src/enterprise/payments.rs` uses **pure integer arithmetic** (`1 USD = 1_000_000 micro-USD`; zero floats).

### Pricing Formula

```text
effective_cats = max(category_count, 1)
loc_blocks_1k  = 0 if loc_estimate == 0 else ((loc_estimate - 1) / 1000) + 1
cat_surcharge  = (effective_cats - 1) * 5_000     # $0.005 per extra category

raw_subtotal   = op.base_micro_usd
               + file_count * op.per_file_micro_usd
               + loc_blocks_1k * op.per_1k_loc_micro_usd
               + cat_surcharge

multiplied     = raw_subtotal * op.multiplier_bps / 10_000
discount       = multiplied * plan.discount_bps / 10_000
total          = multiplied - discount
```

Tax/VAT/GST is computed using integer `u128` basis points (`TaxConfig`, inclusive or exclusive). Supported currencies: `USD`, `EUR`, `GBP`, `CAD`, `AUD`, `JPY`, `ZAR`, `NZD`, `CHF`, `SEK`, `NOK`, `DKK`, `PLN`, `INR`, `SGD`, `HKD`, `BRL`, `MXN`, `KRW` (minor-unit conversion with explicit `RoundingMode`, `$5.00` min top-up, `$0.50`-equivalent min direct-card charge; sub-cent operations like `$0.002` snippets use the prepaid wallet or round up to the processor minimum).

Prices and `amount_micro_usd` are always USD. Checkout converts them with the server's `--fx-rate`, rounding up, and rejects a requested currency that has no rate. The currency is chosen in this order:

1. The `currency` in the request (`--currency`, the MCP argument, or the GUI selector).
2. The tenant's currency, if an admin set it to something other than the server default.
3. The currency used in the customer's time zone (`time_zone`, an IANA name), if the server has a rate for it. The GUI sends the browser's zone; the CLI and MCP server send the machine's (on Windows only when `TZ` is set).
4. The tenant's currency.

Refunds return the original currency and reverse the matching share of USD wallet credit.

### Plan Tiers & Included-Scan Caps

| Plan Tier (`id`) | Monthly Base | Included Scans | Discount | Per-Op Eligibility / Caps |
| --- | --- | --- | --- | --- |
| `PayAsYouGo` (`pay_as_you_go`) | `$0.00` | `0` | `0%` | Metered wallet or direct pay-per-scan checkout |
| `Starter` (`starter`) | `$29.00` | `100` | `10%` | Capped per-scan file/LOC limits via `PlanTier::included_scan_*` |
| `Growth` (`growth`) | `$149.00` | `750` | `25%` | Expanded caps; overages billed transparently |
| `Enterprise` (`enterprise`) | `$999.00` | `10,000` | `40%` | Highest caps; custom billing profiles & invoices |

### Metered Operation Unit Rates

| Operation (`id`) | Base Fee | Per File | Per 1k LOC Block | Multiplier |
| --- | --- | --- | --- | --- |
| `Snippet` (`snippet`) | `$0.002` (`2,000 µUSD`) | `500 µUSD` | `1,000 µUSD` | `1.00x` (`10,000 bps`) |
| `StandardScan` (`standard_scan`) | `$0.025` (`25,000 µUSD`) | `1,500 µUSD` | `5,000 µUSD` | `1.00x` (`10,000 bps`) |
| `SecurityAudit` (`security_audit`) | `$0.10` (`100,000 µUSD`) | `3,000 µUSD` | `10,000 µUSD` | `1.50x` (`15,000 bps`) |
| `ComplianceReport` (`compliance_report`) | `$0.25` (`250,000 µUSD`) | `4,000 µUSD` | `12,000 µUSD` | `2.00x` (`20,000 bps`) |
| `McpReport` (`mcp_report`) | `$0.05` (`50,000 µUSD`) | `2,000 µUSD` | `6,000 µUSD` | `1.25x` (`12,500 bps`) |

### Two Supported Purchase Flows

1. **Direct Pay-Per-Scan Checkout (`POST /v1/payments/scan-checkout`)**: Creates a quote-bound checkout session. On webhook settlement (`checkout.session.completed` / `payment_intent.succeeded`), mints a single-use `ScanEntitlement` bound to tenant, operation, max files, max LOC, and categories — redeemable via `POST /v1/scan/authorize`.
2. **Prepaid Wallet Top-Up + Auto-Recharge (`POST /v1/payments/checkout`, `GET/PUT /v1/payments/auto-recharge`, `POST /v1/payments/auto-recharge/trigger`)**: Credits the tenant wallet on webhook settlement; auto-recharge enforces configured balance threshold, recharge amount, monthly cap, and saved payment method ID.

### Strict Payment State Machine

```mermaid
stateDiagram-v2
    [*] --> Pending
    Pending --> Settled
    Pending --> Failed
    Pending --> Expired
    Settled --> PartiallyRefunded
    Settled --> Refunded
    Settled --> Disputed
    PartiallyRefunded --> Refunded
    PartiallyRefunded --> Disputed
    Disputed --> ChargebackWon
    Disputed --> ChargebackLost
```

- **Key-prefix guards (`PaymentMode`)**: `Test` mode requires `sk_test_`; `Live` mode requires `sk_live_` and refuses `MockPaymentProvider`. Webhook secrets must begin with `whsec_`. Secrets are read from env vars (`ANVAREA_STRIPE_SECRET_KEY`, `ANVAREA_STRIPE_WEBHOOK_SECRET`) and never echoed.
- **Webhook verification (`POST /v1/webhooks/stripe`)**: Reads exact raw body bytes, verifies `Stripe-Signature: t=...,v1=...` using HMAC-SHA256 over `"{t}.{raw_body}"` with constant-time `ct_eq`, supports multiple `v1=` rotation signatures, enforces replay tolerance (`300s` default), checks `livemode` matches configured mode, and deduplicates `event_id` in persisted `webhook_events`.
- **Idempotency & sequential accounting**: `Idempotency-Key` header prevents duplicate checkouts/refunds/credits. Settled payments mint sequential `INV-YYYY-NNNNNN` invoices; refunds and lost chargebacks mint sequential `CN-YYYY-NNNNNN` credit notes.

---

## 4. Enterprise Readiness & HTTP API Surface

- **Strict RFC 9112 parser & transport**: Removes `try_clone()`, resets inherited Windows Winsock nonblocking sockets (`stream.set_nonblocking(false)`), enforces whole-request deadlines, 64 KB total header cap, CRLF-only lines, rejects `TE`+`CL`, duplicate `CL`/`TE`, whitespace before `:`, leading `+`, bare `\n`, invalid method/version, and >32 trailers.
- **Client `https://` OS TLS transport**: `EnterpriseClient` routes `https://` through trusted system `curl` (`%SystemRoot%\System32\curl.exe` on Windows, absolute Unix paths) using `--config -` on stdin so zero auth headers/bodies appear in process `argv`, enforcing `--proto =https --tlsv1.2 --max-redirs 0` and optional `--cacert`.
- **RBAC & Auth**: Roles `Owner`, `Admin`, `Billing`, `Auditor`, `Scanner`; persisted `admin_key_hash` preserved across restarts (prints auto-generated key once only); `O(1)` tenant API-key lookup verified with `ct_eq`; actor/IP/`X-Request-Id` attribution in ledger hash-chain v2 (v1 chains still verify).
- **Rate limits & headers**: Tiered `tenant`/`public`/`admin`/`auth_fail` limiters with cardinality eviction, fail-closed mutex handling, `X-RateLimit-*`/`Retry-After`, opt-in `--trusted-proxy` for `X-Forwarded-For`, security headers (`CSP`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `X-Content-Type-Options: nosniff`, optional `--hsts`), allowlisted `--cors-origin`, and graceful Ctrl-C/SIGTERM drain.
- **Transactional durability**: `mutate_and_persist` clones candidate state and commits atomically to disk (`FileLock` via `flock`/`LockFileEx`, Unix `0700`/`0600` + parent-dir `fsync`, Windows SDDL/ACL + rename retry) before swapping in memory. Unauth/429 spikes stay in bounded in-memory telemetry to prevent `fsync` DoS.

### Key Routes

- **Public**: `GET /health`, `GET /.well-known/jwks.json`, `GET /v1/pricing`, `POST /v1/quote`, `POST /v1/verify-receipt`, `POST /v1/webhooks/stripe`
- **Tenant (RBAC)**: `POST /v1/license/activate`, `POST /v1/seats/upgrade`, `POST /v1/seats/:id/revoke`, `POST /v1/auth/challenge`, `POST /v1/scan/{authorize,cancel,complete}`, `GET /v1/usage`, `GET /v1/{invoice,invoices,credit-notes}`, `GET /v1/reports`, `GET /v1/reports/:id`, `POST /v1/payments/{checkout,scan-checkout,auto-recharge/trigger,refund}`, `GET /v1/payments/{history,entitlements,auto-recharge}`, `PUT /v1/payments/auto-recharge`, `POST/GET/DELETE /v1/api-keys*`
- **Admin (RBAC)**: `GET /v1/metrics` (or `--public-metrics`), `GET/POST/PATCH/DELETE /v1/admin/tenants*` (`suspend`, `resume`, `plan`, `billing-rollover`), `POST /v1/admin/credits`, `POST /v1/admin/licenses/{revoke,renew}`, `GET /v1/admin/seats`, `POST /v1/admin/seats/:id/revoke`, `GET/POST/DELETE /v1/admin/allowlist*`, `GET /v1/admin/ledger` (paginated), `GET /v1/admin/audit-export` (NDJSON), `GET /v1/admin/alerts` (filtered), `POST /v1/admin/{keys,admin-key}/rotate`, `POST/GET/DELETE /v1/admin/api-keys*`, `POST /v1/admin/payments/{dispute,refund}`, `POST /v1/admin/{backup,restore}`

---

## 5. Anti-RE & Cross-Platform Security Summary

- **Linux**: `prctl(PR_SET_DUMPABLE, 0)`, direct `/proc/self/exe` hash, `/proc/self/task/*/status` `TracerPid` (fail-closed parse), `/proc/self/maps` (`rwxp`, `frida-agent`, `libgum`, `/memfd:`, `/tmp/*.so`, deleted `.so`), expanded `HOOK_ENV_VARS` via `var_os()`, release-only x86_64/aarch64 prologue breakpoint checks.
- **Windows**: `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)`, `GetModuleFileNameW`, `IsDebuggerPresent`, `CheckRemoteDebuggerPresent`, `NtQueryInformationProcess` (`ProcessDebugPort`/`ObjectHandle`/`Flags`), x86_64 `GetThreadContext` `Dr0..Dr3` hardware breakpoint check, `CreateToolhelp32Snapshot` DLL scan, release-only prologue check.
- **Cross-platform**: `obf_bytes!`/`obf_str!` compile-time XOR macros, real `compute_rule_merkle_root_from_rules`, Ed25519-signed `BinaryManifest`, `EncryptedRulePack` v2 (32B salt + HKDF subkey + optional Ed25519 signature + decode caps), `derive_watermark_id_keyed`, `ClockGuard` (`v2:<ts>:<hmac>`, `FileLock`, monotonic + server-drift check).
- **Honest boundaries**: Client-side anti-RE is defense-in-depth telemetry only; local root/admin/kernel/hypervisor adversaries can bypass local checks. Authoritative enforcement always lives server-side. See [SECURITY.md](../SECURITY.md).

---

## 6. Compliance Frameworks (11 Total)

| Framework (`id`) | Display Name | Scope / Controls |
| --- | --- | --- |
| `soc2` | SOC 2 Type II | CC6.1, CC6.6, CC6.7, CC7.1, CC7.2, CC8.1 |
| `iso27001` | ISO/IEC 27001:2022 | A.8.25, A.8.28, A.8.24, A.8.9, A.8.26, A.5.14 |
| `pci-dss` | PCI-DSS v4.0 | Req 3.5, 4.2, 6.2, 6.3, 6.4, 8.2, 11.3 |
| `hipaa` | HIPAA Security Rule | §164.312(a)(1), (a)(2)(iv), (b), (c)(1), (e)(1) |
| `nist` | NIST SSDF / 800-53 | SA-11, SI-2, SC-12, SC-13, AC-3, AU-6 + explicit SSDF task IDs |
| `gdpr` | GDPR | Art. 25, Art. 32, Art. 33 security & breach-prevention controls |
| `dora` | DORA | EU ICT operational resilience, testing & supply-chain controls |
| `eu-cra` | EU Cyber Resilience Act | Secure-by-default, vulnerability handling & SBOM/supply-chain controls |
| `fedramp` | FedRAMP Rev. 5 | High/Moderate baseline security-engineering mappings |
| `owasp-asvs` | OWASP ASVS v4.0/5.0 | Application verification requirements mapped to CWEs |
| `executive` | Executive Risk Scorecard | 0–100 score, letter grade, SLA windows & prioritized summary |

- Supports `NOT_APPLICABLE`/`NOT_TESTED` statuses, `ReportAttestation` metadata (commit/branch/scope), `@media print` light-mode PDF CSS in HTML, strict CSV formula neutralization (`=`, `+`, `-`, `@`, `\x0b`, BOM, `|`, multiline), RFC 3986 SARIF 2.1.0 (`security-severity`, `partialFingerprints`, `taxonomies`, `invocations`, `region.snippet.text`, `versionControlProvenance`), SHA-256 seals, forensic watermarks, and **Ed25519 report signing/verification** (empty expectations return `integrity_ok: false` / `"unverified"`).

---

## 7. MCP Server (35 Tools, 6 Resources, 7 Prompts)

Hardened stdio JSON-RPC 2.0 server: bounded header/line limits, `Content-Type`-before-`Content-Length` detection, oversized payload draining (up to 64 MiB without desync), invalid UTF-8 `-32700` recovery, id-less notification compliance, batch arrays (cap 64), strict `-32602` validation, SSRF blocking (no untrusted `server_url` overrides), `allowed_roots` / `allowed_config_paths` containment, and secret redaction on all errors.

| Group | Tools |
| --- | --- |
| **Core (6)** | `scan_directory`, `scan_snippet`, `security_audit`, `explain_rule`, `search_rules`, `get_stats` |
| **Reports, Compliance & Support (14)** | `scan_diff`, `generate_report`, `compliance_audit`, `estimate_scan_cost`, `enterprise_status`, `get_usage`, `get_invoice`, `get_server_report`, `verify_receipt_remote`, `list_compliance_frameworks`, `verify_report`, `support_bundle`, `export_sarif_report`, `list_server_reports` |
| **Payments, Billing & Governance (15)** | `create_payment_checkout`, `create_scan_checkout`, `get_payment_history`, `list_entitlements`, `list_invoices`, `list_credit_notes`, `get_auto_recharge`, `set_auto_recharge`, `request_refund`, `fetch_jwks`, `list_api_keys`, `manage_api_key`, `list_seats`, `manage_seat`, `cancel_scan` |

- **Resources (6)**: `anvarea://stats`, `anvarea://categories`, `anvarea://pricing`, `anvarea://compliance-frameworks`, `anvarea://enterprise/status`, `anvarea://support/guide`
- **Prompts (7)**: `full-security-audit`, `audit-suppressions`, `pr-review-checklist`, `executive_security_brief`, `compliance_gap_remediation`, `enterprise_onboarding_checklist`, `incident_triage_report`

---

## 8. Hardened Build Profile

```sh
# Linux / macOS native
cargo build --profile release-hardened --locked

# Windows cross-compile from Linux (MinGW)
cargo build --profile release-hardened --target x86_64-pc-windows-gnu --locked
```

`[profile.release-hardened]` sets `opt-level = 3`, `lto = "fat"`, `codegen-units = 1`, `panic = "abort"`, `strip = "symbols"`, `debug = "none"`, and `overflow-checks = true`. `.cargo/config.toml` adds target linker/compiler hardening: Linux `pic` + `relro,now,noexecstack,separate-code,text`; Windows MSVC `CFG` + `/NXCOMPAT` + `/DYNAMICBASE` + `/HIGHENTROPYVA` + `/CETCOMPAT`; Windows GNU `--nxcompat` + `--dynamicbase` + `--high-entropy-va`.

---

## 9. Operational Runbooks (Bash & PowerShell)

### 9.1 Start Enterprise Server

```bash
# Linux / macOS (terminate TLS 1.3 at Caddy/nginx/Envoy in front of 127.0.0.1:8890)
export ANVAREA_STRIPE_SECRET_KEY="sk_live_..."        # omit for explicit Mock sandbox mode
export ANVAREA_STRIPE_WEBHOOK_SECRET="whsec_..."
anvarea server \
  --bind 127.0.0.1:8890 \
  --data-dir /var/lib/anvarea-server \
  --strict-anti-re \
  --require-binary-allowlist \
  --payment-mode live \
  --currency USD \
  --tax-bps 0 \
  --trusted-proxy 127.0.0.1 \
  --hsts
```

`--currency` and `--tax-bps` set the billing currency and tax rate of tenants created from then on; existing tenants keep theirs. To charge anything other than USD, give the server a rate with `--fx-rate` (units per 1 USD, repeatable), e.g. `--fx-rate EUR=0.92 --fx-rate ZAR=18.50`. These figures are examples: rates are fixed at startup, so set and refresh your own.

```powershell
# Windows PowerShell
$env:ANVAREA_STRIPE_SECRET_KEY = 'sk_test_...'
$env:ANVAREA_STRIPE_WEBHOOK_SECRET = 'whsec_...'
anvarea.exe server `
  --bind 127.0.0.1:8890 `
  --data-dir "$env:LOCALAPPDATA\anvarea-server" `
  --strict-anti-re `
  --require-binary-allowlist `
  --payment-mode test `
  --currency USD
```

### 9.2 Allowlist, Tenant, Seat, Billing & Rotation

```bash
# Allowlist binary & onboard tenant
anvarea enterprise allowlist add --server "$URL" --admin-key "$ADM" --sha256 "$SHA" --label "v0.2.1"
anvarea enterprise init-tenant --server "$URL" --admin-key "$ADM" --name "Acme Corp" --plan growth --credits-usd 50 --max-seats 5
anvarea enterprise activate --server "$URL" --api-key "$KEY" --license-id "$LIC" --tenant-id "$TID" --server-pubkey "$PUB" --label "ci-01"

# Payments, invoices, credit notes & key rotation
anvarea enterprise payments checkout --amount-usd 25.00 --currency USD
anvarea enterprise payments scan-checkout --operation security_audit --files 50 --loc 12000 --currency USD
anvarea enterprise payments history --limit 20
anvarea enterprise invoices
anvarea enterprise credit-notes
anvarea enterprise jwks --server "$URL"
anvarea enterprise rotate-keys --server "$URL" --admin-key "$ADM"
anvarea enterprise api-keys create --server "$URL" --admin-key "$ADM" --label ci-read --role auditor
anvarea enterprise allowlist list --server "$URL" --admin-key "$ADM"
anvarea enterprise seats list --server "$URL" --admin-key "$ADM"
anvarea enterprise audit-export --server "$URL" --admin-key "$ADM" --out audit.ndjson
anvarea enterprise backup --server "$URL" --admin-key "$ADM" --out backup.json
```

```powershell
# Windows PowerShell equivalent (config auto-resolves to %APPDATA%\anvarea\enterprise.json)
anvarea.exe enterprise payments checkout --amount-usd 25.00 --currency USD
anvarea.exe enterprise jwks
anvarea.exe scan .\repo --enterprise-config "$env:APPDATA\anvarea\enterprise.json" --receipt-out .\scan-receipt.json
anvarea.exe enterprise verify-receipt --receipt .\scan-receipt.json --server-pubkey $PUB
```

### 9.3 GUI Studio & Monitoring

```bash
# Launch GUI (non-loopback requires --auth-token or ANVAREA_GUI_AUTH_TOKEN; auto-generates if omitted)
anvarea gui ./repo --allow-root ./repo --enterprise-config ~/.config/anvarea/enterprise.json --no-open

# Authenticated Prometheus metrics, ledger verification & alerts
curl -fsS -H "Authorization: Bearer $ADM" http://127.0.0.1:8890/v1/metrics
anvarea enterprise ledger --server http://127.0.0.1:8890 --admin-key "$ADM"
anvarea enterprise alerts --server http://127.0.0.1:8890 --admin-key "$ADM"
```

### 9.4 Sanitized Support Bundle

```bash
anvarea support-bundle --enterprise-config ~/.config/anvarea/enterprise.json --format markdown --out support-bundle.md
```

Or via GUI (**Compliance, MCP & Support** tab) or MCP (`support_bundle`). All API keys, webhook secrets, admin keys, PEM blocks, and tokens are redacted automatically.
