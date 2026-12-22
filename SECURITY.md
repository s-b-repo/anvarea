# Security Policy

## Supported Versions & Platforms

| Version | Supported | Security Updates |
| --- | --- | --- |
| 0.2.x (Community & Enterprise) | Yes | Active |
| < 0.2.0 | No | Upgrade to 0.2.x |

| Platform | Target(s) | Support Level |
| --- | --- | --- |
| Linux | `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu` | Full (CSPRNG, anti-RE, `flock`, `0600`/`0700`, `prctl`, PIE/RELRO/NOW/noexecstack) |
| Windows | `x86_64-pc-windows-msvc` (preferred), `x86_64-pc-windows-gnu` | Full (BCryptGenRandom, MachineGuid, owner+`SYSTEM` DACL, `LockFileEx`, debugger/DRx/module checks, MSVC CFG/DEP/ASLR/CET) |
| Other POSIX Unix (e.g., macOS/BSD) | best-effort | Partial (`/dev/urandom`, `flock`, `0600`/`0700`, `getrusage`; platform-specific debugger checks not enabled) |

## Reporting a Vulnerability

Do **not** disclose unpatched vulnerabilities, proof-of-concept exploits, leaked keys, or bypass techniques in public issues, pull requests, or discussion threads.

1. Open a **private GitHub Security Advisory** on this repository, or contact the repository maintainers through the private enterprise security contact configured for your deployment.
2. Include, where applicable:
   - Affected version, build profile (`release` vs `release-hardened`), and OS/architecture.
   - Component involved (`engine`, `lang`, `rules`, `output`, `security_audit`, `gui`, `mcp`, `mcp_reports`, `platform`, `crypto`, `anti_re`, `enterprise/{pricing,payments,store,server,client}`).
   - Minimal reproduction steps or synthetic test payload (never include production source code, customer API keys, webhook secrets, or Ed25519 seeds).
   - Impact assessment (auth/billing/webhook bypass, integrity bypass, XSS, SSRF, DoS, secret exposure, cryptographic flaw).
3. If gathering diagnostics, generate a sanitized support bundle first:
   ```bash
   anvarea support-bundle --format markdown --out support-bundle.md
   ```
   Review the bundle before sharing; it redacts API keys, webhook secrets, signing seeds, tokens, DSNs, and PEM blocks automatically (and supports `--redact-paths` / evidence masking).

### Response Targets

| Severity | Initial Acknowledgment | Triage & Mitigation Plan |
| --- | --- | --- |
| Critical (auth/billing bypass, RCE, key leak) | Within 24 hours | Within 72 hours |
| High (SSRF, stored/reflected XSS, replay, signature flaw) | Within 48 hours | Within 7 days |
| Medium (DoS, info disclosure, incomplete hardening) | Within 5 business days | Within 30 days |
| Low (defense-in-depth, minor hardening) | Within 10 business days | Next minor release |

## Architectural Design Safeguards

- **Linear-time regex engine:** All static-analysis patterns compile via Rust's `regex` crate, guaranteeing O(n) execution and preventing ReDoS on untrusted repositories.
- **No scanned-code execution & safe path containment:** `anvarea` never compiles, imports, or executes target repository code. Tracked symlinks (including via `git ls-files -z`) are canonicalized and rejected if they escape the scan root (with Windows `\\?\` verbatim-prefix handling).
- **Hardened GUI Studio:**
  - Binds to `127.0.0.1` by default; non-loopback binds require an explicit bearer/session authentication token.
  - Enforces strict per-response `Content-Security-Policy` (nonce-based), `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and `Referrer-Policy: no-referrer`.
  - Validates `Host`, `Origin`, and `Sec-Fetch-Site` headers against loopback / configured hosts to block DNS rebinding and CSRF.
  - Enforces request-line, header-count, total header bytes, and body-size limits with connection concurrency bounds and timeouts.
  - **Zero SSRF:** GUI enterprise proxy routes only ever contact the configured enterprise server URL (`--enterprise-server` or enterprise config file), never user-supplied URLs from query strings or request bodies.
- **Safe rendering & exports:**
  - HTML compliance reports and GUI views strictly escape untrusted text (`escape_html` / DOM `textContent`) and include `@media print` styling.
  - CSV exports neutralize formula-injection prefixes across whitespace, Unicode BOM/WS, vertical tab, pipe, and multiline cells.
  - Markdown outputs escape table cells, backticks, angle brackets, and inline untrusted fields.
  - SARIF 2.1.0 outputs emit RFC 3986 percent-encoded forward-slash URIs, `partialFingerprints`, `security-severity`, and explicit truncation notices.
  - Support bundles redact secrets, credentials, signing seeds, webhook secrets, and DSNs.
- **Hardened read-only MCP server (stdio):**
  - Enforces bounded header/line/body framing (handles `Content-Type` before `Content-Length`, rejects duplicate/non-digit `Content-Length`, drains oversized payloads cleanly, returns `-32700` on invalid UTF-8, validates JSON-RPC 2.0 and bounded batches).
  - Enforces canonical allowed-root containment (`ANVAREA_MCP_ALLOW_ROOTS` / `McpServerOptions`) on scan, report, config, and signing-key paths.
  - Applies SSRF policy checks (blocks cloud metadata/unspecified IPs always; restricts enterprise probes to the configured server) and redacts secrets from tool errors.
- **Enterprise server & transport hardening:**
  - Strict RFC 9112 HTTP parsing (rejects TE+CL, duplicate CL/TE, whitespace before `:`, leading `+`, bare `\n`, excess trailers, invalid methods/versions) with whole-request deadlines.
  - Resets accepted sockets to blocking mode (`set_nonblocking(false)`) for Windows Winsock safety.
  - Atomic `compare_exchange` connection caps, tiered rate limiting (`tenant`, `public`, `admin`, `auth_fail`) with eviction and fail-closed locking, explicit trusted-proxy opt-in for `X-Forwarded-For`, auth-gated `/v1/metrics`, HTTP `503` on degraded `/health`, security headers, allowlisted CORS, `X-Request-Id`, and graceful shutdown drain.
  - Unauthenticated/429 alerts stay in bounded in-memory telemetry (no disk-write/`fsync` DoS).
  - Mutations clone candidate state and persist atomically under an exclusive `FileLock` (`flock` / `LockFileEx`) before swapping in memory (no phantom state on I/O errors), with append-only `audit.ndjson` mirror and hash-chained billing ledger (`hash_version: 2`, v1 chains still verify).
  - API keys and admin keys are stored solely as SHA-256 hashes and verified with constant-time comparison (`ct_eq` / `ct_eq_hashed`). Randomly generated admin keys are printed only when auto-generated — never when supplied via `--admin-key`.
  - **HTTPS client transport:** `EnterpriseClient` supports `https://` via the OS TLS stack using a trusted system `curl` binary (`%SystemRoot%\System32\curl.exe` on Windows, absolute system path on Unix) invoked with `--config -` (URL, headers, and body passed via stdin — zero secrets in argv/`ps`), `--proto =https`, `--tlsv1.2`, and `--max-redirs 0` (plus optional `--cacert`).
  - Reverse-proxy TLS 1.3 termination (e.g., Caddy, nginx, Envoy) is still recommended when exposing `anvarea server` beyond loopback.

## Cryptographic Primitives Summary

All cryptography is implemented in pure Rust `std` in `src/crypto.rs` with zero external crypto crates and tested against official FIPS/RFC vectors:

| Primitive | Standard | Purpose & Hardening Details |
| --- | --- | --- |
| **SHA-256 / SHA-512** | FIPS 180-4 | Binary hashing, API/admin key hashing at rest, content-covering rule Merkle root (`compute_rule_merkle_root_from_rules`), ledger hash chain, report seals, device fingerprint; wipes `state`, `buf`, `w`, and round registers on finalize/compress |
| **HMAC-SHA256** | RFC 2104 / 4231 | Stripe webhook verification (`t=`/`v1=`), `ClockGuard` v2 state MAC, keyed forensic watermarks (`derive_watermark_id_keyed`), HKDF building block; wipes `inner_digest` |
| **HKDF-SHA256** | RFC 5869 | Ephemeral session wrap keys, `EncryptedRulePack` v2 per-pack subkeys; fallible `try_hkdf_sha256` enforces 8160-byte RFC limit without panicking |
| **ChaCha20-Poly1305** | RFC 8439 | AEAD for `EncryptedRulePack` v1/v2 and wrapped session keys; `try_chacha20_poly1305_encrypt` guards 32-bit block counter overflow; wipes `state`/`working`/Poly1305 `r`/`h`; `chacha20_poly1305_decrypt_secret` returns `SecretBytes` |
| **Ed25519** | RFC 8032 (strict) | Server identity pinning, multi-`kid` JWKS, challenges, licenses, permits, receipts, `BinaryManifest`, `EncryptedRulePack` v2 signatures, signed compliance reports. Uses **cofactorless strict verification** (`[S]B == R + [k]A`), rejecting non-canonical `S >= L`, non-canonical `A`/`R` (`y >= p` or `-0`), `[8]A == O`, and `[8]R == O`. Callers domain-separate PureEdDSA payloads |
| **OS CSPRNG** | OS Entropy | Linux `getrandom(2)` (with `ENOSYS` `/dev/urandom` fallback); Windows `BCryptGenRandom` (`BCRYPT_USE_SYSTEM_PREFERRED_RNG`, chunked at `u32::MAX`). Always fails closed |
| **Constant-Time Compare** | Side-channel hygiene | `ct_eq` (per-iteration `black_box` barriers) for fixed-length tags/hashes; `ct_eq_hashed` (SHA-256 pre-hash) for variable-length secrets to prevent length timing leaks; branchless `le32_lt` and `black_box` mask in `fe_cselect` |
| **Memory Zeroization** | Hygiene | `SecretBytes` wipes both `len` and `spare_capacity` via `write_volatile` + `compiler_fence(SeqCst)`; `Ed25519Keypair::seed_secret()` avoids leaking raw seed copies; `split_secret_shards` / `reassemble_secret_shards` wipe buffers on error |

> **Implementation notice:** Although every primitive is verified against official FIPS/RFC test vectors (including all 8 Ed25519 small-order torsion points and non-canonical encodings), this pure-Rust implementation has not undergone an independent third-party cryptographic audit or FIPS 140-3 certification. Organizations with regulated FIPS/HSM mandates should terminate TLS 1.3 via a certified proxy/HSM stack.

## Payment & Webhook Security

- **Raw-body webhook verification:** `POST /v1/webhooks/stripe` verifies `Stripe-Signature` HMAC-SHA256 over the exact `"{t}.{raw_body}"` bytes using `ct_eq`, supports multiple `v1=` signatures for secret rotation, enforces timestamp replay tolerance (default 300s), and deduplicates event IDs in a persisted webhook ledger.
- **Test-mode vs live-mode guards:** `PaymentMode` enforces `sk_test_`/`sk_live_`/`whsec_` prefixes, rejects live-mode execution against `MockPaymentProvider`, and verifies Stripe `livemode` flags match configured mode.
- **Idempotency & integer accounting:** Mutating payment/credit/checkout routes support `Idempotency-Key` deduplication. Amounts use integer micro-USD / minor currency units with explicit rounding and `u128` tax calculations (no floats), rejecting values above `i64::MAX`.
- **Anti-free-scan escrow & reconciliation:** `authorize_scan` escrows credits / consumes included scans (subject to per-plan op, file, and LOC caps) or single-use `ScanEntitlement` tokens upfront. Expired uncompleted permits are **forfeited** (explicit cancellation refunds only within the short cancel grace window). `complete_scan` reconciles against actual scan size and records overage balance (`402 outstanding_balance`) instead of capping charges at an under-reported estimate.
- **Lifecycle & state machine:** Strictly enforces `Pending -> Settled | Failed | Expired`, `Settled -> PartiallyRefunded | Refunded | Disputed`, `Disputed -> ChargebackWon | ChargebackLost`, with sequential persisted invoices (`INV-YYYY-NNNNNN`) and credit notes (`CN-YYYY-NNNNNN`).

## Key Rotation, RBAC & Revocation

### 1. Multi-`kid` Ed25519 Signing Key Rotation
- Rotate server signing keys via `POST /v1/admin/keys/rotate` (preserving prior public keys during the configured grace window).
- Clients fetch and verify rotated keys via `GET /.well-known/jwks.json` (RFC 8037 OKP Ed25519 JWKS) and pin keysets via `ExtendedClientConfig`.

### 2. Admin Key & Tenant API Key Rotation
- Persisted `admin_key_hash` is preserved across server restarts; rotate explicitly via `POST /v1/admin/admin-key/rotate`.
- Tenants support multiple scoped, expiring API keys (`/v1/api-keys*` and `/v1/admin/api-keys*`) indexed by hash and verified with `ct_eq`.
- Admin endpoints enforce RBAC roles (`Owner`, `Admin`, `Billing`, `Auditor`, `Scanner`) with actor/IP/`X-Request-Id` attribution in ledger and audit records.

### 3. License Revocation, Seat Rebinding & Binary Allowlist
- `anvarea enterprise revoke` (or admin API) immediately blocks future challenges/authorizations, **invalidates open permits**, and blocks `complete_scan` on revoked licenses/seats or suspended tenants.
- Legitimate upgrades use allowlist-verified seat binary rebinding (`POST /v1/seats/upgrade`) and seat revocation (`POST /v1/seats/:id/revoke` or admin route).
- Binary allowlist supports expiration, OS/arch metadata, listing (`GET /v1/admin/allowlist`), **addition** (`POST /v1/admin/allowlist`), and **removal** (`DELETE /v1/admin/allowlist/:sha256`) with ledger audit entries.

### 4. Encrypted Rule Pack Key Rotation (v2)
- Seal packs via `seal_rule_pack_v2(master_key, key_id, aad, ndjson, Some(&signing_kp))` (32-byte random salt + HKDF per-pack subkey + optional Ed25519 signature; omits leaked plaintext SHA-256 hash).
- Verify via `open_rule_pack_v2(master_key, &pack, Some(&pinned_vendor_pubkey))`. Retire legacy v1 packs and old `key_id`s after client upgrade.

### 5. Secret File Permissions (Linux & Windows)
- **Linux / Unix:** State directories use `0o700` (when newly created) and secret/config files use `0o600` (verified; errors fail closed, symlinks rejected, temp files created with `O_EXCL` + CSPRNG names, parent directories `fsync`ed). Clients warn on permissive modes.
- **Windows:** `src/platform.rs` applies protected owner-only + `SYSTEM` SDDL DACLs via `advapi32` (`SetNamedSecurityInfoW`, no shell/PATH calls) and checks SDDL for broad `Everyone`/`Users`/`Authenticated Users` grants.

## Anti-Tamper Controls & Threat Model Boundaries

- **Linux (`cfg(target_os = "linux")`)**: `prctl(PR_SET_DUMPABLE, 0)` in strict/server hardening, `/proc/self/exe` direct hashing, `/proc/self/task/*/status` `TracerPid` (fail-closed parse), `/proc/self/maps` scan (`rwxp`, `frida-agent`/`libgum`/`libhook`/`substrate`/`cycript`, `/memfd:`, `/tmp/*.so`, `(deleted)` `.so`), expanded `HOOK_ENV_VARS` checked with `var_os()`, and release-only x86_64 (`0xCC`/`0xF1` + `endbr64`-aware) / aarch64 (`BRK`) prologue checks.
- **Windows (`cfg(windows)`)**: `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)`, `GetModuleFileNameW`, `IsDebuggerPresent`, `CheckRemoteDebuggerPresent`, `NtQueryInformationProcess` (`ProcessDebugPort`, `ProcessDebugObjectHandle`, `ProcessDebugFlags`), x86_64 `GetThreadContext` (`Dr0..Dr3`), Toolhelp32 suspicious-module scan (telemetry-first to minimize EDR/AV false positives), and release-only prologue checks.
- **Cross-platform**: `obf_bytes!`/`obf_str!` compile-time SplitMix64 position-dependent obfuscation (deters casual `strings` scans only), multi-sample minimum timing probe + `Instant` vs `SystemTime` drift check, `compute_rule_merkle_root_from_rules` (hashes actual rule IDs/metadata/regexes, promotes lone odd node, binds leaf count), Ed25519-signed `BinaryManifest` verification, keyed forensic watermarks (`derive_watermark_id_keyed`) + `embed_watermark_checked`, and `ClockGuard` with `FileLock`, HMAC-authenticated `v2:<ts>:<hmac>` state, `require_existing` anti-deletion mode, and `check_against_server_ts`.
- **Honest threat-model boundaries:**
  - Client-side anti-RE checks provide **defense in depth and tamper telemetry**, never absolute immunity against a local root/administrator who controls the OS, kernel, hypervisor, or binary.
  - `obf_bytes!`/`obf_str!` do not hide secrets from runtime memory dumps or debuggers.
  - `compute_rule_merkle_root()` covers schema constants only; content integrity requires `compute_rule_merkle_root_from_rules()` paired with a signed `BinaryManifest` or server verification.
  - Without hardware attestation (TPM/TEE/SGX), authoritative enforcement always lives on the server (single-use challenges, escrow billing, revocation, signed permits/receipts, and hash-chained ledgers).
  - Container/VM clones may share `/etc/machine-id` or `MachineGuid`; review device seat limits accordingly.

## Build Hardening

`Cargo.toml` (`[profile.release-hardened]`) configures `opt-level = 3`, `lto = "fat"`, `codegen-units = 1`, `panic = "abort"`, `strip = "symbols"`, `debug = "none"`, and `overflow-checks = true`. `.cargo/config.toml` applies:
- **Linux GNU (`x86_64`/`aarch64`)**: `-C relocation-model=pic`, `-Wl,-z,relro,-z,now,-z,noexecstack,-z,separate-code,-z,text`.
- **Windows MSVC (`x86_64`)**: `-C control-flow-guard=yes`, `/NXCOMPAT`, `/DYNAMICBASE`, `/HIGHENTROPYVA`, `/CETCOMPAT`.
- **Windows GNU (`x86_64`)**: `--nxcompat`, `--dynamicbase`, `--high-entropy-va`.

## Coordinated Disclosure

- **Authorized testing:** Good-faith research should stay isolated to instances and test tenants you own or have explicit permission to test.
- **No safe-harbor bypass:** Deliberate piracy, billing fraud, forged receipt distribution, webhook spoofing, or DoS against third-party deployments is not authorized.
- **Disclosure window:** We follow a 90-day coordinated disclosure window from private report acknowledgment, with expedited patches for critical auth, billing, or cryptographic issues.
- See [docs/ENTERPRISE.md](docs/ENTERPRISE.md) for architecture, payment setup, and Linux/Windows operational runbooks.
