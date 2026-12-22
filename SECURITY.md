# Security Policy

## Supported Versions

| Version | Supported | Security Updates |
| --- | --- | --- |
| 0.2.x (Community & Enterprise) | Yes | Active |
| < 0.2.0 | No | Upgrade to 0.2.x |

## Reporting a Vulnerability

Do **not** disclose unpatched vulnerabilities, proof-of-concept exploits, leaked keys, or bypass techniques in public issues, pull requests, or discussion threads.

1. Open a **private GitHub Security Advisory** on this repository, or contact the repository maintainers through the private enterprise security contact configured for your deployment.
2. Include, where applicable:
   - Affected version and build profile (`release` vs `release-hardened`) and OS/architecture.
   - Component involved (`engine`, `gui`, `mcp`, `crypto`, `anti_re`, `enterprise/server`, `enterprise/client`, `mcp_reports`).
   - Minimal reproduction steps or synthetic test payload (never include production source code, customer API keys, or Ed25519 seeds).
   - Impact assessment (integrity bypass, billing bypass, XSS, SSRF, DoS, secret exposure, cryptographic flaw).
3. If gathering environment diagnostics, generate a sanitized support bundle first:
   ```bash
   anvarea support-bundle --format markdown --out support-bundle.md
   ```
   Review the bundle before sharing; it redacts API keys, tokens, and secrets automatically.

### Response Targets

| Severity | Initial Acknowledgment | Triage & Mitigation Plan |
| --- | --- | --- |
| Critical (auth/billing bypass, RCE, key leak) | Within 24 hours | Within 72 hours |
| High (SSRF, stored/reflected XSS, replay, signature flaw) | Within 48 hours | Within 7 days |
| Medium (DoS, info disclosure, incomplete hardening) | Within 5 business days | Within 30 days |
| Low (defense-in-depth, minor hardening) | Within 10 business days | Next minor release |

## Architectural Design Safeguards

- **Linear-time regex engine:** All static-analysis patterns compile via Rust's `regex` crate, guaranteeing O(n) execution and preventing ReDoS on untrusted repositories.
- **No scanned-code execution:** `anvarea` never compiles, imports, or executes target repository code.
- **Loopback-by-default GUI with hardened HTTP defenses:**
  - Binds to `127.0.0.1` by default.
  - Enforces strict `Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and `Referrer-Policy: no-referrer`.
  - Validates `Host`, `Origin`, and `Sec-Fetch-Site` headers against loopback / configured host to block DNS rebinding and cross-site request forgery (CSRF).
  - Enforces request line, header count, and body-size limits (8 MiB cap) with connection concurrency bounds and socket timeouts.
  - **Zero SSRF:** Enterprise GUI proxy endpoints (`/api/enterprise/usage`, `/api/enterprise/reports`, `/api/enterprise/invoice`, `/api/enterprise/status`) only ever communicate with the server URL configured via CLI flags (`--enterprise-server`) or the local enterprise config file (`--enterprise-config`). Request bodies and query strings can never override the target URL.
- **Safe rendering & exports:**
  - HTML compliance reports and newly added GUI enterprise views escape/render untrusted text safely (DOM `textContent` / strict HTML escaping) to prevent XSS.
  - CSV exports neutralize formula-injection prefixes (`=`, `+`, `-`, `@`).
  - Support bundles redact API keys and secrets.
- **Read-only MCP server:** The MCP stdio server reads local repositories and enterprise state without modifying source files.
- **Enterprise server hardening:**
  - Zero new external cryptographic dependencies; pure Rust `std` implementation validated against official RFC vectors.
  - API keys are stored solely as SHA-256 hashes (plaintext is returned only once at tenant creation) and verified using constant-time comparison (`ct_eq`).
  - Admin keys are randomly generated via `/dev/urandom` when omitted — no hardcoded or default weak admin credentials exist.
  - Server state writes are atomic (temp file + rename) with `0600` file permissions for secret material and client config files.
  - Append-only billing ledger entries are hash-chained (`prev_hash` → `entry_hash`) and auditable via `GET /v1/admin/ledger`.
  - Request body size limits (4 MiB), read/write timeouts, and per-tenant sliding-window rate limiting mitigate resource exhaustion.
  - Terminate TLS 1.3 at a reverse proxy (e.g., Caddy, nginx, Envoy) when exposing `anvarea server` beyond loopback.

## Cryptographic Primitives Summary

All enterprise cryptography is implemented in pure Rust `std` in `src/crypto.rs` (zero external crypto crates) and tested against official standards vectors:

| Primitive | Standard | Purpose in Anvarea |
| --- | --- | --- |
| **SHA-256** | FIPS 180-4 | Binary integrity hashing (`/proc/self/exe`), API key hashing at rest, canonical rule Merkle root, ledger hash chain (`prev_hash` / `entry_hash`), report integrity seals, machine fingerprint hashing |
| **HMAC-SHA256** | RFC 2104 / RFC 4231 | Keyed message authentication and HKDF building block |
| **HKDF-SHA256** | RFC 5869 | Ephemeral per-scan session key derivation and key-separation contexts |
| **ChaCha20-Poly1305** | RFC 8439 | Authenticated encryption (AEAD) with constant-time 16-byte tag verification for `EncryptedRulePack` distribution and wrapped session keys |
| **Ed25519** | RFC 8032 | Server identity pinning, challenge signing, license signing, `SignedScanPermit` authorization, and `SignedScanReceipt` verification |
| **CSPRNG (`/dev/urandom`)** | OS entropy | Ed25519 seed generation, single-use challenge nonces, API keys, generated admin keys, AEAD nonces |
| **Constant-Time Compare (`ct_eq`)** | Side-channel hygiene | Admin keys, API key hashes, Poly1305 tags, and secret verification |
| **Memory Zeroization (`SecretBytes`, `Drop`)** | Hygiene | Volatile zeroization of decrypted rule packs and Ed25519 private seeds on drop |

> **Implementation notice:** While every primitive is verified against official FIPS/RFC test vectors, this pure-Rust implementation has not undergone an independent third-party cryptographic audit or FIPS 140-3 certification. Organizations with regulated FIPS/HSM mandates should pair `anvarea server` with TLS 1.3 termination using their certified proxy/HSM stack.

## Key Rotation & Revocation Procedure

### 1. Tenant API Key & License Revocation

When a tenant credential leaks, a seat device is compromised, or a subscription ends:

```bash
anvarea enterprise revoke \
  --server http://127.0.0.1:8890 \
  --admin-key "$ANVAREA_ADMIN_KEY" \
  --license-id "$LICENSE_ID" \
  --reason "compromised-device"
```

- The server immediately marks the license revoked; all subsequent `POST /v1/scan/authorize` calls fail with HTTP `403` and append a `SecurityAlert`.
- Issue a new tenant license/API key via `anvarea enterprise init-tenant` (or rotate credentials through the admin API) and distribute the new client config with `0600` permissions.
- Audit `anvarea enterprise alerts` and `anvarea enterprise ledger` for unauthorized attempts prior to revocation.

### 2. Server Admin Key Rotation

1. Stop `anvarea server` gracefully (or perform a rolling cutover behind your reverse proxy).
2. Generate a fresh high-entropy key (at least 32 random bytes, hex-encoded — e.g., `openssl rand -hex 32`).
3. Restart `anvarea server` with the new `--admin-key` value stored in your secrets manager (never commit it to Git or shell history).
4. Verify admin endpoints reject the old key with HTTP `401`/`403` and accept the new key.

### 3. Server Ed25519 Signing Key Rotation

1. Provision a new data directory (or rotate the stored Ed25519 seed with `0600` permissions) on a maintenance window.
2. Record the new server `public_key_hex` returned at startup.
3. Distribute the new pinned `server_public_key_hex` to all enterprise clients (`anvarea enterprise activate --server-pubkey <new-hex>` or update `server_public_key_hex` in client config).
4. Archive old receipts together with the retired public key so historical `anvarea enterprise verify-receipt` checks remain auditable.

### 4. Encrypted Rule Pack Key Rotation

1. Generate a new 32-byte symmetric key and assign a new `key_id`.
2. Re-seal rule packs via `seal_rule_pack(new_key, new_key_id, aad, plaintext_ndjson)`.
3. Retire the previous `key_id` after all clients upgrade and confirm AEAD decryption succeeds.

### 5. Binary Allowlist Update (After Legitimate Releases)

When upgrading `anvarea` binaries while `--require-binary-allowlist` is enabled:

1. Compute the SHA-256 of the newly released binary (`anvarea integrity --json`).
2. Register it before client rollout:
   ```bash
   anvarea enterprise allowlist-add \
     --server http://127.0.0.1:8890 \
     --admin-key "$ANVAREA_ADMIN_KEY" \
     --sha256 "$NEW_BINARY_SHA256" \
     --label "anvarea-v0.2.x-release-hardened"
   ```
3. Retire obsolete or vulnerable binary hashes after rollout completes. Note that the current server API and CLI only expose allowlist **addition** (`POST /v1/admin/allowlist` / `anvarea enterprise allowlist-add`); to remove an old hash today, stop `anvarea server`, remove the entry from `ledger_state.json` under a backup/maintenance window (keeping `0600` permissions), and restart the server.

## Anti-Tamper & Responsible Disclosure Policy

- Anvarea Enterprise includes software-side anti-reverse-engineering telemetry (`TracerPid`, hook environment variables, binary SHA-256, rule Merkle root, timing-jitter check), monotonic clock-rollback detection (`ClockGuard`), forensic report watermarking, and server-side enforcement (single-use challenge nonces, device seat binding, binary allowlist, license revocation).
- **Authorized security testing:** Security researchers conducting good-faith assessments on their own licensed instances or local test servers should keep testing isolated from production tenants and avoid exfiltrating other organizations' data.
- **No safe-harbor bypass:** Deliberate piracy, license-server flooding, forged receipt distribution, or unauthorized tampering with third-party deployments is not authorized.
- **Coordinated disclosure:** We follow a 90-day coordinated disclosure window from private report acknowledgment, with expedited patches for critical authorization, cryptographic, or billing vulnerabilities.
- For full architecture, threat model boundaries, and operational procedures, see [docs/ENTERPRISE.md](docs/ENTERPRISE.md).
