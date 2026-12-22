#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
SAMPLE_REPO="$SCRIPT_DIR/sample_repo"
DEMO_OUT="${DEMO_OUT_DIR:-$(mktemp -d /tmp/anvarea-demo.XXXXXX)}"
DATA_DIR="$(mktemp -d /tmp/anvarea-srv.XXXXXX)"
CLIENT_CFG="$DEMO_OUT/enterprise-client.json"
BAD_CFG="$DEMO_OUT/enterprise-bad-pin.json"
SERVER_LOG="$DEMO_OUT/server.log"
WEBHOOK_SECRET="whsec_demo_sandbox_secret_0123456789"
SERVER_PID=""

mkdir -p "$DEMO_OUT"

cleanup() {
  local exit_code=$?
  set +e
  if [[ -n "$SERVER_PID" ]] && [[ -d "/proc/$SERVER_PID" ]]; then
    kill -TERM "$SERVER_PID"
    wait "$SERVER_PID"
  elif [[ -n "$SERVER_PID" ]] && kill -0 "$SERVER_PID"; then
    kill -TERM "$SERVER_PID"
    wait "$SERVER_PID"
  fi
  if [[ -d "$DATA_DIR" ]]; then
    rm -rf "$DATA_DIR"
  fi
  set -e
  return "$exit_code"
}
trap cleanup EXIT

# Locate compiled anvarea binary (prefer release-hardened, then release, then debug).
if [[ -n "${ANVAREA_BIN:-}" ]]; then
  BIN="$ANVAREA_BIN"
elif [[ -x "$REPO_ROOT/target/release-hardened/anvarea" ]]; then
  BIN="$REPO_ROOT/target/release-hardened/anvarea"
elif [[ -x "$REPO_ROOT/target/release/anvarea" ]]; then
  BIN="$REPO_ROOT/target/release/anvarea"
elif [[ -x "$REPO_ROOT/target/debug/anvarea" ]]; then
  BIN="$REPO_ROOT/target/debug/anvarea"
else
  echo "Building anvarea binary..."
  (cd "$REPO_ROOT" && cargo build)
  BIN="$REPO_ROOT/target/debug/anvarea"
fi

echo "=== Anvarea Enterprise Live End-to-End Demo ==="
echo "Binary:      $BIN"
echo "Sample repo: $SAMPLE_REPO"
echo "Artifacts:   $DEMO_OUT"
echo

# ---------------------------------------------------------------------------
# Stage 1: Binary integrity & Anti-RE telemetry
# ---------------------------------------------------------------------------
echo "[Stage 1/13] Binary integrity & Anti-RE telemetry..."
"$BIN" integrity --json > "$DEMO_OUT/integrity.json"
read -r BIN_SHA DEVICE_FP RULE_MERKLE < <(python3 -c '
import json, sys
d = json.load(open(sys.argv[1]))
assert d["integrity_ok"] is True, f"integrity_ok expected True, got {d}"
assert len(d["binary_sha256"]) == 64, "invalid binary_sha256"
assert len(d["rule_merkle_root"]) == 64, "invalid rule_merkle_root"
assert len(d["machine_fingerprint"]) == 64, "invalid machine_fingerprint"
print(d["binary_sha256"], d["machine_fingerprint"], d["rule_merkle_root"])
' "$DEMO_OUT/integrity.json")
echo "  OK: binary_sha256=${BIN_SHA:0:16}... device_fp=${DEVICE_FP:0:16}... merkle=${RULE_MERKLE:0:16}..."

# ---------------------------------------------------------------------------
# Stage 2: Start live Enterprise Server (Mock sandbox payment mode + webhook secret)
# ---------------------------------------------------------------------------
echo "[Stage 2/13] Starting live enterprise server (--require-binary-allowlist)..."
PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')"
SERVER_URL="http://127.0.0.1:$PORT"
ANVAREA_STRIPE_WEBHOOK_SECRET="$WEBHOOK_SECRET" \
  "$BIN" server --bind "127.0.0.1:$PORT" --data-dir "$DATA_DIR" --require-binary-allowlist \
  > "$SERVER_LOG" 2>&1 &
SERVER_PID=$!

python3 - "$SERVER_PID" "127.0.0.1" "$PORT" "$SERVER_LOG" <<'PYEOF'
import os, socket, sys, time
pid, host, port, log_path = int(sys.argv[1]), sys.argv[2], int(sys.argv[3]), sys.argv[4]
for _ in range(80):
    try:
        os.kill(pid, 0)
    except OSError:
        print("Server exited prematurely:")
        print(open(log_path).read())
        sys.exit(1)
    try:
        with socket.create_connection((host, port), timeout=0.2):
            sys.exit(0)
    except OSError:
        time.sleep(0.1)
print("Timed out waiting for enterprise server socket.")
print(open(log_path).read())
sys.exit(1)
PYEOF

curl -fsS "$SERVER_URL/health" > "$DEMO_OUT/health.json"
PUBKEY="$(awk -F': ' '/^Server Ed25519 public key: / {print $2; exit}' "$SERVER_LOG")"
ADMIN_KEY="$(awk -F': ' '/^Generated one-time admin key: / {print $2; exit}' "$SERVER_LOG")"
UNAUTH_METRICS_CODE="$(curl -s -o /dev/null -w '%{http_code}' "$SERVER_URL/v1/metrics")"
python3 -c '
import json, sys
h = json.load(open(sys.argv[1]))
pub, adm, metrics_code = sys.argv[2], sys.argv[3], int(sys.argv[4])
assert h.get("ok") is True, h
assert len(pub) == 64, f"bad pubkey: {pub!r}"
assert len(adm) >= 16, f"bad admin key: {adm!r}"
assert metrics_code == 401, f"expected auth-gated /v1/metrics 401, got {metrics_code}"
' "$DEMO_OUT/health.json" "$PUBKEY" "$ADMIN_KEY" "$UNAUTH_METRICS_CODE"
echo "  OK: $SERVER_URL (pubkey=${PUBKEY:0:16}..., /v1/metrics auth-gated 401)"

# ---------------------------------------------------------------------------
# Stage 3: Onboard tenant Acme Corp + binary allowlist add/list/remove
# ---------------------------------------------------------------------------
echo "[Stage 3/13] Onboarding tenant Acme Corp & verifying binary allowlist CRUD..."
"$BIN" enterprise init-tenant \
  --server "$SERVER_URL" \
  --admin-key "$ADMIN_KEY" \
  --name "Acme Corp" \
  --plan growth \
  --credits-usd 50 \
  --max-seats 2 > "$DEMO_OUT/tenant.json"

TENANT_ID="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["tenant_id"])' "$DEMO_OUT/tenant.json")"
LICENSE_ID="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["license_id"])' "$DEMO_OUT/tenant.json")"
API_KEY="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["api_key"])' "$DEMO_OUT/tenant.json")"

"$BIN" enterprise allowlist-add \
  --server "$SERVER_URL" \
  --admin-key "$ADMIN_KEY" \
  --sha256 "$BIN_SHA" \
  --label "demo-official-binary" > "$DEMO_OUT/allowlist.json"

python3 - "$SERVER_URL" "$ADMIN_KEY" "$BIN_SHA" <<'PYEOF'
import json, sys, urllib.request
url, admin_key, bin_sha = sys.argv[1:4]
dummy_sha = "11" * 32
def req(method, path, body=None):
    data = json.dumps(body).encode() if body is not None else None
    r = urllib.request.Request(
        f"{url}{path}", data=data, method=method,
        headers={"Authorization": f"Bearer {admin_key}", "Content-Type": "application/json"},
    )
    with urllib.request.urlopen(r, timeout=10) as resp:
        return resp.status, json.loads(resp.read().decode())
st, _ = req("POST", "/v1/admin/allowlist", {"sha256": dummy_sha, "label": "temp-smoke"})
assert st == 200
_, listed = req("GET", "/v1/admin/allowlist")
shas = {e["sha256"] for e in listed["entries"]}
assert bin_sha in shas and dummy_sha in shas, shas
st_del, d_del = req("DELETE", f"/v1/admin/allowlist/{dummy_sha}")
assert st_del == 200 and d_del["removed"] is True
_, listed2 = req("GET", "/v1/admin/allowlist")
assert dummy_sha not in {e["sha256"] for e in listed2["entries"]}
PYEOF
echo "  OK: tenant=$TENANT_ID license=$LICENSE_ID (allowlist add/list/remove verified)"

# ---------------------------------------------------------------------------
# Stage 4: Quote pricing
# ---------------------------------------------------------------------------
echo "[Stage 4/13] Requesting live integer micro-USD pricing quotes..."
for op in standard_scan security_audit compliance_report; do
  "$BIN" enterprise quote \
    --server "$SERVER_URL" \
    --operation "$op" \
    --files 7 \
    --loc 120 \
    --categories 8 \
    --plan growth > "$DEMO_OUT/quote-${op}.json"
  python3 -c '
import json, sys
q = json.load(open(sys.argv[1]))
assert isinstance(q["total_micro_usd"], int) and q["total_micro_usd"] > 0, q
print("  quote {}: {} micro-USD ({})".format(sys.argv[2], q["total_micro_usd"], q.get("total_display", "n/a")))
' "$DEMO_OUT/quote-${op}.json" "$op"
done

# ---------------------------------------------------------------------------
# Stage 5: Activate hardware-bound seat & tenant API key create/list/revoke
# ---------------------------------------------------------------------------
echo "[Stage 5/13] Activating seat & exercising tenant API key CRUD..."
"$BIN" enterprise activate \
  --server "$SERVER_URL" \
  --api-key "$API_KEY" \
  --license-id "$LICENSE_ID" \
  --tenant-id "$TENANT_ID" \
  --server-pubkey "$PUBKEY" \
  --label "demo-workstation-1" \
  --config "$CLIENT_CFG" > "$DEMO_OUT/activate.json"

"$BIN" enterprise status --config "$CLIENT_CFG" > "$DEMO_OUT/status.json"
python3 - "$SERVER_URL" "$API_KEY" "$DEMO_OUT/activate.json" "$DEMO_OUT/status.json" <<'PYEOF'
import json, sys, urllib.request
url, api_key, act_path, st_path = sys.argv[1:5]
act = json.load(open(act_path))
st_txt = open(st_path).read()
st = json.loads(st_txt)
assert act["active_seats"] == 1, act
assert st["server_reachable"] is True, st
assert api_key not in st_txt, "API key leaked in status output!"

def req(method, path, body=None):
    data = json.dumps(body).encode() if body is not None else None
    r = urllib.request.Request(
        f"{url}{path}", data=data, method=method,
        headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
    )
    with urllib.request.urlopen(r, timeout=10) as resp:
        return resp.status, json.loads(resp.read().decode())

code, created = req("POST", "/v1/api-keys", {"label": "ci-readonly", "role": "auditor", "ttl_s": 3600})
assert code == 201 and created["key_id"] and created["api_key"], created
kid = created["key_id"]
_, listed = req("GET", "/v1/api-keys")
assert any(k["key_id"] == kid for k in listed["api_keys"]), listed
_, rev = req("DELETE", f"/v1/api-keys/{kid}")
assert rev["revoked"] is True, rev
PYEOF
echo "  OK: seat active (1/2), API key redacted, create/list/revoke verified"

# ---------------------------------------------------------------------------
# Stage 6: Metered scan & security-audit + Ed25519 receipt verification
# ---------------------------------------------------------------------------
echo "[Stage 6/13] Running server-verified metered scan & security-audit..."
"$BIN" scan "$SAMPLE_REPO" \
  --no-git \
  --format json \
  --enterprise-config "$CLIENT_CFG" \
  --receipt-out "$DEMO_OUT/receipt-scan.json" > "$DEMO_OUT/scan-report.json"

"$BIN" security-audit "$SAMPLE_REPO" \
  --no-git \
  --format markdown \
  --enterprise-config "$CLIENT_CFG" \
  --receipt-out "$DEMO_OUT/receipt-audit.json" > "$DEMO_OUT/security-audit.md"

"$BIN" enterprise verify-receipt \
  --receipt "$DEMO_OUT/receipt-scan.json" \
  --server-pubkey "$PUBKEY" > "$DEMO_OUT/verify-receipt-scan.json"
"$BIN" enterprise verify-receipt \
  --receipt "$DEMO_OUT/receipt-audit.json" \
  --server-pubkey "$PUBKEY" > "$DEMO_OUT/verify-receipt-audit.json"

python3 -c '
import json, sys
sr = json.load(open(sys.argv[1]))
vs = json.load(open(sys.argv[2]))
va = json.load(open(sys.argv[3]))
audit_md = open(sys.argv[4]).read()
assert sr["triggered_rules_count"] > 0, "expected findings in sample_repo"
assert "watermark_id" in sr and str(sr["watermark_id"]).startswith("anv-wm-"), "missing watermark in JSON scan report"
assert vs["valid"] is True, vs
assert va["valid"] is True, va
assert "anv-wm-" in audit_md or "watermark" in audit_md.lower(), "missing watermark in markdown audit"
print("  OK: scan triggered {} rules, both Ed25519 receipts verified".format(sr["triggered_rules_count"]))
' "$DEMO_OUT/scan-report.json" "$DEMO_OUT/verify-receipt-scan.json" "$DEMO_OUT/verify-receipt-audit.json" "$DEMO_OUT/security-audit.md"

# ---------------------------------------------------------------------------
# Stage 7: All 11 Compliance Frameworks + @media print HTML check
# ---------------------------------------------------------------------------
echo "[Stage 7/13] Generating reports across all 11 compliance frameworks..."
"$BIN" report "$SAMPLE_REPO" --no-git --framework soc2 --format markdown --org "Acme Corp" \
  --enterprise-config "$CLIENT_CFG" --receipt-out "$DEMO_OUT/receipt-soc2-md.json" \
  --out "$DEMO_OUT/soc2-report.md" > /dev/null
"$BIN" report "$SAMPLE_REPO" --no-git --framework soc2 --format html --org "Acme Corp" \
  --watermark "wm_demo_soc2_html" --out "$DEMO_OUT/soc2-report.html" > /dev/null
for fw in iso27001 pci-dss hipaa nist gdpr dora eu-cra fedramp owasp-asvs executive; do
  "$BIN" report "$SAMPLE_REPO" --no-git --framework "$fw" --format json --org "Acme Corp" \
    --watermark "wm_demo_${fw}" --out "$DEMO_OUT/${fw}-report.json" > /dev/null
done

python3 -c '
import json, sys
out = sys.argv[1]
soc2_md = open(f"{out}/soc2-report.md").read()
soc2_html = open(f"{out}/soc2-report.html").read()
assert "CC6.1" in soc2_md and "CC6.6" in soc2_md
assert "wm_demo_soc2_html" in soc2_html and "@media print" in soc2_html
for fw in ["iso27001", "pci-dss", "hipaa", "nist", "gdpr", "dora", "eu-cra", "fedramp", "owasp-asvs", "executive"]:
    doc = json.load(open(f"{out}/{fw}-report.json"))
    assert doc.get("framework", {}).get("id") == fw, (fw, doc.get("framework"))
    assert f"wm_demo_{fw}" in json.dumps(doc)
print("  OK: all 11 compliance frameworks generated with @media print CSS & watermarks")
' "$DEMO_OUT"

# ---------------------------------------------------------------------------
# Stage 8: Payments, Stripe-style HMAC-SHA256 webhook, replay dedup,
#          direct pay-per-scan checkout, invoice & refund credit note
# ---------------------------------------------------------------------------
echo "[Stage 8/13] Testing Mock sandbox checkout, HMAC webhook, replay dedup & refunds..."
python3 - "$SERVER_URL" "$ADMIN_KEY" "$WEBHOOK_SECRET" "$DEMO_OUT" <<'PYEOF'
import hashlib, hmac, json, sys, time, urllib.error, urllib.request

url, admin_key, wh_secret, out_dir = sys.argv[1:5]

def req(method, path, body=None, headers=None, raw_bytes=None):
    hdrs = {"Content-Type": "application/json"}
    if headers:
        hdrs.update(headers)
    data = raw_bytes if raw_bytes is not None else (json.dumps(body).encode() if body is not None else None)
    r = urllib.request.Request(f"{url}{path}", data=data, method=method, headers=hdrs)
    try:
        with urllib.request.urlopen(r, timeout=10) as resp:
            return resp.status, json.loads(resp.read().decode())
    except urllib.error.HTTPError as e:
        raw = e.read().decode()
        try:
            return e.code, json.loads(raw)
        except Exception:
            return e.code, {"raw": raw}

def sign_stripe(raw_body, secret, ts=None):
    ts = int(time.time()) if ts is None else ts
    signed = f"{ts}.".encode() + raw_body
    sig = hmac.new(secret.encode(), signed, hashlib.sha256).hexdigest()
    return f"t={ts},v1={sig}"

# Dedicated PayAsYouGo tenant for exact micro-USD escrow/payment checks.
st, pg = req("POST", "/v1/admin/tenants", {
    "name": "PayGo Demo Corp",
    "plan": "pay_as_you_go",
    "credits_micro_usd": 1000000,
    "max_seats": 1,
}, {"Authorization": f"Bearer {admin_key}"})
assert st in (200, 201), (st, pg)
pg_tid, pg_lic, pg_key = pg["tenant_id"], pg["license_id"], pg["api_key"]
auth = {"Authorization": f"Bearer {pg_key}"}

# (a) Wallet top-up checkout ($10.00 = 10_000_000 micro-USD)
st, co = req("POST", "/v1/payments/checkout", {
    "amount_micro_usd": 10000000,
    "currency": "USD",
}, {**auth, "Idempotency-Key": "demo-wallet-topup-001"})
assert st == 201 and co["status"] == "pending" and co["livemode"] is False, (st, co)
pid, ext_id = co["payment_id"], co["external_id"]

# (b) Deliver valid HMAC-SHA256 signed webhook -> settles + mints INV-YYYY-NNNNNN
evt_bytes = json.dumps({
    "id": "evt_demo_topup_001",
    "type": "checkout.session.completed",
    "livemode": False,
    "data": {"object": {"id": ext_id, "metadata": {"payment_id": pid}}},
}, separators=(",", ":")).encode()
sig_hdr = sign_stripe(evt_bytes, wh_secret)
st_wh, d_wh = req("POST", "/v1/webhooks/stripe", raw_bytes=evt_bytes, headers={"Stripe-Signature": sig_hdr})
assert st_wh == 200 and d_wh.get("deduplicated") is not True, (st_wh, d_wh)

# (c) Replay exact webhook -> deduplicated, no double credit
st_dup, d_dup = req("POST", "/v1/webhooks/stripe", raw_bytes=evt_bytes, headers={"Stripe-Signature": sig_hdr})
assert st_dup == 200 and d_dup.get("deduplicated") is True, (st_dup, d_dup)

# (d) Tampered webhook body -> 400 invalid_signature
tampered = evt_bytes.replace(b'"livemode":false', b'"livemode": false')
st_bad, d_bad = req("POST", "/v1/webhooks/stripe", raw_bytes=tampered, headers={"Stripe-Signature": sig_hdr})
assert st_bad == 400 and d_bad.get("code") == "invalid_signature", (st_bad, d_bad)

# (e) Check balance is $11.00 ($1 initial + $10 settled once) & invoice INV-YYYY-NNNNNN exists
_, usage = req("GET", "/v1/usage", headers=auth)
assert usage["credits_micro_usd"] == 11000000, usage
_, invs = req("GET", "/v1/invoices", headers=auth)
assert any(str(i.get("invoice_id", "")).startswith("INV-") for i in invs["invoices"]), invs

# (f) Direct pay-per-scan checkout + settle -> single-use ScanEntitlement
st_sc, sco = req("POST", "/v1/payments/scan-checkout", {
    "operation": "security_audit",
    "max_files": 20,
    "max_loc": 2000,
    "category_count": 4,
    "currency": "USD",
}, {**auth, "Idempotency-Key": "demo-direct-scan-001"})
assert st_sc == 201 and sco["status"] == "pending", (st_sc, sco)
sc_evt = json.dumps({
    "id": "evt_demo_scan_001",
    "type": "checkout.session.completed",
    "livemode": False,
    "data": {"object": {"id": sco["external_id"], "metadata": {"payment_id": sco["payment_id"]}}},
}, separators=(",", ":")).encode()
st_swh, _ = req("POST", "/v1/webhooks/stripe", raw_bytes=sc_evt, headers={"Stripe-Signature": sign_stripe(sc_evt, wh_secret)})
assert st_swh == 200
_, ents = req("GET", "/v1/payments/entitlements", headers=auth)
assert len(ents["entitlements"]) == 1 and ents["entitlements"][0]["used"] is False, ents

# (g) Partial refund ($2.00) -> CreditNote CN-YYYY-NNNNNN
st_rf, drf = req("POST", "/v1/payments/refund", {
    "payment_id": pid,
    "amount_micro": 2000000,
    "reason": "demo_partial_refund",
}, {**auth, "Idempotency-Key": "demo-refund-001"})
assert st_rf == 200 and drf["credit_note"]["credit_note_number"].startswith("CN-"), (st_rf, drf)
_, cns = req("GET", "/v1/credit-notes", headers=auth)
assert len(cns["credit_notes"]) == 1
_, hist = req("GET", "/v1/payments/history?limit=10", headers=auth)
assert hist["total"] == 2

with open(f"{out_dir}/paygo-tenant.json", "w") as f:
    json.dump({"tenant_id": pg_tid, "license_id": pg_lic, "api_key": pg_key}, f)
print("  OK: wallet top-up + INV-*, replay dedup, tampered sig 400, direct scan entitlement, refund CN-* verified")
PYEOF

# ---------------------------------------------------------------------------
# Stage 9: Escrow, cancel-refund once & overage billing (anti-free-scan)
# ---------------------------------------------------------------------------
echo "[Stage 9/13] Verifying upfront escrow, cancel grace refund & overage billing..."
python3 - "$SERVER_URL" "$BIN_SHA" "$RULE_MERKLE" "$DEMO_OUT/paygo-tenant.json" <<'PYEOF'
import json, sys, time, urllib.error, urllib.request
url, bin_sha, merkle, pg_path = sys.argv[1:5]
pg = json.load(open(pg_path))
lic_id, api_key = pg["license_id"], pg["api_key"]
fp = "paygo-escrow-device-001"
hdr = {"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"}

def req(method, path, body=None):
    data = json.dumps(body).encode() if body is not None else None
    r = urllib.request.Request(f"{url}{path}", data=data, method=method, headers=hdr)
    try:
        with urllib.request.urlopen(r, timeout=10) as resp:
            return resp.status, json.loads(resp.read().decode())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode())

def telemetry():
    return {
        "binary_sha256": bin_sha, "binary_path": "demo", "machine_fingerprint": fp,
        "tracer_pid": 0, "debugger_detected": False, "preload_detected": False,
        "suspicious_env_vars": [], "timing_anomaly": False,
        "rule_merkle_root": merkle, "integrity_ok": True, "findings": [],
        "strict_mode": False, "collected_at_epoch_s": int(time.time()),
    }

st, _ = req("POST", "/v1/license/activate", {"license_id": lic_id, "device_fingerprint": fp, "binary_sha256": bin_sha, "label": "paygo-box"})
assert st == 200
_, u0 = req("GET", "/v1/usage")
bal0 = u0["credits_micro_usd"]

# Authorize -> credits escrowed immediately
_, ch1 = req("POST", "/v1/auth/challenge", {"license_id": lic_id, "device_fingerprint": fp})
st_a1, p1 = req("POST", "/v1/scan/authorize", {
    "license_id": lic_id, "device_fingerprint": fp, "binary_sha256": bin_sha,
    "nonce": ch1["nonce"], "operation": "standard_scan",
    "estimated_files": 2, "estimated_loc": 200, "category_count": 1,
    "telemetry": telemetry(),
})
assert st_a1 == 200, p1
_, u1 = req("GET", "/v1/usage")
assert u1["credits_micro_usd"] == bal0 - p1["quoted_micro_usd"], (bal0, u1, p1)

# Cancel within grace window -> refunded once; second cancel rejected 409
st_c1, _ = req("POST", "/v1/scan/cancel", {"permit_id": p1["permit_id"]})
assert st_c1 == 200
_, u2 = req("GET", "/v1/usage")
assert u2["credits_micro_usd"] == bal0, (bal0, u2)
st_c2, _ = req("POST", "/v1/scan/cancel", {"permit_id": p1["permit_id"]})
assert st_c2 == 409, st_c2

# Under-reported estimate completed with higher actuals -> overage charged
_, ch2 = req("POST", "/v1/auth/challenge", {"license_id": lic_id, "device_fingerprint": fp})
st_a2, p2 = req("POST", "/v1/scan/authorize", {
    "license_id": lic_id, "device_fingerprint": fp, "binary_sha256": bin_sha,
    "nonce": ch2["nonce"], "operation": "standard_scan",
    "estimated_files": 0, "estimated_loc": 0, "category_count": 1,
    "telemetry": telemetry(),
})
assert st_a2 == 200
st_comp, rec = req("POST", "/v1/scan/complete", {
    "permit_id": p2["permit_id"], "findings_count": 1, "critical_count": 0, "high_count": 0,
    "actual_files": 50, "actual_loc": 5000, "duration_ms": 25,
    "report_sha256": "aa" * 32, "report_format": "json", "report_excerpt": "{}",
})
assert st_comp == 200 and rec["billed_micro_usd"] > p2["quoted_micro_usd"], (st_comp, rec, p2)
print(f"  OK: escrow deducted & refunded once, double-cancel 409, overage billed ({p2['quoted_micro_usd']} -> {rec['billed_micro_usd']} uUSD)")
PYEOF

# ---------------------------------------------------------------------------
# Stage 10: Ed25519 signing key rotation & /.well-known/jwks.json
# ---------------------------------------------------------------------------
echo "[Stage 10/13] Testing Ed25519 signing key rotation & JWKS grace window..."
python3 - "$SERVER_URL" "$ADMIN_KEY" "$DEMO_OUT/receipt-scan.json" "$BIN" "$PUBKEY" <<'PYEOF'
import json, subprocess, sys, urllib.request
url, admin_key, receipt_path, bin_path, old_pk = sys.argv[1:6]
with urllib.request.urlopen(f"{url}/.well-known/jwks.json", timeout=10) as r:
    jwks_before = json.loads(r.read().decode())
assert len(jwks_before["keys"]) == 1, jwks_before

rot_req = urllib.request.Request(
    f"{url}/v1/admin/keys/rotate",
    data=json.dumps({"grace_s": 3600}).encode(),
    method="POST",
    headers={"Authorization": f"Bearer {admin_key}", "Content-Type": "application/json"},
)
with urllib.request.urlopen(rot_req, timeout=10) as r:
    assert r.status == 200
    rot = json.loads(r.read().decode())

with urllib.request.urlopen(f"{url}/.well-known/jwks.json", timeout=10) as r:
    jwks_after = json.loads(r.read().decode())
assert len(jwks_after["keys"]) == 2, jwks_after
kids = {k["kid"] for k in jwks_after["keys"]}
assert len(kids) == 2

res = subprocess.run(
    [bin_path, "enterprise", "verify-receipt", "--receipt", receipt_path, "--server-pubkey", old_pk],
    capture_output=True, text=True, timeout=15, check=True,
)
assert json.loads(res.stdout)["valid"] is True
print(f"  OK: JWKS rotated 1 -> 2 active keys (grace window), old receipt still verified")
PYEOF

# ---------------------------------------------------------------------------
# Stage 11: Live Anti-Piracy & Anti-RE Attack Simulation
# ---------------------------------------------------------------------------
echo "[Stage 11/13] Running live Anti-Piracy & Anti-RE attack simulation..."
python3 - "$SERVER_URL" "$API_KEY" "$LICENSE_ID" "$DEVICE_FP" "$BIN_SHA" "$RULE_MERKLE" "$PUBKEY" "$ADMIN_KEY" "$BIN" "$SAMPLE_REPO" "$BAD_CFG" <<'PYEOF'
import json, subprocess, sys, time, urllib.error, urllib.request

url, api_key, lic_id, fp, bin_sha, merkle, pubkey, admin_key, bin_path, sample_repo, bad_cfg = sys.argv[1:12]

def post(path, body, token=None):
    data = json.dumps(body).encode()
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(f"{url}{path}", data=data, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        raw = e.read().decode()
        try:
            return e.code, json.loads(raw)
        except Exception:
            return e.code, {"raw": raw}

def mint_nonce():
    st, d = post("/v1/auth/challenge", {"license_id": lic_id, "device_fingerprint": fp}, api_key)
    assert st == 200, f"challenge failed: {st} {d}"
    return d["nonce"]

def good_telemetry(sha=bin_sha, **overrides):
    t = {
        "binary_sha256": sha,
        "binary_path": bin_path,
        "machine_fingerprint": fp,
        "tracer_pid": 0,
        "debugger_detected": False,
        "preload_detected": False,
        "suspicious_env_vars": [],
        "timing_anomaly": False,
        "rule_merkle_root": merkle,
        "integrity_ok": True,
        "findings": [],
        "strict_mode": False,
        "collected_at_epoch_s": int(time.time()),
    }
    t.update(overrides)
    return t

# (a) Tampered binary SHA-256 -> 403
bad_sha = "f" * 64
st, d = post("/v1/scan/authorize", {
    "license_id": lic_id, "device_fingerprint": fp, "binary_sha256": bad_sha,
    "nonce": mint_nonce(), "operation": "standard_scan",
    "estimated_files": 5, "estimated_loc": 100, "category_count": 2,
    "telemetry": good_telemetry(sha=bad_sha),
}, api_key)
assert st == 403, f"(a) tampered binary expected 403, got {st} {d}"
print("  [BLOCKED 403] (a) Tampered binary SHA-256 rejected")

# (b) Debugger telemetry -> 403
st, d = post("/v1/scan/authorize", {
    "license_id": lic_id, "device_fingerprint": fp, "binary_sha256": bin_sha,
    "nonce": mint_nonce(), "operation": "standard_scan",
    "estimated_files": 5, "estimated_loc": 100, "category_count": 2,
    "telemetry": good_telemetry(tracer_pid=4242, debugger_detected=True, integrity_ok=False),
}, api_key)
assert st == 403, f"(b) debugger telemetry expected 403, got {st} {d}"
print("  [BLOCKED 403] (b) Debugger telemetry rejected")

# (c) Seat cloning overflow (2nd seat allowed, 3rd distinct device -> 403)
st2, d2 = post("/v1/license/activate", {
    "license_id": lic_id, "device_fingerprint": "second-legit-seat-fp-002",
    "binary_sha256": bin_sha, "label": "ci-runner-2",
}, api_key)
assert st2 == 200, f"(c) 2nd seat expected 200, got {st2} {d2}"
st3, d3 = post("/v1/license/activate", {
    "license_id": lic_id, "device_fingerprint": "cloned-seat-fp-003",
    "binary_sha256": bin_sha, "label": "unauthorized-clone",
}, api_key)
assert st3 == 403, f"(c) 3rd seat overflow expected 403, got {st3} {d3}"
print("  [BLOCKED 403] (c) Seat cloning overflow (3rd device on 2-seat license) rejected")

# (d) Replayed challenge nonce -> 403
nonce = mint_nonce()
auth_body = {
    "license_id": lic_id, "device_fingerprint": fp, "binary_sha256": bin_sha,
    "nonce": nonce, "operation": "snippet",
    "estimated_files": 1, "estimated_loc": 20, "category_count": 1,
    "telemetry": good_telemetry(),
}
st_ok, d_ok = post("/v1/scan/authorize", auth_body, api_key)
assert st_ok == 200, f"(d) first nonce use expected 200, got {st_ok} {d_ok}"
st_rep, d_rep = post("/v1/scan/authorize", auth_body, api_key)
assert st_rep == 403, f"(d) replayed nonce expected 403, got {st_rep} {d_rep}"
print("  [BLOCKED 403] (d) Replayed challenge nonce rejected")

# (e) Wrong pinned server Ed25519 pubkey rejected client-side
wrong_pk = ("ab" * 32)
assert wrong_pk != pubkey
with open(bad_cfg, "w") as f:
    json.dump({
        "server_url": url,
        "server_public_key_hex": wrong_pk,
        "api_key": api_key,
        "license_id": lic_id,
        "tenant_id": "ignored",
        "strict_anti_re": False,
    }, f)
res = subprocess.run(
    [bin_path, "scan", sample_repo, "--no-git", "--enterprise-config", bad_cfg],
    capture_output=True, text=True, timeout=30
)
assert res.returncode != 0, "expected client rejection on wrong pubkey"
assert "signature" in res.stderr.lower() or "key" in res.stderr.lower(), res.stderr
print("  [BLOCKED CLI] (e) Wrong pinned server Ed25519 public key rejected client-side")

# (f) Revoked license -> 403
st_rev, d_rev = post("/v1/admin/licenses/revoke", {
    "license_id": lic_id, "reason": "demo-compromise-drill"
}, admin_key)
assert st_rev == 200, f"(f) revoke failed: {st_rev} {d_rev}"
st_after, d_after = post("/v1/auth/challenge", {"license_id": lic_id, "device_fingerprint": fp}, api_key)
assert st_after == 403, f"(f) revoked license expected 403, got {st_after} {d_after}"
print("  [BLOCKED 403] (f) Revoked license rejected")
PYEOF

# ---------------------------------------------------------------------------
# Stage 12: Verify ledger hash-chain, usage, invoice, auth-gated Prometheus & alerts
# ---------------------------------------------------------------------------
echo "[Stage 12/13] Verifying hash-chained ledger, usage, invoice, metrics & alerts..."
"$BIN" enterprise ledger --server "$SERVER_URL" --admin-key "$ADMIN_KEY" > "$DEMO_OUT/ledger.json"
"$BIN" enterprise usage --config "$CLIENT_CFG" > "$DEMO_OUT/usage.json"
"$BIN" enterprise invoice --config "$CLIENT_CFG" --out "$DEMO_OUT/invoice.json" > /dev/null
"$BIN" enterprise alerts --server "$SERVER_URL" --admin-key "$ADMIN_KEY" > "$DEMO_OUT/alerts.json"
curl -fsS -H "Authorization: Bearer $ADMIN_KEY" "$SERVER_URL/v1/metrics" > "$DEMO_OUT/metrics.prom"

python3 -c '
import json, sys
out = sys.argv[1]
ledger = json.load(open(f"{out}/ledger.json"))
usage = json.load(open(f"{out}/usage.json"))
inv = json.load(open(f"{out}/invoice.json"))
alerts = json.load(open(f"{out}/alerts.json"))
metrics = open(f"{out}/metrics.prom").read()
assert ledger["integrity_ok"] is True, ledger
assert ledger["entry_count"] >= 8, ledger
assert usage["total_scans_completed"] >= 3, usage
assert inv["ledger_integrity_ok"] is True, inv
alert_list = alerts.get("alerts", [])
assert len(alert_list) >= 4, f"expected >=4 alerts, got {len(alert_list)}"
assert "anvarea_ledger_integrity_ok 1" in metrics, metrics
cats = sorted({a.get("category", "") for a in alert_list})
print("  OK: ledger intact ({} entries), {} scans completed, {} alerts {}".format(ledger["entry_count"], usage["total_scans_completed"], len(alert_list), cats))
' "$DEMO_OUT"

# ---------------------------------------------------------------------------
# Stage 13: Live MCP JSON-RPC 2.0 stdio test + CLI support bundle
# ---------------------------------------------------------------------------
echo "[Stage 13/13] Testing live MCP JSON-RPC 2.0 stdio & support bundle..."
python3 - "$BIN" "$SAMPLE_REPO" "$CLIENT_CFG" "$API_KEY" "$DEMO_OUT" <<'PYEOF'
import json, os, subprocess, sys

bin_path, sample_repo, cfg_path, api_key, demo_out = sys.argv[1:6]
mcp_env = os.environ.copy()
mcp_env["ANVAREA_MCP_ALLOW_ROOTS"] = f"{demo_out}{os.pathsep}{sample_repo}"
proc = subprocess.Popen(
    [bin_path, "mcp"],
    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    text=True,
    env=mcp_env,
)
try:
    def send(msg):
        proc.stdin.write(json.dumps(msg) + "\n")
        proc.stdin.flush()

    def recv():
        line = proc.stdout.readline()
        assert line, "unexpected EOF from mcp server"
        return json.loads(line)

    send({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "demo", "version": "1.0"}}})
    init_r = recv()
    assert "result" in init_r, init_r

    send({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}})

    send({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
    tools_r = recv()
    tool_names = [t["name"] for t in tools_r["result"]["tools"]]
    assert len(tool_names) == 35, f"expected 35 tools, got {len(tool_names)}: {tool_names}"

    send({"jsonrpc": "2.0", "id": 3, "method": "resources/list", "params": {}})
    res_r = recv()
    assert len(res_r["result"]["resources"]) == 6, res_r

    send({"jsonrpc": "2.0", "id": 4, "method": "prompts/list", "params": {}})
    prm_r = recv()
    assert len(prm_r["result"]["prompts"]) == 7, prm_r

    def call_tool(cid, name, args):
        send({"jsonrpc": "2.0", "id": cid, "method": "tools/call", "params": {"name": name, "arguments": args}})
        r = recv()
        assert "result" in r and not r["result"].get("isError", False), f"{name} failed: {r}"
        return r["result"]["content"][0]["text"]

    cost = call_tool(5, "estimate_scan_cost", {"operation": "security_audit", "file_count": 12, "loc_estimate": 3500, "plan": "growth"})
    assert "micro_usd" in cost, cost
    fws = call_tool(6, "list_compliance_frameworks", {})
    assert "gdpr" in fws.lower() and "dora" in fws.lower(), fws[:200]
    ca = call_tool(7, "compliance_audit", {"path": sample_repo, "framework": "soc2"})
    assert "CC6.1" in ca, ca[:200]
    rep = call_tool(8, "generate_report", {"path": sample_repo, "framework": "executive", "format": "markdown", "watermark_id": "wm_mcp_demo"})
    assert "wm_mcp_demo" in rep, rep[:200]
    es = call_tool(9, "enterprise_status", {"config_path": cfg_path})
    assert api_key not in es, "API key leaked via MCP enterprise_status!"
    sb = call_tool(10, "support_bundle", {"config_path": cfg_path, "format": "json"})
    assert api_key not in sb, "API key leaked via MCP support_bundle!"

    print(f"  OK: MCP verified — {len(tool_names)} tools, 6 resources, 7 prompts, 6 live tool calls clean (zero secret leaks)")
finally:
    proc.stdin.close()
    proc.wait(timeout=10)
PYEOF

"$BIN" support-bundle --enterprise-config "$CLIENT_CFG" --format json --out "$DEMO_OUT/support-bundle.json" > /dev/null
"$BIN" support-bundle --enterprise-config "$CLIENT_CFG" --format markdown --out "$DEMO_OUT/support-bundle.md" > /dev/null
python3 -c '
import json, sys
out, api_key = sys.argv[1], sys.argv[2]
raw_j = open(f"{out}/support-bundle.json").read()
raw_m = open(f"{out}/support-bundle.md").read()
json.loads(raw_j)
assert api_key not in raw_j and api_key not in raw_m, "API key leaked in CLI support-bundle!"
print("  OK: CLI support-bundle (JSON + Markdown) sanitized & valid")
' "$DEMO_OUT" "$API_KEY"

echo
echo "=== ALL 13 DEMO STAGES PASSED ==="
echo "Generated demo artifacts saved in: $DEMO_OUT"
ls -1 "$DEMO_OUT"
