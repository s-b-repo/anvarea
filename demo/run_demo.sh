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
SERVER_PID=""

mkdir -p "$DEMO_OUT"

cleanup() {
  if [[ -n "$SERVER_PID" ]] && kill -0 "$SERVER_PID" 2>/dev/null; then
    kill "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
  fi
  rm -rf "$DATA_DIR"
}
trap cleanup EXIT

# Locate compiled anvarea binary (or build debug if missing).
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
echo "[Stage 1/10] Binary integrity & Anti-RE telemetry..."
"$BIN" integrity --json > "$DEMO_OUT/integrity.json"
BIN_SHA="$(python3 -c '
import json, sys
d = json.load(open(sys.argv[1]))
assert d["integrity_ok"] is True, f"integrity_ok expected True, got {d}"
assert len(d["binary_sha256"]) == 64, "invalid binary_sha256"
assert len(d["rule_merkle_root"]) == 64, "invalid rule_merkle_root"
assert len(d["machine_fingerprint"]) == 64, "invalid machine_fingerprint"
print(d["binary_sha256"])
' "$DEMO_OUT/integrity.json")"
DEVICE_FP="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["machine_fingerprint"])' "$DEMO_OUT/integrity.json")"
echo "  OK: binary_sha256=${BIN_SHA:0:16}... device_fp=${DEVICE_FP:0:16}..."

# ---------------------------------------------------------------------------
# Stage 2: Start real Enterprise Server with --require-binary-allowlist
# ---------------------------------------------------------------------------
echo "[Stage 2/10] Starting live enterprise server (--require-binary-allowlist)..."
PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')"
SERVER_URL="http://127.0.0.1:$PORT"
"$BIN" server --bind "127.0.0.1:$PORT" --data-dir "$DATA_DIR" --require-binary-allowlist > "$SERVER_LOG" 2>&1 &
SERVER_PID=$!

for _ in $(seq 1 50); do
  if curl -fsS "$SERVER_URL/health" > "$DEMO_OUT/health.json" 2>/dev/null; then
    break
  fi
  if ! kill -0 "$SERVER_PID" 2>/dev/null; then
    echo "Server exited prematurely:"
    cat "$SERVER_LOG"
    exit 1
  fi
  sleep 0.1
done

curl -fsS "$SERVER_URL/health" > "$DEMO_OUT/health.json"
PUBKEY="$(awk -F': ' '/^Server Ed25519 public key: / {print $2; exit}' "$SERVER_LOG")"
ADMIN_KEY="$(awk -F': ' '/^Admin key: / {print $2; exit}' "$SERVER_LOG")"
python3 -c '
import json, sys
h = json.load(open(sys.argv[1]))
pub, adm = sys.argv[2], sys.argv[3]
assert h.get("ok") is True, h
assert len(pub) == 64, f"bad pubkey: {pub!r}"
assert len(adm) >= 16, f"bad admin key: {adm!r}"
' "$DEMO_OUT/health.json" "$PUBKEY" "$ADMIN_KEY"
echo "  OK: $SERVER_URL (pubkey=${PUBKEY:0:16}...)"

# ---------------------------------------------------------------------------
# Stage 3: Onboard tenant Acme Corp + register approved binary SHA-256
# ---------------------------------------------------------------------------
echo "[Stage 3/10] Onboarding tenant Acme Corp (Growth, \$50 credits, 2 seats) & allowlisting binary..."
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
echo "  OK: tenant=$TENANT_ID license=$LICENSE_ID"

# ---------------------------------------------------------------------------
# Stage 4: Quote pricing
# ---------------------------------------------------------------------------
echo "[Stage 4/10] Requesting live integer micro-USD pricing quotes..."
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
# Stage 5: Activate seat on client config
# ---------------------------------------------------------------------------
echo "[Stage 5/10] Activating hardware-bound seat & verifying redacted status..."
"$BIN" enterprise activate \
  --server "$SERVER_URL" \
  --api-key "$API_KEY" \
  --license-id "$LICENSE_ID" \
  --tenant-id "$TENANT_ID" \
  --server-pubkey "$PUBKEY" \
  --label "demo-workstation-1" \
  --config "$CLIENT_CFG" > "$DEMO_OUT/activate.json"

"$BIN" enterprise status --config "$CLIENT_CFG" > "$DEMO_OUT/status.json"
python3 -c '
import json, sys
act = json.load(open(sys.argv[1]))
st = json.load(open(sys.argv[2]))
api_key = sys.argv[3]
assert act["active_seats"] == 1, act
assert st["server_reachable"] is True, st
assert api_key not in open(sys.argv[2]).read(), "API key leaked in status output!"
' "$DEMO_OUT/activate.json" "$DEMO_OUT/status.json" "$API_KEY"
echo "  OK: seat active (1/2), config saved, API key redacted"

# ---------------------------------------------------------------------------
# Stage 6: Metered scan & security-audit + Ed25519 receipt verification
# ---------------------------------------------------------------------------
echo "[Stage 6/10] Running server-verified metered scan & security-audit..."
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
# Stage 7: Compliance reports (SOC 2, ISO 27001, Executive HTML & Markdown)
# ---------------------------------------------------------------------------
echo "[Stage 7/10] Generating SOC 2 Type II, ISO 27001 & Executive compliance reports..."
"$BIN" report "$SAMPLE_REPO" --no-git --framework soc2 --format markdown --org "Acme Corp" \
  --enterprise-config "$CLIENT_CFG" --receipt-out "$DEMO_OUT/receipt-soc2-md.json" \
  --out "$DEMO_OUT/soc2-report.md" > /dev/null
"$BIN" report "$SAMPLE_REPO" --no-git --framework soc2 --format html --org "Acme Corp" \
  --watermark "wm_demo_soc2_html" --out "$DEMO_OUT/soc2-report.html" > /dev/null
"$BIN" report "$SAMPLE_REPO" --no-git --framework iso27001 --format json --org "Acme Corp" \
  --watermark "wm_demo_iso_json" --out "$DEMO_OUT/iso27001-report.json" > /dev/null
"$BIN" report "$SAMPLE_REPO" --no-git --framework executive --format html --org "Acme Corp" \
  --watermark "wm_demo_exec_html" --out "$DEMO_OUT/executive-report.html" > /dev/null
"$BIN" report "$SAMPLE_REPO" --no-git --framework executive --format markdown --org "Acme Corp" \
  --watermark "wm_demo_exec_md" --out "$DEMO_OUT/executive-report.md" > /dev/null

python3 -c '
import json, sys
out = sys.argv[1]
soc2_md = open(f"{out}/soc2-report.md").read()
soc2_html = open(f"{out}/soc2-report.html").read()
iso_json = json.load(open(f"{out}/iso27001-report.json"))
exec_html = open(f"{out}/executive-report.html").read()
exec_md = open(f"{out}/executive-report.md").read()
assert "CC6.1" in soc2_md and "CC6.6" in soc2_md
assert "wm_demo_soc2_html" in soc2_html and "<html" in soc2_html.lower()
assert iso_json.get("framework", {}).get("id") == "iso27001", iso_json.get("framework")
assert "wm_demo_iso_json" in json.dumps(iso_json)
assert "wm_demo_exec_html" in exec_html
assert "wm_demo_exec_md" in exec_md
print("  OK: 5 compliance reports generated with valid control IDs & watermarks")
' "$DEMO_OUT"

# ---------------------------------------------------------------------------
# Stage 8: Live Anti-Piracy & Anti-RE Attack Simulation
# ---------------------------------------------------------------------------
echo "[Stage 8/10] Running live Anti-Piracy & Anti-RE attack simulation..."
python3 - "$SERVER_URL" "$API_KEY" "$LICENSE_ID" "$DEVICE_FP" "$BIN_SHA" "$PUBKEY" "$ADMIN_KEY" "$BIN" "$SAMPLE_REPO" "$BAD_CFG" <<'PYEOF'
import json, subprocess, sys, urllib.error, urllib.request

url, api_key, lic_id, fp, bin_sha, pubkey, admin_key, bin_path, sample_repo, bad_cfg = sys.argv[1:11]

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
        "rule_merkle_root": "0" * 64,
        "integrity_ok": True,
        "findings": [],
        "strict_mode": False,
        "collected_at_epoch_s": 0,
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
assert res.returncode != 0, f"(e) expected client rejection on wrong pubkey, got rc=0"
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
# Stage 9: Verify ledger hash-chain, usage, invoice, Prometheus metrics & alerts
# ---------------------------------------------------------------------------
echo "[Stage 9/10] Verifying hash-chained ledger, usage, invoice, metrics & alerts..."
"$BIN" enterprise ledger --server "$SERVER_URL" --admin-key "$ADMIN_KEY" > "$DEMO_OUT/ledger.json"
"$BIN" enterprise usage --config "$CLIENT_CFG" > "$DEMO_OUT/usage.json"
"$BIN" enterprise invoice --config "$CLIENT_CFG" --out "$DEMO_OUT/invoice.json" > /dev/null
"$BIN" enterprise alerts --server "$SERVER_URL" --admin-key "$ADMIN_KEY" > "$DEMO_OUT/alerts.json"
curl -fsS "$SERVER_URL/v1/metrics" > "$DEMO_OUT/metrics.prom"

python3 -c '
import json, sys
out = sys.argv[1]
ledger = json.load(open(f"{out}/ledger.json"))
usage = json.load(open(f"{out}/usage.json"))
inv = json.load(open(f"{out}/invoice.json"))
alerts = json.load(open(f"{out}/alerts.json"))
metrics = open(f"{out}/metrics.prom").read()
assert ledger["integrity_ok"] is True, ledger
assert ledger["entry_count"] >= 4, ledger
assert usage["total_scans_completed"] >= 3, usage
assert inv["ledger_integrity_ok"] is True, inv
alert_list = alerts.get("alerts", [])
assert len(alert_list) >= 4, f"expected >=4 alerts, got {len(alert_list)}"
assert "anvarea_ledger_integrity_ok 1" in metrics, metrics
cats = sorted({a.get("category", "") for a in alert_list})
print("  OK: ledger intact ({} entries), {} scans completed, {} alerts {}".format(ledger["entry_count"], usage["total_scans_completed"], len(alert_list), cats))
' "$DEMO_OUT"

# ---------------------------------------------------------------------------
# Stage 10: Live MCP JSON-RPC 2.0 stdio test (14 tools) + CLI support bundle
# ---------------------------------------------------------------------------
echo "[Stage 10/10] Testing live MCP JSON-RPC 2.0 stdio (14 tools) & support bundle..."
python3 - "$BIN" "$SAMPLE_REPO" "$CLIENT_CFG" "$API_KEY" <<'PYEOF'
import json, subprocess, sys

bin_path, sample_repo, cfg_path, api_key = sys.argv[1:5]
proc = subprocess.Popen(
    [bin_path, "mcp"],
    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    text=True,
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
    assert len(tool_names) == 14, f"expected 14 tools, got {len(tool_names)}: {tool_names}"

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
    ca = call_tool(6, "compliance_audit", {"path": sample_repo, "framework": "soc2"})
    assert "CC6.1" in ca, ca[:200]
    rep = call_tool(7, "generate_report", {"path": sample_repo, "framework": "executive", "format": "markdown", "watermark_id": "wm_mcp_demo"})
    assert "wm_mcp_demo" in rep, rep[:200]
    es = call_tool(8, "enterprise_status", {"config_path": cfg_path})
    assert api_key not in es, "API key leaked via MCP enterprise_status!"
    sb = call_tool(9, "support_bundle", {"config_path": cfg_path, "format": "json"})
    assert api_key not in sb, "API key leaked via MCP support_bundle!"

    print(f"  OK: MCP verified — 14 tools, 6 resources, 7 prompts, 5 live tool calls clean (zero secret leaks)")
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
echo "=== ALL 10 DEMO STAGES PASSED ==="
echo "Generated demo artifacts saved in: $DEMO_OUT"
ls -1 "$DEMO_OUT"
