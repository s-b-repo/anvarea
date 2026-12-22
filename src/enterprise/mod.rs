pub mod client;
pub mod pricing;
pub mod server;
pub mod store;

pub use client::{
    admin_add_allowlist, admin_add_credits, admin_create_tenant, admin_get_ledger,
    admin_list_alerts, admin_revoke_license, verify_offline_license, verify_scan_receipt,
    ClientConfig, EnterpriseClient, ScanCompletionPayload, VerifiedScanSession,
};
pub use pricing::{
    estimate_scan_quote, format_micro_usd, format_signed_micro_usd, parse_usd_to_micro_usd,
    pricing_catalog, OperationSpec, PlanSpec, PlanTier, PricingCatalog, ScanOperation, ScanQuote,
    MICRO_USD_PER_USD,
};
pub use server::{serve_enterprise, EnterpriseServerHandle, ServerConfig};
pub use store::{
    verify_ledger_entries, AllowlistEntry, ArchivedReport, DeviceSeat, EnterpriseStore,
    InvoiceLineItem, LedgerEntry, LicenseRecord, SecurityAlert, SignedChallenge, SignedScanPermit,
    SignedScanReceipt, StoreError, TenantInvoice, TenantRecord,
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::anti_re::{collect_telemetry, current_binary_sha256, now_epoch_s};
    use crate::crypto::{ed25519_generate_keypair, random_hex, sha256_hex};
    use crate::enterprise::client::http_request_raw;
    use serde_json::json;
    use std::fs;
    use std::path::PathBuf;

    fn temp_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "anvarea-ent-test-{label}-{}",
            random_hex(6).unwrap()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn start_test_server(
        label: &str,
        strict_anti_re: bool,
        require_allowlist: bool,
    ) -> (EnterpriseServerHandle, PathBuf) {
        let dir = temp_dir(label);
        let handle = EnterpriseServerHandle::start(ServerConfig {
            bind_addr: "127.0.0.1:0".to_string(),
            data_dir: dir.clone(),
            admin_key: None,
            strict_anti_re,
            require_binary_allowlist: require_allowlist,
        })
        .unwrap();
        (handle, dir)
    }

    fn make_client_from_tenant(
        server: &EnterpriseServerHandle,
        tenant_resp: &serde_json::Value,
        server_pubkey_hex: &str,
        clock_state_path: Option<PathBuf>,
    ) -> EnterpriseClient {
        let cfg = ClientConfig {
            server_url: server.url(),
            server_public_key_hex: server_pubkey_hex.to_string(),
            api_key: tenant_resp["api_key"].as_str().unwrap().to_string(),
            license_id: tenant_resp["license_id"].as_str().unwrap().to_string(),
            tenant_id: tenant_resp["tenant_id"].as_str().unwrap().to_string(),
            strict_anti_re: false,
            clock_state_path,
        };
        EnterpriseClient::new(cfg).unwrap()
    }

    #[test]
    fn test_full_handshake_invoice_reports_metrics() {
        let (mut srv, dir) = start_test_server("handshake", false, true);
        let bin_sha = current_binary_sha256();
        admin_add_allowlist(&srv.url(), srv.admin_key(), &bin_sha, Some("test-bin")).unwrap();

        let created = admin_create_tenant(
            &srv.url(),
            srv.admin_key(),
            "Acme Security",
            PlanTier::PayAsYouGo,
            5_000_000, // $5.00
            2,
        )
        .unwrap();
        let clock_path = dir.join("clock.json");
        let client = make_client_from_tenant(&srv, &created, srv.public_key_hex(), Some(clock_path));

        // Save/load config roundtrip
        let cfg_path = dir.join("client.json");
        client.config().save(&cfg_path).unwrap();
        let reloaded = ClientConfig::load(&cfg_path).unwrap();
        assert_eq!(reloaded.tenant_id, client.config().tenant_id);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&cfg_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Health, pricing, quote
        let health = client.health().unwrap();
        assert_eq!(health["ok"], true);
        let pricing = client.fetch_pricing().unwrap();
        assert_eq!(pricing.plans.len(), 4);
        let quote = client
            .request_quote(PlanTier::PayAsYouGo, ScanOperation::SecurityAudit, 10, 1500, 2)
            .unwrap();
        assert!(quote.total_micro_usd > 0);

        // Activate seat + authorize + complete
        let act = client.activate_seat("dev-laptop").unwrap();
        assert_eq!(act["active_seats"], 1);
        let lic: LicenseRecord = serde_json::from_value(act["license"].clone()).unwrap();
        assert!(verify_offline_license(&lic, srv.public_key_hex(), now_epoch_s()).unwrap());

        let session = client
            .authorize_scan(ScanOperation::SecurityAudit, 10, 1500, 2)
            .unwrap();
        assert_eq!(session.session_key.as_ref().unwrap().len(), 32);
        assert!(session.watermark_id.starts_with("wm_") || !session.watermark_id.is_empty());

        let receipt = client
            .complete_scan(
                &session.permit.permit_id,
                &ScanCompletionPayload {
                    findings_count: 7,
                    critical_count: 1,
                    high_count: 3,
                    actual_files: 8,
                    actual_loc: 1200,
                    duration_ms: 42,
                    report_sha256: sha256_hex(b"report-content"),
                    report_format: "markdown".to_string(),
                    report_excerpt: "# Audit Summary".to_string(),
                },
            )
            .unwrap();
        assert!(receipt.billed_micro_usd > 0);
        assert!(receipt.billed_micro_usd <= session.permit.quoted_micro_usd);
        assert!(verify_scan_receipt(&receipt, srv.public_key_hex()).unwrap());

        // Remote receipt verification
        let remote_chk = client.verify_receipt_remote(&receipt).unwrap();
        assert_eq!(remote_chk["valid_signature"], true);
        assert_eq!(remote_chk["recorded_on_server"], true);

        // Mutated receipt fails verification
        let mut bad_receipt = receipt.clone();
        bad_receipt.billed_micro_usd += 1;
        assert!(!verify_scan_receipt(&bad_receipt, srv.public_key_hex()).unwrap());

        // Usage, invoice, reports, ledger, metrics
        let usage = client.usage().unwrap();
        assert_eq!(usage["total_scans_completed"], 1);
        let inv = client.invoice().unwrap();
        assert_eq!(inv["ledger_integrity_ok"], true);
        assert_eq!(inv["metered_scans_completed"], 1);
        assert_eq!(inv["total_scan_charges_micro_usd"], receipt.billed_micro_usd);

        let reports = client.list_reports().unwrap();
        assert_eq!(reports["count"], 1);
        let rep_id = reports["reports"][0]["report_id"].as_str().unwrap();
        let rep = client.get_report(rep_id).unwrap();
        assert_eq!(rep["report"]["findings_count"], 7);

        let ledger = admin_get_ledger(&srv.url(), srv.admin_key()).unwrap();
        assert_eq!(ledger["integrity_ok"], true);

        let (m_status, m_body) =
            http_request_raw(&srv.url(), "GET", "/v1/metrics", None, None).unwrap();
        assert_eq!(m_status, 200);
        let metrics_text = String::from_utf8(m_body).unwrap();
        assert!(metrics_text.contains("anvarea_scan_completions_total 1"));
        assert!(metrics_text.contains("anvarea_ledger_integrity_ok 1"));

        srv.stop();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_attack_scenarios_402_403_and_wrong_pubkey() {
        let (mut srv, dir) = start_test_server("attacks", false, true);
        let bin_sha = current_binary_sha256();
        admin_add_allowlist(&srv.url(), srv.admin_key(), &bin_sha, Some("official")).unwrap();

        // 1. Insufficient credits -> 402
        let poor = admin_create_tenant(
            &srv.url(),
            srv.admin_key(),
            "PoorOrg",
            PlanTier::PayAsYouGo,
            1_000, // $0.001 — not enough for StandardScan
            1,
        )
        .unwrap();
        let poor_client = make_client_from_tenant(&srv, &poor, srv.public_key_hex(), None);
        poor_client.activate_seat("box1").unwrap();
        let err_402 = poor_client
            .authorize_scan(ScanOperation::StandardScan, 10, 2000, 2)
            .err()
            .expect("expected 402");
        assert!(err_402.contains("402"), "got: {err_402}");

        // 2. Wrong pinned server public key -> client error
        let rich = admin_create_tenant(
            &srv.url(),
            srv.admin_key(),
            "RichOrg",
            PlanTier::PayAsYouGo,
            50_000_000,
            1,
        )
        .unwrap();
        let fake_kp = ed25519_generate_keypair().unwrap();
        let bad_pin_client = make_client_from_tenant(&srv, &rich, &fake_kp.public_hex(), None);
        let pin_err = bad_pin_client.activate_seat("box1").err().expect("pin error");
        assert!(pin_err.contains("signature") || pin_err.contains("pinned"), "got: {pin_err}");

        let api_key = rich["api_key"].as_str().unwrap();
        let lic_id = rich["license_id"].as_str().unwrap();
        let fp = collect_telemetry(false).machine_fingerprint;

        // 3. Seat overflow (2nd distinct device on 1-seat license) -> 403
        let (st_seat, _) = http_request_raw(
            &srv.url(),
            "POST",
            "/v1/license/activate",
            Some(api_key),
            Some(&json!({
                "license_id": lic_id,
                "device_fingerprint": "cloned-device-fp-002",
                "binary_sha256": bin_sha,
                "label": "clone"
            })),
        )
        .unwrap();
        assert_eq!(st_seat, 403);

        // Helper to mint a valid challenge nonce for raw attack calls
        let mint_nonce = |server_url: &str| -> String {
            let (st, body) = http_request_raw(
                server_url,
                "POST",
                "/v1/auth/challenge",
                Some(api_key),
                Some(&json!({
                    "license_id": lic_id,
                    "device_fingerprint": fp,
                })),
            )
            .unwrap();
            assert_eq!(st, 200);
            let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
            v["nonce"].as_str().unwrap().to_string()
        };

        // 4. Modified binary SHA-256 -> 403
        let n1 = mint_nonce(&srv.url());
        let tampered_bin = "deadbeef".repeat(8);
        let (st_bin, _) = http_request_raw(
            &srv.url(),
            "POST",
            "/v1/scan/authorize",
            Some(api_key),
            Some(&json!({
                "license_id": lic_id,
                "device_fingerprint": fp,
                "binary_sha256": tampered_bin,
                "nonce": n1,
                "operation": "standard_scan",
                "estimated_files": 5,
                "estimated_loc": 500,
                "telemetry": { "debugger_detected": false, "integrity_ok": true }
            })),
        )
        .unwrap();
        assert_eq!(st_bin, 403);

        // 5. Replayed nonce (reusing n1) -> 403
        let (st_replay, replay_body) = http_request_raw(
            &srv.url(),
            "POST",
            "/v1/scan/authorize",
            Some(api_key),
            Some(&json!({
                "license_id": lic_id,
                "device_fingerprint": fp,
                "binary_sha256": bin_sha,
                "nonce": n1,
                "operation": "standard_scan",
                "estimated_files": 5,
                "estimated_loc": 500,
                "telemetry": { "debugger_detected": false, "integrity_ok": true }
            })),
        )
        .unwrap();
        assert_eq!(st_replay, 403);
        assert!(String::from_utf8_lossy(&replay_body).contains("nonce_replay"));

        // 6. Debugger telemetry flag -> 403
        let n2 = mint_nonce(&srv.url());
        let (st_dbg, dbg_body) = http_request_raw(
            &srv.url(),
            "POST",
            "/v1/scan/authorize",
            Some(api_key),
            Some(&json!({
                "license_id": lic_id,
                "device_fingerprint": fp,
                "binary_sha256": bin_sha,
                "nonce": n2,
                "operation": "standard_scan",
                "estimated_files": 5,
                "estimated_loc": 500,
                "telemetry": { "debugger_detected": true }
            })),
        )
        .unwrap();
        assert_eq!(st_dbg, 403);
        assert!(String::from_utf8_lossy(&dbg_body).contains("debugger_detected"));

        // 7. Revoked license -> 403
        admin_revoke_license(&srv.url(), srv.admin_key(), lic_id, Some("chargeback")).unwrap();
        let good_client = make_client_from_tenant(&srv, &rich, srv.public_key_hex(), None);
        let rev_err = good_client
            .authorize_scan(ScanOperation::StandardScan, 1, 100, 1)
            .err()
            .expect("expected 403 revoked");
        assert!(rev_err.contains("403"), "got: {rev_err}");

        // 8. Malformed JSON -> 400 (no panic!)
        let (st_bad, _) = http_request_raw(
            &srv.url(),
            "POST",
            "/v1/quote",
            None,
            None,
        )
        .unwrap();
        assert_eq!(st_bad, 400);

        // 9. Unauthorized admin access -> 401
        let (st_unauth, _) =
            http_request_raw(&srv.url(), "GET", "/v1/admin/alerts", Some("bad"), None).unwrap();
        assert_eq!(st_unauth, 401);

        // Alerts recorded for all attacks
        let alerts = admin_list_alerts(&srv.url(), srv.admin_key()).unwrap();
        let cats: Vec<&str> = alerts["alerts"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|a| a["category"].as_str())
            .collect();
        assert!(cats.contains(&"seat_limit_exceeded"), "alerts: {cats:?}");
        assert!(cats.contains(&"binary_tamper"), "alerts: {cats:?}");
        assert!(cats.contains(&"nonce_replay"), "alerts: {cats:?}");
        assert!(cats.contains(&"debugger_detected"), "alerts: {cats:?}");
        assert!(cats.contains(&"revoked_license"), "alerts: {cats:?}");

        srv.stop();
        let _ = fs::remove_dir_all(&dir);
    }
}
