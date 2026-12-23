pub mod client;
pub mod payments;
pub mod pricing;
pub mod server;
pub mod store;
pub mod timezone;

pub use client::{
    admin_add_allowlist, admin_add_credits, admin_adjust_credits, admin_backup,
    admin_create_api_key, admin_create_tenant, admin_delete_tenant, admin_export_audit_ndjson,
    admin_get_ledger, admin_list_alerts, admin_list_allowlist, admin_list_seats,
    admin_list_tenants, admin_record_dispute, admin_remove_allowlist, admin_renew_license,
    admin_restore, admin_resume_tenant, admin_revoke_license, admin_revoke_seat,
    admin_rotate_admin_key, admin_rotate_signing_key, admin_suspend_tenant, admin_update_plan,
    check_config_permissions, send_signed_webhook_raw, verify_offline_license,
    verify_offline_license_with_grace, verify_scan_receipt, verify_scan_receipt_with_keys,
    verify_with_keyset, ClientConfig, CurrencyChoice, EnterpriseClient, ExtendedClientConfig,
    PinnedKey, ScanCompletionPayload, VerifiedScanSession,
};
pub use payments::{
    compute_gateway_charge_units, format_credit_note_number, format_sequential_invoice_number,
    validate_stripe_keys, verify_stripe_signature, AutoRechargeConfig, CheckoutRequest,
    CheckoutResponse, CreditNote, MockPaymentProvider, PaymentMode, PaymentProvider,
    PaymentPurpose, PaymentRecord, PaymentStatus, ProviderConfig, RefundRecord, RefundRequest,
    RefundResponse, ScanEntitlement, StripePaymentProvider, WebhookEventRecord,
    DEFAULT_WEBHOOK_TOLERANCE_S,
};
pub use pricing::{
    calculate_tax, estimate_scan_quote, format_micro_currency, format_micro_usd,
    format_signed_micro_currency, format_signed_micro_usd, gateway_minor_units_to_micro,
    micro_to_gateway_minor_units, parse_fx_rate, parse_usd_to_micro_usd, pricing_catalog,
    BillingAddress, BillingDefaults, Currency, OperationSpec, PlanSpec, PlanTier, PricingCatalog,
    RoundingMode, ScanOperation, ScanQuote, TaxBreakdown, TaxConfig, MICRO_USD_PER_USD,
};
pub use server::{
    serve_enterprise, serve_enterprise_with_options, EnterpriseServerHandle, ServerConfig,
    ServerOptions,
};
pub use store::{
    verify_ledger_entries, AllowlistEntry, AllowlistMeta, ApiKeyRecord, ArchivedReport,
    AuditContext, AuthPrincipal, DeviceSeat, EnterpriseStore, InvoiceLineItem, LedgerEntry,
    LicenseRecord, Role, SecurityAlert, SignedChallenge, SignedScanPermit, SignedScanReceipt,
    StoreError, TenantInvoice, TenantRecord,
};

pub use timezone::{currency_for_time_zone, local_time_zone};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::anti_re::{collect_telemetry, current_binary_sha256, now_epoch_s};
    use crate::crypto::{
        ed25519_generate_keypair, hex_encode, hmac_sha256, random_hex, sha256_hex,
    };
    use crate::enterprise::client::http_request_raw;
    use serde_json::json;
    use std::fs;
    use std::io::{Read, Write};
    use std::net::TcpStream;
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
        start_test_server_opts(
            label,
            strict_anti_re,
            require_allowlist,
            ServerOptions::default(),
        )
    }

    fn start_test_server_opts(
        label: &str,
        strict_anti_re: bool,
        require_allowlist: bool,
        opts: ServerOptions,
    ) -> (EnterpriseServerHandle, PathBuf) {
        let dir = temp_dir(label);
        let handle = EnterpriseServerHandle::start_with_options(
            ServerConfig {
                bind_addr: "127.0.0.1:0".to_string(),
                data_dir: dir.clone(),
                admin_key: None,
                strict_anti_re,
                require_binary_allowlist: require_allowlist,
            },
            opts,
        )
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
        let opts = ServerOptions {
            public_metrics: true,
            ..Default::default()
        };
        let (mut srv, dir) = start_test_server_opts("handshake", false, true, opts);
        let bin_sha = current_binary_sha256();
        admin_add_allowlist(&srv.url(), srv.admin_key(), &bin_sha, Some("test-bin")).unwrap();

        let created = admin_create_tenant(
            &srv.url(),
            srv.admin_key(),
            "Acme Security",
            PlanTier::PayAsYouGo,
            5_000_000,
            2,
        )
        .unwrap();
        let clock_path = dir.join("clock.json");
        let client =
            make_client_from_tenant(&srv, &created, srv.public_key_hex(), Some(clock_path));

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

        let health = client.health().unwrap();
        assert_eq!(health["ok"], true);
        let jwks = client.fetch_jwks().unwrap();
        assert_eq!(jwks["keys"].as_array().unwrap().len(), 1);
        let pricing = client.fetch_pricing().unwrap();
        assert_eq!(pricing.plans.len(), 4);
        let quote = client
            .request_quote(
                PlanTier::PayAsYouGo,
                ScanOperation::SecurityAudit,
                10,
                1500,
                2,
            )
            .unwrap();
        assert!(quote.total_micro_usd > 0);

        let act = client.activate_seat("dev-laptop").unwrap();
        assert_eq!(act["active_seats"], 1);
        let lic: LicenseRecord = serde_json::from_value(act["license"].clone()).unwrap();
        assert!(verify_offline_license(&lic, srv.public_key_hex(), now_epoch_s()).unwrap());

        let session = client
            .authorize_scan(ScanOperation::SecurityAudit, 10, 1500, 2)
            .unwrap();
        assert_eq!(session.session_key.as_ref().unwrap().len(), 32);
        assert!(!session.watermark_id.is_empty());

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

        let remote_chk = client.verify_receipt_remote(&receipt).unwrap();
        assert_eq!(remote_chk["valid_signature"], true);
        assert_eq!(remote_chk["recorded_on_server"], true);

        let mut bad_receipt = receipt.clone();
        bad_receipt.billed_micro_usd += 1;
        assert!(!verify_scan_receipt(&bad_receipt, srv.public_key_hex()).unwrap());

        let usage = client.usage().unwrap();
        assert_eq!(usage["total_scans_completed"], 1);
        let inv = client.invoice().unwrap();
        assert_eq!(inv["ledger_integrity_ok"], true);
        assert_eq!(inv["metered_scans_completed"], 1);
        assert_eq!(
            inv["total_scan_charges_micro_usd"],
            receipt.billed_micro_usd
        );
        assert!(inv["invoice_id"].as_str().unwrap().starts_with("INV-"));

        let reports = client.list_reports().unwrap();
        assert_eq!(reports["count"], 1);
        assert!(reports["reports"][0].get("report_excerpt").is_none());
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

        let poor = admin_create_tenant(
            &srv.url(),
            srv.admin_key(),
            "PoorOrg",
            PlanTier::PayAsYouGo,
            1_000,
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
        let pin_err = bad_pin_client.activate_seat("box1").expect_err("pin error");
        assert!(
            pin_err.contains("signature") || pin_err.contains("pinned"),
            "got: {pin_err}"
        );

        let api_key = rich["api_key"].as_str().unwrap();
        let lic_id = rich["license_id"].as_str().unwrap();
        let fp = collect_telemetry(false).machine_fingerprint;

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

        admin_revoke_license(&srv.url(), srv.admin_key(), lic_id, Some("chargeback")).unwrap();
        let good_client = make_client_from_tenant(&srv, &rich, srv.public_key_hex(), None);
        let rev_err = good_client
            .authorize_scan(ScanOperation::StandardScan, 1, 100, 1)
            .err()
            .expect("expected 403 revoked");
        assert!(rev_err.contains("403"), "got: {rev_err}");

        let (st_bad, _) = http_request_raw(&srv.url(), "POST", "/v1/quote", None, None).unwrap();
        assert_eq!(st_bad, 400);

        let (st_unauth, _) =
            http_request_raw(&srv.url(), "GET", "/v1/admin/alerts", Some("bad"), None).unwrap();
        assert_eq!(st_unauth, 401);

        // /v1/metrics is auth-gated by default now!
        let (st_metrics, _) =
            http_request_raw(&srv.url(), "GET", "/v1/metrics", None, None).unwrap();
        assert_eq!(st_metrics, 401);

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

    #[test]
    fn test_payments_webhook_entitlement_refund_dispute_and_autorecharge() {
        let wh_secret = "whsec_integration_test_secret_1234";
        let opts = ServerOptions {
            payment_provider: Some(ProviderConfig::Mock),
            webhook_secret_override: Some(wh_secret.to_string()),
            ..Default::default()
        };
        let (mut srv, dir) = start_test_server_opts("payments", false, false, opts);
        let tenant = admin_create_tenant(
            &srv.url(),
            srv.admin_key(),
            "PayCorp",
            PlanTier::PayAsYouGo,
            0,
            2,
        )
        .unwrap();
        let client = make_client_from_tenant(&srv, &tenant, srv.public_key_hex(), None);
        client.activate_seat("runner").unwrap();

        // 1. Wallet top-up checkout + signed webhook settlement + replay dedup
        let co = client
            .create_wallet_checkout(
                10_000_000,
                Currency::Usd,
                "https://example.com/ok",
                "https://example.com/cancel",
                Some("idem-wallet-1"),
            )
            .unwrap();
        let pay_id = co["payment_id"].as_str().unwrap();
        assert_eq!(co["status"], "pending");

        // Idempotent retry returns same payment_id
        let co_retry = client
            .create_wallet_checkout(
                10_000_000,
                Currency::Usd,
                "https://example.com/ok",
                "https://example.com/cancel",
                Some("idem-wallet-1"),
            )
            .unwrap();
        assert_eq!(co_retry["payment_id"], pay_id);

        let evt_body = serde_json::to_vec(&json!({
            "id": "evt_wallet_1",
            "type": "checkout.session.completed",
            "livemode": false,
            "data": { "object": { "id": co["external_id"], "metadata": { "payment_id": pay_id } } }
        }))
        .unwrap();
        let ts = now_epoch_s();
        let mut payload = format!("{ts}.").into_bytes();
        payload.extend_from_slice(&evt_body);
        let sig = format!(
            "t={ts},v1={}",
            hex_encode(&hmac_sha256(wh_secret.as_bytes(), &payload))
        );
        let (ws, wb) = send_signed_webhook_raw(&srv.url(), &sig, &evt_body).unwrap();
        assert_eq!(ws, 200, "{}", String::from_utf8_lossy(&wb));
        assert_eq!(client.usage().unwrap()["credits_micro_usd"], 10_000_000);

        // Duplicate webhook is deduplicated (no double credit!)
        let (ws2, wb2) = send_signed_webhook_raw(&srv.url(), &sig, &evt_body).unwrap();
        assert_eq!(ws2, 200);
        assert!(String::from_utf8_lossy(&wb2).contains("true"));
        assert_eq!(client.usage().unwrap()["credits_micro_usd"], 10_000_000);

        // Live-mode webhook against test server rejected
        let live_evt = serde_json::to_vec(&json!({
            "id": "evt_live_bad",
            "type": "checkout.session.completed",
            "livemode": true,
            "data": { "object": { "id": "cs_live_1" } }
        }))
        .unwrap();
        let mut lp = format!("{ts}.").into_bytes();
        lp.extend_from_slice(&live_evt);
        let lsig = format!(
            "t={ts},v1={}",
            hex_encode(&hmac_sha256(wh_secret.as_bytes(), &lp))
        );
        let (ls, _) = send_signed_webhook_raw(&srv.url(), &lsig, &live_evt).unwrap();
        assert_eq!(ls, 400);

        // 2. Direct pay-per-scan checkout -> entitlement -> authorize & complete
        let sco = client
            .create_scan_checkout(
                ScanOperation::StandardScan,
                10,
                2000,
                1,
                Currency::Usd,
                "https://example.com/ok",
                "https://example.com/cancel",
                Some("idem-scan-1"),
            )
            .unwrap();
        let spay_id = sco["payment_id"].as_str().unwrap();
        let sevt = serde_json::to_vec(&json!({
            "id": "evt_scan_1",
            "type": "checkout.session.completed",
            "livemode": false,
            "data": { "object": { "id": sco["external_id"], "metadata": { "payment_id": spay_id } } }
        }))
        .unwrap();
        let mut sp = format!("{ts}.").into_bytes();
        sp.extend_from_slice(&sevt);
        let ssig = format!(
            "t={ts},v1={}",
            hex_encode(&hmac_sha256(wh_secret.as_bytes(), &sp))
        );
        let (ss, _) = send_signed_webhook_raw(&srv.url(), &ssig, &sevt).unwrap();
        assert_eq!(ss, 200);
        let ents = client.list_entitlements().unwrap();
        let eid = ents["entitlements"][0]["entitlement_id"].as_str().unwrap();
        let sess = client
            .authorize_scan_with_entitlement(ScanOperation::StandardScan, 5, 1000, 1, Some(eid))
            .unwrap();
        let rcp = client
            .complete_scan(
                &sess.permit.permit_id,
                &ScanCompletionPayload {
                    findings_count: 1,
                    critical_count: 0,
                    high_count: 0,
                    actual_files: 5,
                    actual_loc: 1000,
                    duration_ms: 5,
                    report_sha256: sha256_hex(b"direct-scan"),
                    report_format: "json".to_string(),
                    report_excerpt: "{}".to_string(),
                },
            )
            .unwrap();
        assert!(verify_scan_receipt(&rcp, srv.public_key_hex()).unwrap());

        // 3. Partial refund creates credit note and claws back wallet balance
        let rf = client
            .request_refund(
                pay_id,
                Some(2_000_000),
                "requested_by_customer",
                Some("idem-ref-1"),
            )
            .unwrap();
        assert!(rf["credit_note"]["credit_note_number"]
            .as_str()
            .unwrap()
            .starts_with("CN-"));
        assert_eq!(client.usage().unwrap()["credits_micro_usd"], 8_000_000);

        // 4. Auto-recharge config & trigger
        client
            .set_auto_recharge(&json!({
                "enabled": true,
                "threshold_micro_usd": 10_000_000,
                "recharge_amount_micro_usd": 5_000_000,
                "max_monthly_micro_usd": 20_000_000,
                "payment_method_id": "pm_card_test_123"
            }))
            .unwrap();
        let ar = client.trigger_auto_recharge(Some("idem-ar-1")).unwrap();
        assert_eq!(ar["triggered"], true);
        assert_eq!(client.usage().unwrap()["credits_micro_usd"], 13_000_000);

        // 5. Dispute + chargeback lost suspends tenant & claws back
        admin_record_dispute(&srv.url(), srv.admin_key(), pay_id, Some("fraud"), None).unwrap();
        let lost =
            admin_record_dispute(&srv.url(), srv.admin_key(), pay_id, None, Some(false)).unwrap();
        assert_eq!(lost["status"], "chargeback_lost");
        assert!(client.usage().is_err());

        srv.stop();
        let _ = fs::remove_dir_all(&dir);
    }

    fn settle_by_webhook(srv: &EnterpriseServerHandle, secret: &str, payment: &serde_json::Value) {
        let pay_id = payment["payment_id"].as_str().unwrap();
        let body = serde_json::to_vec(&json!({
            "id": format!("evt_{pay_id}"),
            "type": "checkout.session.completed",
            "livemode": false,
            "data": { "object": { "id": payment["external_id"], "metadata": { "payment_id": pay_id } } }
        }))
        .unwrap();
        let ts = now_epoch_s();
        let mut signed = format!("{ts}.").into_bytes();
        signed.extend_from_slice(&body);
        let sig = format!(
            "t={ts},v1={}",
            hex_encode(&hmac_sha256(secret.as_bytes(), &signed))
        );
        let (status, resp) = send_signed_webhook_raw(&srv.url(), &sig, &body).unwrap();
        assert_eq!(status, 200, "{}", String::from_utf8_lossy(&resp));
    }

    #[test]
    fn foreign_currency_is_converted_and_refused_without_a_rate() {
        const SECRET: &str = "whsec_fx_test_secret_123456";
        let (ok, cancel) = ("https://example.com/ok", "https://example.com/no");
        let opts = ServerOptions {
            webhook_secret_override: Some(SECRET.to_string()),
            billing: BillingDefaults {
                currency: Currency::Jpy,
                tax: TaxConfig {
                    enabled: true,
                    rate_bps: 1_000,
                    ..Default::default()
                },
                fx_rates: vec![(Currency::Jpy, 150_000_000)],
            },
            ..Default::default()
        };
        let (mut srv, dir) = start_test_server_opts("fx", false, false, opts);
        let tenant =
            admin_create_tenant(&srv.url(), srv.admin_key(), "FxCo", PlanTier::Growth, 0, 1)
                .unwrap();
        let client = make_client_from_tenant(&srv, &tenant, srv.public_key_hex(), None);
        client.activate_seat("fx").unwrap();

        let err = client
            .create_wallet_checkout(10_000_000, Currency::Eur, ok, cancel, None)
            .unwrap_err();
        assert!(err.contains("exchange rate"), "{err}");

        // $10 of credit at 150 JPY/USD plus 10% tax is 1,650 yen, in the tenant default currency.
        let co = client
            .create_wallet_checkout(10_000_000, CurrencyChoice::TenantDefault, ok, cancel, None)
            .unwrap();
        assert_eq!(co["currency"], "JPY");
        assert_eq!(co["gateway_minor_units"], 1_650);
        settle_by_webhook(&srv, SECRET, &co);
        assert_eq!(client.usage().unwrap()["credits_micro_usd"], 10_000_000);

        // Refunding the whole payment reverses exactly the credit granted and the yen charged.
        let refund = client
            .request_refund(co["payment_id"].as_str().unwrap(), None, "test", None)
            .unwrap();
        assert_eq!(refund["refund"]["gateway_minor_units"], 1_650);
        assert_eq!(client.usage().unwrap()["credits_micro_usd"], 0);

        srv.stop();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn checkout_currency_follows_the_time_zone_when_a_rate_exists() {
        let opts = ServerOptions {
            billing: BillingDefaults {
                fx_rates: vec![(Currency::Zar, 18_500_000), (Currency::Eur, 920_000)],
                ..Default::default()
            },
            ..Default::default()
        };
        let (mut srv, dir) = start_test_server_opts("tz", false, false, opts);
        let tenant =
            admin_create_tenant(&srv.url(), srv.admin_key(), "TzCo", PlanTier::Growth, 0, 1)
                .unwrap();
        let client = make_client_from_tenant(&srv, &tenant, srv.public_key_hex(), None);
        let zone = |tz: &str| CurrencyChoice::FromTimeZone(tz.to_string());
        let (ok, cancel) = ("https://example.com/ok", "https://example.com/no");
        for (choice, currency, units) in [
            (zone("Africa/Johannesburg"), "ZAR", 18_500),
            (zone("Europe/Paris"), "EUR", 920),
            (zone("Asia/Tokyo"), "USD", 1_000), // no JPY rate configured
            (zone("UTC"), "USD", 1_000),
            (CurrencyChoice::Explicit(Currency::Eur), "EUR", 920),
        ] {
            let co = client
                .create_wallet_checkout(10_000_000, choice.clone(), ok, cancel, None)
                .unwrap();
            assert_eq!(co["currency"], currency, "{choice:?}");
            assert_eq!(co["gateway_minor_units"], units, "{choice:?}");
        }
        // Direct card charges are raised to the equivalent of $0.50, not to 0.50 rand.
        let co = client
            .create_scan_checkout(
                ScanOperation::Snippet,
                1,
                1,
                1,
                Currency::Zar,
                ok,
                cancel,
                None,
            )
            .unwrap();
        assert_eq!(co["gateway_minor_units"], 925);

        // A currency chosen by an admin beats the time zone.
        let path = format!(
            "/v1/admin/tenants/{}",
            tenant["tenant_id"].as_str().unwrap()
        );
        let (status, _) = http_request_raw(
            &srv.url(),
            "PATCH",
            &path,
            Some(srv.admin_key()),
            Some(&json!({ "currency": "EUR" })),
        )
        .unwrap();
        assert_eq!(status, 200);
        let co = client
            .create_wallet_checkout(10_000_000, zone("Africa/Johannesburg"), ok, cancel, None)
            .unwrap();
        assert_eq!(co["currency"], "EUR");

        srv.stop();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn auto_recharge_charges_the_taxed_total() {
        let opts = ServerOptions {
            billing: BillingDefaults {
                tax: TaxConfig {
                    enabled: true,
                    rate_bps: 2_000,
                    ..Default::default()
                },
                ..Default::default()
            },
            ..Default::default()
        };
        let (mut srv, dir) = start_test_server_opts("ar-tax", false, false, opts);
        let tenant =
            admin_create_tenant(&srv.url(), srv.admin_key(), "TaxCo", PlanTier::Growth, 0, 1)
                .unwrap();
        let client = make_client_from_tenant(&srv, &tenant, srv.public_key_hex(), None);
        client.activate_seat("ar").unwrap();
        client
            .set_auto_recharge(&json!({
                "enabled": true,
                "threshold_micro_usd": 10_000_000,
                "recharge_amount_micro_usd": 5_000_000,
                "max_monthly_micro_usd": 20_000_000,
                "payment_method_id": "pm_card_test_123"
            }))
            .unwrap();
        let ar = client.trigger_auto_recharge(None).unwrap();
        assert_eq!(ar["payment"]["total_micro"], 6_000_000);
        assert_eq!(ar["payment"]["gateway_minor_units"], 600);

        srv.stop();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_http_smuggling_rejected_and_rbac_lifecycle() {
        let (mut srv, dir) = start_test_server("smuggle", false, false);
        let addr = srv.addr();

        let send_raw = |raw: &[u8]| -> String {
            let mut s = TcpStream::connect(addr).unwrap();
            s.write_all(raw).unwrap();
            let mut buf = Vec::new();
            s.read_to_end(&mut buf).unwrap();
            String::from_utf8_lossy(&buf).into_owned()
        };

        // CL + TE together -> 400
        let r1 = send_raw(b"POST /v1/quote HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n{}");
        assert!(r1.starts_with("HTTP/1.1 400"), "got: {r1}");

        // Duplicate Content-Length -> 400
        let r2 = send_raw(b"POST /v1/quote HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{}");
        assert!(r2.starts_with("HTTP/1.1 400"), "got: {r2}");

        // Whitespace before colon -> 400
        let r3 = send_raw(b"GET /health HTTP/1.1\r\nHost : x\r\n\r\n");
        assert!(r3.starts_with("HTTP/1.1 400"), "got: {r3}");

        // Leading '+' in Content-Length -> 400
        let r4 = send_raw(b"POST /v1/quote HTTP/1.1\r\nHost: x\r\nContent-Length: +2\r\n\r\n{}");
        assert!(r4.starts_with("HTTP/1.1 400"), "got: {r4}");

        // RBAC: auditor can read ledger, cannot create tenant
        let aud = admin_create_api_key(
            &srv.url(),
            srv.admin_key(),
            None,
            "auditor",
            &[],
            "audit-ro",
            None,
        )
        .unwrap();
        let aud_key = aud["api_key"].as_str().unwrap();
        let (st_ok, _) =
            http_request_raw(&srv.url(), "GET", "/v1/admin/ledger", Some(aud_key), None).unwrap();
        assert_eq!(st_ok, 200);
        let (st_deny, _) = http_request_raw(
            &srv.url(),
            "POST",
            "/v1/admin/tenants",
            Some(aud_key),
            Some(&json!({"name": "Nope"})),
        )
        .unwrap();
        assert_eq!(st_deny, 403);

        // Allowlist add/list/remove
        let sha = "cc".repeat(32);
        admin_add_allowlist(&srv.url(), srv.admin_key(), &sha, Some("v1")).unwrap();
        assert_eq!(
            admin_list_allowlist(&srv.url(), srv.admin_key()).unwrap()["count"],
            1
        );
        admin_remove_allowlist(&srv.url(), srv.admin_key(), &sha).unwrap();
        assert_eq!(
            admin_list_allowlist(&srv.url(), srv.admin_key()).unwrap()["count"],
            0
        );

        srv.stop();
        let _ = fs::remove_dir_all(&dir);
    }
}
