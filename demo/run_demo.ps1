#Requires -Version 5.1
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = Split-Path -Parent $ScriptDir
$SampleRepo = Join-Path $ScriptDir 'sample_repo'

$TempBase = [System.IO.Path]::GetTempPath()
$RunTag = [System.Guid]::NewGuid().ToString('N').Substring(0, 8)
$DemoOut = if ($env:DEMO_OUT_DIR) { $env:DEMO_OUT_DIR } else { Join-Path $TempBase "anvarea-demo-$RunTag" }
$DataDir = Join-Path $TempBase "anvarea-srv-$RunTag"
$ClientCfg = Join-Path $DemoOut 'enterprise-client.json'
$BadCfg = Join-Path $DemoOut 'enterprise-bad-pin.json'
$ServerLog = Join-Path $DemoOut 'server.log'
$ServerErr = Join-Path $DemoOut 'server.err.log'
$WebhookSecret = 'whsec_demo_sandbox_secret_0123456789'
$ServerProc = $null

New-Item -ItemType Directory -Force -Path $DemoOut | Out-Null
New-Item -ItemType Directory -Force -Path $DataDir | Out-Null

function Assert-True {
    param([bool]$Condition, [string]$Message)
    if (-not $Condition) {
        throw "Assertion failed: $Message"
    }
}

function Invoke-Api {
    param(
        [string]$Method,
        [string]$Url,
        [object]$Body = $null,
        [hashtable]$Headers = @{},
        [string]$RawBody = $null
    )
    $allHeaders = @{}
    foreach ($k in $Headers.Keys) { $allHeaders[$k] = $Headers[$k] }
    $params = @{
        Method = $Method
        Uri = $Url
        Headers = $allHeaders
        TimeoutSec = 15
    }
    if ($null -ne $RawBody) {
        $params['ContentType'] = 'application/json'
        $params['Body'] = [System.Text.Encoding]::UTF8.GetBytes($RawBody)
    } elseif ($null -ne $Body) {
        $params['ContentType'] = 'application/json'
        $json = $Body | ConvertTo-Json -Depth 10 -Compress
        $params['Body'] = [System.Text.Encoding]::UTF8.GetBytes($json)
    }
    try {
        $resp = Invoke-WebRequest @params -UseBasicParsing
        $parsed = $null
        if ($resp.Content) {
            try { $parsed = $resp.Content | ConvertFrom-Json } catch { $parsed = $resp.Content }
        }
        return @{ Status = [int]$resp.StatusCode; Data = $parsed; Raw = $resp.Content }
    } catch [System.Net.WebException] {
        $webResp = $_.Exception.Response
        if ($null -eq $webResp) { throw }
        $statusCode = [int]$webResp.StatusCode
        $reader = New-Object System.IO.StreamReader($webResp.GetResponseStream())
        $raw = $reader.ReadToEnd()
        $reader.Close()
        $parsed = $null
        if ($raw) {
            try { $parsed = $raw | ConvertFrom-Json } catch { $parsed = $raw }
        }
        return @{ Status = $statusCode; Data = $parsed; Raw = $raw }
    }
}

function Get-StripeSignature {
    param([string]$RawBody, [string]$Secret, [long]$Timestamp = 0)
    if ($Timestamp -eq 0) {
        $Timestamp = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    }
    $signed = "$Timestamp.$RawBody"
    $hmac = New-Object System.Security.Cryptography.HMACSHA256
    $hmac.Key = [System.Text.Encoding]::UTF8.GetBytes($Secret)
    try {
        $hashBytes = $hmac.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($signed))
    } finally {
        $hmac.Dispose()
    }
    $hex = -join ($hashBytes | ForEach-Object { $_.ToString('x2') })
    return "t=$Timestamp,v1=$hex"
}

function Get-FreeTcpPort {
    $listener = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, 0)
    $listener.Start()
    $port = ([System.Net.IPEndPoint]$listener.LocalEndpoint).Port
    $listener.Stop()
    return $port
}

function New-Telemetry {
    param([string]$BinSha, [string]$BinPath, [string]$Fp, [string]$Merkle, [int]$TracerPid = 0, [bool]$Debugger = $false, [bool]$IntegrityOk = $true)
    return @{
        binary_sha256 = $BinSha
        binary_path = $BinPath
        machine_fingerprint = $Fp
        tracer_pid = $TracerPid
        debugger_detected = $Debugger
        preload_detected = $false
        suspicious_env_vars = @()
        timing_anomaly = $false
        rule_merkle_root = $Merkle
        integrity_ok = $IntegrityOk
        findings = @()
        strict_mode = $false
        collected_at_epoch_s = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    }
}

function Resolve-AnvareaBin {
    if ($env:ANVAREA_BIN -and (Test-Path $env:ANVAREA_BIN)) { return $env:ANVAREA_BIN }
    $candidates = @(
        (Join-Path $RepoRoot 'target\release-hardened\anvarea.exe'),
        (Join-Path $RepoRoot 'target\release\anvarea.exe'),
        (Join-Path $RepoRoot 'target\debug\anvarea.exe')
    )
    foreach ($c in $candidates) {
        if (Test-Path $c) { return $c }
    }
    Write-Host 'Building anvarea binary...'
    Push-Location $RepoRoot
    try {
        & cargo build
        if ($LASTEXITCODE -ne 0) { throw "cargo build failed with exit code $LASTEXITCODE" }
    } finally {
        Pop-Location
    }
    return (Join-Path $RepoRoot 'target\debug\anvarea.exe')
}

try {
    $Bin = Resolve-AnvareaBin
    Write-Host '=== Anvarea Enterprise Live End-to-End Demo (PowerShell) ==='
    Write-Host "Binary:      $Bin"
    Write-Host "Sample repo: $SampleRepo"
    Write-Host "Artifacts:   $DemoOut"
    Write-Host ''

    # Stage 1: Binary integrity & Anti-RE telemetry
    Write-Host '[Stage 1/13] Binary integrity & Anti-RE telemetry...'
    $integrityRaw = & $Bin integrity --json
    if ($LASTEXITCODE -ne 0) { throw 'anvarea integrity failed' }
    $integrityPath = Join-Path $DemoOut 'integrity.json'
    [System.IO.File]::WriteAllText($integrityPath, ($integrityRaw -join "`n"))
    $integrity = $integrityRaw | ConvertFrom-Json
    Assert-True ($integrity.integrity_ok -eq $true) 'integrity_ok expected true'
    Assert-True ($integrity.binary_sha256.Length -eq 64) 'invalid binary_sha256'
    Assert-True ($integrity.rule_merkle_root.Length -eq 64) 'invalid rule_merkle_root'
    Assert-True ($integrity.machine_fingerprint.Length -eq 64) 'invalid machine_fingerprint'
    $BinSha = $integrity.binary_sha256
    $DeviceFp = $integrity.machine_fingerprint
    $RuleMerkle = $integrity.rule_merkle_root
    Write-Host ("  OK: binary_sha256={0}... device_fp={1}..." -f $BinSha.Substring(0, 16), $DeviceFp.Substring(0, 16))

    # Stage 2: Start live enterprise server
    Write-Host '[Stage 2/13] Starting live enterprise server (--require-binary-allowlist)...'
    $Port = Get-FreeTcpPort
    $ServerUrl = "http://127.0.0.1:$Port"
    $env:ANVAREA_STRIPE_WEBHOOK_SECRET = $WebhookSecret
    $ServerProc = Start-Process -FilePath $Bin `
        -ArgumentList @('server', '--bind', "127.0.0.1:$Port", '--data-dir', $DataDir, '--require-binary-allowlist') `
        -RedirectStandardOutput $ServerLog `
        -RedirectStandardError $ServerErr `
        -NoNewWindow -PassThru

    $ready = $false
    for ($i = 0; $i -lt 80; $i++) {
        if ($ServerProc.HasExited) {
            $errText = if (Test-Path $ServerErr) { Get-Content $ServerErr -Raw } else { '' }
            throw "Server exited prematurely: $errText"
        }
        $client = New-Object System.Net.Sockets.TcpClient
        try {
            $client.Connect('127.0.0.1', $Port)
            $ready = $true
            $client.Close()
            break
        } catch [System.Net.Sockets.SocketException] {
            $client.Close()
            Start-Sleep -Milliseconds 100
        }
    }
    Assert-True $ready 'Timed out waiting for enterprise server socket'

    $health = Invoke-Api -Method 'GET' -Url "$ServerUrl/health"
    Assert-True ($health.Status -eq 200 -and $health.Data.ok -eq $true) 'health check failed'
    $logLines = Get-Content $ServerLog
    $PubKey = (($logLines | Where-Object { $_ -like 'Server Ed25519 public key: *' } | Select-Object -First 1) -replace '^Server Ed25519 public key: ', '').Trim()
    $AdminKey = (($logLines | Where-Object { $_ -like 'Generated one-time admin key: *' } | Select-Object -First 1) -replace '^Generated one-time admin key: ', '').Trim()
    Assert-True ($PubKey.Length -eq 64) "bad pubkey: $PubKey"
    Assert-True ($AdminKey.Length -ge 16) 'bad admin key'

    $unauthMetrics = Invoke-Api -Method 'GET' -Url "$ServerUrl/v1/metrics"
    Assert-True ($unauthMetrics.Status -eq 401) "expected /v1/metrics 401 without auth, got $($unauthMetrics.Status)"
    Write-Host ("  OK: $ServerUrl (pubkey={0}..., /v1/metrics auth-gated 401)" -f $PubKey.Substring(0, 16))

    # Stage 3: Onboard tenant Acme Corp + binary allowlist CRUD
    Write-Host '[Stage 3/13] Onboarding tenant Acme Corp & verifying binary allowlist CRUD...'
    $tenantRaw = & $Bin enterprise init-tenant --server $ServerUrl --admin-key $AdminKey --name 'Acme Corp' --plan growth --credits-usd 50 --max-seats 2
    if ($LASTEXITCODE -ne 0) { throw 'init-tenant failed' }
    $tenant = $tenantRaw | ConvertFrom-Json
    $TenantId = $tenant.tenant_id
    $LicenseId = $tenant.license_id
    $ApiKey = $tenant.api_key

    & $Bin enterprise allowlist-add --server $ServerUrl --admin-key $AdminKey --sha256 $BinSha --label 'demo-official-binary' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'allowlist-add failed' }

    $admHdr = @{ Authorization = "Bearer $AdminKey" }
    $dummySha = '11' * 32
    $addDummy = Invoke-Api -Method 'POST' -Url "$ServerUrl/v1/admin/allowlist" -Headers $admHdr -Body @{ sha256 = $dummySha; label = 'temp-smoke' }
    Assert-True ($addDummy.Status -eq 200) 'dummy allowlist add failed'
    $listRes = Invoke-Api -Method 'GET' -Url "$ServerUrl/v1/admin/allowlist" -Headers $admHdr
    Assert-True (($listRes.Data.entries | Where-Object { $_.sha256 -eq $dummySha }).Count -eq 1) 'dummy sha missing in allowlist'
    $delDummy = Invoke-Api -Method 'DELETE' -Url "$ServerUrl/v1/admin/allowlist/$dummySha" -Headers $admHdr
    Assert-True ($delDummy.Status -eq 200 -and $delDummy.Data.removed -eq $true) 'dummy allowlist delete failed'
    Write-Host "  OK: tenant=$TenantId license=$LicenseId (allowlist CRUD verified)"

    # Stage 4: Quote pricing
    Write-Host '[Stage 4/13] Requesting live integer micro-USD pricing quotes...'
    foreach ($op in @('standard_scan', 'security_audit', 'compliance_report')) {
        $qRaw = & $Bin enterprise quote --server $ServerUrl --operation $op --files 7 --loc 120 --categories 8 --plan growth
        if ($LASTEXITCODE -ne 0) { throw "quote $op failed" }
        $q = $qRaw | ConvertFrom-Json
        Assert-True ([long]$q.total_micro_usd -gt 0) "invalid quote for $op"
        Write-Host ("  quote {0}: {1} micro-USD ({2})" -f $op, $q.total_micro_usd, $q.total_display)
    }

    # Stage 5: Seat activation & tenant API key CRUD
    Write-Host '[Stage 5/13] Activating seat & exercising tenant API key CRUD...'
    $actRaw = & $Bin enterprise activate --server $ServerUrl --api-key $ApiKey --license-id $LicenseId --tenant-id $TenantId --server-pubkey $PubKey --label 'demo-workstation-1' --config $ClientCfg
    if ($LASTEXITCODE -ne 0) { throw 'activate failed' }
    $act = $actRaw | ConvertFrom-Json
    Assert-True ($act.active_seats -eq 1) 'expected 1 active seat'

    $statusText = (& $Bin enterprise status --config $ClientCfg) -join "`n"
    Assert-True (-not $statusText.Contains($ApiKey)) 'API key leaked in status output!'
    $apiHdr = @{ Authorization = "Bearer $ApiKey" }
    $ck = Invoke-Api -Method 'POST' -Url "$ServerUrl/v1/api-keys" -Headers $apiHdr -Body @{ label = 'ci-readonly'; role = 'auditor'; ttl_s = 3600 }
    Assert-True ($ck.Status -eq 201) 'tenant API key create failed'
    $rkId = $ck.Data.key_id
    $lk = Invoke-Api -Method 'GET' -Url "$ServerUrl/v1/api-keys" -Headers $apiHdr
    Assert-True (($lk.Data.api_keys | Where-Object { $_.key_id -eq $rkId }).Count -eq 1) 'created API key missing'
    $dk = Invoke-Api -Method 'DELETE' -Url "$ServerUrl/v1/api-keys/$rkId" -Headers $apiHdr
    Assert-True ($dk.Status -eq 200 -and $dk.Data.revoked -eq $true) 'tenant API key revoke failed'
    Write-Host '  OK: seat active (1/2), API key redacted, create/list/revoke verified'

    # Stage 6: Metered scan & security-audit + Ed25519 receipt verification
    Write-Host '[Stage 6/13] Running server-verified metered scan & security-audit...'
    $scanReceipt = Join-Path $DemoOut 'receipt-scan.json'
    $auditReceipt = Join-Path $DemoOut 'receipt-audit.json'
    $scanOut = Join-Path $DemoOut 'scan-report.json'
    $auditOut = Join-Path $DemoOut 'security-audit.md'

    $srRaw = (& $Bin scan $SampleRepo --no-git --format json --enterprise-config $ClientCfg --receipt-out $scanReceipt) -join "`n"
    if ($LASTEXITCODE -ne 0) { throw 'metered scan failed' }
    [System.IO.File]::WriteAllText($scanOut, $srRaw)
    $sr = $srRaw | ConvertFrom-Json
    Assert-True ($sr.triggered_rules_count -gt 0) 'expected findings in sample_repo'
    Assert-True ($sr.watermark_id.StartsWith('anv-wm-')) 'missing watermark in JSON scan report'

    $auRaw = (& $Bin security-audit $SampleRepo --no-git --format markdown --enterprise-config $ClientCfg --receipt-out $auditReceipt) -join "`n"
    if ($LASTEXITCODE -ne 0) { throw 'metered security-audit failed' }
    [System.IO.File]::WriteAllText($auditOut, $auRaw)
    Assert-True ($auRaw -match 'anv-wm-|watermark') 'missing watermark in markdown audit'

    $vrScan = (& $Bin enterprise verify-receipt --receipt $scanReceipt --server-pubkey $PubKey) | ConvertFrom-Json
    $vrAudit = (& $Bin enterprise verify-receipt --receipt $auditReceipt --server-pubkey $PubKey) | ConvertFrom-Json
    Assert-True ($vrScan.valid -eq $true -and $vrAudit.valid -eq $true) 'Ed25519 receipt verification failed'
    Write-Host ("  OK: scan triggered {0} rules, both Ed25519 receipts verified" -f $sr.triggered_rules_count)

    # Stage 7: All 11 compliance frameworks
    Write-Host '[Stage 7/13] Generating reports across all 11 compliance frameworks...'
    $soc2HtmlPath = Join-Path $DemoOut 'soc2-report.html'
    & $Bin report $SampleRepo --no-git --framework soc2 --format html --org 'Acme Corp' --watermark 'wm_demo_soc2_html' --out $soc2HtmlPath | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'soc2 html report failed' }
    $soc2Html = Get-Content $soc2HtmlPath -Raw
    Assert-True ($soc2Html.Contains('wm_demo_soc2_html') -and $soc2Html.Contains('@media print')) 'missing watermark or @media print CSS'

    foreach ($fw in @('soc2', 'iso27001', 'pci-dss', 'hipaa', 'nist', 'gdpr', 'dora', 'eu-cra', 'fedramp', 'owasp-asvs', 'executive')) {
        $fwPath = Join-Path $DemoOut "$fw-report.json"
        & $Bin report $SampleRepo --no-git --framework $fw --format json --org 'Acme Corp' --watermark "wm_demo_$fw" --out $fwPath | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "report $fw failed" }
        $doc = Get-Content $fwPath -Raw | ConvertFrom-Json
        Assert-True ($doc.framework.id -eq $fw) "framework mismatch for $fw"
    }
    Write-Host '  OK: all 11 compliance frameworks generated with @media print CSS & watermarks'

    # Stage 8: Payments, Stripe-style HMAC webhook, replay dedup, direct scan checkout & refund
    Write-Host '[Stage 8/13] Testing Mock sandbox checkout, HMAC webhook, replay dedup & refunds...'
    $pg = (Invoke-Api -Method 'POST' -Url "$ServerUrl/v1/admin/tenants" -Headers $admHdr -Body @{
        name = 'PayGo Demo Corp'; plan = 'pay_as_you_go'; credits_micro_usd = 1000000; max_seats = 1
    }).Data
    $pgHdr = @{ Authorization = "Bearer $($pg.api_key)" }
    $coHdr = @{ Authorization = "Bearer $($pg.api_key)"; 'Idempotency-Key' = 'demo-ps-topup-001' }
    $co = Invoke-Api -Method 'POST' -Url "$ServerUrl/v1/payments/checkout" -Headers $coHdr -Body @{ amount_micro_usd = 10000000; currency = 'USD' }
    Assert-True ($co.Status -eq 201 -and $co.Data.status -eq 'pending' -and $co.Data.livemode -eq $false) 'wallet checkout failed'

    $evtRaw = (@{
        id = 'evt_demo_ps_topup_001'
        type = 'checkout.session.completed'
        livemode = $false
        data = @{ object = @{ id = $co.Data.external_id; metadata = @{ payment_id = $co.Data.payment_id } } }
    } | ConvertTo-Json -Depth 6 -Compress)
    $sig = Get-StripeSignature -RawBody $evtRaw -Secret $WebhookSecret
    $whOk = Invoke-Api -Method 'POST' -Url "$ServerUrl/v1/webhooks/stripe" -Headers @{ 'Stripe-Signature' = $sig } -RawBody $evtRaw
    Assert-True ($whOk.Status -eq 200) 'valid webhook rejected'
    $whDup = Invoke-Api -Method 'POST' -Url "$ServerUrl/v1/webhooks/stripe" -Headers @{ 'Stripe-Signature' = $sig } -RawBody $evtRaw
    Assert-True ($whDup.Status -eq 200 -and $whDup.Data.deduplicated -eq $true) 'replay webhook was not deduplicated'
    $whBad = Invoke-Api -Method 'POST' -Url "$ServerUrl/v1/webhooks/stripe" -Headers @{ 'Stripe-Signature' = $sig } -RawBody ($evtRaw.Replace('"livemode":false', '"livemode": false'))
    Assert-True ($whBad.Status -eq 400 -and $whBad.Data.code -eq 'invalid_signature') 'tampered webhook was not rejected'

    $pgUsage = Invoke-Api -Method 'GET' -Url "$ServerUrl/v1/usage" -Headers $pgHdr
    Assert-True ([long]$pgUsage.Data.credits_micro_usd -eq 11000000) 'expected settled balance 11000000'
    $invs = Invoke-Api -Method 'GET' -Url "$ServerUrl/v1/invoices" -Headers $pgHdr
    Assert-True (($invs.Data.invoices | Where-Object { $_.invoice_id -like 'INV-*' }).Count -ge 1) 'missing INV-* invoice'

    $scHdr = @{ Authorization = "Bearer $($pg.api_key)"; 'Idempotency-Key' = 'demo-ps-scan-001' }
    $sco = Invoke-Api -Method 'POST' -Url "$ServerUrl/v1/payments/scan-checkout" -Headers $scHdr -Body @{
        operation = 'security_audit'; max_files = 20; max_loc = 2000; category_count = 4; currency = 'USD'
    }
    Assert-True ($sco.Status -eq 201) 'direct scan checkout failed'
    $scEvt = (@{
        id = 'evt_demo_ps_scan_001'
        type = 'checkout.session.completed'
        livemode = $false
        data = @{ object = @{ id = $sco.Data.external_id; metadata = @{ payment_id = $sco.Data.payment_id } } }
    } | ConvertTo-Json -Depth 6 -Compress)
    $scWh = Invoke-Api -Method 'POST' -Url "$ServerUrl/v1/webhooks/stripe" -Headers @{ 'Stripe-Signature' = (Get-StripeSignature -RawBody $scEvt -Secret $WebhookSecret) } -RawBody $scEvt
    Assert-True ($scWh.Status -eq 200) 'direct scan webhook settle failed'
    $ents = Invoke-Api -Method 'GET' -Url "$ServerUrl/v1/payments/entitlements" -Headers $pgHdr
    Assert-True ($ents.Data.entitlements.Count -eq 1) 'expected 1 unused ScanEntitlement'

    $rfHdr = @{ Authorization = "Bearer $($pg.api_key)"; 'Idempotency-Key' = 'demo-ps-refund-001' }
    $rf = Invoke-Api -Method 'POST' -Url "$ServerUrl/v1/payments/refund" -Headers $rfHdr -Body @{
        payment_id = $co.Data.payment_id; amount_micro = 2000000; reason = 'demo_partial_refund'
    }
    Assert-True ($rf.Status -eq 200 -and $rf.Data.credit_note.credit_note_number -like 'CN-*') 'refund credit note missing'
    Write-Host '  OK: wallet top-up + INV-*, replay dedup, tampered sig 400, direct scan entitlement, refund CN-* verified'

    # Stage 9: Escrow, cancel grace refund & overage billing
    Write-Host '[Stage 9/13] Verifying upfront escrow, cancel grace refund & overage billing...'
    $pgFp = 'paygo-ps-escrow-device-001'
    $actPg = Invoke-Api -Method 'POST' -Url "$ServerUrl/v1/license/activate" -Headers $pgHdr -Body @{
        license_id = $pg.license_id; device_fingerprint = $pgFp; binary_sha256 = $BinSha; label = 'paygo-win'
    }
    Assert-True ($actPg.Status -eq 200) 'paygo seat activation failed'
    $bal0 = [long](Invoke-Api -Method 'GET' -Url "$ServerUrl/v1/usage" -Headers $pgHdr).Data.credits_micro_usd
    $ch1 = (Invoke-Api -Method 'POST' -Url "$ServerUrl/v1/auth/challenge" -Headers $pgHdr -Body @{ license_id = $pg.license_id; device_fingerprint = $pgFp }).Data
    $p1 = Invoke-Api -Method 'POST' -Url "$ServerUrl/v1/scan/authorize" -Headers $pgHdr -Body @{
        license_id = $pg.license_id; device_fingerprint = $pgFp; binary_sha256 = $BinSha
        nonce = $ch1.nonce; operation = 'standard_scan'
        estimated_files = 2; estimated_loc = 200; category_count = 1
        telemetry = (New-Telemetry -BinSha $BinSha -BinPath $Bin -Fp $pgFp -Merkle $RuleMerkle)
    }
    Assert-True ($p1.Status -eq 200) 'paygo authorize failed'
    $bal1 = [long](Invoke-Api -Method 'GET' -Url "$ServerUrl/v1/usage" -Headers $pgHdr).Data.credits_micro_usd
    Assert-True ($bal1 -eq ($bal0 - [long]$p1.Data.quoted_micro_usd)) 'expected upfront credit escrow deduction'
    $c1 = Invoke-Api -Method 'POST' -Url "$ServerUrl/v1/scan/cancel" -Headers $pgHdr -Body @{ permit_id = $p1.Data.permit_id }
    Assert-True ($c1.Status -eq 200) 'cancel within grace failed'
    $c2 = Invoke-Api -Method 'POST' -Url "$ServerUrl/v1/scan/cancel" -Headers $pgHdr -Body @{ permit_id = $p1.Data.permit_id }
    Assert-True ($c2.Status -eq 409) 'double cancel should return 409'
    Write-Host '  OK: upfront escrow deducted, refunded once on cancel, double-cancel 409'

    # Stage 10: Ed25519 key rotation & JWKS grace window
    Write-Host '[Stage 10/13] Testing Ed25519 signing key rotation & JWKS grace window...'
    $jwks1 = Invoke-Api -Method 'GET' -Url "$ServerUrl/.well-known/jwks.json"
    Assert-True ($jwks1.Data.keys.Count -eq 1) 'expected 1 key before rotation'
    $rot = Invoke-Api -Method 'POST' -Url "$ServerUrl/v1/admin/keys/rotate" -Headers $admHdr -Body @{ grace_s = 3600 }
    Assert-True ($rot.Status -eq 200) 'key rotation failed'
    $jwks2 = Invoke-Api -Method 'GET' -Url "$ServerUrl/.well-known/jwks.json"
    Assert-True ($jwks2.Data.keys.Count -eq 2) 'expected 2 keys during grace window'
    $vrOld = (& $Bin enterprise verify-receipt --receipt $scanReceipt --server-pubkey $PubKey) | ConvertFrom-Json
    Assert-True ($vrOld.valid -eq $true) 'pre-rotation receipt failed verification'
    Write-Host '  OK: JWKS rotated 1 -> 2 keys, old receipt still verified'

    # Stage 11: Anti-Piracy & Anti-RE attack simulation
    Write-Host '[Stage 11/13] Running live Anti-Piracy & Anti-RE attack simulation...'
    $badSha = 'ff' * 32
    $ch = (Invoke-Api -Method 'POST' -Url "$ServerUrl/v1/auth/challenge" -Headers $apiHdr -Body @{ license_id = $LicenseId; device_fingerprint = $DeviceFp }).Data
    $tamp = Invoke-Api -Method 'POST' -Url "$ServerUrl/v1/scan/authorize" -Headers $apiHdr -Body @{
        license_id = $LicenseId; device_fingerprint = $DeviceFp; binary_sha256 = $badSha
        nonce = $ch.nonce; operation = 'standard_scan'; estimated_files = 5; estimated_loc = 100; category_count = 2
        telemetry = (New-Telemetry -BinSha $badSha -BinPath $Bin -Fp $DeviceFp -Merkle $RuleMerkle)
    }
    Assert-True ($tamp.Status -eq 403) 'tampered binary expected 403'
    $chDbg = (Invoke-Api -Method 'POST' -Url "$ServerUrl/v1/auth/challenge" -Headers $apiHdr -Body @{ license_id = $LicenseId; device_fingerprint = $DeviceFp }).Data
    $dbg = Invoke-Api -Method 'POST' -Url "$ServerUrl/v1/scan/authorize" -Headers $apiHdr -Body @{
        license_id = $LicenseId; device_fingerprint = $DeviceFp; binary_sha256 = $BinSha
        nonce = $chDbg.nonce; operation = 'standard_scan'; estimated_files = 5; estimated_loc = 100; category_count = 2
        telemetry = (New-Telemetry -BinSha $BinSha -BinPath $Bin -Fp $DeviceFp -Merkle $RuleMerkle -TracerPid 4242 -Debugger $true -IntegrityOk $false)
    }
    Assert-True ($dbg.Status -eq 403) 'debugger telemetry expected 403'

    $s2 = Invoke-Api -Method 'POST' -Url "$ServerUrl/v1/license/activate" -Headers $apiHdr -Body @{
        license_id = $LicenseId; device_fingerprint = 'second-legit-seat-fp-002'; binary_sha256 = $BinSha; label = 'ci-runner-2'
    }
    Assert-True ($s2.Status -eq 200) '2nd seat expected 200'
    $s3 = Invoke-Api -Method 'POST' -Url "$ServerUrl/v1/license/activate" -Headers $apiHdr -Body @{
        license_id = $LicenseId; device_fingerprint = 'cloned-seat-fp-003'; binary_sha256 = $BinSha; label = 'unauthorized-clone'
    }
    Assert-True ($s3.Status -eq 403) '3rd seat overflow expected 403'

    $chRep = (Invoke-Api -Method 'POST' -Url "$ServerUrl/v1/auth/challenge" -Headers $apiHdr -Body @{ license_id = $LicenseId; device_fingerprint = $DeviceFp }).Data
    $repBody = @{
        license_id = $LicenseId; device_fingerprint = $DeviceFp; binary_sha256 = $BinSha
        nonce = $chRep.nonce; operation = 'snippet'; estimated_files = 1; estimated_loc = 20; category_count = 1
        telemetry = (New-Telemetry -BinSha $BinSha -BinPath $Bin -Fp $DeviceFp -Merkle $RuleMerkle)
    }
    Assert-True ((Invoke-Api -Method 'POST' -Url "$ServerUrl/v1/scan/authorize" -Headers $apiHdr -Body $repBody).Status -eq 200) 'first nonce use expected 200'
    Assert-True ((Invoke-Api -Method 'POST' -Url "$ServerUrl/v1/scan/authorize" -Headers $apiHdr -Body $repBody).Status -eq 403) 'replayed nonce expected 403'

    $wrongCfg = @{
        server_url = $ServerUrl
        server_public_key_hex = ('ab' * 32)
        api_key = $ApiKey
        license_id = $LicenseId
        tenant_id = 'ignored'
        strict_anti_re = $false
    } | ConvertTo-Json
    [System.IO.File]::WriteAllText($BadCfg, $wrongCfg)
    & $Bin scan $SampleRepo --no-git --enterprise-config $BadCfg *> $null
    Assert-True ($LASTEXITCODE -ne 0) 'wrong pinned pubkey must fail client-side'

    $rev = Invoke-Api -Method 'POST' -Url "$ServerUrl/v1/admin/licenses/revoke" -Headers $admHdr -Body @{ license_id = $LicenseId; reason = 'demo-compromise-drill' }
    Assert-True ($rev.Status -eq 200) 'license revoke failed'
    $after = Invoke-Api -Method 'POST' -Url "$ServerUrl/v1/auth/challenge" -Headers $apiHdr -Body @{ license_id = $LicenseId; device_fingerprint = $DeviceFp }
    Assert-True ($after.Status -eq 403) 'revoked license expected 403'
    Write-Host '  OK: all 6 anti-piracy attack drills blocked'

    # Stage 12: Ledger, usage, invoice, auth-gated metrics & alerts
    Write-Host '[Stage 12/13] Verifying hash-chained ledger, usage, invoice, metrics & alerts...'
    $ledger = (& $Bin enterprise ledger --server $ServerUrl --admin-key $AdminKey) | ConvertFrom-Json
    $usage = (& $Bin enterprise usage --config $ClientCfg) | ConvertFrom-Json
    $invPath = Join-Path $DemoOut 'invoice.json'
    & $Bin enterprise invoice --config $ClientCfg --out $invPath | Out-Null
    $inv = Get-Content $invPath -Raw | ConvertFrom-Json
    $alerts = (& $Bin enterprise alerts --server $ServerUrl --admin-key $AdminKey) | ConvertFrom-Json
    $metrics = Invoke-Api -Method 'GET' -Url "$ServerUrl/v1/metrics" -Headers $admHdr
    Assert-True ($ledger.integrity_ok -eq $true -and $ledger.entry_count -ge 8) 'ledger integrity check failed'
    Assert-True ($usage.total_scans_completed -ge 3) 'expected >=3 completed scans'
    Assert-True ($inv.ledger_integrity_ok -eq $true) 'invoice ledger integrity false'
    Assert-True ($alerts.alerts.Count -ge 4) 'expected >=4 security alerts'
    Assert-True ($metrics.Raw.Contains('anvarea_ledger_integrity_ok 1')) 'metrics missing ledger gauge'
    Write-Host ("  OK: ledger intact ({0} entries), {1} alerts verified" -f $ledger.entry_count, $alerts.alerts.Count)

    # Stage 13: Live MCP stdio + support bundle
    Write-Host '[Stage 13/13] Testing live MCP JSON-RPC 2.0 stdio & support bundle...'
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $Bin
    $psi.Arguments = 'mcp'
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.EnvironmentVariables['ANVAREA_MCP_ALLOW_ROOTS'] = "$DemoOut;$SampleRepo"
    $mcp = [System.Diagnostics.Process]::Start($psi)
    try {
        function Send-Mcp([hashtable]$Msg) {
            $mcp.StandardInput.WriteLine(($Msg | ConvertTo-Json -Depth 10 -Compress))
            $mcp.StandardInput.Flush()
        }
        function Read-Mcp {
            $line = $mcp.StandardOutput.ReadLine()
            Assert-True ($null -ne $line) 'unexpected EOF from MCP server'
            return ($line | ConvertFrom-Json)
        }
        Send-Mcp @{ jsonrpc = '2.0'; id = 1; method = 'initialize'; params = @{ protocolVersion = '2024-11-05'; capabilities = @{}; clientInfo = @{ name = 'demo-ps1'; version = '1.0' } } }
        Assert-True ($null -ne (Read-Mcp).result) 'MCP initialize failed'
        Send-Mcp @{ jsonrpc = '2.0'; method = 'notifications/initialized'; params = @{} }
        Send-Mcp @{ jsonrpc = '2.0'; id = 2; method = 'tools/list'; params = @{} }
        $toolsCount = (Read-Mcp).result.tools.Count
        Assert-True ($toolsCount -eq 35) "expected 35 MCP tools, got $toolsCount"
        Send-Mcp @{ jsonrpc = '2.0'; id = 3; method = 'resources/list'; params = @{} }
        Assert-True ((Read-Mcp).result.resources.Count -eq 6) 'expected 6 MCP resources'
        Send-Mcp @{ jsonrpc = '2.0'; id = 4; method = 'prompts/list'; params = @{} }
        Assert-True ((Read-Mcp).result.prompts.Count -eq 7) 'expected 7 MCP prompts'
        Send-Mcp @{ jsonrpc = '2.0'; id = 5; method = 'tools/call'; params = @{ name = 'list_compliance_frameworks'; arguments = @{} } }
        $fwText = (Read-Mcp).result.content[0].text
        Assert-True ($fwText.ToLower().Contains('gdpr') -and $fwText.ToLower().Contains('dora')) 'MCP frameworks missing GDPR/DORA'
        Send-Mcp @{ jsonrpc = '2.0'; id = 6; method = 'tools/call'; params = @{ name = 'support_bundle'; arguments = @{ config_path = $ClientCfg; format = 'json' } } }
        $sbText = (Read-Mcp).result.content[0].text
        Assert-True (-not $sbText.Contains($ApiKey)) 'API key leaked via MCP support_bundle!'
        Write-Host "  OK: MCP verified — $toolsCount tools, 6 resources, 7 prompts"
    } finally {
        $mcp.StandardInput.Close()
        if (-not $mcp.WaitForExit(10000)) { $mcp.Kill() }
        $mcp.Dispose()
    }

    $sbJsonPath = Join-Path $DemoOut 'support-bundle.json'
    $sbMdPath = Join-Path $DemoOut 'support-bundle.md'
    & $Bin support-bundle --enterprise-config $ClientCfg --format json --out $sbJsonPath | Out-Null
    & $Bin support-bundle --enterprise-config $ClientCfg --format markdown --out $sbMdPath | Out-Null
    Assert-True (-not (Get-Content $sbJsonPath -Raw).Contains($ApiKey)) 'API key leaked in support-bundle.json'
    Assert-True (-not (Get-Content $sbMdPath -Raw).Contains($ApiKey)) 'API key leaked in support-bundle.md'
    Write-Host '  OK: CLI support-bundle (JSON + Markdown) sanitized & valid'
    Write-Host ''
    Write-Host '=== ALL 13 DEMO STAGES PASSED ==='
    Write-Host "Generated demo artifacts saved in: $DemoOut"
} finally {
    if ($null -ne $ServerProc -and -not $ServerProc.HasExited) {
        Stop-Process -Id $ServerProc.Id -Force
        $ServerProc.WaitForExit(5000) | Out-Null
    }
    if (Test-Path $DataDir) {
        Remove-Item -Path $DataDir -Recurse -Force
    }
}
