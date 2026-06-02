#Requires -Version 7.0
<#
.SYNOPSIS
    Read-only vSphere waste finder (PowerCLI twin of vsphere_waste_audit.py).
    Surfaces old snapshots, orphaned VMDKs, and stale/powered-off VMs across one
    or many vCenters, and reports to CSV, HTML, and Slack.

.DESCRIPTION
    Connects to each vCenter with PowerCLI using an SSO READ-ONLY service
    account (no SSH, no agents). Produces the same one-line summary as the
    Python tool:

        vcsa01: Waste Audit - (Snapshots:340/2.1TB | OrphanVMDKs:22/1.4TB |
            StaleVMs:18/680GB | Reclaimable:~4.2TB | Mode:audit |
            Status:ReviewNeeded)

    OUT OF SCOPE (by design):
      * vSAN and vVol datastores are NOT scanned for orphaned VMDKs. Their
        objects are UUID-addressed, so the naive "subtract referenced disks from
        on-datastore files" method misfires. They are detected and skipped, and
        the skip is reported.
      * VM utilisation / idle analysis is NOT performed here. Use Aria
        Operations (vROps) reporting for that.

    Modes:
      audit      (default) detect + report. Touches nothing.
      dry-run    emit a reviewable JSON action plan (orphans excluded). No exec.
      remediate  HARD GATED: needs -IUnderstand AND -ApprovalFile; refuses under
                 -CI; orphans never acted on. Destructive calls intentionally
                 not wired in the published tool.

    Safety:
      * Service account should hold a vCenter read-only role; findings are
        bounded by its visibility (reported explicitly).
      * Name allowlist (ExcludeNamePatterns) skips known-keep VMs.
      * Each vCenter isolated in try/catch; one bad vCenter never aborts the run.

.PARAMETER Mode
    Audit (default), DryRun, Remediate, or InteractiveCreds.

.PARAMETER ConfigPath
    Shared JSON config (same schema as the Python tool).

.PARAMETER Hosts
    Comma-separated vCenter list (overrides config).

.PARAMETER ReportDir
    Output directory (default: script directory).

.PARAMETER ApprovalFile
    Curated dry-run plan, required for Remediate.

.PARAMETER IUnderstand
    Required acknowledgement for Remediate.

.PARAMETER CI
    CI mode: forbids Remediate, non-zero exit on findings.

.PARAMETER NoSlack
    Skip Slack publish.

.EXAMPLE
    ./Invoke-VsphereWasteAudit.ps1 -Mode Audit -ConfigPath ./vsphere_waste_config.json

.EXAMPLE
    ./Invoke-VsphereWasteAudit.ps1 -Mode InteractiveCreds

.NOTES
    Author  : Sateesh Thupakula (vmwareguruz)
    License : MIT
    Requires: PowerShell 7+, VMware.PowerCLI (Install-Module VMware.PowerCLI)
#>

[CmdletBinding()]
param(
    [ValidateSet('Audit', 'DryRun', 'Remediate', 'InteractiveCreds')]
    [string]$Mode = 'Audit',
    [string]$ConfigPath,
    [string]$Hosts,
    [string]$ReportDir,
    [string]$ApprovalFile,
    [switch]$IUnderstand,
    [switch]$CI,
    [switch]$NoSlack,
    [ValidateSet('DEBUG', 'INFO', 'WARNING', 'ERROR')]
    [string]$LogLevel = 'INFO'
)

$ErrorActionPreference = 'Stop'
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path

$GIB = [math]::Pow(1024, 3)
$TIB = [math]::Pow(1024, 4)

# vSAN/vVol are OUT OF SCOPE for orphan detection (UUID-addressed objects).
$SkipOrphanDsTypes = @('vsan', 'vvol')

# .vmdk patterns never treated as orphan candidates.
$NonOrphanPatterns = @(
    '-flat\.vmdk$', '-delta\.vmdk$', '-sesparse\.vmdk$', '-ctk\.vmdk$',
    '/\.dvsData/', '/\.vSphere-HA/', '/\.naa\.'
)

# --------------------------------------------------------------------------- #
# Logging
# --------------------------------------------------------------------------- #
$script:LevelRank = @{ DEBUG = 0; INFO = 1; WARNING = 2; ERROR = 3 }
function Write-Log {
    param([string]$Message, [ValidateSet('DEBUG', 'INFO', 'WARNING', 'ERROR')][string]$Level = 'INFO')
    if ($script:LevelRank[$Level] -ge $script:LevelRank[$LogLevel]) {
        Write-Host ("{0} {1,-7} {2}" -f (Get-Date).ToString('yyyy-MM-dd HH:mm:ss'), $Level, $Message)
    }
}

function Format-Human {
    param([double]$Bytes)
    if ($Bytes -ge $TIB) { return ('{0:N1}TB' -f ($Bytes / $TIB)) }
    if ($Bytes -ge $GIB) { return ('{0:N0}GB' -f ($Bytes / $GIB)) }
    if ($Bytes -ge 1MB) { return ('{0:N0}MB' -f ($Bytes / 1MB)) }
    return ('{0}B' -f [int]$Bytes)
}

# --------------------------------------------------------------------------- #
# CyberArk CCP/AIM retrieval
# --------------------------------------------------------------------------- #
function Get-CyberArkCredential {
    param([Parameter(Mandatory)]$CcpConfig, [Parameter(Mandatory)][string]$ObjectName)
    $base = $CcpConfig.base_url.TrimEnd('/')
    $query = @(
        "AppID=$([uri]::EscapeDataString([string]$CcpConfig.app_id))"
        "Safe=$([uri]::EscapeDataString([string]$CcpConfig.safe))"
        "Object=$([uri]::EscapeDataString([string]$ObjectName))"
    ) -join '&'
    $params = @{
        Uri        = "$base/AIMWebService/api/Accounts?$query"
        Method     = 'Get'
        TimeoutSec = if ($CcpConfig.timeout) { [int]$CcpConfig.timeout } else { 15 }
    }
    if ($CcpConfig.verify_ssl -eq $false) { $params['SkipCertificateCheck'] = $true }
    if ($CcpConfig.client_cert) {
        $params['Certificate'] = [System.Security.Cryptography.X509Certificates.X509Certificate2]::CreateFromPemFile(
            $CcpConfig.client_cert, $CcpConfig.client_key)
    }
    $resp = Invoke-RestMethod @params
    $user = if ($resp.UserName) { $resp.UserName }
            elseif ($CcpConfig.default_username) { $CcpConfig.default_username } else { 'svc-readonly' }
    [pscustomobject]@{ UserName = $user; Password = $resp.Content }
}

# --------------------------------------------------------------------------- #
# Finding/result helpers
# --------------------------------------------------------------------------- #
function New-Finding {
    param($Vcenter, $Category, $Name, $Detail, [double]$SizeBytes = 0,
          $AgeDays = $null, $Identifier = '', $Confidence = 'normal', $Remediation = '')
    [pscustomobject]@{
        Vcenter = $Vcenter; Category = $Category; Name = $Name; Detail = $Detail
        SizeBytes = $SizeBytes; AgeDays = $AgeDays; Identifier = $Identifier
        Confidence = $Confidence; Remediation = $Remediation
    }
}

function Get-CatSize {
    param($Findings, $Cat)
    $s = ($Findings | Where-Object Category -eq $Cat | Measure-Object -Property SizeBytes -Sum).Sum
    if ($null -eq $s) { 0 } else { $s }
}

function Format-SummaryLine {
    param($Result, $Mode)
    $f = $Result.Findings
    $snap = @($f | Where-Object Category -eq 'snapshot')
    $orph = @($f | Where-Object Category -eq 'orphan_vmdk')
    $stale = @($f | Where-Object Category -eq 'stale_vm')
    $recl = [double](($f | Measure-Object -Property SizeBytes -Sum).Sum)
    $status = if (-not $Result.Reachable) { 'Unreachable' } elseif ($f.Count -eq 0) { 'OK' } else { 'ReviewNeeded' }
    "{0}: Waste Audit - (Snapshots:{1}/{2} | OrphanVMDKs:{3}/{4} | StaleVMs:{5}/{6} | Reclaimable:~{7} | Mode:{8} | Status:{9})" -f `
        $Result.Vcenter, $snap.Count, (Format-Human ([double](Get-CatSize $f 'snapshot'))),
        $orph.Count, (Format-Human ([double](Get-CatSize $f 'orphan_vmdk'))),
        $stale.Count, (Format-Human ([double](Get-CatSize $f 'stale_vm'))),
        (Format-Human $recl), $Mode, $status
}

# --------------------------------------------------------------------------- #
# Detectors
# --------------------------------------------------------------------------- #
function Test-Excluded {
    param($VmName, $ExcludePatterns)
    foreach ($p in $ExcludePatterns) { if ($VmName -match $p) { return $true } }
    return $false
}

function Get-SnapshotFindings {
    param($Vcenter, $AgeDays, $ExcludePatterns)
    $cutoff = (Get-Date).ToUniversalTime().AddDays(-$AgeDays)
    $out = [System.Collections.Generic.List[object]]::new()
    foreach ($snap in (Get-VM | Get-Snapshot)) {
        try {
            if (Test-Excluded $snap.VM.Name $ExcludePatterns) { continue }
            $created = $snap.Created.ToUniversalTime()
            if ($created -lt $cutoff) {
                $age = [int]((Get-Date).ToUniversalTime() - $created).TotalDays
                # PowerCLI SizeGB is the snapshot's delta size.
                $size = [double]$snap.SizeGB * $GIB
                $out.Add((New-Finding -Vcenter $Vcenter -Category 'snapshot' `
                    -Name "$($snap.VM.Name) :: $($snap.Name)" `
                    -Detail "created $($created.ToString('yyyy-MM-dd')), ${age}d old" `
                    -SizeBytes $size -AgeDays $age -Identifier "$($snap.VM.Id)|$($snap.Id)" `
                    -Remediation "Remove snapshot '$($snap.Name)' on '$($snap.VM.Name)' (consolidate)."))
            }
        }
        catch { Write-Log "snapshot scan skipped for a VM: $($_.Exception.Message)" DEBUG }
    }
    return $out
}

function Get-StaleVmFindings {
    param($Vcenter, $AgeDays, $ExcludePatterns)
    $now = (Get-Date).ToUniversalTime()
    $cutoff = $now.AddDays(-$AgeDays)
    $out = [System.Collections.Generic.List[object]]::new()
    foreach ($vm in (Get-VM | Where-Object PowerState -eq 'PoweredOff')) {
        try {
            if (Test-Excluded $vm.Name $ExcludePatterns) { continue }
            $offTime = $null
            try {
                $ev = Get-VIEvent -Entity $vm -MaxSamples 500 |
                      Where-Object { $_ -is [VMware.Vim.VmPoweredOffEvent] } |
                      Sort-Object CreatedTime -Descending | Select-Object -First 1
                if ($ev) { $offTime = $ev.CreatedTime.ToUniversalTime() }
            }
            catch { $offTime = $null }

            $size = [double]$vm.UsedSpaceGB * $GIB
            if ($null -ne $offTime) {
                if ($offTime -gt $cutoff) { continue }
                $age = [int]($now - $offTime).TotalDays
                $detail = "powered off $($offTime.ToString('yyyy-MM-dd')), ${age}d ago"
            }
            else {
                $age = $null
                $detail = "powered off (timestamp unavailable - events aged out)"
            }
            $out.Add((New-Finding -Vcenter $Vcenter -Category 'stale_vm' -Name $vm.Name `
                -Detail $detail -SizeBytes $size -AgeDays $age -Identifier $vm.Id `
                -Remediation "Review for decommission: '$($vm.Name)' ($(Format-Human $size) used). Snapshot/export then unregister."))
        }
        catch { Write-Log "stale scan skipped for a VM: $($_.Exception.Message)" DEBUG }
    }
    return $out
}

function Get-OrphanVmdkFindings {
    param($Vcenter)
    $out = [System.Collections.Generic.List[object]]::new()
    $skipped = [System.Collections.Generic.List[string]]::new()

    # 1) Every referenced disk path (incl. snapshot parents) across all VMs/templates.
    $referenced = [System.Collections.Generic.HashSet[string]]::new()
    foreach ($hd in (Get-VM | Get-HardDisk -ErrorAction SilentlyContinue)) {
        if ($hd.Filename) { [void]$referenced.Add($hd.Filename.Trim()) }
    }
    foreach ($hd in (Get-Template -ErrorAction SilentlyContinue | Get-HardDisk -ErrorAction SilentlyContinue)) {
        if ($hd.Filename) { [void]$referenced.Add($hd.Filename.Trim()) }
    }

    foreach ($ds in (Get-Datastore)) {
        try {
            $dsType = ([string]$ds.Type).ToLower()
            # vSAN/vVol OUT OF SCOPE.
            if ($SkipOrphanDsTypes | Where-Object { $dsType -like "*$_*" }) {
                $skipped.Add("$($ds.Name) (type=$dsType: OUT OF SCOPE - vSAN/vVol skipped)") | Out-Null
                continue
            }
            $shared = ($ds.ExtensionData.Host.Count -gt 1)

            $drive = "vmstore_$($Vcenter)_$($ds.Name)" -replace '[^A-Za-z0-9_]', '_'
            New-PSDrive -Name $drive -PSProvider VimDatastore -Root '\' -Datastore $ds -ErrorAction Stop | Out-Null
            try {
                $vmdks = Get-ChildItem -Path "${drive}:\" -Recurse -ErrorAction SilentlyContinue |
                         Where-Object { $_.Name -like '*.vmdk' }
                foreach ($file in $vmdks) {
                    $full = "[$($ds.Name)] " + ($file.DatastoreFullPath -replace '^.*\]\s*', '')
                    if ($file.DatastoreFullPath) { $full = $file.DatastoreFullPath }
                    $skip = $false
                    foreach ($pat in $NonOrphanPatterns) { if ($full -match $pat) { $skip = $true; break } }
                    if ($skip) { continue }
                    if ($referenced.Contains($full.Trim())) { continue }
                    $out.Add((New-Finding -Vcenter $Vcenter -Category 'orphan_vmdk' -Name $full `
                        -Detail ("unreferenced .vmdk on datastore" + $(if ($shared) { " [SHARED datastore - verify other hosts/vCenters]" } else { "" })) `
                        -SizeBytes ([double]$file.Length) -Identifier $full `
                        -Confidence $(if ($shared) { 'low' } else { 'normal' }) `
                        -Remediation "REPORT ONLY - never auto-deleted. Verify not in use (other vCenters, FCD, content library) before any manual action."))
                }
            }
            finally { Remove-PSDrive -Name $drive -ErrorAction SilentlyContinue }
        }
        catch {
            Write-Log "orphan scan skipped datastore '$($ds.Name)': $($_.Exception.Message)" DEBUG
            $skipped.Add("$($ds.Name) (scan error: $($_.Exception.Message))") | Out-Null
        }
    }
    return [pscustomobject]@{ Findings = $out; Skipped = $skipped }
}

# --------------------------------------------------------------------------- #
# Per-vCenter worker (never throws)
# --------------------------------------------------------------------------- #
function Invoke-AuditOnVcenter {
    param([string]$Vcenter, [pscredential]$Credential, $Config, $ModeName)
    $res = [pscustomobject]@{
        Vcenter = $Vcenter; Reachable = $true; Message = ''
        Findings = [System.Collections.Generic.List[object]]::new(); VisibilityNote = ''
    }
    $conn = $null
    try {
        $thr = $Config.thresholds
        $snapAge = if ($thr.snapshot_age_days) { [int]$thr.snapshot_age_days } else { 7 }
        $offAge = if ($thr.poweroff_age_days) { [int]$thr.poweroff_age_days } else { 30 }
        $excl = @($Config.exclude_name_patterns)
        $cats = if ($Config.categories) { @($Config.categories) } else { @('snapshot', 'orphan_vmdk', 'stale_vm') }

        $conn = Connect-VIServer -Server $Vcenter -Credential $Credential -ErrorAction Stop

        $vmCount = (Get-VM | Measure-Object).Count
        $dsCount = (Get-Datastore | Measure-Object).Count
        $res.VisibilityNote = "service account saw $vmCount VM(s) and $dsCount datastore(s)"

        if ($cats -contains 'snapshot') {
            (Get-SnapshotFindings -Vcenter $Vcenter -AgeDays $snapAge -ExcludePatterns $excl) | ForEach-Object { $res.Findings.Add($_) }
        }
        if ($cats -contains 'stale_vm') {
            (Get-StaleVmFindings -Vcenter $Vcenter -AgeDays $offAge -ExcludePatterns $excl) | ForEach-Object { $res.Findings.Add($_) }
        }
        if ($cats -contains 'orphan_vmdk') {
            $o = Get-OrphanVmdkFindings -Vcenter $Vcenter
            $o.Findings | ForEach-Object { $res.Findings.Add($_) }
            if ($o.Skipped.Count -gt 0) { $res.VisibilityNote += " | orphan-scan skipped: " + ($o.Skipped -join '; ') }
        }
        $res.Message = 'OK'
        Write-Log (Format-SummaryLine $res $ModeName) INFO
    }
    catch {
        $msg = $_.Exception.Message
        $res.Reachable = -not ($msg -match 'connect|resolve|timed out|refused')
        $res.Message = $msg
        Write-Log "[$Vcenter] $msg" ERROR
    }
    finally {
        if ($conn) { Disconnect-VIServer -Server $conn -Confirm:$false -ErrorAction SilentlyContinue | Out-Null }
    }
    return $res
}

# --------------------------------------------------------------------------- #
# Output: CSV + HTML + Slack
# --------------------------------------------------------------------------- #
function Write-CsvReports {
    param($Results, $OutDir, $Stamp)
    $paths = @()
    foreach ($cat in @('snapshot', 'orphan_vmdk', 'stale_vm')) {
        $rows = $Results | ForEach-Object { $_.Findings } | Where-Object Category -eq $cat |
                Sort-Object SizeBytes -Descending
        if (-not $rows) { continue }
        $path = Join-Path $OutDir "waste_${cat}_${Stamp}.csv"
        $rows | Select-Object Vcenter, Name, Detail,
            @{N = 'Size'; E = { Format-Human $_.SizeBytes } }, SizeBytes, AgeDays,
            Confidence, Identifier, Remediation | Export-Csv -Path $path -NoTypeInformation
        $paths += $path
    }
    return $paths
}

function Write-HtmlReport {
    param($Results, $OutDir, $Stamp, $ModeName)
    $total = ($Results | ForEach-Object { $_.Findings } | Measure-Object -Property SizeBytes -Sum).Sum
    $sb = [System.Text.StringBuilder]::new()
    [void]$sb.Append(@"
<!doctype html><html><head><meta charset="utf-8"><title>vSphere Waste Audit</title>
<style>
 body{font-family:-apple-system,Segoe UI,Roboto,sans-serif;margin:2rem;color:#1d1d1f;background:#fafafa}
 h1{font-size:1.5rem} h2{margin-top:2rem;font-size:1.1rem}
 .kpi{display:inline-block;background:#fff;border:1px solid #e3e3e3;border-radius:10px;padding:1rem 1.5rem;margin:.4rem}
 .kpi b{display:block;font-size:1.6rem}
 table{border-collapse:collapse;width:100%;background:#fff;margin-top:.5rem;font-size:.86rem}
 th,td{text-align:left;padding:.5rem .6rem;border-bottom:1px solid #eee;vertical-align:top}
 th{background:#f3f4f6} .low{color:#b45309} .note{color:#6b7280;font-size:.82rem}
 code{background:#f3f4f6;padding:.1rem .3rem;border-radius:4px}
</style></head><body>
<h1>vSphere Waste Audit <span class="note">($ModeName mode &middot; $Stamp)</span></h1>
<div>
 <div class="kpi"><b>~$(Format-Human $total)</b>reclaimable</div>
 <div class="kpi"><b>$(($Results | ForEach-Object { $_.Findings } | Where-Object Category -eq 'snapshot').Count)</b>old snapshots</div>
 <div class="kpi"><b>$(($Results | ForEach-Object { $_.Findings } | Where-Object Category -eq 'orphan_vmdk').Count)</b>orphan VMDKs</div>
 <div class="kpi"><b>$(($Results | ForEach-Object { $_.Findings } | Where-Object Category -eq 'stale_vm').Count)</b>stale VMs</div>
</div>
<p class="note">Read-only audit. Orphaned VMDKs are candidates within the service account's visibility and are never auto-removed. vSAN and vVol datastores are out of scope and skipped. VM utilisation/idle analysis is handled separately via Aria Operations.</p>
"@)
    $titles = [ordered]@{ snapshot = 'Old Snapshots'; orphan_vmdk = 'Orphaned VMDKs (review only)'; stale_vm = 'Stale / Powered-off VMs' }
    foreach ($cat in $titles.Keys) {
        $rows = $Results | ForEach-Object { $_.Findings } | Where-Object Category -eq $cat | Sort-Object SizeBytes -Descending
        if (-not $rows) { continue }
        $catTotal = ($rows | Measure-Object -Property SizeBytes -Sum).Sum
        [void]$sb.Append("<h2>$($titles[$cat]) &mdash; $(@($rows).Count) item(s), $(Format-Human $catTotal)</h2>")
        [void]$sb.Append('<table><tr><th>vCenter</th><th>Name / Path</th><th>Size</th><th>Age</th><th>Detail</th><th>Suggested action</th></tr>')
        foreach ($f in $rows) {
            $cls = if ($f.Confidence -eq 'low') { ' class="low"' } else { '' }
            [void]$sb.Append("<tr$cls><td>$([System.Web.HttpUtility]::HtmlEncode($f.Vcenter))</td><td><code>$([System.Web.HttpUtility]::HtmlEncode($f.Name))</code></td><td>$(Format-Human $f.SizeBytes)</td><td>$($f.AgeDays)</td><td>$([System.Web.HttpUtility]::HtmlEncode($f.Detail))</td><td>$([System.Web.HttpUtility]::HtmlEncode($f.Remediation))</td></tr>")
        }
        [void]$sb.Append('</table>')
    }
    [void]$sb.Append('<h2>Scope &amp; visibility</h2><table><tr><th>vCenter</th><th>Status</th><th>Notes</th></tr>')
    foreach ($r in $Results) {
        $st = if ($r.Reachable -and $r.Message -eq 'OK') { 'OK' } else { [System.Web.HttpUtility]::HtmlEncode($r.Message) }
        [void]$sb.Append("<tr><td>$([System.Web.HttpUtility]::HtmlEncode($r.Vcenter))</td><td>$st</td><td class='note'>$([System.Web.HttpUtility]::HtmlEncode($r.VisibilityNote))</td></tr>")
    }
    [void]$sb.Append('</table></body></html>')
    $path = Join-Path $OutDir "waste_audit_${Stamp}.html"
    Set-Content -Path $path -Value $sb.ToString()
    return $path
}

function Send-SlackReport {
    param($BotToken, $Channel, $Results, $ModeName, $Title = 'vSphere Waste Audit')
    if (-not $BotToken -or -not $Channel) { Write-Log 'Slack token/channel not configured - skipping' WARNING; return }
    $lines = $Results | ForEach-Object { Format-SummaryLine $_ $ModeName }
    $total = ($Results | ForEach-Object { $_.Findings } | Measure-Object -Property SizeBytes -Sum).Sum
    $color = if ($total -eq 0) { '#2eb67d' } else { '#ecb22e' }
    if ($Results | Where-Object { -not $_.Reachable }) { $color = '#e01e5a' }
    $ts = (Get-Date).ToUniversalTime().ToString('yyyy-MM-dd HH:mm') + ' UTC'
    $body = '```' + "`n" + ($lines -join "`n") + "`n" + '```'
    $payload = @{
        channel = $Channel; text = "$Title - $ts"
        attachments = @(@{ color = $color; blocks = @(
            @{ type = 'header'; text = @{ type = 'plain_text'; text = $Title } }
            @{ type = 'context'; elements = @(@{ type = 'mrkdwn'; text = "*Run:* $ts  |  *Mode:* $ModeName  |  *Reclaimable:* ~$(Format-Human $total)" }) }
            @{ type = 'section'; text = @{ type = 'mrkdwn'; text = $body } }
        ) })
    }
    $resp = Invoke-RestMethod -Uri 'https://slack.com/api/chat.postMessage' -Method Post `
        -Headers @{ Authorization = "Bearer $BotToken" } -ContentType 'application/json; charset=utf-8' `
        -Body ($payload | ConvertTo-Json -Depth 12)
    if (-not $resp.ok) { Write-Log "Slack post failed: $($resp.error)" ERROR } else { Write-Log "Posted results to Slack channel $Channel" INFO }
}

# --------------------------------------------------------------------------- #
# Dry-run / remediate
# --------------------------------------------------------------------------- #
function Write-DryRunPlan {
    param($Results, $OutDir, $Stamp)
    $actions = foreach ($r in $Results) {
        foreach ($f in $r.Findings) {
            if ($f.Category -eq 'orphan_vmdk') { continue }   # orphans never planned
            [pscustomobject]@{
                vcenter = $r.Vcenter; category = $f.Category; name = $f.Name
                identifier = $f.Identifier; size = (Format-Human $f.SizeBytes)
                would_do = $f.Remediation; approved = $false
            }
        }
    }
    $path = Join-Path $OutDir "waste_dryrun_plan_${Stamp}.json"
    @{ generated = $Stamp
       note = 'Set approved=true on items to act on, then run -Mode Remediate -ApprovalFile <this> -IUnderstand.'
       actions = @($actions) } | ConvertTo-Json -Depth 8 | Set-Content -Path $path
    Write-Log "Dry-run plan written to $path ($(@($actions).Count) candidate actions, orphans excluded)" INFO
    return $path
}

function Invoke-Remediation {
    param($ApprovalFile)
    $plan = Get-Content -Raw -Path $ApprovalFile | ConvertFrom-Json
    $approved = @($plan.actions | Where-Object { $_.approved -eq $true })
    Write-Log "REMEDIATE: $($approved.Count) approved action(s) found." WARNING
    foreach ($a in $approved) {
        if ($a.category -eq 'orphan_vmdk') { Write-Log "Refusing orphan_vmdk action (report-only): $($a.name)" ERROR; continue }
        Write-Log "WOULD EXECUTE: [$($a.vcenter)] $($a.name) -> $($a.would_do)" WARNING
    }
    Write-Log "Destructive execution is intentionally not wired in the published tool. Enable per-category calls only after security review." WARNING
}

# --------------------------------------------------------------------------- #
# Main
# --------------------------------------------------------------------------- #
function Main {
    if ($Mode -eq 'Remediate') {
        if ($CI) { Write-Log 'Remediate mode is forbidden under -CI.' ERROR; exit 2 }
        if (-not $IUnderstand -or -not $ApprovalFile) {
            Write-Log 'Remediate requires -IUnderstand AND -ApprovalFile (a curated dry-run plan).' ERROR; exit 2
        }
        Invoke-Remediation -ApprovalFile $ApprovalFile
        exit 0
    }

    if (-not (Get-Module -ListAvailable -Name VMware.PowerCLI)) {
        Write-Log 'VMware.PowerCLI not found. Install with: Install-Module VMware.PowerCLI -Scope CurrentUser' WARNING
    }
    Add-Type -AssemblyName System.Web -ErrorAction SilentlyContinue

    $config = [pscustomobject]@{}
    if ($ConfigPath) { $config = Get-Content -Raw -Path $ConfigPath | ConvertFrom-Json }
    $modeName = if ($Mode -eq 'InteractiveCreds') { 'audit' } else { $Mode.ToLower() }

    $outDir = if ($ReportDir) { $ReportDir } elseif ($config.report_dir) { $config.report_dir } else { $ScriptDir }
    if (-not (Test-Path $outDir)) { New-Item -ItemType Directory -Path $outDir -Force | Out-Null }
    $stamp = (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ')

    # Resolve vCenters + credentials
    $jobs = @()
    if ($Mode -eq 'InteractiveCreds') {
        $vc = (Read-Host 'vCenter FQDN/IP').Trim()
        $user = (Read-Host 'vSphere username (read-only SSO)').Trim()
        $sec = Read-Host 'Password' -AsSecureString
        $jobs += [pscustomobject]@{ Vc = $vc; Cred = [pscredential]::new($user, $sec) }
    }
    else {
        $vcenters = if ($Hosts) { $Hosts.Split(',').Trim() } else { @($config.vcenters) }
        if (-not $vcenters) { Write-Log 'No vCenters resolved.' ERROR; exit 2 }
        foreach ($vc in $vcenters) {
            try {
                $short = $vc.Split('.')[0]
                $obj = $config.cyberark.object_template.Replace('{vcenter}', $vc).Replace('{short}', $short)
                $c = Get-CyberArkCredential -CcpConfig $config.cyberark -ObjectName $obj
                $sec = ConvertTo-SecureString $c.Password -AsPlainText -Force
                $jobs += [pscustomobject]@{ Vc = $vc; Cred = [pscredential]::new($c.UserName, $sec) }
            }
            catch {
                Write-Log "[$vc] Credential retrieval failed: $($_.Exception.Message)" ERROR
                $jobs += [pscustomobject]@{ Vc = $vc; Cred = $null }
            }
        }
    }

    # PowerCLI sessions are not thread-safe across runspaces; process sequentially.
    $results = foreach ($j in $jobs) {
        if (-not $j.Cred) {
            [pscustomobject]@{ Vcenter = $j.Vc; Reachable = $false; Message = 'Credential retrieval failed'
                Findings = [System.Collections.Generic.List[object]]::new(); VisibilityNote = '' }
        }
        else { Invoke-AuditOnVcenter -Vcenter $j.Vc -Credential $j.Cred -Config $config -ModeName $modeName }
    }
    $results = @($results | Sort-Object Vcenter)

    $csvPaths = Write-CsvReports -Results $results -OutDir $outDir -Stamp $stamp
    $htmlPath = Write-HtmlReport -Results $results -OutDir $outDir -Stamp $stamp -ModeName $modeName
    $summaryPath = Join-Path $outDir "waste_summary_${stamp}.txt"
    ($results | ForEach-Object { Format-SummaryLine $_ $modeName }) | Set-Content -Path $summaryPath

    foreach ($r in $results) { Write-Host (Format-SummaryLine $r $modeName) }
    Write-Host "`nHTML report: $htmlPath"
    foreach ($p in $csvPaths) { Write-Host "CSV: $p" }

    if ($modeName -eq 'dryrun' -or $Mode -eq 'DryRun') { Write-DryRunPlan -Results $results -OutDir $outDir -Stamp $stamp | Out-Null }

    if (-not $NoSlack) {
        $slack = $config.slack
        $token = if ($env:SLACK_BOT_TOKEN) { $env:SLACK_BOT_TOKEN } elseif ($slack.bot_token) { $slack.bot_token } else { '' }
        try { Send-SlackReport -BotToken $token -Channel $slack.channel -Results $results -ModeName $modeName -Title $(if ($slack.title) { $slack.title } else { 'vSphere Waste Audit' }) }
        catch { Write-Log "Slack publish failed: $($_.Exception.Message)" ERROR }
    }

    $problems = @($results | Where-Object { $_.Findings.Count -gt 0 -or -not $_.Reachable })
    if ($problems.Count -gt 0) { exit 1 }
    exit 0
}

Main
