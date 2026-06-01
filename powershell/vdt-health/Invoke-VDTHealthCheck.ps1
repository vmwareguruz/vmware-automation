#Requires -Version 7.0
<#
.SYNOPSIS
    vCenter health-check orchestrator built around VMware's vSphere Diagnostic
    Tool (VDT), with CyberArk-sourced credentials and Slack publishing.

.DESCRIPTION
    VDT runs *on* each vCenter Server Appliance (VCSA). This script SSHes into
    one or many appliances (Posh-SSH), ensures VDT is present (uploading it only
    if missing), runs it non-interactively, pulls the JSON report back,
    collapses it into a one-line summary, and posts results to Slack via a bot
    token (chat.postMessage).

    Summary line (matches the agreed standard):

        <vcenter>: VDT Summary - (Error:0 | Fail:0 | Warning:0 | Pass:725 |
            Cert_Status:OK | Total_Checks:725 | Overall_Status:Passed)

    Modes
      Interactive : prompt for a single vCenter + SSH creds; print + save local.
      Fleet       : vCenters from JSON config or vROps; creds from CyberArk;
                    reports stored to a path; results posted to Slack.
      Fleet -CI   : fully non-interactive (scheduled GitHub Actions); exits
                    non-zero if any vCenter fails or is unreachable.

    Design rules
      * Every per-host operation is isolated in try/catch. One bad vCenter never
        aborts the run.
      * Secrets are never written to logs or the report.
      * Sources (vROps, CyberArk, Slack) are config-driven and pluggable.
      * Fleet runs fan out in parallel with a throttle.

.PARAMETER Mode
    Interactive (default) or Fleet.

.PARAMETER Source
    Fleet vCenter-list source: Config (default), Vrops, or Hosts.

.PARAMETER ConfigPath
    Path to the shared JSON config (same schema as the Python tool).

.PARAMETER Hosts
    Comma-separated vCenter list, overrides Source.

.PARAMETER ReportDir
    Where to store reports (default: the script directory).

.PARAMETER VdtPackage
    Local VDT .zip to upload to an appliance if VDT is missing.

.PARAMETER Throttle
    Parallel throttle for Fleet runs (default 5).

.PARAMETER NoSlack
    Skip Slack publishing.

.PARAMETER CI
    Non-interactive CI mode; non-zero exit on any failure.

.EXAMPLE
    # Case 1 - interactive, single vCenter, save locally
    ./Invoke-VDTHealthCheck.ps1 -Mode Interactive -VdtPackage ./vdt-2.3.0.zip

.EXAMPLE
    # Case 2 - fleet from config, CyberArk creds, Slack publish
    ./Invoke-VDTHealthCheck.ps1 -Mode Fleet -ConfigPath ./vdt_health_config.json

.EXAMPLE
    # Case 3 - automated CI run against the whole fleet
    ./Invoke-VDTHealthCheck.ps1 -Mode Fleet -ConfigPath ./vdt_health_config.json -CI

.NOTES
    Author  : Sateesh Thupakula (vmwareguruz)
    License : MIT
    Requires: PowerShell 7+, Posh-SSH module (Install-Module Posh-SSH)
#>

[CmdletBinding()]
param(
    [ValidateSet('Interactive', 'Fleet')]
    [string]$Mode = 'Interactive',

    [ValidateSet('Config', 'Vrops', 'Hosts')]
    [string]$Source = 'Config',

    [string]$ConfigPath,
    [string]$Hosts,
    [string]$ReportDir,
    [string]$VdtPackage,
    [int]$Throttle = 5,
    [switch]$NoSlack,
    [switch]$CI,

    [ValidateSet('DEBUG', 'INFO', 'WARNING', 'ERROR')]
    [string]$LogLevel = 'INFO'
)

$ErrorActionPreference = 'Stop'
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path

# --------------------------------------------------------------------------- #
# Logging
# --------------------------------------------------------------------------- #
$script:LevelRank = @{ DEBUG = 0; INFO = 1; WARNING = 2; ERROR = 3 }
function Write-Log {
    param([string]$Message, [ValidateSet('DEBUG', 'INFO', 'WARNING', 'ERROR')][string]$Level = 'INFO')
    if ($script:LevelRank[$Level] -ge $script:LevelRank[$LogLevel]) {
        $ts = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
        Write-Host ("{0} {1,-7} {2}" -f $ts, $Level, $Message)
    }
}

# --------------------------------------------------------------------------- #
# CyberArk Central Credential Provider (CCP / AIM) retrieval
# --------------------------------------------------------------------------- #
function Get-CyberArkCredential {
    <#
        Retrieve username/password from CyberArk via the CCP/AIM REST service.
        CcpConfig properties: base_url, app_id, safe, verify_ssl, client_cert,
        client_key, timeout, default_username.
        Returns a PSCustomObject with UserName and Password (plain).
    #>
    param(
        [Parameter(Mandatory)]$CcpConfig,
        [Parameter(Mandatory)][string]$ObjectName
    )
    $base = $CcpConfig.base_url.TrimEnd('/')
    $query = @(
        "AppID=$([uri]::EscapeDataString([string]$CcpConfig.app_id))"
        "Safe=$([uri]::EscapeDataString([string]$CcpConfig.safe))"
        "Object=$([uri]::EscapeDataString([string]$ObjectName))"
    ) -join '&'
    $uri = "$base/AIMWebService/api/Accounts?$query"

    $params = @{
        Uri        = $uri
        Method     = 'Get'
        TimeoutSec = if ($CcpConfig.timeout) { [int]$CcpConfig.timeout } else { 15 }
    }
    if ($CcpConfig.verify_ssl -eq $false) { $params['SkipCertificateCheck'] = $true }
    if ($CcpConfig.client_cert) {
        # Mutual TLS for the CCP app authentication (PEM cert + key).
        $cert = [System.Security.Cryptography.X509Certificates.X509Certificate2]::CreateFromPemFile(
            $CcpConfig.client_cert, $CcpConfig.client_key)
        $params['Certificate'] = $cert
    }

    $resp = Invoke-RestMethod @params
    $user = if ($resp.UserName) { $resp.UserName }
            elseif ($CcpConfig.default_username) { $CcpConfig.default_username }
            else { 'root' }
    [pscustomobject]@{ UserName = $user; Password = $resp.Content }
}

# --------------------------------------------------------------------------- #
# vROps: enumerate vCenter instances
# --------------------------------------------------------------------------- #
function Get-VcentersFromVrops {
    param([Parameter(Mandatory)]$VropsConfig)
    $server = $VropsConfig.server.TrimEnd('/')
    $common = @{ TimeoutSec = 30 }
    if ($VropsConfig.verify_ssl -eq $false) { $common['SkipCertificateCheck'] = $true }

    $authBody = @{ username = $VropsConfig.username; password = $VropsConfig.password }
    if ($VropsConfig.auth_source) { $authBody['authSource'] = $VropsConfig.auth_source }

    $auth = Invoke-RestMethod @common -Method Post `
        -Uri "$server/suite-api/api/auth/token/acquire?_no_links=true" `
        -ContentType 'application/json' -Headers @{ Accept = 'application/json' } `
        -Body ($authBody | ConvertTo-Json)

    $headers = @{ Authorization = "vRealizeOpsToken $($auth.token)"; Accept = 'application/json' }
    $resp = Invoke-RestMethod @common -Method Get -Headers $headers `
        -Uri "$server/suite-api/api/resources?adapterKind=VMWARE&resourceKind=VirtualCenter&_no_links=true"

    $names = @($resp.resourceList | ForEach-Object { $_.resourceKey.name } | Where-Object { $_ })
    Write-Log "vROps returned $($names.Count) vCenter instance(s)" INFO
    return $names
}

# --------------------------------------------------------------------------- #
# Summary parsing (recursive walk over ConvertFrom-Json output)
# --------------------------------------------------------------------------- #
function Get-VDTCheckNodes {
    <# Return a flat list of every object in the tree that has a 'result'. #>
    param($Node)
    $acc = [System.Collections.Generic.List[object]]::new()
    function Walk-Node($n) {
        if ($null -eq $n) { return }
        if ($n -is [string] -or $n -is [ValueType]) { return }
        if ($n -is [System.Collections.IDictionary]) {
            if ($n.Contains('result')) { $acc.Add($n) }
            foreach ($v in $n.Values) { Walk-Node $v }
            return
        }
        if ($n -is [System.Collections.IEnumerable]) {
            foreach ($i in $n) { Walk-Node $i }
            return
        }
        # PSCustomObject (typical ConvertFrom-Json node)
        $props = $n.PSObject.Properties
        if ($props.Name -contains 'result') { $acc.Add($n) }
        foreach ($p in $props) { Walk-Node $p.Value }
    }
    Walk-Node $Node
    return $acc
}

function ConvertTo-Bucket {
    param($Result, $Details)
    $r = ([string]$Result).Trim().ToLower()
    if ($r -in @('pass', 'ok', 'success')) { return 'pass' }
    if ($r -in @('warn', 'warning')) { return 'warning' }
    if ($r -eq 'info') { return 'info' }
    if ($r -eq 'error') { return 'error' }
    if ($r -eq 'fail') {
        if ($Details -and ([string]$Details -like '*Traceback (most recent call last)*')) { return 'error' }
        return 'fail'
    }
    return 'error'
}

function Get-VDTSummary {
    param(
        [Parameter(Mandatory)]$ReportDoc,
        [string[]]$CertHints = @('certificate', 'cert'),
        [bool]$WarningsFailOverall = $false
    )
    $report = if ($ReportDoc.PSObject.Properties.Name -contains 'report') { $ReportDoc.report } else { $ReportDoc }

    $counts = @{ error = 0; fail = 0; warning = 0; pass = 0; info = 0 }
    foreach ($c in (Get-VDTCheckNodes -Node $report)) {
        $counts[(ConvertTo-Bucket $c.result $c.details)]++
    }

    $certCounts = @{ error = 0; fail = 0; warning = 0; pass = 0; info = 0 }
    foreach ($prop in $report.PSObject.Properties) {
        $low = $prop.Name.ToLower()
        if ($CertHints | Where-Object { $low -like "*$_*" }) {
            foreach ($c in (Get-VDTCheckNodes -Node $prop.Value)) {
                $certCounts[(ConvertTo-Bucket $c.result $c.details)]++
            }
        }
    }

    $certStatus =
        if (($certCounts.error + $certCounts.fail) -gt 0) { 'FAIL' }
        elseif ($certCounts.warning -gt 0) { 'WARNING' }
        elseif ($certCounts.pass -gt 0) { 'OK' }
        else { 'UNKNOWN' }

    $total = $counts.error + $counts.fail + $counts.warning + $counts.pass
    $overall =
        if ($counts.error -gt 0 -or $counts.fail -gt 0) { 'Failed' }
        elseif ($counts.warning -gt 0 -and $WarningsFailOverall) { 'Failed' }
        elseif ($counts.warning -gt 0) { 'Warning' }
        else { 'Passed' }

    [pscustomobject]@{
        Error = $counts.error; Fail = $counts.fail; Warning = $counts.warning
        Pass = $counts.pass; Info = $counts.info; CertStatus = $certStatus
        TotalChecks = $total; OverallStatus = $overall
    }
}

function Format-SummaryLine {
    param([Parameter(Mandatory)]$Result)
    "{0}: VDT Summary - (Error:{1} | Fail:{2} | Warning:{3} | Pass:{4} | Cert_Status:{5} | Total_Checks:{6} | Overall_Status:{7})" -f `
        $Result.Vcenter, $Result.Error, $Result.Fail, $Result.Warning, `
        $Result.Pass, $Result.CertStatus, $Result.TotalChecks, $Result.OverallStatus
}

# --------------------------------------------------------------------------- #
# Remote command helpers
# --------------------------------------------------------------------------- #
function ConvertTo-ShellQuoted {
    param([string]$Value)
    "'" + ($Value -replace "'", "'\''") + "'"
}

# --------------------------------------------------------------------------- #
# Per-host worker - runs VDT on one appliance. NEVER throws.
# --------------------------------------------------------------------------- #
function Invoke-VDTOnHost {
    param(
        [Parameter(Mandatory)][string]$Vcenter,
        [Parameter(Mandatory)][pscredential]$SshCredential,
        [string]$SsoPassword,
        [Parameter(Mandatory)]$Config,
        [Parameter(Mandatory)][string]$ReportDir
    )

    # Defaults / config
    $remote = $Config.remote
    $remoteDir   = if ($remote.vdt_dir) { $remote.vdt_dir } else { '/tmp/vdt' }
    $entrypoint  = if ($remote.vdt_entrypoint) { $remote.vdt_entrypoint } else { 'vdt.py' }
    $product     = if ($remote.product) { $remote.product } else { 'vcenter' }
    $remotePy    = if ($remote.python) { $remote.python } else { 'python' }
    $jsonDir     = if ($remote.json_dir) { $remote.json_dir } else { '/var/log/vmware/vdt/json' }
    $txtDir      = if ($remote.txt_dir) { $remote.txt_dir } else { '/var/log/vmware/vdt/reports' }
    $sshPort     = if ($remote.ssh_port) { [int]$remote.ssh_port } else { 22 }
    $sshTimeout  = if ($remote.ssh_timeout) { [int]$remote.ssh_timeout } else { 30 }
    $runTimeout  = if ($remote.run_timeout) { [int]$remote.run_timeout } else { 1800 }
    $localPkg    = $Config.vdt_package

    $result = [pscustomobject]@{
        Vcenter = $Vcenter; Error = 0; Fail = 0; Warning = 0; Pass = 0; Info = 0
        CertStatus = 'UNKNOWN'; TotalChecks = 0; OverallStatus = 'Unknown'
        Reachable = $true; Message = ''; ReportJsonPath = ''; ReportTxtPath = ''
    }

    $ssh = $null; $sftp = $null
    try {
        $ssh = New-SSHSession -ComputerName $Vcenter -Port $sshPort -Credential $SshCredential `
            -AcceptKey -ConnectionTimeout $sshTimeout -ErrorAction Stop
        $sftp = New-SFTPSession -ComputerName $Vcenter -Port $sshPort -Credential $SshCredential `
            -AcceptKey -ConnectionTimeout $sshTimeout -ErrorAction Stop

        # 1) Ensure VDT present (upload only if missing)
        $entry = "$remoteDir/$entrypoint"
        $test = Invoke-SSHCommand -SessionId $ssh.SessionId -Command "test -e $(ConvertTo-ShellQuoted $entry) && echo OK"
        if (($test.Output -join '') -notmatch 'OK') {
            if (-not $localPkg -or -not (Test-Path $localPkg)) {
                throw "VDT not found at $entry and no -VdtPackage supplied to upload."
            }
            Write-Log "[$Vcenter] VDT missing - uploading $(Split-Path -Leaf $localPkg)" INFO
            $remoteZip = "/tmp/$(Split-Path -Leaf $localPkg)"
            Set-SFTPItem -SessionId $sftp.SessionId -Path $localPkg -Destination '/tmp' -Force
            $parent = Split-Path -Parent ($remoteDir.TrimEnd('/'))
            if (-not $parent) { $parent = '/tmp' }
            $extract = "$remotePy -c `"import zipfile; zipfile.ZipFile('$remoteZip').extractall('$parent')`""
            $ex = Invoke-SSHCommand -SessionId $ssh.SessionId -Command $extract -TimeOut 300
            if ($ex.ExitStatus -ne 0) { throw "VDT extract failed: $($ex.Error -join ' ')" }
        }
        else {
            Write-Log "[$Vcenter] VDT already present" DEBUG
        }

        # 2) Run VDT non-interactively.
        #    'y' answers the one-time vm-support manifest prompt; an optional SSO
        #    password answers the auth prompt on vCenter 7.x (ignored on 8.x+).
        if ($SsoPassword) {
            $feeder = "printf 'y\n%s\n' $(ConvertTo-ShellQuoted $SsoPassword)"
        }
        else {
            $feeder = "printf 'y\n'"
        }
        $runCmd = "bash -lc $(ConvertTo-ShellQuoted "cd $remoteDir && $feeder | $remotePy $entrypoint -p $product")"
        $run = Invoke-SSHCommand -SessionId $ssh.SessionId -Command $runCmd -TimeOut $runTimeout
        if ($run.ExitStatus -ne 0 -and ($run.Output -join '') -notmatch 'Report location') {
            throw "VDT run did not complete (rc=$($run.ExitStatus)): $(($run.Error -join ' ').Substring(0,[Math]::Min(500,($run.Error -join ' ').Length)))"
        }

        # 3) Download newest JSON (+ matching txt)
        $ls = Invoke-SSHCommand -SessionId $ssh.SessionId -Command "ls -t $(ConvertTo-ShellQuoted $jsonDir)/*.json 2>/dev/null | head -1"
        $remoteJson = ($ls.Output -join '').Trim()
        if (-not $remoteJson) { throw "No VDT JSON report found in $jsonDir" }

        $stamp = (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ')
        $safeVc = $Vcenter.Replace('.', '_')
        if (-not (Test-Path $ReportDir)) { New-Item -ItemType Directory -Path $ReportDir -Force | Out-Null }

        Get-SFTPItem -SessionId $sftp.SessionId -Path $remoteJson -Destination $ReportDir -Force
        $downloadedJson = Join-Path $ReportDir (Split-Path -Leaf $remoteJson)
        $localJson = Join-Path $ReportDir "$($safeVc)_$stamp.json"
        Move-Item -Path $downloadedJson -Destination $localJson -Force
        $result.ReportJsonPath = $localJson

        $base = [IO.Path]::GetFileNameWithoutExtension($remoteJson)
        $remoteTxt = "$txtDir/$base.txt"
        $txtTest = Invoke-SSHCommand -SessionId $ssh.SessionId -Command "test -e $(ConvertTo-ShellQuoted $remoteTxt) && echo OK"
        if (($txtTest.Output -join '') -match 'OK') {
            Get-SFTPItem -SessionId $sftp.SessionId -Path $remoteTxt -Destination $ReportDir -Force
            $downloadedTxt = Join-Path $ReportDir (Split-Path -Leaf $remoteTxt)
            $localTxt = Join-Path $ReportDir "$($safeVc)_$stamp.txt"
            Move-Item -Path $downloadedTxt -Destination $localTxt -Force
            $result.ReportTxtPath = $localTxt
        }

        # 4) Summarise
        $doc = Get-Content -Raw -Path $localJson | ConvertFrom-Json -Depth 64
        $certHints = if ($Config.cert_category_hints) { @($Config.cert_category_hints) } else { @('certificate', 'cert') }
        $warnFail = [bool]$Config.warnings_fail_overall
        $sum = Get-VDTSummary -ReportDoc $doc -CertHints $certHints -WarningsFailOverall $warnFail

        $result.Error = $sum.Error; $result.Fail = $sum.Fail; $result.Warning = $sum.Warning
        $result.Pass = $sum.Pass; $result.Info = $sum.Info; $result.CertStatus = $sum.CertStatus
        $result.TotalChecks = $sum.TotalChecks; $result.OverallStatus = $sum.OverallStatus
        $result.Message = 'OK'
        Write-Log (Format-SummaryLine $result) INFO
    }
    catch {
        $msg = $_.Exception.Message
        if ($msg -match 'connect|timed out|No such host|Unable to connect|refused') {
            $result.Reachable = $false
            $result.OverallStatus = 'Unreachable'
        }
        else {
            $result.OverallStatus = 'Error'
        }
        $result.CertStatus = 'UNKNOWN'
        $result.Error = 1
        $result.Message = $msg
        Write-Log "[$Vcenter] $msg" ERROR
    }
    finally {
        if ($ssh) { Remove-SSHSession -SessionId $ssh.SessionId | Out-Null }
        if ($sftp) { Remove-SFTPSession -SessionId $sftp.SessionId | Out-Null }
    }

    return $result
}

# --------------------------------------------------------------------------- #
# Credential + fleet resolution
# --------------------------------------------------------------------------- #
function Get-HostCredential {
    <# Resolve SSH (+ optional SSO) creds for a vCenter from CyberArk. #>
    param([Parameter(Mandatory)][string]$Vcenter, [Parameter(Mandatory)]$Config)
    $cc = $Config.cyberark
    $short = $Vcenter.Split('.')[0]
    $obj = $cc.object_template.Replace('{vcenter}', $Vcenter).Replace('{short}', $short)
    $sshCred = Get-CyberArkCredential -CcpConfig $cc -ObjectName $obj
    $secure = ConvertTo-SecureString $sshCred.Password -AsPlainText -Force
    $cred = [pscredential]::new($sshCred.UserName, $secure)

    $sso = $null
    if ($cc.sso_object_template) {
        try {
            $ssoObj = $cc.sso_object_template.Replace('{vcenter}', $Vcenter).Replace('{short}', $short)
            $sso = (Get-CyberArkCredential -CcpConfig $cc -ObjectName $ssoObj).Password
        }
        catch { Write-Log "[$Vcenter] No SSO credential retrieved ($($_.Exception.Message))" DEBUG }
    }
    [pscustomobject]@{ Ssh = $cred; Sso = $sso }
}

function Resolve-Fleet {
    param([Parameter(Mandatory)]$Config)
    if ($Hosts) { return @($Hosts.Split(',') | ForEach-Object { $_.Trim() } | Where-Object { $_ }) }

    $src = if ($Source) { $Source.ToLower() } elseif ($Config.source) { ([string]$Config.source).ToLower() } else { 'config' }
    if ($src -eq 'vrops') {
        $vrops = $Config.vrops
        if ($Config.cyberark -and $vrops.cyberark_object) {
            $c = Get-CyberArkCredential -CcpConfig $Config.cyberark -ObjectName $vrops.cyberark_object
            $vrops | Add-Member -NotePropertyName username -NotePropertyValue $c.UserName -Force
            $vrops | Add-Member -NotePropertyName password -NotePropertyValue $c.Password -Force
        }
        return Get-VcentersFromVrops -VropsConfig $vrops
    }
    return @($Config.vcenters)
}

# --------------------------------------------------------------------------- #
# Slack (chat.postMessage with a bot token)
# --------------------------------------------------------------------------- #
function Send-SlackReport {
    param(
        [string]$BotToken, [string]$Channel, [Parameter(Mandatory)]$Results,
        [string]$Title = 'vCenter VDT Health Check'
    )
    if (-not $BotToken -or -not $Channel) {
        Write-Log 'Slack token/channel not configured - skipping Slack post' WARNING
        return
    }
    $lines = $Results | ForEach-Object { Format-SummaryLine $_ }
    $color = '#2eb67d'
    if ($Results | Where-Object { $_.OverallStatus -in @('Failed', 'Error', 'Unreachable') -or -not $_.Reachable }) { $color = '#e01e5a' }
    elseif ($Results | Where-Object { $_.OverallStatus -eq 'Warning' }) { $color = '#ecb22e' }

    $ts = (Get-Date).ToUniversalTime().ToString('yyyy-MM-dd HH:mm') + ' UTC'
    $body = '```' + "`n" + ($lines -join "`n") + "`n" + '```'

    $payload = @{
        channel     = $Channel
        text        = "$Title - $ts"
        attachments = @(@{
                color  = $color
                blocks = @(
                    @{ type = 'header'; text = @{ type = 'plain_text'; text = $Title } }
                    @{ type = 'context'; elements = @(@{ type = 'mrkdwn'; text = "*Run:* $ts  |  *vCenters:* $($Results.Count)" }) }
                    @{ type = 'section'; text = @{ type = 'mrkdwn'; text = $body } }
                )
            })
    }
    $resp = Invoke-RestMethod -Uri 'https://slack.com/api/chat.postMessage' -Method Post `
        -Headers @{ Authorization = "Bearer $BotToken" } `
        -ContentType 'application/json; charset=utf-8' `
        -Body ($payload | ConvertTo-Json -Depth 12)
    if (-not $resp.ok) { Write-Log "Slack post failed: $($resp.error)" ERROR }
    else { Write-Log "Posted results to Slack channel $Channel" INFO }
}

# --------------------------------------------------------------------------- #
# Mode drivers
# --------------------------------------------------------------------------- #
function Invoke-InteractiveMode {
    param($Config)
    $vc = (Read-Host 'vCenter FQDN/IP').Trim()
    $user = (Read-Host 'SSH username [root]').Trim(); if (-not $user) { $user = 'root' }
    $sshSecure = Read-Host 'SSH password' -AsSecureString
    $cred = [pscredential]::new($user, $sshSecure)
    $ssoSecure = Read-Host 'SSO administrator@... password (blank for vCenter 8.x+/auto)' -AsSecureString
    $ssoPlain = [System.Net.NetworkCredential]::new('', $ssoSecure).Password
    if (-not $ssoPlain) { $ssoPlain = $null }

    $dir = if ($ReportDir) { $ReportDir } else { $ScriptDir }
    $res = Invoke-VDTOnHost -Vcenter $vc -SshCredential $cred -SsoPassword $ssoPlain -Config $Config -ReportDir $dir

    Write-Host ''
    Write-Host (Format-SummaryLine $res)
    if ($res.Message -and $res.Message -ne 'OK') { Write-Host "Note: $($res.Message)" }
    if ($res.ReportJsonPath) { Write-Host "Report (JSON): $($res.ReportJsonPath)" }
    if ($res.ReportTxtPath) { Write-Host "Report (TXT):  $($res.ReportTxtPath)" }
    return , @($res)
}

function Invoke-FleetMode {
    param($Config)
    $vcenters = @(Resolve-Fleet -Config $Config)
    if (-not $vcenters -or $vcenters.Count -eq 0) {
        Write-Log 'No vCenters resolved - nothing to do.' ERROR
        return @()
    }
    $dir = if ($ReportDir) { $ReportDir } elseif ($Config.report_dir) { $Config.report_dir } else { $ScriptDir }
    if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    $limit = if ($PSBoundParameters.ContainsKey('Throttle')) { $Throttle } elseif ($Config.max_workers) { [int]$Config.max_workers } else { 5 }

    Write-Log "Running VDT health check across $($vcenters.Count) vCenter(s), throttle=$limit" INFO

    # Re-create helper functions inside each parallel runspace.
    $funcNames = @(
        'Write-Log', 'Get-CyberArkCredential', 'Get-VcentersFromVrops',
        'Get-VDTCheckNodes', 'ConvertTo-Bucket', 'Get-VDTSummary',
        'Format-SummaryLine', 'ConvertTo-ShellQuoted', 'Invoke-VDTOnHost',
        'Get-HostCredential'
    )
    $funcDefs = foreach ($n in $funcNames) { "function $n {`n$((Get-Command $n).ScriptBlock)`n}" }

    $results = $vcenters | ForEach-Object -ThrottleLimit $limit -Parallel {
        foreach ($d in $using:funcDefs) { . ([scriptblock]::Create($d)) }
        Import-Module Posh-SSH -ErrorAction Stop | Out-Null
        $cfg = $using:Config
        $dir = $using:dir
        $LogLevel = $using:LogLevel
        $vc = $_
        try {
            $hc = Get-HostCredential -Vcenter $vc -Config $cfg
            Invoke-VDTOnHost -Vcenter $vc -SshCredential $hc.Ssh -SsoPassword $hc.Sso -Config $cfg -ReportDir $dir
        }
        catch {
            [pscustomobject]@{
                Vcenter = $vc; Error = 1; Fail = 0; Warning = 0; Pass = 0; Info = 0
                CertStatus = 'UNKNOWN'; TotalChecks = 0; OverallStatus = 'Error'
                Reachable = $false; Message = "Credential/setup failed: $($_.Exception.Message)"
                ReportJsonPath = ''; ReportTxtPath = ''
            }
        }
    }

    $results = @($results | Sort-Object Vcenter)

    # Consolidated run summary file
    $stamp = (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ')
    $summaryPath = Join-Path $dir "vdt_run_summary_$stamp.txt"
    $sb = [System.Text.StringBuilder]::new()
    foreach ($r in $results) {
        [void]$sb.AppendLine((Format-SummaryLine $r))
        if ($r.Message -and $r.Message -ne 'OK') { [void]$sb.AppendLine("    note: $($r.Message)") }
    }
    Set-Content -Path $summaryPath -Value $sb.ToString()
    Write-Log "Consolidated summary written to $summaryPath" INFO

    if (-not $NoSlack) {
        $slack = $Config.slack
        $token = if ($env:SLACK_BOT_TOKEN) { $env:SLACK_BOT_TOKEN } elseif ($slack.bot_token) { $slack.bot_token } else { '' }
        $channel = if ($slack.channel) { $slack.channel } else { '' }
        $title = if ($slack.title) { $slack.title } else { 'vCenter VDT Health Check' }
        try { Send-SlackReport -BotToken $token -Channel $channel -Results $results -Title $title }
        catch { Write-Log "Slack publish failed: $($_.Exception.Message)" ERROR }
    }

    return $results
}

# --------------------------------------------------------------------------- #
# Main
# --------------------------------------------------------------------------- #
function Main {
    if (-not (Get-Module -ListAvailable -Name Posh-SSH)) {
        Write-Log 'Posh-SSH module not found. Install with: Install-Module Posh-SSH -Scope CurrentUser' WARNING
    }

    $config = [pscustomobject]@{}
    if ($ConfigPath) { $config = Get-Content -Raw -Path $ConfigPath | ConvertFrom-Json -Depth 64 }
    if ($VdtPackage) { $config | Add-Member -NotePropertyName vdt_package -NotePropertyValue $VdtPackage -Force }

    if ($Mode -eq 'Interactive' -and -not $CI) {
        $results = Invoke-InteractiveMode -Config $config
    }
    else {
        if (-not $ConfigPath -and -not $Hosts) {
            Write-Log 'Fleet/CI mode requires -ConfigPath (or -Hosts).' ERROR
            exit 2
        }
        $results = Invoke-FleetMode -Config $config
    }

    $failed = @($results | Where-Object {
            $_.OverallStatus -in @('Failed', 'Error', 'Unreachable') -or -not $_.Reachable
        })
    if ($failed.Count -gt 0) {
        Write-Log "$($failed.Count)/$($results.Count) vCenter(s) reported problems." WARNING
        exit 1
    }
    exit 0
}

Main
