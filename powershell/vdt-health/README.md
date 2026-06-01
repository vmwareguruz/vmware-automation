# vCenter VDT Health Check (PowerShell)

PowerShell 7 twin of the Python tool. Orchestrates VMware's **vSphere
Diagnostic Tool (VDT)** across one or many vCenter Server Appliances and reports
a one-line health summary to Slack. Identical summary semantics and config
schema as the Python version.

```
vcsa01.corp.example.com: VDT Summary - (Error:0 | Fail:0 | Warning:0 | Pass:725 | Cert_Status:OK | Total_Checks:725 | Overall_Status:Passed)
```

## Requirements

- PowerShell **7.0+**
- **Posh-SSH** module: `Install-Module Posh-SSH -Scope CurrentUser`

## How it works

VDT runs **on** the appliance. This script SSHes in (Posh-SSH), uploads VDT only
if it's missing, runs it non-interactively, downloads the newest JSON report,
collapses it to the summary line, and posts to Slack via `chat.postMessage`.

A `FAIL` carrying a Python traceback is counted as **Error**, not **Fail**.
`INFO` results are excluded from `Total_Checks`. `Cert_Status` is derived from
the certificate branch of the report.

## Setup

```powershell
Copy-Item vdt_health_config.sample.json vdt_health_config.json   # then edit
```

## Three use cases

**1) Interactive — single vCenter, prompts, save locally**
```powershell
./Invoke-VDTHealthCheck.ps1 -Mode Interactive -VdtPackage ./vdt-2.3.0_05-04-2026.zip
```

**2) Fleet — config or vROps list, CyberArk creds, Slack**
```powershell
# from config
./Invoke-VDTHealthCheck.ps1 -Mode Fleet -ConfigPath ./vdt_health_config.json

# discovered from vROps
./Invoke-VDTHealthCheck.ps1 -Mode Fleet -Source Vrops -ConfigPath ./vdt_health_config.json
```

**3) Automated — scheduled CI**
```powershell
./Invoke-VDTHealthCheck.ps1 -Mode Fleet -ConfigPath ./runtime_config.json -CI
```
`-CI` exits non-zero if any vCenter fails or is unreachable.

## Credentials (CyberArk CCP/AIM)

Fetched at runtime from the CyberArk Central Credential Provider via `AppID`
(+ optional PEM client cert for mutual TLS). Object names are templated per
vCenter using `{short}` (first hostname label) and `{vcenter}` (full FQDN).

## Slack

Set `SLACK_BOT_TOKEN` in the environment (preferred) or `slack.bot_token` in the
config. Token needs `chat:write` and must be in the target channel
(`slack.channel`).

## Resilience & concurrency

Each vCenter is isolated in try/catch; one bad appliance never stops the run.
Fleet runs use `ForEach-Object -Parallel` with `-Throttle` (default 5). Helper
functions and the Posh-SSH module are re-imported inside each parallel runspace.

## Notes

- Standardized on **VDT 2.3.0**; set `remote.vdt_dir` to the extracted path.
- This script targets PowerShell 7 semantics (null-coalescing, `-Parallel`,
  `X509Certificate2.CreateFromPemFile`). Lint once in your environment with
  `Invoke-ScriptAnalyzer` before publishing.
- Secrets are never logged or written into reports.
