# vSphere Waste Audit (PowerShell / PowerCLI)

PowerCLI twin of the Python tool. Read-only finder for reclaimable resources
across one or many vCenters, reporting to CSV, HTML, and Slack. Identical
summary semantics and shared config schema.

```
vcsa01: Waste Audit - (Snapshots:340/2.1TB | OrphanVMDKs:22/1.4TB | StaleVMs:18/680GB | Reclaimable:~4.2TB | Mode:audit | Status:ReviewNeeded)
```

## Requirements

- PowerShell **7.0+**
- **VMware.PowerCLI**: `Install-Module VMware.PowerCLI -Scope CurrentUser`

## What it finds

| Category | How | Default |
|---|---|---|
| **Old snapshots** | `Get-VM \| Get-Snapshot`, delta size from `SizeGB` | age > 7 days |
| **Orphaned VMDKs** | `Get-HardDisk` paths subtracted from datastore `.vmdk` files via `VimDatastore` PSDrive | report-only |
| **Stale VMs** | `PoweredOff` + most recent `VmPoweredOffEvent` via `Get-VIEvent` | off > 30 days |

## Out of scope (by design)

- **vSAN and vVol datastores are NOT scanned for orphaned VMDKs** — UUID-addressed objects break the naive subtraction method. Detected, skipped, and reported.
- **VM utilisation / idle analysis is NOT performed here** — use Aria Operations (vROps) reporting.

## Modes

```powershell
# audit (default) — report only
./Invoke-VsphereWasteAudit.ps1 -Mode Audit -ConfigPath ./vsphere_waste_config.json

# interactive single vCenter
./Invoke-VsphereWasteAudit.ps1 -Mode InteractiveCreds

# dry-run — reviewable JSON plan (orphans excluded)
./Invoke-VsphereWasteAudit.ps1 -Mode DryRun -ConfigPath ./vsphere_waste_config.json

# remediate — HARD GATED, forbidden under -CI
./Invoke-VsphereWasteAudit.ps1 -Mode Remediate `
    -ApprovalFile ./reports/waste_dryrun_plan_<stamp>.json -IUnderstand
```

> Destructive execution is intentionally **not wired** in the published tool — `Remediate` validates and logs approved actions only. Enable per-category calls after security review.

## Safety

- Read-only by default; use a vCenter read-only service account (visibility reported).
- Orphaned VMDKs never auto-removed and excluded from the remediation plan; shared datastores flagged low-confidence.
- `exclude_name_patterns` skips known-keep VMs (DR targets, license servers).
- Each vCenter isolated in try/catch.

## Notes

- Credentials from CyberArk CCP/AIM. Slack token via `SLACK_BOT_TOKEN` env var preferred.
- PowerCLI sessions aren't thread-safe across runspaces, so vCenters are processed sequentially (the Python tool parallelises). For large fleets, shard by running multiple invocations.
- Targets PowerShell 7 + current PowerCLI; lint with `Invoke-ScriptAnalyzer` and smoke-test against a live vCenter before scheduling.
