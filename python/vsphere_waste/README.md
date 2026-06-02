# vSphere Waste Audit (Python)

Read-only tool that finds reclaimable resources across one or many vCenters and
reports them to CSV, HTML, and Slack. Connects via the vSphere API (pyVmomi)
using an SSO **read-only** service account — no SSH, no agents.

```
vcsa01: Waste Audit - (Snapshots:340/2.1TB | OrphanVMDKs:22/1.4TB | StaleVMs:18/680GB | Reclaimable:~4.2TB | Mode:audit | Status:ReviewNeeded)
```

## What it finds

| Category | How it's detected | Notes |
|---|---|---|
| **Old snapshots** | Snapshot tree walked recursively; true size from `layoutEx` (delta + vmsn + mem) | Default age > 7 days |
| **Orphaned VMDKs** | Every VM disk backing (incl. snapshot parents) subtracted from on-datastore `.vmdk` files | Excludes templates, flat/delta/ctk extents; **report-only, never auto-deleted** |
| **Stale VMs** | Powered off longer than threshold (timestamp from `VmPoweredOffEvent`) | Default off > 30 days |

## Out of scope (by design)

- **vSAN and vVol datastores are NOT scanned for orphaned VMDKs.** Their objects are addressed by UUID rather than friendly datastore paths, so the naive subtraction method produces false positives. These datastore types are detected, skipped, and the skip is reported in the output and HTML scope section.
- **VM utilisation / idle analysis is NOT performed here.** That is handled separately through Aria Operations (vROps) reporting.

## Safety model

- **Read-only by default.** The default `audit` mode touches nothing.
- **Use a read-only service account.** Findings are bounded by what that account can see; the report states the visibility scope explicitly.
- **Orphaned VMDKs are never auto-removed** and are excluded from any remediation plan. Shared datastores are flagged low-confidence.
- **Allowlist.** `exclude_name_patterns` skips known-keep VMs like DR targets and license servers.

## Three modes

```bash
# 1) audit (default) — detect + report, touches nothing
python vsphere_waste_audit.py --mode audit --config vsphere_waste_config.json

# interactive single-vCenter with prompted creds
python vsphere_waste_audit.py --mode interactive-creds

# 2) dry-run — emit a reviewable JSON action plan (orphans excluded)
python vsphere_waste_audit.py --mode dry-run --config vsphere_waste_config.json

# 3) remediate — HARD GATED: edit the dry-run plan (set approved=true),
#    then run with both flags. Forbidden under --ci.
python vsphere_waste_audit.py --mode remediate \
    --approval-file reports/waste_dryrun_plan_<stamp>.json --i-understand
```

> The published tool ships with destructive execution **intentionally not wired**. `remediate` validates and logs approved actions; enable the actual snapshot-removal / VM-unregister calls only after your own security review.

## Outputs

- **CSV** per category, sorted by size
- **HTML** rollup with KPIs and a scope/visibility section
- **Slack** consolidated summary via `chat.postMessage` (`SLACK_BOT_TOKEN` env var preferred)

## Install

```bash
pip install -r requirements.txt
cp vsphere_waste_config.sample.json vsphere_waste_config.json   # then edit
```

## Resilience

Each vCenter runs in its own try/except and fans out in parallel (`max_workers`).
One unreachable vCenter, one bad datastore, or one un-scannable VM never aborts
the run.

## Notes

- Credentials come from CyberArk CCP/AIM (same pattern as the VDT tool); the
  account should hold a vCenter read-only role.
- A PowerCLI twin with identical output lives in `powershell/vsphere-waste/`.
- Not yet run against a live vCenter — logic is unit-tested; smoke-test the
  pyVmomi calls in your environment.
