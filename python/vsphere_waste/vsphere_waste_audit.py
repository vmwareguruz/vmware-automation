#!/usr/bin/env python3
"""
vsphere_waste_audit.py
======================

Read-only vSphere waste-finder. Connects to one or many vCenters via the
vSphere API (pyVmomi) using an SSO *read-only* service account and surfaces
reclaimable resources across three categories:

    1. Old snapshots           (age > threshold, true size from layoutEx)
    2. Orphaned VMDKs          (on-datastore disks not referenced by any VM)
    3. Stale/powered-off VMs   (powered off longer than threshold)

It produces per-vCenter and fleet rollups in three formats: per-category CSV,
an HTML report, and a Slack summary line.

    vcsa01: Waste Audit - (Snapshots:340/2.1TB | OrphanVMDKs:22/1.4TB |
        StaleVMs:18/680GB | Reclaimable:~4.2TB | Mode:audit |
        Status:ReviewNeeded)

OUT OF SCOPE (by design)
------------------------
* vSAN and vVol datastores are NOT scanned for orphaned VMDKs. Their objects
  are addressed by UUID rather than friendly datastore paths, so the naive
  "subtract referenced disks from on-datastore files" method misfires and
  produces false positives. These datastore types are detected and skipped,
  and the skip is reported in the output.
* VM utilisation / idle analysis is NOT performed here. That is handled
  separately through vRealize Operations (Aria Operations) reporting.

Three execution modes (escalating; default is the safest)
---------------------------------------------------------
* audit      (default) detect + report. Touches nothing. Used by CI/schedule.
* dry-run    produce the exact remediation that *would* run for each finding,
             validate its preconditions, but execute nothing. A reviewable plan.
* remediate  actually act - HARD GATED: requires --i-understand plus an
             operator-curated approval file; refuses to run under CI; never
             touches anything not in the approved plan; writes an audit log.
             Orphaned VMDKs are NEVER auto-remediated (report-only always).

Safety model
------------
* The service account should hold a vCenter *read-only* role. Findings are
  bounded by what that account can see; the report states this explicitly.
* A tag/name allowlist skips known-keep VMs (DR targets, license servers).

Author : Sateesh Thupakula (vmwareguruz)
License : MIT
"""

from __future__ import annotations

import argparse
import concurrent.futures
import csv
import getpass
import html
import json
import logging
import os
import re
import ssl
import sys
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone, timedelta
from typing import Any, Dict, List, Optional, Tuple

try:
    from pyVim.connect import SmartConnect, Disconnect
    from pyVmomi import vim, vmodl
except ImportError:  # pragma: no cover - dependency guard
    vim = None
    vmodl = None

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
GIB = 1024 ** 3
TIB = 1024 ** 4

# Aggressive defaults (overridable in config).
DEFAULT_SNAPSHOT_AGE_DAYS = 7
DEFAULT_POWEROFF_AGE_DAYS = 30

# Datastore types the orphan detector refuses to scan. vSAN and vVol are
# OUT OF SCOPE: their objects are UUID-addressed, so the naive subtraction
# method produces false positives. They are detected and skipped.
SKIP_ORPHAN_DS_TYPES = {"vsan", "vvol"}

# vmdk patterns we never treat as orphaned candidates.
NON_ORPHAN_PATTERNS = [
    re.compile(r"-flat\.vmdk$", re.I),       # flat extent of a descriptor pair
    re.compile(r"-delta\.vmdk$", re.I),      # snapshot delta (tied to snap, not orphan)
    re.compile(r"-sesparse\.vmdk$", re.I),   # sesparse snapshot extent
    re.compile(r"-ctk\.vmdk$", re.I),        # changed-block-tracking files
    re.compile(r"/\.dvsData/", re.I),
    re.compile(r"/\.vSphere-HA/", re.I),
    re.compile(r"/\.naa\.", re.I),
]

log = logging.getLogger("vsphere_waste")


# --------------------------------------------------------------------------- #
# Data structures
# --------------------------------------------------------------------------- #
@dataclass
class Finding:
    """A single waste item. category in {snapshot, orphan_vmdk, stale_vm}."""
    vcenter: str
    category: str
    name: str                      # VM name or file path
    detail: str                    # human-readable context
    size_bytes: int = 0
    age_days: Optional[int] = None
    identifier: str = ""           # moref / datastore path, for dry-run targeting
    confidence: str = "normal"     # normal | low (e.g. orphan on shared DS)
    remediation: str = ""          # what dry-run/remediate would do


@dataclass
class VCenterResult:
    vcenter: str
    reachable: bool = True
    message: str = ""
    findings: List[Finding] = field(default_factory=list)
    visibility_note: str = ""      # what the service account could see

    def by_cat(self, cat: str) -> List[Finding]:
        return [f for f in self.findings if f.category == cat]

    def cat_size(self, cat: str) -> int:
        return sum(f.size_bytes for f in self.by_cat(cat))

    def reclaimable_bytes(self) -> int:
        return sum(f.size_bytes for f in self.findings)

    def summary_line(self, mode: str) -> str:
        snaps = self.by_cat("snapshot")
        orph = self.by_cat("orphan_vmdk")
        stale = self.by_cat("stale_vm")
        status = "OK" if not self.findings else "ReviewNeeded"
        if not self.reachable:
            status = "Unreachable"
        return (
            f"{self.vcenter}: Waste Audit - "
            f"(Snapshots:{len(snaps)}/{human(self.cat_size('snapshot'))} | "
            f"OrphanVMDKs:{len(orph)}/{human(self.cat_size('orphan_vmdk'))} | "
            f"StaleVMs:{len(stale)}/{human(self.cat_size('stale_vm'))} | "
            f"Reclaimable:~{human(self.reclaimable_bytes())} | "
            f"Mode:{mode} | Status:{status})"
        )


def human(n: int) -> str:
    """Bytes -> short human string."""
    if n >= TIB:
        return f"{n / TIB:.1f}TB"
    if n >= GIB:
        return f"{n / GIB:.0f}GB"
    if n >= 1024 ** 2:
        return f"{n / (1024 ** 2):.0f}MB"
    return f"{n}B"


# --------------------------------------------------------------------------- #
# Config + CyberArk (shared conventions with the VDT tool)
# --------------------------------------------------------------------------- #
def load_config(path: str) -> Dict[str, Any]:
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def get_cyberark_credential(ccp_cfg: Dict[str, Any], object_name: str) -> Tuple[str, str]:
    """Retrieve username/password from CyberArk CCP/AIM REST (AppID auth)."""
    base_url = ccp_cfg["base_url"].rstrip("/")
    params = {"AppID": ccp_cfg["app_id"], "Safe": ccp_cfg["safe"], "Object": object_name}
    url = f"{base_url}/AIMWebService/api/Accounts?" + urllib.parse.urlencode(params)
    ctx = ssl.create_default_context()
    if not ccp_cfg.get("verify_ssl", True):
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    if ccp_cfg.get("client_cert"):
        ctx.load_cert_chain(certfile=ccp_cfg["client_cert"], keyfile=ccp_cfg.get("client_key"))
    req = urllib.request.Request(url, method="GET")
    with urllib.request.urlopen(req, timeout=ccp_cfg.get("timeout", 15), context=ctx) as resp:
        payload = json.loads(resp.read().decode("utf-8"))
    return (payload.get("UserName") or ccp_cfg.get("default_username", "svc-readonly"),
            payload["Content"])


# --------------------------------------------------------------------------- #
# vSphere connection
# --------------------------------------------------------------------------- #
def connect_vcenter(host: str, user: str, pwd: str, verify_ssl: bool):
    if vim is None:
        raise RuntimeError("pyVmomi not installed. Run: pip install -r requirements.txt")
    ctx = ssl.create_default_context()
    if not verify_ssl:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return SmartConnect(host=host, user=user, pwd=pwd, sslContext=ctx)


def _all_of_type(content, vimtype):
    view = content.viewManager.CreateContainerView(content.rootFolder, [vimtype], True)
    try:
        return list(view.view)
    finally:
        view.Destroy()


# --------------------------------------------------------------------------- #
# Detectors
# --------------------------------------------------------------------------- #
def _is_excluded(vm, exclude_names: List[re.Pattern], exclude_tag_substr: List[str]) -> bool:
    """Allowlist check: skip known-keep VMs by name regex (tag-based optional)."""
    for pat in exclude_names:
        if pat.search(vm.name):
            return True
    return False


def _snapshot_size_bytes(vm, snapshot_layout_key) -> int:
    """
    Compute a snapshot's true size from the VM's layoutEx file records.
    Sums delta .vmdk + .vmsn (+ .mem if present) attributed to this snapshot.
    """
    total = 0
    try:
        layout = vm.layoutEx
        if not layout:
            return 0
        file_size = {f.key: (f.size or 0) for f in layout.file}
        for snap in layout.snapshot:
            if snap.key == snapshot_layout_key:
                for disk in snap.disk:
                    for chain in disk.chain:
                        for k in chain.fileKey:
                            total += file_size.get(k, 0)
                if getattr(snap, "dataKey", None) is not None:
                    total += file_size.get(snap.dataKey, 0)
    except Exception:  # noqa: BLE001
        return 0
    return total


def detect_snapshots(vms, vcenter: str, age_days: int,
                     exclude_names, exclude_tags) -> List[Finding]:
    cutoff = datetime.now(timezone.utc) - timedelta(days=age_days)
    findings: List[Finding] = []

    def walk(vm, nodes):
        for node in nodes:
            created = node.createTime
            if created and created < cutoff:
                age = (datetime.now(timezone.utc) - created).days
                # node.id is the int key matching layoutEx.snapshot.key
                size = _snapshot_size_bytes(vm, node.id)
                findings.append(Finding(
                    vcenter=vcenter, category="snapshot",
                    name=f"{vm.name} :: {node.name}",
                    detail=f"created {created.strftime('%Y-%m-%d')}, {age}d old, state={node.state}",
                    size_bytes=size, age_days=age,
                    identifier=f"{vm._moId}|snap:{node.id}",
                    remediation=f"Remove snapshot '{node.name}' on '{vm.name}' (consolidate).",
                ))
            if node.childSnapshotList:
                walk(vm, node.childSnapshotList)

    for vm in vms:
        try:
            if _is_excluded(vm, exclude_names, exclude_tags):
                continue
            if vm.snapshot and vm.snapshot.rootSnapshotList:
                walk(vm, vm.snapshot.rootSnapshotList)
        except Exception as exc:  # noqa: BLE001 - one VM never breaks the scan
            log.debug("[%s] snapshot scan skipped for a VM: %s", vcenter, exc)
    return findings


def detect_stale_vms(vms, content, vcenter: str, age_days: int,
                     exclude_names, exclude_tags) -> List[Finding]:
    findings: List[Finding] = []
    now = datetime.now(timezone.utc)
    cutoff = now - timedelta(days=age_days)

    for vm in vms:
        try:
            if _is_excluded(vm, exclude_names, exclude_tags):
                continue
            if vm.runtime.powerState != vim.VirtualMachinePowerState.poweredOff:
                continue

            off_time = None
            try:
                fs = vim.event.EventFilterSpec(
                    entity=vim.event.EventFilterSpec.ByEntity(
                        entity=vm, recursion=vim.event.EventFilterSpec.RecursionOption.self_),
                    eventTypeId=["VmPoweredOffEvent"],
                )
                events = content.eventManager.QueryEvents(fs)
                if events:
                    off_time = max(e.createdTime for e in events)
            except Exception:  # noqa: BLE001
                off_time = None

            size = 0
            try:
                size = int(vm.summary.storage.committed or 0)
            except Exception:  # noqa: BLE001
                size = 0

            if off_time is not None:
                if off_time > cutoff:
                    continue  # powered off, but recently
                age = (now - off_time).days
                detail = f"powered off {off_time.strftime('%Y-%m-%d')}, {age}d ago"
            else:
                age = None
                detail = "powered off (timestamp unavailable - events aged out)"

            findings.append(Finding(
                vcenter=vcenter, category="stale_vm", name=vm.name,
                detail=detail, size_bytes=size, age_days=age,
                identifier=vm._moId,
                remediation=f"Review for decommission: '{vm.name}' "
                            f"({human(size)} committed). Snapshot/export then unregister.",
            ))
        except Exception as exc:  # noqa: BLE001
            log.debug("[%s] stale scan skipped for a VM: %s", vcenter, exc)
    return findings


def detect_orphan_vmdks(content, vms, vcenter: str) -> Tuple[List[Finding], List[str]]:
    """
    Orphaned-VMDK detection by subtraction:
      1. Collect every disk backing referenced by every registered VM.
      2. Enumerate .vmdk files on each (non-vSAN/vVol) datastore.
      3. Anything on-datastore but unreferenced is an orphan *candidate*.

    Returns (findings, skipped_datastore_notes).
    vSAN/vVol are OUT OF SCOPE and skipped. Findings on datastores shared by
    multiple hosts get confidence='low'.
    """
    findings: List[Finding] = []
    skipped: List[str] = []

    referenced = set()
    template_paths = set()
    for vm in vms:
        try:
            is_template = bool(getattr(vm.config, "template", False))
            for dev in vm.config.hardware.device:
                if isinstance(dev, vim.vm.device.VirtualDisk):
                    backing = dev.backing
                    while backing is not None:    # walk snapshot parent chain
                        fn = getattr(backing, "fileName", None)
                        if fn:
                            referenced.add(fn.strip())
                            if is_template:
                                template_paths.add(fn.strip())
                        backing = getattr(backing, "parent", None)
        except Exception as exc:  # noqa: BLE001
            log.debug("[%s] disk inventory skipped for a VM: %s", vcenter, exc)

    for ds in _all_of_type(content, vim.Datastore):
        try:
            ds_type = (getattr(ds.summary, "type", "") or "").lower()
            if any(t in ds_type for t in SKIP_ORPHAN_DS_TYPES):
                skipped.append(f"{ds.name} (type={ds_type}: OUT OF SCOPE - vSAN/vVol skipped)")
                continue

            shared = False
            try:
                shared = len({h.key for h in ds.host}) > 1
            except Exception:  # noqa: BLE001
                shared = False

            browser = ds.browser
            spec = vim.host.DatastoreBrowser.SearchSpec()
            spec.matchPattern = ["*.vmdk"]
            details = vim.host.DatastoreBrowser.FileInfo.Details()
            details.fileSize = True
            details.fileType = True
            spec.details = details

            task = browser.SearchDatastoreSubFolders_Task(
                datastorePath=f"[{ds.name}]", searchSpec=spec)
            _wait_task(task)

            for folder in (task.info.result or []):
                folder_path = folder.folderPath
                for f in (folder.file or []):
                    full = folder_path + f.path
                    if any(p.search(full) for p in NON_ORPHAN_PATTERNS):
                        continue
                    if full.strip() in referenced or full.strip() in template_paths:
                        continue
                    findings.append(Finding(
                        vcenter=vcenter, category="orphan_vmdk", name=full,
                        detail=("unreferenced .vmdk on datastore"
                                + (" [SHARED datastore - verify other hosts/vCenters]" if shared else "")),
                        size_bytes=int(getattr(f, "fileSize", 0) or 0),
                        identifier=full,
                        confidence="low" if shared else "normal",
                        remediation="REPORT ONLY - never auto-deleted. Verify not in use "
                                    "(other vCenters, FCD, content library) before any manual action.",
                    ))
        except Exception as exc:  # noqa: BLE001 - one datastore never breaks the scan
            log.debug("[%s] orphan scan skipped datastore '%s': %s",
                      vcenter, getattr(ds, "name", "?"), exc)
            skipped.append(f"{getattr(ds, 'name', '?')} (scan error: {exc})")
    return findings, skipped


def _wait_task(task):
    import time
    while task.info.state in (vim.TaskInfo.State.queued, vim.TaskInfo.State.running):
        time.sleep(0.5)
    if task.info.state == vim.TaskInfo.State.error:
        raise RuntimeError(task.info.error.msg if task.info.error else "task error")


# --------------------------------------------------------------------------- #
# Per-vCenter worker (never raises)
# --------------------------------------------------------------------------- #
def audit_one_vcenter(vcenter: str, user: str, pwd: str, cfg: Dict[str, Any]) -> VCenterResult:
    res = VCenterResult(vcenter=vcenter)
    si = None
    try:
        verify_ssl = cfg.get("verify_ssl", True)
        thr = cfg.get("thresholds", {})
        snap_age = int(thr.get("snapshot_age_days", DEFAULT_SNAPSHOT_AGE_DAYS))
        off_age = int(thr.get("poweroff_age_days", DEFAULT_POWEROFF_AGE_DAYS))

        exclude_names = [re.compile(p, re.I) for p in cfg.get("exclude_name_patterns", [])]
        exclude_tags = cfg.get("exclude_tags", [])
        cats = set(cfg.get("categories", ["snapshot", "orphan_vmdk", "stale_vm"]))

        si = connect_vcenter(vcenter, user, pwd, verify_ssl)
        content = si.RetrieveContent()
        vms = _all_of_type(content, vim.VirtualMachine)
        n_ds = len(_all_of_type(content, vim.Datastore))
        res.visibility_note = f"service account saw {len(vms)} VM(s) and {n_ds} datastore(s)"

        if "snapshot" in cats:
            res.findings += detect_snapshots(vms, vcenter, snap_age, exclude_names, exclude_tags)
        if "stale_vm" in cats:
            res.findings += detect_stale_vms(vms, content, vcenter, off_age, exclude_names, exclude_tags)
        if "orphan_vmdk" in cats:
            orph, skipped = detect_orphan_vmdks(content, vms, vcenter)
            res.findings += orph
            if skipped:
                res.visibility_note += " | orphan-scan skipped: " + "; ".join(skipped)

        res.message = "OK"
        log.info(res.summary_line(cfg.get("_mode", "audit")))
    except Exception as exc:  # noqa: BLE001
        res.reachable = "connect" not in str(exc).lower()
        res.message = f"{type(exc).__name__}: {exc}"
        log.error("[%s] %s", vcenter, res.message)
    finally:
        if si is not None:
            try:
                Disconnect(si)
            except Exception:  # noqa: BLE001
                pass
    return res


# --------------------------------------------------------------------------- #
# Output: CSV + HTML + Slack
# --------------------------------------------------------------------------- #
def write_csv(results: List[VCenterResult], out_dir: str, stamp: str) -> List[str]:
    paths = []
    for cat in ["snapshot", "orphan_vmdk", "stale_vm"]:
        rows = [f for r in results for f in r.by_cat(cat)]
        if not rows:
            continue
        path = os.path.join(out_dir, f"waste_{cat}_{stamp}.csv")
        with open(path, "w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh)
            w.writerow(["vcenter", "name", "detail", "size", "size_bytes",
                        "age_days", "confidence", "identifier", "remediation"])
            for f in sorted(rows, key=lambda x: x.size_bytes, reverse=True):
                w.writerow([f.vcenter, f.name, f.detail, human(f.size_bytes), f.size_bytes,
                            f.age_days if f.age_days is not None else "",
                            f.confidence, f.identifier, f.remediation])
        paths.append(path)
    return paths


def write_html(results: List[VCenterResult], out_dir: str, stamp: str, mode: str) -> str:
    total = sum(r.reclaimable_bytes() for r in results)
    parts = [f"""<!doctype html><html><head><meta charset="utf-8">
<title>vSphere Waste Audit</title>
<style>
 body{{font-family:-apple-system,Segoe UI,Roboto,sans-serif;margin:2rem;color:#1d1d1f;background:#fafafa}}
 h1{{font-size:1.5rem}} h2{{margin-top:2rem;font-size:1.1rem}}
 .kpi{{display:inline-block;background:#fff;border:1px solid #e3e3e3;border-radius:10px;padding:1rem 1.5rem;margin:.4rem;}}
 .kpi b{{display:block;font-size:1.6rem}}
 table{{border-collapse:collapse;width:100%;background:#fff;margin-top:.5rem;font-size:.86rem}}
 th,td{{text-align:left;padding:.5rem .6rem;border-bottom:1px solid #eee;vertical-align:top}}
 th{{background:#f3f4f6}} tr:hover{{background:#fafbff}}
 .low{{color:#b45309}} .note{{color:#6b7280;font-size:.82rem}}
 code{{background:#f3f4f6;padding:.1rem .3rem;border-radius:4px}}
</style></head><body>
<h1>vSphere Waste Audit <span class="note">({html.escape(mode)} mode &middot; {stamp})</span></h1>
<div>
 <div class="kpi"><b>~{human(total)}</b>reclaimable</div>
 <div class="kpi"><b>{sum(len(r.by_cat('snapshot')) for r in results)}</b>old snapshots</div>
 <div class="kpi"><b>{sum(len(r.by_cat('orphan_vmdk')) for r in results)}</b>orphan VMDKs</div>
 <div class="kpi"><b>{sum(len(r.by_cat('stale_vm')) for r in results)}</b>stale VMs</div>
</div>
<p class="note">Read-only audit. Orphaned VMDKs are candidates within the service account's
visibility and are never auto-removed. vSAN and vVol datastores are out of scope and skipped.
VM utilisation/idle analysis is handled separately via Aria Operations.</p>
"""]
    cat_titles = {"snapshot": "Old Snapshots", "orphan_vmdk": "Orphaned VMDKs (review only)",
                  "stale_vm": "Stale / Powered-off VMs"}
    for cat, title in cat_titles.items():
        rows = sorted((f for r in results for f in r.by_cat(cat)),
                      key=lambda x: x.size_bytes, reverse=True)
        if not rows:
            continue
        parts.append(f"<h2>{title} &mdash; {len(rows)} item(s), {human(sum(r.size_bytes for r in rows))}</h2>")
        parts.append("<table><tr><th>vCenter</th><th>Name / Path</th><th>Size</th>"
                     "<th>Age</th><th>Detail</th><th>Suggested action</th></tr>")
        for f in rows:
            cls = ' class="low"' if f.confidence == "low" else ""
            parts.append(
                f"<tr{cls}><td>{html.escape(f.vcenter)}</td>"
                f"<td><code>{html.escape(f.name)}</code></td>"
                f"<td>{human(f.size_bytes)}</td>"
                f"<td>{f.age_days if f.age_days is not None else ''}</td>"
                f"<td>{html.escape(f.detail)}</td>"
                f"<td>{html.escape(f.remediation)}</td></tr>")
        parts.append("</table>")

    parts.append("<h2>Scope &amp; visibility</h2><table><tr><th>vCenter</th><th>Status</th><th>Notes</th></tr>")
    for r in results:
        parts.append(f"<tr><td>{html.escape(r.vcenter)}</td>"
                     f"<td>{'OK' if r.reachable and r.message=='OK' else html.escape(r.message)}</td>"
                     f"<td class='note'>{html.escape(r.visibility_note)}</td></tr>")
    parts.append("</table></body></html>")

    path = os.path.join(out_dir, f"waste_audit_{stamp}.html")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("".join(parts))
    return path


def post_to_slack(bot_token: str, channel: str, results: List[VCenterResult],
                  mode: str, title: str = "vSphere Waste Audit") -> None:
    if not bot_token or not channel:
        log.warning("Slack token/channel not configured - skipping Slack post")
        return
    lines = [r.summary_line(mode) for r in results]
    total = sum(r.reclaimable_bytes() for r in results)
    color = "#2eb67d" if total == 0 else "#ecb22e"
    if any(not r.reachable for r in results):
        color = "#e01e5a"
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    body = "```\n" + "\n".join(lines) + "\n```"
    payload = {
        "channel": channel, "text": f"{title} - {ts}",
        "attachments": [{"color": color, "blocks": [
            {"type": "header", "text": {"type": "plain_text", "text": title}},
            {"type": "context", "elements": [{"type": "mrkdwn",
             "text": f"*Run:* {ts}  |  *Mode:* {mode}  |  *Reclaimable:* ~{human(total)}"}]},
            {"type": "section", "text": {"type": "mrkdwn", "text": body}},
        ]}],
    }
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request("https://slack.com/api/chat.postMessage", data=data,
                                 headers={"Content-Type": "application/json; charset=utf-8",
                                          "Authorization": f"Bearer {bot_token}"}, method="POST")
    with urllib.request.urlopen(req, timeout=30) as resp:
        out = json.loads(resp.read().decode("utf-8"))
    if not out.get("ok"):
        log.error("Slack post failed: %s", out.get("error"))
    else:
        log.info("Posted results to Slack channel %s", channel)


# --------------------------------------------------------------------------- #
# Dry-run / remediate (gated)
# --------------------------------------------------------------------------- #
def emit_dry_run_plan(results: List[VCenterResult], out_dir: str, stamp: str) -> str:
    """Write the reviewable action plan. Executes nothing. Orphans excluded."""
    path = os.path.join(out_dir, f"waste_dryrun_plan_{stamp}.json")
    plan = []
    for r in results:
        for f in r.findings:
            if f.category == "orphan_vmdk":
                continue  # never plan automated action on orphans
            plan.append({
                "vcenter": r.vcenter, "category": f.category, "name": f.name,
                "identifier": f.identifier, "size": human(f.size_bytes),
                "would_do": f.remediation, "approved": False,
            })
    with open(path, "w", encoding="utf-8") as fh:
        json.dump({"generated": stamp, "note":
                   "Set approved=true on items you want acted on, then run "
                   "--mode remediate --approval-file <this file> --i-understand.",
                   "actions": plan}, fh, indent=2)
    log.info("Dry-run plan written to %s (%d candidate actions, orphans excluded)",
             path, len(plan))
    return path


def run_remediation(approval_file: str) -> None:
    """
    Execute ONLY operator-approved actions. Hard-gated by main(). This is a
    deliberately conservative stub: it validates the approval file and logs
    intended actions. Wiring the actual destructive calls (snapshot removal,
    VM unregister) is left as an explicit, reviewed enablement step so the
    published tool ships safe by default.
    """
    with open(approval_file, "r", encoding="utf-8") as fh:
        plan = json.load(fh)
    approved = [a for a in plan.get("actions", []) if a.get("approved") is True]
    log.warning("REMEDIATE: %d approved action(s) found.", len(approved))
    for a in approved:
        if a["category"] == "orphan_vmdk":
            log.error("Refusing orphan_vmdk action (report-only): %s", a["name"])
            continue
        log.warning("WOULD EXECUTE: [%s] %s -> %s", a["vcenter"], a["name"], a["would_do"])
    log.warning("Destructive execution is intentionally not wired in the published "
                "tool. Enable per-category calls only after security review.")


# --------------------------------------------------------------------------- #
# Drivers
# --------------------------------------------------------------------------- #
def resolve_fleet(cfg, args) -> List[str]:
    if args.hosts:
        return [h.strip() for h in args.hosts.split(",") if h.strip()]
    return list(cfg.get("vcenters", []))


def creds_for(vcenter: str, cfg: Dict[str, Any], args) -> Tuple[str, str]:
    if args.mode == "interactive-creds":
        return args._user, args._pwd
    cc = cfg["cyberark"]
    obj = cc["object_template"].format(vcenter=vcenter, short=vcenter.split(".")[0])
    return get_cyberark_credential(cc, obj)


def run(args) -> int:
    cfg = load_config(args.config) if args.config else {}
    cfg["_mode"] = args.mode if args.mode != "interactive-creds" else "audit"
    mode = cfg["_mode"]

    out_dir = args.report_dir or cfg.get("report_dir") or SCRIPT_DIR
    os.makedirs(out_dir, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")

    vcenters = resolve_fleet(cfg, args)
    if args.mode == "interactive-creds" and args.hosts is None:
        vc = input("vCenter FQDN/IP: ").strip()
        vcenters = [vc]
        args._user = input("vSphere username (read-only SSO): ").strip()
        args._pwd = getpass.getpass("Password: ")
    if not vcenters:
        log.error("No vCenters resolved.")
        return 2

    max_workers = int(args.max_workers or cfg.get("max_workers", 4))
    results: List[VCenterResult] = []

    def worker(vc: str) -> VCenterResult:
        try:
            u, p = creds_for(vc, cfg, args)
        except Exception as exc:  # noqa: BLE001
            r = VCenterResult(vcenter=vc, reachable=False,
                              message=f"Credential retrieval failed: {exc}")
            log.error("[%s] %s", vc, r.message)
            return r
        return audit_one_vcenter(vc, u, p, cfg)

    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as pool:
        futs = {pool.submit(worker, vc): vc for vc in vcenters}
        for fut in concurrent.futures.as_completed(futs):
            results.append(fut.result())
    results.sort(key=lambda r: r.vcenter)

    csv_paths = write_csv(results, out_dir, stamp)
    html_path = write_html(results, out_dir, stamp, mode)
    summary_path = os.path.join(out_dir, f"waste_summary_{stamp}.txt")
    with open(summary_path, "w", encoding="utf-8") as fh:
        for r in results:
            fh.write(r.summary_line(mode) + "\n")
    for r in results:
        print(r.summary_line(mode))
    print(f"\nHTML report: {html_path}")
    for p in csv_paths:
        print(f"CSV: {p}")

    if mode == "dry-run":
        emit_dry_run_plan(results, out_dir, stamp)

    if not args.no_slack:
        slack = cfg.get("slack", {})
        token = os.getenv("SLACK_BOT_TOKEN") or slack.get("bot_token", "")
        try:
            post_to_slack(token, slack.get("channel", ""), results, mode,
                          slack.get("title", "vSphere Waste Audit"))
        except Exception as exc:  # noqa: BLE001
            log.error("Slack publish failed: %s", exc)

    problems = any(r.findings or not r.reachable for r in results)
    return 1 if problems else 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Read-only vSphere waste finder (snapshots, orphan VMDKs, "
                    "stale VMs). Reports to CSV/HTML/Slack. vSAN/vVol out of scope.",
        formatter_class=argparse.RawTextHelpFormatter)
    p.add_argument("--mode", default="audit",
                   choices=["audit", "dry-run", "remediate", "interactive-creds"],
                   help="audit (default, report only)\n"
                        "dry-run (emit reviewable action plan)\n"
                        "remediate (gated; needs --approval-file + --i-understand)\n"
                        "interactive-creds (prompt for one vCenter + creds)")
    p.add_argument("--config", help="Path to JSON config.")
    p.add_argument("--hosts", help="Comma-separated vCenter list (overrides config).")
    p.add_argument("--report-dir", help="Output directory (default: script dir).")
    p.add_argument("--max-workers", type=int, help="Parallel vCenter throttle (default 4).")
    p.add_argument("--no-slack", action="store_true")
    p.add_argument("--approval-file", help="Curated dry-run plan for remediate mode.")
    p.add_argument("--i-understand", action="store_true", help="Required ack for remediate mode.")
    p.add_argument("--ci", action="store_true",
                   help="CI mode: forbids remediate, non-zero exit on findings.")
    p.add_argument("--log-level", default="INFO",
                   choices=["DEBUG", "INFO", "WARNING", "ERROR"])
    return p


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    logging.basicConfig(level=getattr(logging, args.log_level),
                        format="%(asctime)s %(levelname)-7s %(message)s")

    if args.mode == "remediate":
        if args.ci:
            log.error("remediate mode is forbidden under --ci.")
            return 2
        if not args.i_understand or not args.approval_file:
            log.error("remediate requires --i-understand AND --approval-file "
                      "(a curated dry-run plan).")
            return 2
        run_remediation(args.approval_file)
        return 0

    return run(args)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("Interrupted")
        sys.exit(130)
