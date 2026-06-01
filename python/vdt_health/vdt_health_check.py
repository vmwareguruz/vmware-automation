#!/usr/bin/env python3
"""
vdt_health_check.py
===================

vCenter health-check orchestrator built around VMware's vSphere Diagnostic
Tool (VDT).  VDT executes *on* each vCenter Server Appliance (VCSA); this
script SSHes into one or many appliances, ensures VDT is present (uploading it
only if missing), runs it non-interactively, pulls the JSON report back,
collapses it into a one-line summary, and posts the results to Slack.

Summary line format (matches the agreed standard):

    <vcenter>: VDT Summary - (Error:0 | Fail:0 | Warning:0 | Pass:725 |
                              Cert_Status:OK | Total_Checks:725 |
                              Overall_Status:Passed)

Three supported run modes
-------------------------
1. interactive   -> Operator is prompted for a single vCenter + SSH creds.
                    Results print to screen, report saved next to the script.
2. fleet         -> vCenter list comes from a JSON config file or a vROps
                    fetch; credentials come from CyberArk; reports are stored
                    in the configured path; results are posted to Slack.
3. fleet --ci    -> Same as fleet but fully non-interactive, intended for the
                    scheduled GitHub Actions run against the full fleet.
                    Exits non-zero if any vCenter fails or is unreachable.

Design rules followed
---------------------
* Every per-host operation is wrapped in try/except.  One unreachable or
  failing vCenter never aborts the rest of the run.
* Secrets are never logged and never echoed to the report.
* All network/credential sources are pluggable and config-driven.
* Concurrency is bounded by a throttle (default 5).

Author : Sateesh Thupakula (vmwareguruz)
License : MIT
"""

from __future__ import annotations

import argparse
import concurrent.futures
import getpass
import json
import logging
import os
import posixpath
import socket
import ssl
import sys
import time
import urllib.parse
import urllib.request
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

try:
    import paramiko
except ImportError:  # pragma: no cover - dependency guard
    paramiko = None

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_REMOTE_STAGING = "/tmp/vdt"
DEFAULT_VDT_JSON_DIR = "/var/log/vmware/vdt/json"
DEFAULT_VDT_TXT_DIR = "/var/log/vmware/vdt/reports"

# Result tokens VDT emits, normalised to the buckets in the summary line.
PASS_TOKENS = {"pass", "ok", "success"}
FAIL_TOKENS = {"fail"}
WARN_TOKENS = {"warn", "warning"}
INFO_TOKENS = {"info"}
ERROR_TOKENS = {"error"}

# Substring that marks a check that blew up rather than legitimately failed.
TRACEBACK_MARKER = "Traceback (most recent call last)"

# Category names (as they appear in the VDT report) that hold cert results.
DEFAULT_CERT_CATEGORY_HINTS = ["certificate", "cert"]

log = logging.getLogger("vdt_health")


# --------------------------------------------------------------------------- #
# Data structures
# --------------------------------------------------------------------------- #
@dataclass
class HostResult:
    """Outcome for a single vCenter.  Always produced, even on failure."""

    vcenter: str
    error: int = 0
    fail: int = 0
    warning: int = 0
    passed: int = 0
    info: int = 0
    cert_status: str = "UNKNOWN"
    total_checks: int = 0
    overall_status: str = "Unknown"
    reachable: bool = True
    message: str = ""               # human-readable note / failure reason
    report_txt_path: str = ""       # local path to saved .txt report
    report_json_path: str = ""      # local path to saved .json report

    def summary_line(self) -> str:
        """Render the agreed one-line summary."""
        return (
            f"{self.vcenter}: VDT Summary - "
            f"(Error:{self.error} | Fail:{self.fail} | Warning:{self.warning} | "
            f"Pass:{self.passed} | Cert_Status:{self.cert_status} | "
            f"Total_Checks:{self.total_checks} | "
            f"Overall_Status:{self.overall_status})"
        )


# --------------------------------------------------------------------------- #
# Configuration
# --------------------------------------------------------------------------- #
def load_config(path: str) -> Dict[str, Any]:
    """Load the shared JSON config used by both the Python and PowerShell tools."""
    with open(path, "r", encoding="utf-8") as fh:
        cfg = json.load(fh)
    log.debug("Loaded config from %s", path)
    return cfg


# --------------------------------------------------------------------------- #
# CyberArk Central Credential Provider (CCP / AIM) retrieval
# --------------------------------------------------------------------------- #
def get_cyberark_credential(
    ccp_cfg: Dict[str, Any],
    object_name: str,
) -> Tuple[str, str]:
    """
    Retrieve a username/password from CyberArk via the CCP/AIM REST web service.

    The CCP model is preferred for unattended automation because the calling
    application authenticates by its AppID (+ optional client certificate /
    allowed-machine list) rather than by storing a master password anywhere.

    ccp_cfg keys:
        base_url        e.g. https://ccp.corp.example.com
        app_id          the registered CyberArk Application ID
        safe            the Safe holding the appliance accounts
        verify_ssl      bool (default True)
        client_cert     optional path to client cert (PEM) for mutual TLS
        client_key      optional path to client key (PEM)
        timeout         seconds (default 15)

    Returns (username, password).  Raises on any failure - the caller is
    responsible for catching so a single credential miss only fails one host.
    """
    base_url = ccp_cfg["base_url"].rstrip("/")
    params = {
        "AppID": ccp_cfg["app_id"],
        "Safe": ccp_cfg["safe"],
        "Object": object_name,
    }
    url = f"{base_url}/AIMWebService/api/Accounts?" + urllib.parse.urlencode(params)

    ctx = ssl.create_default_context()
    if not ccp_cfg.get("verify_ssl", True):
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    if ccp_cfg.get("client_cert"):
        ctx.load_cert_chain(
            certfile=ccp_cfg["client_cert"],
            keyfile=ccp_cfg.get("client_key"),
        )

    req = urllib.request.Request(url, method="GET")
    with urllib.request.urlopen(
        req, timeout=ccp_cfg.get("timeout", 15), context=ctx
    ) as resp:
        payload = json.loads(resp.read().decode("utf-8"))

    # CCP returns Content (password) and UserName.
    password = payload["Content"]
    username = payload.get("UserName") or ccp_cfg.get("default_username", "root")
    log.debug("Retrieved CyberArk credential for object '%s' (user=%s)",
              object_name, username)
    return username, password


# --------------------------------------------------------------------------- #
# vROps: enumerate vCenter instances
# --------------------------------------------------------------------------- #
def fetch_vcenters_from_vrops(vrops_cfg: Dict[str, Any]) -> List[str]:
    """
    Pull the list of vCenter FQDNs from VMware Aria Operations (vROps).

    Uses the Suite API token-acquire flow, then enumerates VirtualCenter
    resources.  Mirrors the auth pattern already used elsewhere in this repo.

    vrops_cfg keys:
        server, username, password, auth_source (optional), verify_ssl (bool)
    """
    server = vrops_cfg["server"].rstrip("/")
    verify_ssl = vrops_cfg.get("verify_ssl", True)
    ctx = ssl.create_default_context()
    if not verify_ssl:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

    def _post(path: str, body: dict, headers: dict) -> dict:
        data = json.dumps(body).encode("utf-8")
        req = urllib.request.Request(server + path, data=data, headers=headers,
                                     method="POST")
        with urllib.request.urlopen(req, timeout=30, context=ctx) as r:
            return json.loads(r.read().decode("utf-8"))

    def _get(path: str, headers: dict) -> dict:
        req = urllib.request.Request(server + path, headers=headers, method="GET")
        with urllib.request.urlopen(req, timeout=30, context=ctx) as r:
            return json.loads(r.read().decode("utf-8"))

    auth_body = {
        "username": vrops_cfg["username"],
        "password": vrops_cfg["password"],
    }
    if vrops_cfg.get("auth_source"):
        auth_body["authSource"] = vrops_cfg["auth_source"]

    token = _post(
        "/suite-api/api/auth/token/acquire?_no_links=true",
        auth_body,
        {"Content-Type": "application/json", "Accept": "application/json"},
    )["token"]

    headers = {
        "Authorization": f"vRealizeOpsToken {token}",
        "Accept": "application/json",
    }
    resp = _get(
        "/suite-api/api/resources?adapterKind=VMWARE"
        "&resourceKind=VirtualCenter&_no_links=true",
        headers,
    )
    names = [
        r["resourceKey"]["name"]
        for r in resp.get("resourceList", [])
        if r.get("resourceKey", {}).get("name")
    ]
    log.info("vROps returned %d vCenter instance(s)", len(names))
    return names


# --------------------------------------------------------------------------- #
# SSH transport + remote VDT execution
# --------------------------------------------------------------------------- #
class SSHRunner:
    """Thin Paramiko wrapper scoped to a single appliance session."""

    def __init__(self, host: str, username: str, password: str,
                 port: int = 22, timeout: int = 30):
        if paramiko is None:
            raise RuntimeError(
                "paramiko is not installed. Run: pip install -r requirements.txt"
            )
        self.host = host
        self.username = username
        self.password = password
        self.port = port
        self.timeout = timeout
        self.client: Optional[paramiko.SSHClient] = None

    def __enter__(self) -> "SSHRunner":
        self.client = paramiko.SSHClient()
        self.client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        self.client.connect(
            hostname=self.host,
            port=self.port,
            username=self.username,
            password=self.password,
            timeout=self.timeout,
            banner_timeout=self.timeout,
            auth_timeout=self.timeout,
            look_for_keys=False,
            allow_agent=False,
        )
        return self

    def __exit__(self, *exc) -> None:
        if self.client:
            self.client.close()

    def run(self, command: str, get_pty: bool = False,
            timeout: int = 1800) -> Tuple[int, str, str]:
        """Execute a command, returning (exit_status, stdout, stderr)."""
        assert self.client is not None
        stdin, stdout, stderr = self.client.exec_command(
            command, get_pty=get_pty, timeout=timeout
        )
        out = stdout.read().decode("utf-8", "replace")
        err = stderr.read().decode("utf-8", "replace")
        rc = stdout.channel.recv_exit_status()
        return rc, out, err

    def exists(self, remote_path: str) -> bool:
        rc, _, _ = self.run(f"test -e {shell_quote(remote_path)}")
        return rc == 0

    def upload(self, local_path: str, remote_path: str) -> None:
        assert self.client is not None
        sftp = self.client.open_sftp()
        try:
            self._sftp_makedirs(sftp, posixpath.dirname(remote_path))
            sftp.put(local_path, remote_path)
        finally:
            sftp.close()

    def download(self, remote_path: str, local_path: str) -> None:
        assert self.client is not None
        sftp = self.client.open_sftp()
        try:
            os.makedirs(os.path.dirname(local_path), exist_ok=True)
            sftp.get(remote_path, local_path)
        finally:
            sftp.close()

    @staticmethod
    def _sftp_makedirs(sftp, remote_dir: str) -> None:
        if not remote_dir or remote_dir == "/":
            return
        parts = remote_dir.strip("/").split("/")
        cur = ""
        for p in parts:
            cur += "/" + p
            try:
                sftp.stat(cur)
            except IOError:
                sftp.mkdir(cur)


def shell_quote(value: str) -> str:
    """Minimal single-quote shell escaping for remote command building."""
    return "'" + value.replace("'", "'\\''") + "'"


def ensure_vdt_present(
    ssh: SSHRunner,
    remote_dir: str,
    vdt_entrypoint: str,
    local_package: Optional[str],
) -> None:
    """
    Confirm VDT exists on the appliance; upload + extract it only if missing.

    'remote_dir' is the directory that should contain vdt.py.
    'local_package' is a local .zip of the VDT distribution to push if absent.
    """
    entry = posixpath.join(remote_dir, vdt_entrypoint)
    if ssh.exists(entry):
        log.debug("[%s] VDT already present at %s", ssh.host, entry)
        return

    if not local_package or not os.path.isfile(local_package):
        raise FileNotFoundError(
            f"VDT not found on {ssh.host} at {entry} and no local package "
            f"was supplied to upload (--vdt-package)."
        )

    log.info("[%s] VDT missing - uploading %s", ssh.host,
             os.path.basename(local_package))
    remote_zip = posixpath.join("/tmp", os.path.basename(local_package))
    ssh.upload(local_package, remote_zip)

    # Extract with the appliance python (unzip is not guaranteed on a VCSA).
    parent = posixpath.dirname(remote_dir.rstrip("/")) or "/tmp"
    extract_cmd = (
        f"python3 -c \"import zipfile,sys; "
        f"zipfile.ZipFile({shell_quote(remote_zip)}).extractall({shell_quote(parent)})\""
        f" || python -c \"import zipfile,sys; "
        f"zipfile.ZipFile({shell_quote(remote_zip)}).extractall({shell_quote(parent)})\""
    )
    rc, out, err = ssh.run(extract_cmd)
    if rc != 0:
        raise RuntimeError(f"Failed to extract VDT on {ssh.host}: {err or out}")

    if not ssh.exists(entry):
        # The zip may extract into a versioned subfolder; try to locate vdt.py.
        rc, found, _ = ssh.run(
            f"find {shell_quote(parent)} -maxdepth 3 -name {shell_quote(vdt_entrypoint)} "
            f"-type f 2>/dev/null | head -1"
        )
        found = found.strip()
        if not found:
            raise RuntimeError(
                f"Uploaded VDT but could not locate {vdt_entrypoint} on {ssh.host}"
            )
        # Caller will be told the real dir via the returned path.
        log.debug("[%s] located VDT entrypoint at %s", ssh.host, found)


def run_vdt_remote(
    ssh: SSHRunner,
    remote_dir: str,
    vdt_entrypoint: str,
    product: str,
    remote_python: str,
    sso_password: Optional[str],
    timeout: int,
) -> None:
    """
    Run VDT on the appliance non-interactively.

    Two prompts can block an unattended run:
      * the one-time vm-support manifest opt-in ([Yy|Nn])  -> answered 'y'
      * the SSO password prompt on vCenter 7.x and older    -> answered with
        sso_password when supplied (ignored harmlessly on 8.x+ which auto-auths
        via the machine account).

    We feed those answers on stdin via printf and run inside a login shell so
    the appliance VMware python environment is initialised.
    """
    # Build the stdin we pipe in: 'y' for manifest, then optional SSO password.
    stdin_lines = "y\\n"
    if sso_password:
        # Escaped for the printf format string; the value itself is single-quoted.
        stdin_lines += "%s\\n"

    run_dir = shell_quote(remote_dir)
    entry = shell_quote(vdt_entrypoint)
    py = shell_quote(remote_python)

    if sso_password:
        feeder = f"printf '{stdin_lines}' {shell_quote(sso_password)}"
    else:
        feeder = f"printf '{stdin_lines}'"

    command = (
        f"bash -lc \"cd {run_dir} && {feeder} | {py} {entry} -p {shell_quote(product)}\""
    )
    rc, out, err = ssh.run(command, get_pty=False, timeout=timeout)
    log.debug("[%s] VDT exit=%s", ssh.host, rc)
    # VDT can exit 0 even when some checks fail; we rely on the JSON, not rc.
    if rc != 0 and "Report location" not in out:
        raise RuntimeError(
            f"VDT run did not complete on {ssh.host} (rc={rc}). "
            f"stderr: {err.strip()[:500]}"
        )


def fetch_latest_report(
    ssh: SSHRunner,
    json_dir: str,
    txt_dir: str,
    local_dir: str,
    vcenter: str,
) -> Tuple[str, str]:
    """Download the most recent VDT JSON (and matching .txt) from the appliance."""
    rc, newest_json, _ = ssh.run(
        f"ls -t {shell_quote(json_dir)}/*.json 2>/dev/null | head -1"
    )
    newest_json = newest_json.strip()
    if not newest_json:
        raise FileNotFoundError(f"No VDT JSON report found on {ssh.host} in {json_dir}")

    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    safe_vc = vcenter.replace(".", "_")
    local_json = os.path.join(local_dir, f"{safe_vc}_{stamp}.json")
    ssh.download(newest_json, local_json)

    # Matching .txt shares the basename; best-effort download.
    local_txt = ""
    base = posixpath.basename(newest_json).rsplit(".", 1)[0]
    remote_txt = posixpath.join(txt_dir, base + ".txt")
    if ssh.exists(remote_txt):
        local_txt = os.path.join(local_dir, f"{safe_vc}_{stamp}.txt")
        ssh.download(remote_txt, local_txt)

    return local_json, local_txt


# --------------------------------------------------------------------------- #
# Summary parsing
# --------------------------------------------------------------------------- #
def _classify(result: str, details: str) -> str:
    """Map a raw VDT result token to one of: error/fail/warning/pass/info."""
    r = (result or "").strip().lower()
    if r in PASS_TOKENS:
        return "pass"
    if r in WARN_TOKENS:
        return "warning"
    if r in INFO_TOKENS:
        return "info"
    if r in ERROR_TOKENS:
        return "error"
    if r in FAIL_TOKENS:
        # A FAIL carrying a Python traceback means the check itself broke -
        # that is a tool Error, not a legitimate configuration Fail.
        if details and TRACEBACK_MARKER in details:
            return "error"
        return "fail"
    # Unknown token - treat conservatively as an error so it is visible.
    return "error"


def _walk_checks(node: Any, on_check) -> None:
    """
    Recursively walk the VDT report tree and invoke on_check(dict) for every
    object that has a 'result' key, regardless of nesting depth.
    """
    if isinstance(node, dict):
        if "result" in node:
            on_check(node)
        for value in node.values():
            _walk_checks(value, on_check)
    elif isinstance(node, list):
        for item in node:
            _walk_checks(item, on_check)


def _is_cert_branch(name: str, hints: List[str]) -> bool:
    low = name.lower()
    return any(h in low for h in hints)


def summarize_report(
    report_json: Dict[str, Any],
    cert_hints: Optional[List[str]] = None,
    warnings_fail_overall: bool = False,
) -> Dict[str, Any]:
    """
    Collapse a parsed VDT JSON document into summary counts + statuses.

    Returns a dict with keys: error, fail, warning, passed, info,
    cert_status, total_checks, overall_status.
    """
    cert_hints = cert_hints or DEFAULT_CERT_CATEGORY_HINTS
    report = report_json.get("report", report_json)

    counts = {"error": 0, "fail": 0, "warning": 0, "pass": 0, "info": 0}

    def tally(check: Dict[str, Any]) -> None:
        bucket = _classify(check.get("result", ""), str(check.get("details", "")))
        counts[bucket] += 1

    _walk_checks(report, tally)

    # Cert status: scan only the certificate branch(es) of the tree.
    cert_counts = {"error": 0, "fail": 0, "warning": 0, "pass": 0, "info": 0}

    def tally_cert(check: Dict[str, Any]) -> None:
        bucket = _classify(check.get("result", ""), str(check.get("details", "")))
        cert_counts[bucket] += 1

    if isinstance(report, dict):
        for cat_name, cat_val in report.items():
            if _is_cert_branch(cat_name, cert_hints):
                _walk_checks(cat_val, tally_cert)

    if (cert_counts["error"] + cert_counts["fail"]) > 0:
        cert_status = "FAIL"
    elif cert_counts["warning"] > 0:
        cert_status = "WARNING"
    elif cert_counts["pass"] > 0:
        cert_status = "OK"
    else:
        cert_status = "UNKNOWN"

    total = counts["error"] + counts["fail"] + counts["warning"] + counts["pass"]

    if counts["error"] > 0 or counts["fail"] > 0:
        overall = "Failed"
    elif counts["warning"] > 0 and warnings_fail_overall:
        overall = "Failed"
    elif counts["warning"] > 0:
        overall = "Warning"
    else:
        overall = "Passed"

    return {
        "error": counts["error"],
        "fail": counts["fail"],
        "warning": counts["warning"],
        "passed": counts["pass"],
        "info": counts["info"],
        "cert_status": cert_status,
        "total_checks": total,
        "overall_status": overall,
    }


# --------------------------------------------------------------------------- #
# Slack (chat.postMessage with a bot token)
# --------------------------------------------------------------------------- #
def post_to_slack(
    bot_token: str,
    channel: str,
    results: List[HostResult],
    title: str = "vCenter VDT Health Check",
) -> None:
    """Post a single consolidated message to Slack via chat.postMessage."""
    if not bot_token or not channel:
        log.warning("Slack token/channel not configured - skipping Slack post")
        return

    lines = [r.summary_line() for r in results]
    color = "#2eb67d"  # green
    if any(r.overall_status == "Failed" or not r.reachable for r in results):
        color = "#e01e5a"  # red
    elif any(r.overall_status == "Warning" for r in results):
        color = "#ecb22e"  # amber

    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    body = "```\n" + "\n".join(lines) + "\n```"

    payload = {
        "channel": channel,
        "text": f"{title} - {ts}",
        "attachments": [
            {
                "color": color,
                "blocks": [
                    {
                        "type": "header",
                        "text": {"type": "plain_text",
                                 "text": f"{title}"},
                    },
                    {
                        "type": "context",
                        "elements": [
                            {"type": "mrkdwn",
                             "text": f"*Run:* {ts}  |  *vCenters:* {len(results)}"}
                        ],
                    },
                    {
                        "type": "section",
                        "text": {"type": "mrkdwn", "text": body},
                    },
                ],
            }
        ],
    }

    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        "https://slack.com/api/chat.postMessage",
        data=data,
        headers={
            "Content-Type": "application/json; charset=utf-8",
            "Authorization": f"Bearer {bot_token}",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        result = json.loads(resp.read().decode("utf-8"))
    if not result.get("ok"):
        log.error("Slack post failed: %s", result.get("error"))
    else:
        log.info("Posted results to Slack channel %s", channel)


# --------------------------------------------------------------------------- #
# Per-host worker
# --------------------------------------------------------------------------- #
def check_one_vcenter(
    vcenter: str,
    ssh_username: str,
    ssh_password: str,
    cfg: Dict[str, Any],
    report_dir: str,
    sso_password: Optional[str] = None,
) -> HostResult:
    """
    Full lifecycle for one appliance.  NEVER raises - any failure is captured
    in the returned HostResult so the orchestrator keeps going.
    """
    res = HostResult(vcenter=vcenter)
    rcfg = cfg.get("remote", {})
    remote_dir = rcfg.get("vdt_dir", DEFAULT_REMOTE_STAGING)
    entrypoint = rcfg.get("vdt_entrypoint", "vdt.py")
    product = rcfg.get("product", "vcenter")
    remote_python = rcfg.get("python", "python")
    json_dir = rcfg.get("json_dir", DEFAULT_VDT_JSON_DIR)
    txt_dir = rcfg.get("txt_dir", DEFAULT_VDT_TXT_DIR)
    ssh_port = int(rcfg.get("ssh_port", 22))
    run_timeout = int(rcfg.get("run_timeout", 1800))
    local_package = cfg.get("vdt_package")

    try:
        with SSHRunner(vcenter, ssh_username, ssh_password,
                       port=ssh_port, timeout=int(rcfg.get("ssh_timeout", 30))) as ssh:
            ensure_vdt_present(ssh, remote_dir, entrypoint, local_package)
            run_vdt_remote(ssh, remote_dir, entrypoint, product,
                           remote_python, sso_password, run_timeout)
            local_json, local_txt = fetch_latest_report(
                ssh, json_dir, txt_dir, report_dir, vcenter
            )
        res.report_json_path = local_json
        res.report_txt_path = local_txt

        with open(local_json, "r", encoding="utf-8") as fh:
            doc = json.load(fh)
        summary = summarize_report(
            doc,
            cert_hints=cfg.get("cert_category_hints"),
            warnings_fail_overall=bool(cfg.get("warnings_fail_overall", False)),
        )
        res.error = summary["error"]
        res.fail = summary["fail"]
        res.warning = summary["warning"]
        res.passed = summary["passed"]
        res.info = summary["info"]
        res.cert_status = summary["cert_status"]
        res.total_checks = summary["total_checks"]
        res.overall_status = summary["overall_status"]
        res.message = "OK"
        log.info(res.summary_line())

    except (socket.timeout, socket.error, OSError) as exc:
        res.reachable = False
        res.overall_status = "Unreachable"
        res.cert_status = "UNKNOWN"
        res.error = 1
        res.message = f"Unreachable/connection error: {exc}"
        log.error("[%s] %s", vcenter, res.message)
    except Exception as exc:  # noqa: BLE001 - intentional catch-all per design
        res.overall_status = "Error"
        res.cert_status = "UNKNOWN"
        res.error = 1
        res.message = f"{type(exc).__name__}: {exc}"
        log.error("[%s] %s", vcenter, res.message)

    return res


# --------------------------------------------------------------------------- #
# Mode drivers
# --------------------------------------------------------------------------- #
def run_interactive(args: argparse.Namespace, cfg: Dict[str, Any]) -> List[HostResult]:
    """Mode 1: prompt the operator, run one vCenter, print + save locally."""
    vcenter = input("vCenter FQDN/IP: ").strip()
    ssh_user = input("SSH username [root]: ").strip() or "root"
    ssh_pass = getpass.getpass("SSH password: ")
    sso_pass = getpass.getpass(
        "SSO administrator@... password (blank for vCenter 8.x+/auto): "
    ) or None

    report_dir = args.report_dir or SCRIPT_DIR
    os.makedirs(report_dir, exist_ok=True)

    result = check_one_vcenter(
        vcenter, ssh_user, ssh_pass, cfg, report_dir, sso_password=sso_pass
    )
    print("\n" + result.summary_line())
    if result.message and result.message != "OK":
        print(f"Note: {result.message}")
    if result.report_json_path:
        print(f"Report (JSON): {result.report_json_path}")
    if result.report_txt_path:
        print(f"Report (TXT):  {result.report_txt_path}")
    return [result]


def resolve_fleet(cfg: Dict[str, Any], args: argparse.Namespace) -> List[str]:
    """Determine the vCenter list from --hosts, the config file, or vROps."""
    if args.hosts:
        return [h.strip() for h in args.hosts.split(",") if h.strip()]

    source = (args.source or cfg.get("source") or "config").lower()
    if source == "vrops":
        vrops = dict(cfg.get("vrops", {}))
        # vROps creds may themselves come from CyberArk.
        if cfg.get("cyberark") and vrops.get("cyberark_object"):
            u, p = get_cyberark_credential(cfg["cyberark"], vrops["cyberark_object"])
            vrops["username"], vrops["password"] = u, p
        return fetch_vcenters_from_vrops(vrops)

    # default: explicit list in config
    return list(cfg.get("vcenters", []))


def credentials_for(vcenter: str, cfg: Dict[str, Any]
                    ) -> Tuple[str, str, Optional[str]]:
    """
    Resolve SSH (and optional SSO) credentials for a vCenter from CyberArk.

    The CyberArk object naming is templated, e.g.:
        object_template      = "VCSA-{vcenter}-root"
        sso_object_template  = "VCSA-{vcenter}-sso"   (optional, for 7.x)
    """
    ccfg = cfg["cyberark"]
    obj = ccfg["object_template"].format(vcenter=vcenter,
                                         short=vcenter.split(".")[0])
    ssh_user, ssh_pass = get_cyberark_credential(ccfg, obj)

    sso_pass = None
    if ccfg.get("sso_object_template"):
        try:
            sso_obj = ccfg["sso_object_template"].format(
                vcenter=vcenter, short=vcenter.split(".")[0]
            )
            _, sso_pass = get_cyberark_credential(ccfg, sso_obj)
        except Exception as exc:  # noqa: BLE001
            log.debug("[%s] No SSO credential retrieved (%s)", vcenter, exc)
    return ssh_user, ssh_pass, sso_pass


def run_fleet(args: argparse.Namespace, cfg: Dict[str, Any]) -> List[HostResult]:
    """Modes 2 & 3: many vCenters, CyberArk creds, Slack publish."""
    vcenters = resolve_fleet(cfg, args)
    if not vcenters:
        log.error("No vCenters resolved - nothing to do.")
        return []

    report_dir = args.report_dir or cfg.get("report_dir") or SCRIPT_DIR
    os.makedirs(report_dir, exist_ok=True)
    max_workers = int(args.max_workers or cfg.get("max_workers", 5))

    log.info("Running VDT health check across %d vCenter(s), throttle=%d",
             len(vcenters), max_workers)

    results: List[HostResult] = []

    def worker(vc: str) -> HostResult:
        try:
            ssh_user, ssh_pass, sso_pass = credentials_for(vc, cfg)
        except Exception as exc:  # noqa: BLE001 - credential miss isolates to host
            r = HostResult(vcenter=vc, reachable=False,
                           overall_status="Error", cert_status="UNKNOWN", error=1)
            r.message = f"Credential retrieval failed: {exc}"
            log.error("[%s] %s", vc, r.message)
            return r
        return check_one_vcenter(vc, ssh_user, ssh_pass, cfg, report_dir,
                                 sso_password=sso_pass)

    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as pool:
        future_map = {pool.submit(worker, vc): vc for vc in vcenters}
        for fut in concurrent.futures.as_completed(future_map):
            results.append(fut.result())

    # Stable ordering by vCenter name for the report/Slack output.
    results.sort(key=lambda r: r.vcenter)

    # Persist a consolidated run summary alongside the per-host reports.
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    summary_path = os.path.join(report_dir, f"vdt_run_summary_{stamp}.txt")
    with open(summary_path, "w", encoding="utf-8") as fh:
        for r in results:
            fh.write(r.summary_line() + "\n")
            if r.message and r.message != "OK":
                fh.write(f"    note: {r.message}\n")
    log.info("Consolidated summary written to %s", summary_path)

    # Slack publish
    if not args.no_slack:
        slack = cfg.get("slack", {})
        bot_token = (
            os.getenv("SLACK_BOT_TOKEN")
            or slack.get("bot_token")
            or ""
        )
        channel = slack.get("channel", "")
        try:
            post_to_slack(bot_token, channel, results,
                          title=slack.get("title", "vCenter VDT Health Check"))
        except Exception as exc:  # noqa: BLE001
            log.error("Slack publish failed: %s", exc)

    return results


# --------------------------------------------------------------------------- #
# Entrypoint
# --------------------------------------------------------------------------- #
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="vCenter health checks via VMware VDT, summarised to Slack.",
        formatter_class=argparse.RawTextHelpFormatter,
    )
    p.add_argument("--mode", choices=["interactive", "fleet"],
                   default="interactive",
                   help="interactive: prompt for one vCenter.\n"
                        "fleet: many vCenters from config/vROps, CyberArk creds, Slack.")
    p.add_argument("--source", choices=["config", "vrops", "hosts"],
                   help="Fleet source of the vCenter list (default: config).")
    p.add_argument("--config", help="Path to the shared JSON config file.")
    p.add_argument("--hosts", help="Comma-separated vCenter list (overrides source).")
    p.add_argument("--report-dir", help="Where to store reports (default: script dir).")
    p.add_argument("--max-workers", type=int, help="Parallel throttle (default 5).")
    p.add_argument("--vdt-package", help="Local VDT .zip to upload if missing.")
    p.add_argument("--no-slack", action="store_true", help="Skip Slack publish.")
    p.add_argument("--ci", action="store_true",
                   help="Non-interactive CI mode; non-zero exit on any failure.")
    p.add_argument("--log-level", default="INFO",
                   choices=["DEBUG", "INFO", "WARNING", "ERROR"])
    return p


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    logging.basicConfig(
        level=getattr(logging, args.log_level),
        format="%(asctime)s %(levelname)-7s %(message)s",
    )

    cfg: Dict[str, Any] = {}
    if args.config:
        cfg = load_config(args.config)
    if args.vdt_package:
        cfg["vdt_package"] = args.vdt_package

    if args.mode == "interactive" and not args.ci:
        results = run_interactive(args, cfg)
    else:
        if not args.config and not args.hosts:
            log.error("Fleet/CI mode requires --config (or --hosts).")
            return 2
        results = run_fleet(args, cfg)

    # Exit code: non-zero if anything failed/unreachable (matters most in CI).
    failed = [r for r in results
              if r.overall_status in ("Failed", "Error", "Unreachable")
              or not r.reachable]
    if failed:
        log.warning("%d/%d vCenter(s) reported problems.", len(failed), len(results))
        return 1
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("Interrupted")
        sys.exit(130)
