# vCenter VDT Health Check (Python)

Orchestrates VMware's **vSphere Diagnostic Tool (VDT)** across one or many
vCenter Server Appliances and reports a one-line health summary to Slack.

```
vcsa01.corp.example.com: VDT Summary - (Error:0 | Fail:0 | Warning:0 | Pass:725 | Cert_Status:OK | Total_Checks:725 | Overall_Status:Passed)
```

## How it works

VDT must run **on** the appliance (it talks to local services, certs, Postgres,
and authenticates via the machine account on vCenter 8.x+). This tool therefore:

1. SSHes into each appliance (Paramiko).
2. Checks whether VDT is already there; **uploads + extracts it only if missing**.
3. Runs `vdt.py -p vcenter` non-interactively (auto-answers the vm-support
   manifest prompt; supplies the SSO password on 7.x when available).
4. Downloads the newest JSON report from `/var/log/vmware/vdt/json/`.
5. Recursively walks the report, tallies the buckets, derives `Cert_Status`
   from the certificate branch, and computes `Overall_Status`.
6. Posts a consolidated message to Slack with `chat.postMessage`.

A `FAIL` whose details contain a Python traceback is counted as **Error**
(the check broke) rather than **Fail** (a check legitimately failed).
`INFO` results are excluded from `Total_Checks`.

## Install

```bash
pip install -r requirements.txt        # paramiko
cp vdt_health_config.sample.json vdt_health_config.json   # then edit
```

## Three use cases

**1) Interactive — single vCenter, prompts, save locally**
```bash
python vdt_health_check.py --mode interactive --vdt-package ./vdt-2.3.0_05-04-2026.zip
```
Prompts for vCenter, SSH user/password, and an optional SSO password. The report
is saved next to the script (or `--report-dir`). No Slack unless configured.

**2) Fleet — config or vROps list, CyberArk creds, Slack**
```bash
# vCenter list from the config file
python vdt_health_check.py --mode fleet --config vdt_health_config.json

# vCenter list discovered from vROps
python vdt_health_check.py --mode fleet --source vrops --config vdt_health_config.json
```

**3) Automated — scheduled CI against the whole fleet**
```bash
python vdt_health_check.py --mode fleet --config runtime_config.json --ci
```
See `.github/workflows/vdt-health-daily.yml` for the twice-daily schedule.
`--ci` exits non-zero if any vCenter fails or is unreachable.

## Credentials (CyberArk CCP/AIM)

Credentials are fetched at runtime from the CyberArk Central Credential
Provider. The app authenticates by `AppID` (+ optional client certificate), so
no master password is stored. Object names are templated per vCenter:

```json
"object_template": "VCSA-{short}-root",
"sso_object_template": "VCSA-{short}-sso"
```
`{short}` is the hostname's first label; `{vcenter}` is the full FQDN.

## Slack

Provide the bot token via the `SLACK_BOT_TOKEN` environment variable (preferred)
or the config. The token needs the `chat:write` scope and must be invited to the
target channel. Set the channel ID in `slack.channel`.

## Resilience

Every vCenter is processed inside its own try/except. An unreachable or failing
appliance is recorded (with `Overall_Status` `Unreachable`/`Error`) and the run
continues. Fleet runs fan out in parallel, bounded by `max_workers` / `--max-workers`.

## Notes

- Standardized on **VDT 2.3.0**. Point `remote.vdt_dir` at the extracted path.
- Secrets are never logged or written into reports.
- Tested logic: the summary parser is validated against VDT's nested JSON shape.
