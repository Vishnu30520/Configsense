"""
monitor.py - continuous-monitoring layer for ConfigSense.

Compares the current findings.json with the previous snapshot and reports only what changed:
  NEW        finding not in the previous snapshot
  RESOLVED   finding in the previous snapshot that is gone now
  UNCHANGED  present in both
Only NEW findings of High or Medium severity raise an alert (printed, and emailed if configured).

Run once:           python3 monitor.py
Run on a schedule:  python3 monitor.py --every 60        (minutes)

Optional email (Gmail SMTP with an app password), set as environment variables:
  ALERT_FROM, ALERT_APP_PASSWORD, ALERT_TO
"""
import argparse
import json
import os
import smtplib
import time
from datetime import datetime
from email.message import EmailMessage
from pathlib import Path

BASE = Path(__file__).parent
FINDINGS_F = BASE / "findings.json"
SNAP_DIR = BASE / "monitor_snapshots"
REPORT_F = BASE / "monitor_report.json"
ALERT_SEVERITIES = {"High", "Medium"}


def to_snapshot(findings):
    return {f["finding_id"]: {"severity": f.get("severity"), "device": f.get("device"),
                              "issue": f.get("issue")} for f in findings}


def diff(previous, current):
    """previous is None on the very first run (baseline: nothing is alerted)."""
    if previous is None:
        return {"baseline": True, "new": [], "resolved": [], "unchanged": sorted(current), "alerts": []}
    new = sorted(set(current) - set(previous))
    resolved = sorted(set(previous) - set(current))
    unchanged = sorted(set(current) & set(previous))
    alerts = [i for i in new if current[i].get("severity") in ALERT_SEVERITIES]
    return {"baseline": False, "new": new, "resolved": resolved, "unchanged": unchanged, "alerts": alerts}


def latest_snapshot(snap_dir):
    files = sorted(snap_dir.glob("snapshot_*.json"))
    return json.loads(files[-1].read_text()) if files else None


def send_email(alerts, current):
    sender, pw, to = (os.environ.get(k, "").strip() for k in ("ALERT_FROM", "ALERT_APP_PASSWORD", "ALERT_TO"))
    if not (sender and pw and to):
        return False
    msg = EmailMessage()
    msg["Subject"] = f"ConfigSense: {len(alerts)} new High/Medium finding(s)"
    msg["From"], msg["To"] = sender, to
    msg.set_content("\n".join(f"[{current[i]['severity']}] {i} - {current[i]['issue']} ({current[i]['device']})"
                              for i in alerts))
    with smtplib.SMTP_SSL("smtp.gmail.com", 465) as s:
        s.login(sender, pw)
        s.send_message(msg)
    return True


def run_once(findings_file=FINDINGS_F, snap_dir=SNAP_DIR, report_file=REPORT_F, email=True):
    findings = json.loads(Path(findings_file).read_text(encoding="utf-8"))
    current = to_snapshot(findings)
    snap_dir.mkdir(exist_ok=True)
    result = diff(latest_snapshot(snap_dir), current)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")
    (snap_dir / f"snapshot_{stamp}.json").write_text(json.dumps(current, indent=2))
    result["time"] = datetime.now().isoformat(timespec="seconds")
    result["emailed"] = bool(result["alerts"]) and email and send_email(result["alerts"], current)
    result["alert_details"] = [{"finding_id": i, **current[i]} for i in result["alerts"]]
    Path(report_file).write_text(json.dumps(result, indent=2))
    return result


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--every", type=int, default=0, help="repeat every N minutes (0 = run once)")
    a = ap.parse_args()
    while True:
        r = run_once()
        if r["baseline"]:
            print(f"Baseline snapshot saved ({len(r['unchanged'])} findings). No alerts on the first run.")
        else:
            print(f"New: {len(r['new'])}  Resolved: {len(r['resolved'])}  Unchanged: {len(r['unchanged'])}")
            for d in r["alert_details"]:
                print(f"  ALERT [{d['severity']}] {d['finding_id']} - {d['issue']} ({d['device']})")
            if r["emailed"]:
                print("  Alert email sent.")
        if not a.every:
            break
        time.sleep(a.every * 60)
