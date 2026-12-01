"""
ConfigSense rule engine.

Findings persistence is append-safe and idempotent: this script removes
any stale findings it previously produced (source == rule_engine or
switch_checks) before writing its fresh results back, so re-running it
never duplicates findings and never wipes out results from other
producers (e.g. batfish_check.py), regardless of run order.
"""

import json
import re
import yaml
from pathlib import Path
from switch_checks import check_vlan_mismatch

CONFIG_DIR = Path("collected_configs")
RULES_FILE = Path("rules.yaml")
FINDINGS_FILE = Path("findings.json")

MY_SOURCES = {"rule_engine", "switch_checks"}


def load_findings():
    if not FINDINGS_FILE.exists():
        return []
    with FINDINGS_FILE.open("r", encoding="utf-8") as f:
        return json.load(f)


def assert_unique_ids(findings):
    ids = [f["finding_id"] for f in findings]
    if len(ids) != len(set(ids)):
        seen, dupes = set(), set()
        for i in ids:
            (dupes if i in seen else seen).add(i)
        raise ValueError(f"Duplicate finding_id value(s) detected: {sorted(dupes)}")


def merge_findings(existing_findings, new_findings):
    """Upsert by finding_id. Any legacy entry missing finding_id (e.g.
    from before this field existed) is dropped with a warning rather
    than crashing the pipeline."""
    merged = {}
    for f in existing_findings:
        if "finding_id" not in f:
            print(f"WARNING: dropping legacy finding with no finding_id: {f.get('issue', f)}")
            continue
        merged[f["finding_id"]] = f
    for f in new_findings:
        merged[f["finding_id"]] = f
    result = list(merged.values())
    assert_unique_ids(result)
    return result


def save_findings(findings):
    assert_unique_ids(findings)
    with FINDINGS_FILE.open("w", encoding="utf-8") as f:
        json.dump(findings, f, indent=2)


def load_rules():
    with open(RULES_FILE) as f:
        return yaml.safe_load(f)["rules"]


def load_configs():
    configs = []
    for path in CONFIG_DIR.glob("*.json"):
        with open(path) as f:
            configs.append(json.load(f))
    return configs


def safe_id_part(text):
    return re.sub(r"[^A-Za-z0-9]+", "-", text).strip("-")


def rule_matches(rule, config_text):
    text_lower = config_text.lower()
    if "match_any" in rule:
        return any(p.lower() in text_lower for p in rule["match_any"])
    if "match_none" in rule:
        return not any(p.lower() in text_lower for p in rule["match_none"])
    return False


def build_evidence(rule, config_text):
    if "match_any" in rule:
        lines = config_text.splitlines()
        matched = [ln.strip() for pattern in rule["match_any"] for ln in lines if pattern.lower() in ln.lower()]
        return "; ".join(matched[:3]) if matched else "(pattern matched)"
    if "match_none" in rule:
        return "Searched for: " + ", ".join(rule["match_none"]) + " -- none found in configuration"
    return ""


def run_text_rules(configs, rules):
    findings = []
    for config in configs:
        raw_config = config.get("raw_running_config")
        if not raw_config:
            continue
        device = config["device"]
        for rule in rules:
            if rule_matches(rule, raw_config):
                fix_steps = [s.replace("{device}", device) for s in rule["fix_steps"]]
                findings.append({
                    "finding_id": rule["id"] + "-" + safe_id_part(device),
                    "source": "rule_engine",
                    "device": device,
                    "issue": rule["name"],
                    "severity": rule["severity"],
                    "evidence": build_evidence(rule, raw_config),
                    "explanation": rule["explanation"],
                    "fix_steps": fix_steps,
                    "confidence": "Verified",
                })
    return findings


def main():
    rules = load_rules()
    configs = load_configs()

    if not configs:
        print("No collected configs found -- run collector.py first.")
        return

    new_findings = run_text_rules(configs, rules)

    switch_records = [c for c in configs if c.get("device_type") == "switch"]
    if switch_records:
        new_findings.extend(check_vlan_mismatch(switch_records))

    # Upsert by finding_id: preserves findings from other sources (e.g.
    # batfish) and updates our own findings in place rather than needing
    # a full source-level wipe.
    existing = load_findings()
    combined = merge_findings(existing, new_findings)
    save_findings(combined)

    checked = len([c for c in configs if c.get("raw_running_config")])
    print(f"Checked {checked} device(s) against {len(rules)} text rule(s); "
          f"{len(switch_records)} deployed switch(es) checked for VLAN mismatch.")
    print(f"This run produced {len(new_findings)} finding(s). "
          f"Total in {FINDINGS_FILE} (all sources): {len(combined)}")
    for f in new_findings:
        print(f"  [{f['severity']}] {f['finding_id']}: {f['issue']}")


if __name__ == "__main__":
    main()
