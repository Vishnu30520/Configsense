"""
Switch-specific checks: detects VLAN mismatches across trunk links using
LLDP neighbor data to automatically pair connected switches.
"""

import re


def parse_vlan_table(raw):
    port_vlans = {}
    current_port = None
    for line in raw.splitlines():
        if not line.strip():
            continue
        stripped = line.strip()
        starts_new_port = not line.startswith((" ", "\t"))
        first_token = stripped.split()[0] if stripped.split() else ""

        if starts_new_port and not first_token.isdigit():
            current_port = first_token
            port_vlans.setdefault(current_port, [])
            for tok in stripped.split()[1:]:
                if tok.isdigit():
                    port_vlans[current_port].append(int(tok))
                    break
        elif first_token.isdigit() and current_port:
            port_vlans[current_port].append(int(first_token))
    return port_vlans


def find_lldp_neighbor_on_port(raw_lldp, port):
    blocks = re.split(r"-{5,}\n", raw_lldp)
    for block in blocks:
        if re.search(rf"Interface:\s*{re.escape(port)}\b", block):
            match = re.search(r"SysName:\s*(\S+)", block)
            if match:
                return match.group(1)
    return None


def find_full_device_name(short_name, all_switches):
    for rec in all_switches:
        if rec["device"].endswith(short_name):
            return rec["device"]
    return short_name


def safe_id_part(text):
    return re.sub(r"[^A-Za-z0-9]+", "-", text).strip("-")


def check_vlan_mismatch(switch_records, trunk_port="eth1"):
    findings = []
    checked_pairs = set()

    for rec in switch_records:
        device = rec["device"]
        my_vlans = set(parse_vlan_table(rec.get("raw_vlan_table", "")).get(trunk_port, []))

        neighbor_short = find_lldp_neighbor_on_port(rec.get("raw_lldp_neighbors", ""), trunk_port)
        if not neighbor_short:
            continue

        neighbor_device = find_full_device_name(neighbor_short, switch_records)
        pair_key = tuple(sorted([device, neighbor_device]))
        if pair_key in checked_pairs or device == neighbor_device:
            continue
        checked_pairs.add(pair_key)

        neighbor_rec = next((r for r in switch_records if r["device"] == neighbor_device), None)
        if not neighbor_rec:
            continue
        neighbor_vlans = set(parse_vlan_table(neighbor_rec.get("raw_vlan_table", "")).get(trunk_port, []))

        missing_here = neighbor_vlans - my_vlans
        missing_there = my_vlans - neighbor_vlans

        if missing_here or missing_there:
            parts = []
            if missing_here:
                parts.append(f"{device} is missing VLAN(s) {sorted(missing_here)} that {neighbor_device} trunks on this link")
            if missing_there:
                parts.append(f"{neighbor_device} is missing VLAN(s) {sorted(missing_there)} that {device} trunks on this link")

            evidence = f"{device} trunk VLANs: {sorted(my_vlans)} vs {neighbor_device} trunk VLANs: {sorted(neighbor_vlans)}"

            findings.append({
                "finding_id": "VLAN-" + safe_id_part(device) + "-" + safe_id_part(neighbor_device),
                "source": "switch_checks",
                "device": f"{device} <-> {neighbor_device}",
                "issue": "VLAN mismatch across trunk link",
                "severity": "Medium",
                "evidence": evidence,
                "explanation": "; ".join(parts) + ". A mismatched trunk can silently drop or misroute traffic for the missing VLAN.",
                "fix_steps": [
                    f"Run 'docker exec <device> bridge vlan show' on both {device} and {neighbor_device}",
                    "Identify which VLAN ID(s) are missing on the trunk port (eth1) of the affected device",
                    "Add the missing VLAN: bridge vlan add vid <id> dev eth1",
                    "Re-run 'bridge vlan show' on both devices to confirm the trunk VLANs now match",
                ],
                "confidence": "Verified",
            })

    return findings
