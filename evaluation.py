"""
Ground-truth evaluation of ConfigSense's deterministic findings against
the intentionally seeded test cases.
"""

import json
from pathlib import Path

FINDINGS_FILE = Path("findings.json")

GROUND_TRUTH = [
    {"device": "SIM-SW1", "expected_issue": "Insecure management protocol (Telnet) enabled", "expected": True},
    {"device": "SIM-SW1", "expected_issue": "Overly permissive access rule (any-any)", "expected": True},
    {"device": "SIM-SW2", "expected_issue": "Insecure management protocol (Telnet) enabled", "expected": False},
    {"device": "clab-lab1-sw1 <-> clab-lab1-sw2", "expected_issue": "VLAN mismatch across trunk link", "expected": True},
    {"device": "SIM-SW1", "expected_issue": "Unused configuration structure", "expected": True},
    {"device": "SIM-SW2", "expected_issue": "Unused configuration structure", "expected": True},
]


def load_findings():
    with open(FINDINGS_FILE) as f:
        return json.load(f)


def was_detected(device, issue_substring, findings):
    for f in findings:
        if f["device"] == device and issue_substring.lower() in f["issue"].lower():
            return True
    return False


def main():
    findings = load_findings()
    tp = fp = tn = fn = 0
    rows = []

    for case in GROUND_TRUTH:
        detected = was_detected(case["device"], case["expected_issue"], findings)
        expected = case["expected"]

        if expected and detected:
            result = "True Positive"
            tp += 1
        elif expected and not detected:
            result = "False Negative"
            fn += 1
        elif not expected and detected:
            result = "False Positive"
            fp += 1
        else:
            result = "True Negative"
            tn += 1

        rows.append({"device": case["device"], "expected_issue": case["expected_issue"],
                      "detected": detected, "result": result})

    print(f"{'Device':<35} {'Expected Issue':<45} {'Detected':<10} {'Result'}")
    print("-" * 110)
    for r in rows:
        print(f"{r['device']:<35} {r['expected_issue']:<45} {str(r['detected']):<10} {r['result']}")

    precision = tp / (tp + fp) if (tp + fp) > 0 else float("nan")
    recall = tp / (tp + fn) if (tp + fn) > 0 else float("nan")

    print()
    print(f"TP={tp}  FP={fp}  TN={tn}  FN={fn}")
    print(f"Precision = {precision:.2f}" if tp + fp > 0 else "Precision = undefined")
    print(f"Recall = {recall:.2f}" if tp + fn > 0 else "Recall = undefined")
    print("\nNOTE: Results apply to this lab dataset and rule set only.")

    with open("evaluation_results.json", "w") as f:
        json.dump({"rows": rows, "tp": tp, "fp": fp, "tn": tn, "fn": fn,
                   "precision": precision, "recall": recall}, f, indent=2)
    print("\nSaved evaluation_results.json")


if __name__ == "__main__":
    main()
