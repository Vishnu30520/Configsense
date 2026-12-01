"""
Local test suite for the AI interpretation layer's validation logic.
Run this BEFORE spending any real API call.
"""

import json
from ai_interpretation import validate_ai_output, prepare_findings

SAMPLE_FINDINGS = [
    {"finding_id": "R001-SIM-SW1", "source": "rule_engine", "device": "SIM-SW1",
     "issue": "Telnet enabled", "severity": "High", "evidence": "transport input telnet",
     "explanation": "Plaintext credentials.", "fix_steps": ["Disable telnet"], "confidence": "Verified"},
    {"finding_id": "R007-SIM-SW1", "source": "rule_engine", "device": "SIM-SW1",
     "issue": "No AAA configured", "severity": "Medium", "evidence": "no aaa new-model",
     "explanation": "No centralized auth.", "fix_steps": ["Configure AAA"], "confidence": "Verified"},
    {"finding_id": "R005-clab-lab1-r1", "source": "rule_engine", "device": "clab-lab1-r1",
     "issue": "Default hostname", "severity": "Low", "evidence": "hostname r1",
     "explanation": "Generic name.", "fix_steps": ["Rename"], "confidence": "Verified"},
    {"finding_id": "BF-PARSE-clab-lab1-r1", "source": "batfish", "device": "clab-lab1-r1",
     "issue": "Parse status UNKNOWN", "severity": "Info", "evidence": "fileParseStatus: UNKNOWN",
     "explanation": "Coverage limitation.", "fix_steps": ["Manual review"], "confidence": "Review required"},
]

results = []


def check(name, condition, detail=""):
    status = "PASS" if condition else "FAIL"
    results.append((name, status))
    print(f"[{status}] {name}" + (f" -- {detail}" if detail and not condition else ""))


def test_1_valid_output():
    good = json.dumps({
        "executive_summary": "Test summary.",
        "risk_themes": [{"theme": "Mgmt access", "finding_ids": ["R001-SIM-SW1", "R007-SIM-SW1"], "summary": "Weak mgmt plane"}],
        "remediation_plan": [{"priority": 1, "phase": "Immediate remediation", "finding_ids": ["R001-SIM-SW1"], "reason": "High risk", "recommended_action": "Disable telnet"}],
        "human_review_items": [{"finding_ids": ["BF-PARSE-clab-lab1-r1"], "reason": "Coverage limitation"}],
        "limitations": ["Limited to supplied findings."],
    })
    try:
        validate_ai_output(good, SAMPLE_FINDINGS)
        check("1. Valid output is accepted", True)
    except Exception as e:
        check("1. Valid output is accepted", False, str(e))


def test_2_invented_id():
    bad = json.dumps({
        "executive_summary": "Test.",
        "risk_themes": [{"theme": "Fake", "finding_ids": ["R999-FAKE-DEVICE"], "summary": "..."}],
        "remediation_plan": [], "human_review_items": [], "limitations": [],
    })
    try:
        validate_ai_output(bad, SAMPLE_FINDINGS)
        check("2. Invented finding ID is rejected", False, "did not raise")
    except ValueError:
        check("2. Invented finding ID is rejected", True)


def test_3_missing_field():
    bad = json.dumps({
        "risk_themes": [], "remediation_plan": [], "human_review_items": [], "limitations": [],
    })
    try:
        validate_ai_output(bad, SAMPLE_FINDINGS)
        check("3. Missing required field is rejected", False, "did not raise")
    except ValueError:
        check("3. Missing required field is rejected", True)


def test_4_malformed_output():
    bad = "This is not JSON at all, just prose explaining the findings."
    try:
        validate_ai_output(bad, SAMPLE_FINDINGS)
        check("4. Malformed/non-JSON output is rejected", False, "did not raise")
    except json.JSONDecodeError:
        check("4. Malformed/non-JSON output is rejected", True)


def test_5_info_handling():
    bad = json.dumps({
        "executive_summary": "Test.",
        "risk_themes": [],
        "remediation_plan": [],
        "human_review_items": [{"finding_ids": ["BF-PARSE-clab-lab1-r1"], "reason": "Confirmed vulnerability", "severity": "High"}],
        "limitations": [],
    })
    try:
        validate_ai_output(bad, SAMPLE_FINDINGS)
        check("5. Info item restating severity is rejected", False, "did not raise")
    except ValueError as e:
        check("5. Info item restating severity is rejected", True, str(e))
    print("    NOTE: this only catches STRUCTURAL misuse (restating severity as a field).")
    print("    Whether the AI's free-text 'reason' wording calls it a vulnerability")
    print("    still needs a human read of ai_summary.json before trusting the report.")


def test_6_empty_findings():
    empty_prepared = prepare_findings([])
    check("6. Empty findings list produces empty prepared list", empty_prepared == [])
    print("    (Full empty-findings behavior--safe exit + placeholder summary--")
    print("     is in ai_interpretation.py's main(); run it with an empty findings.json to confirm live.)")


def main():
    print("Running AI validation test suite...\n")
    test_1_valid_output()
    test_2_invented_id()
    test_3_missing_field()
    test_4_malformed_output()
    test_5_info_handling()
    test_6_empty_findings()

    print()
    failed = [name for name, status in results if status == "FAIL"]
    if failed:
        print(f"{len(failed)} test(s) FAILED: {failed}")
        print("Do NOT proceed to the live API call until all tests pass.")
    else:
        print(f"All {len(results)} tests passed.")


if __name__ == "__main__":
    main()
