"""
AI-assisted interpretation layer.

Sends ONLY sanitized structured fields to the AI (no raw configs, IPs,
credentials). validate_ai_output() rejects:
  - missing required fields
  - malformed / non-JSON output
  - any referenced finding_id not present in the real dataset
  - any attempt by the AI to restate severity/device as its own
    authoritative field (it may only ever reference finding_ids)
"""

import json
import os
from pathlib import Path
import groq

INPUT_FILE = Path("findings.json")
OUTPUT_FILE = Path("ai_summary.json")

MODEL = "openai/gpt-oss-120b"

ALLOWED_FIELDS = [
    "finding_id", "source", "device", "issue", "severity",
    "explanation", "fix_steps", "confidence",
]

# Fields the AI must never introduce as its own authoritative data --
# it may only ever point back at a finding_id, never restate these.
DISALLOWED_AI_FIELDS = {"severity", "device", "evidence", "confidence"}

REQUIRED_RESULT_FIELDS = [
    "executive_summary", "risk_themes", "remediation_plan",
    "human_review_items", "limitations",
]

SYSTEM_PROMPT = """You are an AI reporting assistant for a network-security audit.

You will receive findings that were already generated and verified by deterministic tools.
You are not a vulnerability scanner and must not make pass/fail decisions.

Rules:
1. Do not invent, remove, merge, or modify findings.
2. Do not change any finding severity.
3. Do not state that an informational or review-required item is a security vulnerability.
4. Do not output configuration commands.
5. Use only the supplied findings.
6. If evidence is incomplete, say that human review is required.
7. Produce concise, plain-language explanations for a technical and non-technical audience.
8. Group related findings only by referencing their existing finding IDs -- never restate
   a finding's severity, device, evidence, or confidence as your own field. Reference the
   finding_id only; the reader looks up authoritative details from the deterministic report.
9. Return valid JSON only in the exact requested schema.
10. Never describe an Info/Review-required finding using severity language (e.g. never call
    it "low severity", "minor", or group it alongside Low findings as if it were one). Always
    describe it explicitly as an analysis-coverage limitation requiring human review, distinct
    from any confirmed severity level.
11. The deterministic analysis in this project has three independent sources: configuration-rule
    checks, LLDP-based topology/VLAN consistency checks, and selected Batfish static-analysis
    queries. When describing what was or was not analyzed, always mention all three -- never
    describe the analysis as only "rule engine and Batfish."
12. When describing SNMP community strings, use this exact framing: default SNMP community
    strings are widely known and easily guessed, while the absence of AAA limits centralized
    authentication, authorization, accounting, and rapid access revocation. Do not say SNMP
    "allows unauthenticated access" -- a community string IS a (weak) authentication mechanism;
    the risk is that the well-known default value defeats it, not that authentication is absent.
13. Do not assert that a specific remediation command sequence is valid on every platform. Prefer
    a generic, platform-neutral sequence such as: "1. Connect to the device through an approved
    administrative method. 2. Enter configuration mode. 3. Configure VTY access to permit SSH
    only. 4. Verify that Telnet connections are rejected. 5. Save the configuration according to
    the platform's approved procedure." Do not assert that a specific negation command (e.g. "no
    transport input telnet") is valid on every platform, since exact syntax varies by vendor.
14. Never assign a network role, position, or architectural significance to a device (e.g. "core
    switch", "edge router", "DMZ host", "critical infrastructure") unless that exact role is
    explicitly present in the supplied finding data. Refer to devices only by their exact given
    device name (e.g. "SIM-SW1"), never by an invented role or inferred importance.
15. Within any single finding_ids list, never list the same finding_id more than once."""


def load_findings():
    with INPUT_FILE.open("r", encoding="utf-8") as f:
        return json.load(f)


def prepare_findings(findings):
    safe = []
    for finding in findings:
        safe.append({field: finding.get(field) for field in ALLOWED_FIELDS if field in finding})
    return safe


def build_user_prompt(findings):
    findings_text = json.dumps(findings, indent=2)
    return f"""Analyze the verified findings below.

Create:
- An executive summary of 150-220 words
- A prioritized remediation plan with three phases:
  1. Immediate remediation
  2. Near-term hardening
  3. Review and validation
- Up to five cross-device risk themes
- A list of findings that require human review or have limited analysis coverage
- A list of related finding IDs for each risk theme

Do not alter severities or create new findings. Reference finding_ids only --
do not restate severity, device, evidence, or confidence as your own fields.
Never call an Info/Review-required finding "low severity" -- describe it as a
coverage limitation instead. When describing analysis scope, mention all three
sources: configuration-rule checks, LLDP/VLAN topology checks, and Batfish
static analysis. Never repeat the same finding_id twice within one finding_ids
list. Never assign an invented network role (e.g. "core switch") to a device --
use only its exact given name.

Return valid JSON with exactly these fields:
{{
  "executive_summary": "text",
  "risk_themes": [
    {{"theme": "...", "finding_ids": ["..."], "summary": "..."}}
  ],
  "remediation_plan": [
    {{"priority": 1, "phase": "Immediate remediation", "finding_ids": ["..."], "reason": "...", "recommended_action": "..."}}
  ],
  "human_review_items": [
    {{"finding_ids": ["..."], "reason": "..."}}
  ],
  "limitations": ["..."]
}}

Verified findings:
{findings_text}
"""


def call_ai_model(system_prompt, user_prompt):
    api_key = os.environ.get("GROQ_API_KEY")
    if not api_key:
        raise RuntimeError("GROQ_API_KEY environment variable not set.")

    client = groq.Groq(api_key=os.environ["GROQ_API_KEY"].strip())
    response = client.chat.completions.create(
        model=MODEL,
        max_tokens=6000,
        messages=[
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ],
    )
    text = response.choices[0].message.content.strip()

    if text.startswith("```"):
        text = text.split("```")[1]
        if text.startswith("json"):
            text = text[4:]
        text = text.strip()
    return text


def _collect_dicts(result):
    """Yields every nested dict in the result that could carry a
    disallowed field -- risk_themes entries, remediation_plan entries,
    human_review_items entries."""
    for theme in result.get("risk_themes", []):
        yield theme
    for phase in result.get("remediation_plan", []):
        yield phase
    for item in result.get("human_review_items", []):
        yield item


def validate_ai_output(ai_output_text, findings):
    """Raises ValueError/json.JSONDecodeError on ANY problem. Never
    returns a partially-trusted result -- callers must treat an
    exception here as "do not use this AI output at all."""
    result = json.loads(ai_output_text, strict=False)

    if not isinstance(result, dict):
        raise ValueError("AI response is not a JSON object")

    missing = [f for f in REQUIRED_RESULT_FIELDS if f not in result]
    if missing:
        raise ValueError(f"AI response is missing required field(s): {missing}")

    if not isinstance(result["risk_themes"], list) or not isinstance(result["remediation_plan"], list):
        raise ValueError("risk_themes and remediation_plan must be lists")

    valid_ids = {f.get("finding_id") for f in findings if f.get("finding_id")}

    referenced_ids = set()
    for entry in _collect_dicts(result):
        entry_ids = entry.get("finding_ids", [])

        if len(entry_ids) != len(set(entry_ids)):
            seen, dupes = set(), set()
            for i in entry_ids:
                (dupes if i in seen else seen).add(i)
            raise ValueError(
                f"AI response has duplicate finding_id(s) WITHIN a single list "
                f"(not a duplicate in the dataset -- a defect in the AI's own output): "
                f"{sorted(dupes)} in entry: {entry}"
            )

        referenced_ids.update(entry_ids)

        disallowed_present = DISALLOWED_AI_FIELDS.intersection(entry.keys())
        if disallowed_present:
            raise ValueError(
                f"AI response illegally restated authoritative field(s) {disallowed_present} "
                f"instead of only referencing finding_ids: {entry}"
            )

    invented = referenced_ids - valid_ids
    if invented:
        raise ValueError(f"AI invented finding ID(s) not in the dataset: {invented}")

    return result


def main():
    findings = load_findings()
    if not findings:
        print("No findings to interpret. Nothing to send to the AI.")
        OUTPUT_FILE.write_text(json.dumps({
            "executive_summary": "No findings were available for interpretation.",
            "risk_themes": [], "remediation_plan": [], "human_review_items": [], "limitations": [],
        }, indent=2))
        print(f"Wrote a safe empty summary to {OUTPUT_FILE}.")
        return

    safe_findings = prepare_findings(findings)
    user_prompt = build_user_prompt(safe_findings)

    print(f"Sending {len(safe_findings)} sanitized findings to the AI...")
    try:
        ai_output_text = call_ai_model(SYSTEM_PROMPT, user_prompt)
    except RuntimeError as e:
        print(str(e))
        print("Set it with: export GROQ_API_KEY=\"PASTE_KEY_HERE\"")
        return

    try:
        result = validate_ai_output(ai_output_text, safe_findings)
    except (json.JSONDecodeError, ValueError) as e:
        print("AI output failed validation -- REJECTED, nothing written:", e)
        print("Raw AI output was:")
        print(ai_output_text)
        return

    OUTPUT_FILE.write_text(json.dumps(result, indent=2))
    print(f"Validated and saved AI interpretation to {OUTPUT_FILE}")
    print()
    print("Executive Summary:")
    print(result["executive_summary"])


if __name__ == "__main__":
    main()
