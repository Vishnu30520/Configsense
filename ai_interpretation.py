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
import anthropic

INPUT_FILE = Path("findings.json")
OUTPUT_FILE = Path("ai_summary.json")

MODEL = "claude-sonnet-4-5"

ALLOWED_FIELDS = [
    "finding_id", "source", "device", "issue", "severity",
    "explanation", "fix_steps", "confidence",
]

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
9. Return valid JSON only in the exact requested schema."""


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
    api_key = os.environ.get("ANTHROPIC_API_KEY")
    if not api_key:
        raise RuntimeError("ANTHROPIC_API_KEY environment variable not set.")

    client = anthropic.Anthropic(api_key=api_key)
    response = client.messages.create(
        model=MODEL,
        max_tokens=2500,
        system=system_prompt,
        messages=[{"role": "user", "content": user_prompt}],
    )
    text = response.content[0].text.strip()

    if text.startswith("```"):
        text = text.split("```")[1]
        if text.startswith("json"):
            text = text[4:]
        text = text.strip()
    return text


def _collect_dicts(result):
    for theme in result.get("risk_themes", []):
        yield theme
    for phase in result.get("remediation_plan", []):
        yield phase
    for item in result.get("human_review_items", []):
        yield item


def validate_ai_output(ai_output_text, findings):
    result = json.loads(ai_output_text)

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
        referenced_ids.update(entry.get("finding_ids", []))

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
        print("Set it with: export ANTHROPIC_API_KEY=\"PASTE_KEY_HERE\"")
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

