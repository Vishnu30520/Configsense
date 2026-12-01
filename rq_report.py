"""
rq_report.py - gathers the evidence for the three research questions and
saves it to rq_results.json (shown in the dashboard's "Research questions" tab).

RQ1: detection accuracy        -> evaluation_results.json (ground truth cases)
RQ2: AI does not fabricate     -> test_ai_validation.py + a fresh audit of ai_summary.json
RQ3: IAM risk signal           -> iam_model.joblib scored on the SAME 20% test split
                                  as train_iam_model.py (random_state=42, stratified)

Run from ~/configsense:   python3 rq_report.py
"""
import json
import re
import subprocess
import sys
from pathlib import Path

BASE = Path(__file__).parent
OUT = BASE / "rq_results.json"


def jload(name):
    p = BASE / name
    return json.loads(p.read_text(encoding="utf-8")) if p.exists() else None


def norm(s):
    return re.sub(r"[‐‑‒–—]", "-", s)


def walk_strings(x):
    if isinstance(x, str):
        yield x
    elif isinstance(x, dict):
        for v in x.values():
            yield from walk_strings(v)
    elif isinstance(x, list):
        for v in x:
            yield from walk_strings(v)


# ------------------------------------------------------------------ RQ1
def rq1():
    ev = jload("evaluation_results.json")
    if not ev:
        return {"status": "missing", "note": "evaluation_results.json not found. Run evaluation.py."}
    rows = ev["rows"] if isinstance(ev, dict) and "rows" in ev else ev
    res = [r.get("result", "") for r in rows]
    tp, fp = res.count("True Positive"), res.count("False Positive")
    tn, fn = res.count("True Negative"), res.count("False Negative")
    prec = tp / (tp + fp) if (tp + fp) else None
    rec = tp / (tp + fn) if (tp + fn) else None
    return {
        "status": "ok", "cases": len(rows), "TP": tp, "FP": fp, "TN": tn, "FN": fn,
        "precision": prec, "recall": rec, "rows": rows,
        "answer": (
            f"Yes, on this lab. Against {len(rows)} hand-labeled cases the deterministic layers gave "
            f"{tp} true positives, {tn} true negative, {fp} false positives and {fn} false negatives "
            f"(precision {prec:.2f}, recall {rec:.2f}). This applies only to these seeded cases and "
            f"rules, not to networks in general."
        ),
    }


# ------------------------------------------------------------------ RQ2
def rq2():
    out = {"status": "ok"}

    # (a) the local validation test suite
    tests = []
    p = BASE / "test_ai_validation.py"
    if p.exists():
        r = subprocess.run([sys.executable, str(p)], capture_output=True, text=True, cwd=BASE, timeout=120)
        for line in (r.stdout + r.stderr).splitlines():
            m = re.match(r"\s*\[(PASS|FAIL)\]\s*(.*)", line)
            if m:
                tests.append({"result": m.group(1), "test": m.group(2).strip()})
    out["tests"] = tests
    out["tests_passed"] = sum(t["result"] == "PASS" for t in tests)

    # (b) fresh audit of the real AI output against the real findings
    findings = jload("findings.json") or []
    ai = jload("ai_summary.json")
    audit = {"available": bool(findings and ai)}
    if findings and ai:
        ids = {f["finding_id"] for f in findings}
        devices = set()
        for f in findings:
            devices |= set(re.findall(r"(?:SIM-SW\d+|clab-lab1-\w+)", norm(f.get("device", ""))))

        referenced, dup_lists, bad_ids = [], [], []

        def scan(x):
            if isinstance(x, dict):
                for k, v in x.items():
                    if "finding_id" in k.lower() and isinstance(v, list):
                        vals = [norm(str(i)) for i in v]
                        referenced.extend(vals)
                        if len(vals) != len(set(vals)):
                            dup_lists.append(k)
                    else:
                        scan(v)
            elif isinstance(x, list):
                for v in x:
                    scan(v)
        scan(ai)

        text = norm(" ".join(walk_strings(ai)))
        token_ids = {t.rstrip("-") for t in re.findall(r"\b(?:R\d{3}|VLAN|BF)-[\w-]+", text)}
        bad_ids = sorted({i for i in set(referenced) | token_ids if i not in ids})

        mentioned_dev = set(re.findall(r"(?:SIM-SW\d+|clab-lab1-\w+)", text))
        bad_dev = sorted(d for d in mentioned_dev if d not in devices)

        role_terms = ["core switch", "core router", "firewall", "edge router", "distribution switch", "domain controller"]
        wording = [t for t in role_terms if t in text.lower()]

        audit.update({
            "findings_total": len(findings),
            "ids_referenced": len(set(referenced)),
            "coverage_pct": round(100 * len(set(referenced) & ids) / len(ids), 1) if ids else None,
            "invented_ids": bad_ids,
            "invented_devices": bad_dev,
            "duplicate_id_lists": dup_lists,
            "wording_flags_for_human_review": wording,
        })
    out["audit"] = audit

    ok_tests = tests and out["tests_passed"] == len(tests)
    clean = audit.get("available") and not audit["invented_ids"] and not audit["invented_devices"] and not audit["duplicate_id_lists"]
    flags = audit.get("wording_flags_for_human_review", [])
    out["answer"] = (
        ("Yes, with a human read still required. " if (ok_tests and clean) else "Not fully. ")
        + f"{out['tests_passed']}/{len(tests)} local validation tests passed, "
        + ("and the audit of the real AI output found no invented finding IDs, no invented devices and no duplicate IDs. "
           if clean else "BUT the audit of the real AI output found problems (see details). ")
        + (f"Wording to check by hand: {', '.join(flags)}. " if flags else "")
        + "The validator checks structure; it cannot judge free-text wording."
    ) if tests or audit.get("available") else "No data. Run test_ai_validation.py and ai_interpretation_groq.py."
    out["pass"] = bool(ok_tests and clean)
    return out


# ------------------------------------------------------------------ RQ3
def rq3():
    try:
        import joblib
        import pandas as pd
        from sklearn.metrics import (accuracy_score, confusion_matrix, f1_score,
                                     precision_score, recall_score, roc_auc_score)
        from sklearn.model_selection import train_test_split
    except Exception as e:
        return {"status": "error", "note": f"Missing package: {e}"}

    csv, model_f = BASE / "amazon_access_train.csv", BASE / "iam_model.joblib"
    if not csv.exists() or not model_f.exists():
        return {"status": "missing", "note": "Need amazon_access_train.csv and iam_model.joblib (run train_iam_model.py)."}

    feats = ["RESOURCE", "MGR_ID", "ROLE_ROLLUP_1", "ROLE_ROLLUP_2", "ROLE_DEPTNAME",
             "ROLE_TITLE", "ROLE_FAMILY_DESC", "ROLE_FAMILY", "ROLE_CODE"]
    df = pd.read_csv(csv)
    X, y = df[feats], df["ACTION"]
    # identical split to train_iam_model.py, so the saved model never saw X_test
    _, X_test, _, y_test = train_test_split(X, y, test_size=0.2, random_state=42, stratify=y)
    model = joblib.load(model_f)
    p_approve = model.predict_proba(X_test)[:, 1]

    auc = roc_auc_score(y_test, p_approve)
    # bootstrap 95% confidence interval for the AUC (1000 resamples of the test set)
    import numpy as np
    rng = np.random.default_rng(42)
    yt = y_test.to_numpy()
    boots = []
    for _ in range(1000):
        idx = rng.integers(0, len(yt), len(yt))
        if len(set(yt[idx])) < 2:
            continue
        boots.append(roc_auc_score(yt[idx], p_approve[idx]))
    ci_lo, ci_hi = float(np.percentile(boots, 2.5)), float(np.percentile(boots, 97.5))
    rows = []
    for t in [0.3, 0.4, 0.5, 0.6, 0.7]:
        pred = (p_approve > t).astype(int)           # same tie rule as model.predict: p == 0.5 counts as denied
        rows.append({
            "threshold": t,
            "flagged_as_denial": int((pred == 0).sum()),
            "denial_precision": round(precision_score(y_test, pred, pos_label=0, zero_division=0), 3),
            "denial_recall": round(recall_score(y_test, pred, pos_label=0, zero_division=0), 3),
            "denial_f1": round(f1_score(y_test, pred, pos_label=0, zero_division=0), 3),
        })
    pred5 = (p_approve > 0.5).astype(int)
    cm = confusion_matrix(y_test, pred5)
    base_acc = float((y_test == 1).mean())
    return {
        "status": "ok",
        "test_records": int(len(y_test)),
        "denied_share_pct": round(100 * float((y_test == 0).mean()), 1),
        "roc_auc": round(auc, 3),
        "auc_ci95": [round(ci_lo, 3), round(ci_hi, 3)],
        "always_approve_accuracy": round(base_acc, 3),
        "model_accuracy": round(accuracy_score(y_test, pred5), 3),
        "confusion_matrix_denied_approved": cm.tolist(),
        "thresholds": rows,
        "answer": (
            ("Yes, as an advisory signal. " if auc >= 0.7 else "Only weakly. ")
            + f"ROC-AUC is {auc:.3f} (95% bootstrap CI {ci_lo:.3f} to {ci_hi:.3f}; 0.5 would be random), so the model ranks "
            f"denied-style requests well above approved ones. At the 0.5 cutoff, denial precision/recall are "
            f"{rows[2]['denial_precision']}/{rows[2]['denial_recall']}, so many flags are wrong and many denials "
            f"are missed. The threshold table shows the tradeoff. Because accuracy alone would be "
            f"{base_acc:.0%} for a model that always approves, these flags are for human review, not automatic denial."
        ),
    }


if __name__ == "__main__":
    result = {"RQ1": rq1(), "RQ2": rq2(), "RQ3": rq3()}
    OUT.write_text(json.dumps(result, indent=2), encoding="utf-8")
    for k, v in result.items():
        print(f"\n{k}: {v.get('answer', v.get('note'))}")
    print(f"\nSaved {OUT.name}")
