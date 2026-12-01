"""
ConfigSense Administrator Dashboard (Streamlit)
Reads the pipeline's existing output files from the same folder and shows them
in one place. It does NOT make any security decision itself.

Run:  streamlit run dashboard.py
"""
import hmac
import json
import os
import socket
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

import pandas as pd
import streamlit as st

BASE = Path(__file__).parent
FINDINGS_F = BASE / "findings.json"
AI_F = BASE / "ai_summary.json"
IAM_F = BASE / "iam_findings.json"
EVAL_F = BASE / "evaluation_results.json"
TRACK_F = BASE / "admin_tracking.json"   # owner/status entered in the dashboard

SEV_ORDER = ["High", "Medium", "Low", "Info"]
SEV_COLOR = {"High": "#d62728", "Medium": "#ff9f1c", "Low": "#f2c94c", "Info": "#4c9be8"}

st.set_page_config(page_title="ConfigSense Dashboard", layout="wide")

# On Streamlit Cloud there is no terminal, so keys come from the app's Secrets settings.
for _k in ("DASH_ADMIN_PASSWORD", "GROQ_API_KEY"):
    try:
        if _k in st.secrets and not os.environ.get(_k):
            os.environ[_k] = str(st.secrets[_k]).strip()
    except Exception:
        pass


# ---------- helpers ----------
def load_json(path):
    if not path.exists():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception as e:
        st.error(f"Could not read {path.name}: {e}")
        return None


def to_df(data):
    """Turn a list of dicts (or a dict holding one) into a DataFrame."""
    if data is None:
        return pd.DataFrame()
    if isinstance(data, dict):
        for v in data.values():
            if isinstance(v, list) and v and isinstance(v[0], dict):
                data = v
                break
        else:
            return pd.DataFrame()
    return pd.DataFrame(data) if isinstance(data, list) else pd.DataFrame()


def pick(df, names):
    """Return the first column whose lowercase name matches one of `names`."""
    lower = {c.lower().replace(" ", "_"): c for c in df.columns}
    for n in names:
        if n in lower:
            return lower[n]
    return None


def has(v):
    """True if a cell holds something (works for text, lists and NaN)."""
    if v is None:
        return False
    if isinstance(v, (list, tuple, dict)):
        return len(v) > 0
    try:
        return bool(pd.notna(v)) and str(v).strip() != ""
    except Exception:
        return True


def sev_sort(df, col):
    if col and col in df.columns:
        df = df.copy()
        df["_s"] = df[col].map({s: i for i, s in enumerate(SEV_ORDER)}).fillna(9)
        df = df.sort_values("_s").drop(columns="_s")
    return df


def render_generic(value, level=0):
    """Display any JSON value from the AI summary without knowing its schema."""
    if isinstance(value, str):
        st.write(value)
    elif isinstance(value, list):
        if value and all(isinstance(x, dict) for x in value):
            st.dataframe(pd.DataFrame(value), width="stretch", hide_index=True)
        else:
            for x in value:
                st.markdown(f"- {x}")
    elif isinstance(value, dict):
        for k, v in value.items():
            with st.expander(str(k).replace("_", " ").title(), expanded=(level == 0)):
                render_generic(v, level + 1)
    else:
        st.write(value)


def read_sheet(path, sheet):
    """Read one Excel sheet; use the row that looks like the table header if there is one."""
    raw = pd.read_excel(path, sheet_name=sheet, header=None)
    hdr = None
    for i in range(min(20, len(raw))):
        vals = [str(v).strip().lower() for v in raw.iloc[i] if pd.notna(v)]
        if len(vals) >= 3 and any(v in ("finding id", "severity", "device", "user id") for v in vals):
            hdr = i
            break
    if hdr is None:
        return raw.dropna(how="all").dropna(axis=1, how="all")
    df = raw.iloc[hdr + 1:].copy()
    df.columns = [str(c) if pd.notna(c) else f"col{j}" for j, c in enumerate(raw.iloc[hdr])]
    return df.dropna(how="all").dropna(axis=1, how="all").reset_index(drop=True)


def load_tracking():
    return load_json(TRACK_F) or {}


def save_tracking(t):
    TRACK_F.write_text(json.dumps(t, indent=2), encoding="utf-8")



# ---------- pipeline runner (shared by the sidebar button and the Run pipeline tab) ----------
PIPELINE = [
    ("Collect device configs and topology", "collector.py"),
    ("Rule engine + LLDP VLAN check", "rule_engine.py"),
    ("Batfish structural checks", "batfish_check.py"),
    ("Ground-truth evaluation (RQ1)", "evaluation.py"),
    ("AI interpretation (RQ2)", "ai_interpretation_groq.py"),
    ("IAM scoring (RQ3)", "iam_findings.py"),
    ("Research-question evidence", "rq_report.py"),
    ("Monitoring: compare with previous run", "monitor.py"),
    ("Write Excel files to disk", "make_excel.py"),
]


def host_is_local(host):
    h = (host or "").split(":")[0].strip().lower()
    return h in ("localhost", "127.0.0.1", "[::1]", "::1")


def request_is_local():
    try:
        return host_is_local(st.context.headers.get("Host", ""))
    except Exception:
        return False          # if we cannot tell, treat as remote


def port_open(host, port):
    try:
        with socket.create_connection((host, port), timeout=2):
            return True
    except OSError:
        return False


def available_steps():
    return [(n, f) for n, f in PIPELINE if (BASE / f).exists()]


def run_steps(chosen, stop_on_error=True):
    """Run the chosen scripts in order. Returns (log, failed)."""
    log, failed = [], False
    key = os.environ.get("GROQ_API_KEY", "").strip()
    with st.status("Running pipeline...", expanded=True) as status:
        for name, script in available_steps():
            if script not in chosen:
                continue
            st.write(f"Running {name}...")
            if script == "batfish_check.py" and not port_open("localhost", 9996):
                msg = "Batfish is not running. In a terminal run: docker start batfish (wait 30 seconds)."
                log.append((name, False, msg)); st.error(msg); failed = True
                if stop_on_error: break
                continue
            if script == "ai_interpretation_groq.py" and not key:
                msg = 'GROQ_API_KEY is not set. Stop the dashboard, run: export GROQ_API_KEY="your_key", then restart.'
                log.append((name, False, msg)); st.error(msg); failed = True
                if stop_on_error: break
                continue
            t0 = time.time()
            try:
                r = subprocess.run([sys.executable, str(BASE / script)], cwd=BASE, capture_output=True,
                                   text=True, timeout=600, env={**os.environ, "GROQ_API_KEY": key})
                ok = r.returncode == 0
                out = (r.stdout + ("\n" + r.stderr if r.stderr else "")).strip()
            except subprocess.TimeoutExpired:
                ok, out = False, "Timed out after 10 minutes."
            log.append((name, ok, out))
            (st.success if ok else st.error)(f"{name}: {'done' if ok else 'FAILED'} ({time.time() - t0:.0f}s)")
            if not ok:
                failed = True
                if stop_on_error: break
        status.update(label="Finished with errors" if failed else "Finished. All results refreshed.",
                      state="error" if failed else "complete")
    st.session_state["run_log"] = log
    st.session_state["run_done"] = time.strftime("%Y-%m-%d %H:%M:%S")
    return log, failed


def run_allowed():
    """Local use needs no password; a remote/tunnel visitor needs DASH_ADMIN_PASSWORD."""
    if request_is_local():
        return True
    pw = os.environ.get("DASH_ADMIN_PASSWORD", "")
    if not pw:
        st.sidebar.caption("Generate is disabled on shared links (no admin password set).")
        return False
    entered = st.sidebar.text_input("Admin password (to generate)", type="password")
    return bool(entered) and hmac.compare_digest(entered, pw)

# ---------- load data ----------
findings_raw = load_json(FINDINGS_F)
fdf = to_df(findings_raw)
ai = load_json(AI_F)
idf = to_df(load_json(IAM_F))
evald = load_json(EVAL_F)

c_id = pick(fdf, ["finding_id", "id", "finding_id"]) if not fdf.empty else None
c_dev = pick(fdf, ["device"]) if not fdf.empty else None
c_sev = pick(fdf, ["severity"]) if not fdf.empty else None
c_src = pick(fdf, ["source"]) if not fdf.empty else None
c_prob = pick(fdf, ["problem", "issue", "title"]) if not fdf.empty else None
c_evi = pick(fdf, ["evidence"]) if not fdf.empty else None
c_fix = pick(fdf, ["solution", "fix", "fix_steps", "remediation"]) if not fdf.empty else None
c_conf = pick(fdf, ["verification", "confidence", "verified"]) if not fdf.empty else None
c_desc = pick(fdf, ["description", "explanation"]) if not fdf.empty else None

# ---------- header ----------
st.title("ConfigSense Administrator Dashboard")
st.caption(
    "Deterministic checks decide what is wrong. The AI summary only explains and prioritizes. "
    "IAM flags are advisory and need human review."
)

if fdf.empty:
    st.warning("findings.json not found or empty. Run the pipeline first, then refresh.")
    st.stop()

# ---------- sidebar filters ----------
st.sidebar.header("Filters")
sev_opts = [s for s in SEV_ORDER if s in set(fdf[c_sev])] if c_sev else []
sev_sel = st.sidebar.multiselect("Severity", sev_opts, default=sev_opts)
dev_opts = sorted(fdf[c_dev].dropna().unique()) if c_dev else []
dev_sel = st.sidebar.multiselect("Device", dev_opts, default=dev_opts)
src_opts = sorted(fdf[c_src].dropna().unique()) if c_src else []
src_sel = st.sidebar.multiselect("Detection source", src_opts, default=src_opts)
query = st.sidebar.text_input("Search text")
if st.sidebar.button("Reload data"):
    st.rerun()

st.sidebar.divider()
st.sidebar.subheader("Generate")
RUN_OK = run_allowed()      # evaluated once (creates the password box only when needed)
if not available_steps():
    st.sidebar.caption("Pipeline scripts are not on this machine; showing saved data only.")
elif RUN_OK:
    if st.sidebar.button("Generate updated results + Excel", type="primary"):
        _log, _failed = run_steps([f for _, f in available_steps()], stop_on_error=True)
        if not _failed:
            time.sleep(1)
            st.rerun()
st.sidebar.caption(f"Loaded {datetime.now():%Y-%m-%d %H:%M}")

view = fdf.copy()
if c_sev:
    view = view[view[c_sev].isin(sev_sel)]
if c_dev:
    view = view[view[c_dev].isin(dev_sel)]
if c_src:
    view = view[view[c_src].isin(src_sel)]
if query:
    mask = view.astype(str).apply(lambda r: r.str.contains(query, case=False, na=False)).any(axis=1)
    view = view[mask]
view = sev_sort(view, c_sev)

tab_over, tab_find, tab_ai, tab_iam, tab_track, tab_eval, tab_rep, tab_rq, tab_run = st.tabs(
    ["Overview", "Network findings", "AI summary", "IAM review", "Tracking", "Evaluation", "Excel reports", "Research questions", "Run pipeline"]
)

# ---------- overview ----------
with tab_over:
    cols = st.columns(5)
    cols[0].metric("Total findings", len(fdf))
    for i, s in enumerate(SEV_ORDER):
        cols[i + 1].metric(s, int((fdf[c_sev] == s).sum()) if c_sev else 0)

    left, right = st.columns(2)
    with left:
        st.subheader("Findings by severity")
        if c_sev:
            counts = fdf[c_sev].value_counts().reindex(SEV_ORDER).dropna().astype(int)
            st.bar_chart(counts)
    with right:
        st.subheader("Findings by device")
        if c_dev:
            st.bar_chart(fdf[c_dev].value_counts())

    if not idf.empty:
        st.subheader("IAM module")
        st.write(f"{len(idf)} access grants flagged for review.")

    mon = load_json(BASE / "monitor_report.json")
    if mon:
        st.subheader("Continuous monitoring (last run)")
        st.caption(f"Compared with the previous snapshot at {mon.get('time', '?')}")
        mc = st.columns(4)
        mc[0].metric("New findings", len(mon.get("new", [])))
        mc[1].metric("Resolved", len(mon.get("resolved", [])))
        mc[2].metric("Unchanged", len(mon.get("unchanged", [])))
        mc[3].metric("Alerts (High/Medium new)", len(mon.get("alerts", [])))
        if mon.get("baseline"):
            st.info("First run: baseline saved, no alerts raised.")
        if mon.get("alert_details"):
            st.dataframe(pd.DataFrame(mon["alert_details"]), width="stretch", hide_index=True)

# ---------- network findings ----------
with tab_find:
    st.write(f"Showing {len(view)} of {len(fdf)} findings")
    show_cols = [c for c in [c_id, c_dev, c_sev, c_prob, c_src, c_conf] if c]
    st.dataframe(view[show_cols], width="stretch", hide_index=True)

    st.subheader("Finding details")
    for _, row in view.iterrows():
        label = f"[{row[c_sev] if c_sev else ''}] {row[c_id] if c_id else ''} - {row[c_prob] if c_prob else ''}"
        with st.expander(label):
            if c_dev:
                st.markdown(f"**Device:** {row[c_dev]}")
            if c_conf:
                st.markdown(f"**Confidence:** {row[c_conf]}")
            if c_desc and has(row[c_desc]):
                st.markdown(f"**Description:** {row[c_desc]}")
            if c_evi and has(row[c_evi]):
                st.markdown("**Evidence:**")
                st.code(str(row[c_evi]) if not isinstance(row[c_evi], (list, tuple)) else "\n".join(map(str, row[c_evi])))
            if c_fix and has(row[c_fix]):
                st.markdown("**How to fix:**")
                fix = row[c_fix]
                if isinstance(fix, (list, tuple)):
                    st.code("\n".join(str(x) for x in fix), language="text")
                else:
                    st.code(str(fix), language="text")

# ---------- AI summary ----------
with tab_ai:
    if ai is None:
        st.info("ai_summary.json not found. Run ai_interpretation_groq.py.")
    else:
        st.caption(
            "Generated by a single validated AI call. It cannot create findings or change severities. "
            "A human should still read it before relying on it."
        )
        render_generic(ai)

# ---------- IAM ----------
with tab_iam:
    if idf.empty:
        st.info("iam_findings.json not found. Run iam_findings.py.")
    else:
        i_sev = pick(idf, ["severity"])
        st.caption("Advisory signal from a Random Forest model. Every row needs human review.")
        if i_sev:
            sel = st.multiselect("IAM severity", [s for s in SEV_ORDER if s in set(idf[i_sev])],
                                 default=[s for s in SEV_ORDER if s in set(idf[i_sev])], key="iam_sev")
            idv = sev_sort(idf[idf[i_sev].isin(sel)], i_sev)
            m = st.columns(len(sel) + 1) if sel else st.columns(1)
            m[0].metric("Flagged", len(idf))
            for k, s in enumerate(sel):
                m[k + 1].metric(s, int((idf[i_sev] == s).sum()))
        else:
            idv = idf
        st.dataframe(idv, width="stretch", hide_index=True)
        st.download_button("Download IAM findings (CSV)", idv.to_csv(index=False),
                           "iam_findings.csv", "text/csv")

# ---------- tracking ----------
with tab_track:
    st.caption("Assign an owner and status to each finding. Saved to admin_tracking.json.")
    track = load_tracking()
    base_cols = [c for c in [c_id, c_dev, c_sev, c_prob] if c]
    tdf = fdf[base_cols].copy()
    key = c_id or base_cols[0]
    tdf["Owner"] = tdf[key].map(lambda k: track.get(str(k), {}).get("owner", ""))
    tdf["Status"] = tdf[key].map(lambda k: track.get(str(k), {}).get("status", "Open"))
    tdf["Target date"] = tdf[key].map(lambda k: track.get(str(k), {}).get("target", ""))
    tdf = sev_sort(tdf, c_sev)
    edited = st.data_editor(
        tdf, width="stretch", hide_index=True,
        disabled=base_cols,
        column_config={"Status": st.column_config.SelectboxColumn(
            "Status", options=["Open", "In progress", "Fixed", "Accepted risk"])},
        key="tracker",
    )
    if st.button("Save tracking"):
        out = {str(r[key]): {"owner": r["Owner"], "status": r["Status"], "target": str(r["Target date"])}
               for _, r in edited.iterrows()}
        save_tracking(out)
        st.success("Saved.")
    st.download_button("Download tracking (CSV)", edited.to_csv(index=False), "tracking.csv", "text/csv")

# ---------- evaluation ----------
with tab_eval:
    if evald is None:
        st.info("evaluation_results.json not found. Run evaluation.py.")
    else:
        st.caption("Ground-truth evaluation on the seeded lab cases. Results apply to this lab dataset only.")
        edf = to_df(evald)
        if isinstance(evald, dict):
            scal = {k: v for k, v in evald.items() if isinstance(v, (int, float))}
            if scal:
                cols = st.columns(len(scal))
                for c, (k, v) in zip(cols, scal.items()):
                    c.metric(k.replace("_", " ").title(), v)
        if not edf.empty:
            st.dataframe(edf, width="stretch", hide_index=True)
        if edf.empty and not (isinstance(evald, dict) and any(isinstance(v, (int, float)) for v in evald.values())):
            st.json(evald)


# ---------- Excel reports ----------
with tab_rep:
    st.caption("Excel reports are generated on demand from the pipeline's JSON output. "
               "Nothing is stored or uploaded; the same files come from:  python3 make_excel.py")
    try:
        import make_excel
        from io import BytesIO
        reports = []
        if findings_raw:
            reports.append(("Network findings report", "ConfigSense_Findings_Report.xlsx",
                            make_excel.build_findings_workbook(findings_raw, ai)))
        if not idf.empty:
            reports.append(("IAM access review report", "IAM_Access_Review_Report.xlsx",
                            make_excel.build_iam_workbook(load_json(IAM_F))))
        if not reports:
            st.info("No pipeline output found yet. Run the pipeline, then refresh.")
        for title, fname, data in reports:
            st.subheader(title)
            st.caption(f"{fname} - generated {datetime.now():%Y-%m-%d %H:%M}")
            xl = pd.ExcelFile(BytesIO(data))
            sheet = st.selectbox("Sheet", xl.sheet_names, key=f"sheet_{fname}")
            sdf = read_sheet(BytesIO(data), sheet)
            st.write(f"{len(sdf)} rows")
            st.dataframe(sdf.astype(str), width="stretch", hide_index=True)
            st.download_button(f"Download {fname}", data, fname,
                               "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                               key=f"dl_{fname}")
            st.divider()
    except ImportError:
        st.error("make_excel.py must be in the same folder as dashboard.py.")

# ---------- research questions ----------
with tab_rq:
    rq = load_json(BASE / "rq_results.json")
    if rq is None:
        st.info("rq_results.json not found. Run:  python3 rq_report.py")
    else:
        st.caption("Evidence for each research question, produced by rq_report.py. "
                   "Answers apply to this lab dataset and these seeded cases only.")

        # RQ1
        r1 = rq.get("RQ1", {})
        st.header("RQ1: Detection accuracy")
        st.write("Can a layered, deterministic-first pipeline detect real misconfigurations with measurable "
                 "precision and recall against a hand-labeled ground truth?")
        if r1.get("status") == "ok":
            st.success(r1["answer"])
            m = st.columns(6)
            for c, (k, lab) in zip(m, [("cases", "Cases"), ("TP", "True pos"), ("FP", "False pos"),
                                       ("TN", "True neg"), ("FN", "False neg")]):
                c.metric(lab, r1[k])
            m[5].metric("Precision / Recall", f"{r1['precision']:.2f} / {r1['recall']:.2f}")
            st.dataframe(pd.DataFrame(r1["rows"]), width="stretch", hide_index=True)
        else:
            st.warning(r1.get("note", "No data"))
        st.divider()

        # RQ2
        r2 = rq.get("RQ2", {})
        st.header("RQ2: AI interpretation without fabrication")
        st.write("Can a strictly validated, single-call AI layer summarize and prioritize findings without "
                 "inventing or altering information?")
        if r2.get("answer"):
            (st.success if r2.get("pass") else st.warning)(r2["answer"])
        if r2.get("tests"):
            st.subheader("Local validation tests")
            st.dataframe(pd.DataFrame(r2["tests"]), width="stretch", hide_index=True)
        a = r2.get("audit", {})
        if a.get("available"):
            st.subheader("Audit of the real AI output against findings.json")
            m = st.columns(4)
            m[0].metric("Findings", a["findings_total"])
            m[1].metric("IDs referenced by AI", a["ids_referenced"])
            m[2].metric("Coverage", f"{a['coverage_pct']}%")
            m[3].metric("Invented IDs", len(a["invented_ids"]))
            st.write(f"Invented devices: {a['invented_devices'] or 'none'}  |  "
                     f"Duplicate-ID lists: {a['duplicate_id_lists'] or 'none'}  |  "
                     f"Wording to check by hand: {a['wording_flags_for_human_review'] or 'none'}")
        st.divider()

        # RQ3
        r3 = rq.get("RQ3", {})
        st.header("RQ3: IAM risk signal")
        st.write("Can a supervised model trained on a real, imbalanced access dataset give a meaningful "
                 "risk signal for access review?")
        if r3.get("status") == "ok":
            st.success(r3["answer"])
            m = st.columns(4)
            m[0].metric("ROC-AUC (95% CI)", f"{r3['roc_auc']} ({r3['auc_ci95'][0]}-{r3['auc_ci95'][1]})" if r3.get("auc_ci95") else r3["roc_auc"])
            m[1].metric("Test records", f"{r3['test_records']:,}")
            m[2].metric("Always-approve accuracy", r3["always_approve_accuracy"])
            m[3].metric("Denied share", f"{r3['denied_share_pct']}%")
            st.subheader("Precision / recall tradeoff by threshold")
            tdf = pd.DataFrame(r3["thresholds"])
            st.dataframe(tdf, width="stretch", hide_index=True)
            st.line_chart(tdf.set_index("threshold")[["denial_precision", "denial_recall", "denial_f1"]])
        else:
            st.warning(r3.get("note", "No data"))



# ---------- run pipeline tab ----------
with tab_run:
    st.caption("Choose which steps to run, then generate. The sidebar button runs all steps. "
               "Needs the lab containers, the Batfish container (port 9996) and GROQ_API_KEY in this terminal.")
    steps = available_steps()
    if not steps:
        st.info("Pipeline scripts are not on this machine, so this tab is disabled.")
    elif RUN_OK:
        chosen = [f for n, f in steps if st.checkbox(f"{n}  ({f})", value=True, key=f"run_{f}")]
        stop = st.checkbox("Stop at the first error", value=True)
        if st.button("Run selected steps", key="run_selected"):
            _l, _f = run_steps(chosen, stop)
            if not _f:
                time.sleep(1)
                st.rerun()
    if st.session_state.get("run_log"):
        st.subheader(f"Last run: {st.session_state.get('run_done')}")
        for name, ok, out in st.session_state["run_log"]:
            with st.expander(f"{'OK' if ok else 'FAILED'} - {name}", expanded=not ok):
                st.code(out or "(no output)", language="text")
