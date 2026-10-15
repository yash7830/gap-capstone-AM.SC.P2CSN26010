"""app.py - the door a person uses. Calls the same run() as main.py, never client.py.

    streamlit run app.py
"""
import json
import tempfile
from pathlib import Path

import streamlit as st

from reviewer.pipeline import InputRejected, run
from reviewer.report import to_markdown

st.set_page_config(page_title="Workflow Security Reviewer", layout="wide")
st.title("GitHub Actions Workflow Security Reviewer")
st.caption("Upload a .github/workflows/*.yml file. Code finds the risky lines; "
           "the model judges how exploitable each one is and suggests a fix.")

uploaded = st.file_uploader("Workflow file", type=["yml", "yaml"])

if uploaded is not None and st.button("Review"):
    suffix = Path(uploaded.name).suffix         # keep the extension the input check expects
    with tempfile.NamedTemporaryFile("wb", suffix=suffix, delete=False) as tmp:
        tmp.write(uploaded.getvalue())
    try:
        with st.spinner("Reviewing..."):
            result = run(tmp.name)              # the same call main.py makes
    except InputRejected as exc:                # rejected before any model call: exit 2 in main.py
        st.warning(f"Not processed: {exc}")
        st.stop()
    finally:
        Path(tmp.name).unlink(missing_ok=True)

    if result.status != "ok":                   # invalid_output, refused or error
        st.error(f"No result ({result.status}): {result.message}. Nothing below is an AI answer.")
        if result.hits:
            with st.expander(f"{len(result.hits)} rule hit(s) found by code, NOT reviewed"):
                st.dataframe([{"rule": h.rule_id, "line": h.line, "job": h.job, "step": h.step,
                               "code": h.excerpt} for h in result.hits], use_container_width=True)
        st.stop()

    report = result.output                      # validated by run(); model text is never rendered as markdown
    report.file = uploaded.name
    st.subheader("Verdict")
    st.text(report.verdict)
    if report.findings:
        st.dataframe([{"rule": f.rule_id, "line": f.line_number, "exploitability": f.exploitability,
                       "severity": f.severity, "confidence": f.confidence, "job": f.job,
                       "title": f.title} for f in report.findings], use_container_width=True)
        for f in report.findings:
            with st.expander(f"{f.rule_id} line {f.line_number}: {f.title}"):
                st.code(f.code_excerpt, language="yaml")
                st.text("Issue: " + f.issue)
                st.text("Attacker scenario: " + f.attacker_scenario)
                if f.suggested_fix:
                    st.text("Suggested fix:")
                    st.code(f.suggested_fix, language="yaml")
    for note in report.notes:
        st.info(note)

    stem = Path(uploaded.name).stem
    c1, c2 = st.columns(2)
    c1.download_button("Download JSON", json.dumps(report.model_dump(), indent=2),
                       file_name=f"{stem}_review.json", mime="application/json")
    c2.download_button("Download Markdown", to_markdown(report),
                       file_name=f"{stem}_review.md", mime="text/markdown")
