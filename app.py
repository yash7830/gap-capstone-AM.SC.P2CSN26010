"""app.py - the door a person uses. Calls the same run() as main.py, never client.py.

    streamlit run app.py

Two ways to give it a file: upload one, or pick one of the repository's
samples (handy in a demo). Either way the file goes through run(), exactly as
`python main.py <file>` does.
"""
import json
import tempfile
from pathlib import Path

import streamlit as st

from reviewer.pipeline import InputRejected, run
from reviewer.report import to_markdown

SAMPLES = Path(__file__).parent / "samples"
SAMPLE_FILES = sorted(p.relative_to(SAMPLES).as_posix()
                      for folder in ("inputs", "vulnerable", "hardened", "broken")
                      for p in (SAMPLES / folder).glob("*") if p.is_file())

st.set_page_config(page_title="Workflow Security Reviewer", layout="wide")
st.title("GitHub Actions Workflow Security Reviewer")
st.caption("Code finds the risky lines in a workflow file; the model judges how exploitable "
           "each one is in this workflow and suggests a fix.")

source = st.radio("Input", ["Upload a file", "Use a sample"], horizontal=True)
uploaded, sample = None, None
if source == "Upload a file":
    uploaded = st.file_uploader("Workflow file (.yml or .yaml)")
else:
    sample = st.selectbox("Sample", SAMPLE_FILES)


def review(path: str):
    """Run the pipeline; show a warning and stop if the input is rejected."""
    try:
        with st.spinner("Reviewing..."):
            return run(path)                    # the same call main.py makes
    except InputRejected as exc:                # rejected before any model call: exit 2 in main.py
        st.warning(f"Not processed: {exc}")
        st.stop()
    except Exception as exc:  # noqa: BLE001 - main.py prints "error" for the same case
        st.error(f"No result (error): internal error, {type(exc).__name__}.")
        st.stop()


if st.button("Review", type="primary"):
    if uploaded is not None:
        name = uploaded.name
        suffix = Path(name).suffix              # keep the extension the input check expects
        with tempfile.NamedTemporaryFile("wb", suffix=suffix, delete=False) as tmp:
            tmp.write(uploaded.getvalue())
        try:
            result = review(tmp.name)
        finally:
            Path(tmp.name).unlink(missing_ok=True)
    elif sample is not None:
        name = Path(sample).name
        result = review(str(SAMPLES / sample))
    else:
        st.info("Choose a file first.")
        st.stop()

    if result.status != "ok":                   # invalid_output, refused or error
        st.error(f"No result ({result.status}): {result.message}. Nothing below is an AI answer.")
        if result.hits:
            with st.expander(f"{len(result.hits)} rule hit(s) found by code, NOT reviewed by the model"):
                st.dataframe([{"rule": h.rule_id, "line": h.line, "job": h.job, "step": h.step,
                               "code": h.excerpt} for h in result.hits], use_container_width=True)
        st.stop()

    # Validated by run(). Model text is shown with st.text / st.code, never st.markdown,
    # so text from the model cannot turn into links or formatting.
    report = result.output
    report.file = name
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

    stem = Path(name).stem
    c1, c2 = st.columns(2)
    c1.download_button("Download JSON", json.dumps(report.model_dump(), indent=2),
                       file_name=f"{stem}_review.json", mime="application/json")
    c2.download_button("Download Markdown", to_markdown(report),
                       file_name=f"{stem}_review.md", mime="text/markdown")
