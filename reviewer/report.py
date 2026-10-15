"""report.py - step 7: the verdict line and the two text renderings.

The verdict is counted by code from validated findings, never written by
the model.
"""

from __future__ import annotations

from reviewer.schema import Report

NO_ISSUES = "No workflow security issues found"

_LABELS = [
    ("exploitable", "exploitable issue", "exploitable issues"),
    ("defense-in-depth", "defense-in-depth note", "defense-in-depth notes"),
    ("cannot determine", "item to review by hand (cannot determine)", "items to review by hand (cannot determine)"),
    ("not exploitable", "not exploitable here", "not exploitable here"),
]


def verdict_for(findings) -> str:
    if not findings:
        return NO_ISSUES
    parts = []
    for key, one, many in _LABELS:
        n = sum(1 for f in findings if f.exploitability == key)
        if n:
            parts.append(f"{n} {one if n == 1 else many}")
    return ", ".join(parts)


def to_text(report: Report) -> str:
    """Plain text for main.py's stdout."""
    out = [f"File: {report.file}", f"Verdict: {report.verdict}"]
    for f in report.findings:
        out += ["", f"[{f.rule_id}] line {f.line_number}  {f.exploitability} / severity {f.severity} "
                    f"/ confidence {f.confidence}",
                f"  job: {f.job}   step: {f.step}",
                f"  code: {f.code_excerpt}",
                f"  issue: {f.issue}",
                f"  attacker: {f.attacker_scenario}"]
        if f.suggested_fix:
            out.append("  fix:")
            out += [f"    {line}" for line in f.suggested_fix.splitlines()]
    for note in report.notes:
        out.append(f"Note: {note}")
    return "\n".join(out)


def to_markdown(report: Report) -> str:
    """A Markdown file for download. Model text goes inside code blocks or
    plain paragraphs only; it is never rendered as HTML by this app."""
    out = [f"# Workflow security review: {report.file}", "", f"**Verdict:** {report.verdict}", ""]
    if report.findings:
        out += ["| Rule | Line | Exploitability | Severity | Confidence |", "|---|--:|---|---|---|"]
        out += [f"| {f.rule_id} | {f.line_number} | {f.exploitability} | {f.severity} | {f.confidence} |"
                for f in report.findings]
    for f in report.findings:
        out += ["", f"## {f.rule_id} line {f.line_number}: {f.title}", "",
                f"Job `{f.job}`, step `{f.step}`", "", "```yaml", f.code_excerpt, "```", "",
                f"**Issue.** {f.issue}", "", f"**Attacker scenario.** {f.attacker_scenario}"]
        if f.suggested_fix:
            out += ["", "**Suggested fix:**", "", "```yaml", f.suggested_fix, "```"]
    if report.notes:
        out += ["", "## Notes", ""] + [f"- {n}" for n in report.notes]
    return "\n".join(out) + "\n"
