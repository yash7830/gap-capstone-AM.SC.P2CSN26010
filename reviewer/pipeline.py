"""pipeline.py - the one pipeline. main.py and app.py both call run().

    load -> parse -> detect -> (no hits: done, no model call)
         -> guard -> context -> model (+tools) -> validate -> report
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import security
from reviewer.context import build_context
from reviewer.guard import sanitize_workflow
from reviewer.llm import review_with_model
from reviewer.loader import InputRejected, load_workflow
from reviewer.parser import parse
from reviewer.prompt import build_messages
from reviewer.report import NO_ISSUES, verdict_for
from reviewer.rules import RULES, Hit, detect
from reviewer.schema import Report, ReviewedFinding
from reviewer.tools import ToolBox

__all__ = ["InputRejected", "Result", "run"]


@dataclass
class Result:
    status: str                       # ok | invalid_output | refused | error
    output: Report | None = None      # set only when status is ok
    hits: list[Hit] = field(default_factory=list)   # the code's findings, always available
    message: str = ""                 # why, when status is not ok (for stderr / the UI)


def run(path: str | Path) -> Result:
    """Review one workflow file. Raises InputRejected before any model call."""
    security.start_run()
    loaded = load_workflow(path)
    wf = parse(loaded)
    hits = detect(wf)

    if not hits:
        # Nothing for the model to judge, so it is not called: a reviewer that
        # always finds something is making things up.
        return Result("ok", Report(file=wf.file, verdict=NO_ISSUES), hits=[],
                      message="no rule matched; the model was not called")

    safe_text, _ = sanitize_workflow(loaded.text, wf.file)
    safe_lines = safe_text.split("\n")
    context = build_context(wf, hits, safe_lines)
    messages = build_messages(context, safe_text)
    outcome = review_with_model(messages, ToolBox(wf, safe_lines), hits, context["hits"], loaded.text)

    if outcome.status != "ok":
        return Result(outcome.status, None, hits=hits, message=outcome.reason)

    judged = {(f.rule_id, f.line_number): f for f in outcome.review.findings}
    findings = []
    for h in hits:
        j = judged[(h.rule_id, h.line)]
        findings.append(ReviewedFinding(
            rule_id=h.rule_id, title=RULES[h.rule_id]["title"], file=h.file, job=h.job, step=h.step,
            line_number=h.line, code_excerpt=h.excerpt, exploitability=j.exploitability,
            severity=j.severity, issue=j.issue, attacker_scenario=j.attacker_scenario,
            suggested_fix=j.suggested_fix, confidence=j.confidence))
    report = Report(file=wf.file, verdict=verdict_for(findings), findings=findings, notes=outcome.notes)
    return Result("ok", report, hits=hits)
