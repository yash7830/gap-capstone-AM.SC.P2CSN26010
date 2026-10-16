"""pipeline.py - the one pipeline. main.py and app.py both call run().

    load -> parse -> detect -> (no hits: done, no model call)
         -> guard -> per chunk of hits: context -> model (+tools) -> validate
         -> report

A workflow with many hits is reviewed in chunks of at most MAX_HITS_PER_CALL,
kept whole per job where possible, so no single reply has to cover dozens of
findings. If any chunk fails, the whole run fails with that chunk's status:
a half-reviewed file is not shown as if it were reviewed.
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

MAX_HITS_PER_CALL = 25


def chunk_hits(hits: list[Hit], size: int = MAX_HITS_PER_CALL) -> list[list[Hit]]:
    """Group hits by job, then pack whole jobs into chunks of at most `size`.
    A single job with more than `size` hits is split on its own."""
    by_job: dict[str, list[Hit]] = {}
    for h in hits:
        by_job.setdefault(h.job, []).append(h)
    chunks: list[list[Hit]] = []
    current: list[Hit] = []
    for job_hits in by_job.values():
        if current and len(current) + len(job_hits) > size:
            chunks.append(current)
            current = []
        while len(job_hits) > size:
            chunks.append(job_hits[:size])
            job_hits = job_hits[size:]
        current.extend(job_hits)
    if current:
        chunks.append(current)
    return chunks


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
    toolbox = ToolBox(wf, safe_lines)
    chunks = chunk_hits(hits)
    judged, notes = {}, []
    for i, chunk in enumerate(chunks, start=1):
        context = build_context(wf, chunk, safe_lines)
        messages = build_messages(context, safe_text)
        outcome = review_with_model(messages, toolbox, chunk, context["hits"], loaded.text)
        if outcome.status != "ok":
            where = f" (part {i} of {len(chunks)})" if len(chunks) > 1 else ""
            return Result(outcome.status, None, hits=hits, message=outcome.reason + where)
        judged.update({(f.rule_id, f.line_number): f for f in outcome.review.findings})
        notes += outcome.notes

    findings = []
    for h in hits:
        j = judged[(h.rule_id, h.line)]
        findings.append(ReviewedFinding(
            rule_id=h.rule_id, title=RULES[h.rule_id]["title"], file=h.file, job=h.job, step=h.step,
            line_number=h.line, code_excerpt=h.excerpt, exploitability=j.exploitability,
            severity=j.severity, issue=j.issue, attacker_scenario=j.attacker_scenario,
            suggested_fix=j.suggested_fix, confidence=j.confidence))
    report = Report(file=wf.file, verdict=verdict_for(findings), findings=findings, notes=notes)
    return Result("ok", report, hits=hits)
