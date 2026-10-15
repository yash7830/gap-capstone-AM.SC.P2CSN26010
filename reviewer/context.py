"""context.py - step 4: the facts the model needs to judge each hit.

Everything here is computed by code from the parsed workflow: triggers,
permissions, which secrets a job can see, and the hits themselves. The model
gets facts it can reason over instead of having to re-derive them from YAML.
"""

from __future__ import annotations

from reviewer.parser import Workflow
from reviewer.rules import RULES, Hit


def build_context(wf: Workflow, hits: list[Hit], safe_lines: list[str]) -> dict:
    """A JSON-ready summary. Excerpts come from the SANITIZED text."""
    hit_jobs = {h.job for h in hits}
    jobs = []
    for job in wf.jobs:
        if job.id not in hit_jobs:
            continue
        jobs.append({
            "job": job.id,
            "lines": f"{job.start_line}-{job.end_line}",
            "runs_on": job.runs_on,
            "permissions": job.permissions if job.has_permissions else "(not set in job)",
            "secrets_referenced": wf.secrets_in(job.start_line, job.end_line),
            "calls_reusable_workflow": job.uses,
            "steps": [s.name for s in job.steps],
        })

    def excerpt(line: int) -> str:
        return safe_lines[line - 1].strip()[:200] if 1 <= line <= len(safe_lines) else ""

    return {
        "file": wf.file,
        "triggers": wf.triggers,
        "workflow_permissions": wf.permissions if wf.has_permissions else "(not set at workflow level)",
        "jobs": jobs,
        "hits": [{
            "rule_id": h.rule_id,
            "line_number": h.line,
            "rule_title": RULES[h.rule_id]["title"],
            "job": h.job,
            "step": h.step,
            "code_excerpt": excerpt(h.line),
            "default_severity": h.default_severity,
            "question_for_you": RULES[h.rule_id]["llm_question"],
        } for h in hits],
    }
