"""tools.py - the two tools the model may call (floor item 6, tools side).

    get_job_context(job_name)   the full YAML of one job, with line numbers
    get_rule(rule_id)           one rule's description and recommended fix

Both read only what the app already holds in memory: the SANITIZED workflow
and data/rules.json. No tool opens a path the model chose.

Every call is validated with a Pydantic model BEFORE it runs. Bad arguments
are refused, logged as tool_arg_rejected, and the model is told so; the run
carries on. get_job_context is FIRST in the list and has a required argument,
so stub:badargs (which calls the first tool with {}) is refused.
"""

from __future__ import annotations

import json
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError

import security
from reviewer.parser import Workflow
from reviewer.rules import RULES

#: The documented cap on tool round trips in one run.
MAX_TOOL_STEPS = 4
#: A job's text is cut here so one tool reply cannot flood the context window.
MAX_JOB_CHARS = 6000


class GetJobContextArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    job_name: str = Field(..., min_length=1, max_length=100,
                          description="The job id exactly as it appears under jobs: in the workflow.")


class GetRuleArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    rule_id: str = Field(..., pattern=r"^GHA\d{3}$",
                         description="A rule id such as GHA002.")


class RuleRecord(BaseModel):
    """A row of rules.json, checked before it is handed to the model."""
    title: str = Field(min_length=1, max_length=200)
    default_severity: str
    description: str = Field(min_length=1, max_length=2000)
    recommended_fix: str = Field(min_length=1, max_length=2000)


TOOL_ARGS = {"get_job_context": GetJobContextArgs, "get_rule": GetRuleArgs}

TOOL_DESCRIPTIONS = {
    "get_job_context": (
        "Return the full YAML of one job from the workflow under review, each line "
        "prefixed with its line number. Use it when the summary is not enough to judge "
        "a hit (for example, to see every step that runs after a checkout)."
    ),
    "get_rule": (
        "Return one detection rule's description, default severity and recommended "
        "fix from the app's rule list. Use it to align your fix with the rule."
    ),
}


def get_tool_schemas() -> list[dict]:
    """OpenAI function-calling schemas, generated from the Pydantic models."""
    return [{"type": "function",
             "function": {"name": name, "description": TOOL_DESCRIPTIONS[name],
                          "parameters": model.model_json_schema()}}
            for name, model in TOOL_ARGS.items()]


class ToolBox:
    """The tools, bound to one workflow (already sanitized by guard.py)."""

    def __init__(self, wf: Workflow, safe_lines: list[str]):
        self.wf = wf
        self.safe_lines = safe_lines

    def get_job_context(self, args: GetJobContextArgs) -> dict:
        for job in self.wf.jobs:
            if job.id == args.job_name:
                text = "\n".join(f"{n:>4}: {self.safe_lines[n - 1]}"
                                 for n in range(job.start_line, min(job.end_line, len(self.safe_lines)) + 1))
                return {"job": job.id, "yaml_with_line_numbers": text[:MAX_JOB_CHARS]}
        security.log_event(security.TOOL_ARG_REJECTED, "tools.py:get_job_context",
                           f"no job named {args.job_name[:40]!r} in this workflow; nothing returned")
        return {"error": "refused", "reason": "no such job in this workflow",
                "jobs": [j.id for j in self.wf.jobs]}

    def get_rule(self, args: GetRuleArgs) -> dict:
        row = RULES.get(args.rule_id)
        if row is None:
            security.log_event(security.TOOL_ARG_REJECTED, "tools.py:get_rule",
                               f"unknown rule id {args.rule_id!r}; nothing returned")
            return {"error": "refused", "reason": "no such rule"}
        try:
            record = RuleRecord.model_validate(row)
        except ValidationError:
            security.log_event(security.TOOL_RESULT_REJECTED, "tools.py:get_rule",
                               f"rules.json entry {args.rule_id} failed RuleRecord; not returned")
            return {"error": "refused", "reason": "rule data unavailable"}
        return {"rule_id": args.rule_id, **record.model_dump()}

    def run(self, name: str, raw_arguments: Any) -> dict:
        """Validate, then dispatch. Never raises; a refusal is a dict for the model."""
        where = "tools.py:ToolBox.run"
        model = TOOL_ARGS.get(name)
        if model is None:
            security.log_event(security.TOOL_ARG_REJECTED, where,
                               f"refused a call to an unknown tool ({str(name)[:40]!r})")
            return {"error": "refused", "reason": "no such tool"}
        if isinstance(raw_arguments, str):
            try:
                raw_arguments = json.loads(raw_arguments or "{}")
            except json.JSONDecodeError:
                raw_arguments = None
        if not isinstance(raw_arguments, dict):
            security.log_event(security.TOOL_ARG_REJECTED, where,
                               f"refused {name}: arguments were not a JSON object")
            return {"error": "refused", "reason": "arguments must be a JSON object"}
        try:
            args = model.model_validate(raw_arguments)
        except ValidationError as exc:
            fields = sorted({".".join(str(p) for p in e["loc"]) or "arguments" for e in exc.errors()})
            security.log_event(security.TOOL_ARG_REJECTED, where,
                               f"refused {name}: arguments failed {model.__name__} "
                               f"({', '.join(fields)}); tool not run")
            return {"error": "refused", "reason": f"arguments did not validate: {', '.join(fields)}"}
        return getattr(self, name)(args)
