"""parser.py - step 2: turn the loaded YAML into jobs and steps with line numbers.

Line numbers are 1-based, the way an editor shows them. ruamel.yaml stores
0-based positions in `.lc`, so every helper adds 1.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from reviewer.loader import LoadedWorkflow

EXPR = re.compile(r"\$\{\{\s*(.*?)\s*\}\}")
SECRET_REF = re.compile(r"secrets\.([A-Za-z_][A-Za-z0-9_]*)")


@dataclass
class Step:
    index: int                      # 1-based position in the job
    name: str                       # its name:, or "step N"
    start_line: int
    end_line: int
    uses: str | None = None
    uses_line: int | None = None
    run: str | None = None
    run_lines: tuple[int, int] | None = None     # first and last line of the run: block
    with_: dict = field(default_factory=dict)
    with_ranges: dict = field(default_factory=dict)  # key -> (first, last line)
    env: dict = field(default_factory=dict)
    if_: str | None = None


@dataclass
class Job:
    id: str
    start_line: int
    end_line: int
    runs_on: Any = None
    runs_on_line: int | None = None
    has_permissions: bool = False
    permissions: Any = None
    permissions_line: int | None = None
    uses: str | None = None          # a job that calls a reusable workflow
    uses_line: int | None = None
    env: dict = field(default_factory=dict)
    steps: list[Step] = field(default_factory=list)


@dataclass
class Workflow:
    file: str
    text: str
    lines: list[str]
    triggers: list[str]
    triggers_line: int
    has_permissions: bool
    permissions: Any
    permissions_line: int | None
    env: dict
    jobs: list[Job]

    def line_text(self, n: int) -> str:
        return self.lines[n - 1] if 1 <= n <= len(self.lines) else ""

    def secrets_in(self, start: int, end: int) -> list[str]:
        """Names of secrets referenced between two lines (inclusive)."""
        found: list[str] = []
        for n in range(start, end + 1):
            for name in SECRET_REF.findall(self.line_text(n)):
                if name not in found:
                    found.append(name)
        return found


# -------------------------------------------------------------- helpers

def _key_line(m: Any, key: Any) -> int | None:
    try:
        return m.lc.key(key)[0] + 1
    except (AttributeError, KeyError, TypeError):
        return None


def _item_line(seq: Any, i: int) -> int | None:
    try:
        return seq.lc.item(i)[0] + 1
    except (AttributeError, KeyError, TypeError, IndexError):
        return None


def _key_ranges(m: Any, end_line: int) -> dict[Any, tuple[int, int]]:
    """For each key of a mapping: the first and last line its value covers."""
    starts = [(k, _key_line(m, k)) for k in m]
    starts = [(k, s) for k, s in starts if s is not None]
    starts.sort(key=lambda kv: kv[1])
    ranges = {}
    for i, (k, s) in enumerate(starts):
        nxt = starts[i + 1][1] - 1 if i + 1 < len(starts) else end_line
        ranges[k] = (s, max(s, nxt))
    return ranges


def _plain(value: Any) -> Any:
    """CommentedMap / CommentedSeq -> plain dict / list, for printing and JSON."""
    if isinstance(value, dict):
        return {str(k): _plain(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_plain(v) for v in value]
    return value


def _triggers(data: Any) -> list[str]:
    on = data.get("on", data.get(True))
    if isinstance(on, str):
        return [on]
    if isinstance(on, list):
        return [str(t) for t in on]
    if isinstance(on, dict):
        return [str(t) for t in on]
    return []


# -------------------------------------------------------------- parse

def parse(wf: LoadedWorkflow) -> Workflow:
    data = wf.data
    lines = wf.text.splitlines()
    total = len(lines)
    on_key = "on" if "on" in data else True

    jobs_map = data["jobs"]
    job_starts = sorted(
        ((jid, _key_line(jobs_map, jid) or 1) for jid in jobs_map), key=lambda x: x[1])

    jobs: list[Job] = []
    for i, (jid, start) in enumerate(job_starts):
        end = job_starts[i + 1][1] - 1 if i + 1 < len(job_starts) else total
        body = jobs_map[jid]
        job = Job(id=str(jid), start_line=start, end_line=end)
        if isinstance(body, dict):
            if "runs-on" in body:
                job.runs_on = _plain(body["runs-on"])
                job.runs_on_line = _key_line(body, "runs-on")
            if "permissions" in body:
                job.has_permissions = True
                job.permissions = _plain(body["permissions"])
                job.permissions_line = _key_line(body, "permissions")
            if isinstance(body.get("uses"), str):
                job.uses = body["uses"]
                job.uses_line = _key_line(body, "uses")
            if isinstance(body.get("env"), dict):
                job.env = _plain(body["env"])
            job.steps = _parse_steps(body.get("steps"), end)
        jobs.append(job)

    return Workflow(
        file=wf.name,
        text=wf.text,
        lines=lines,
        triggers=_triggers(data),
        triggers_line=_key_line(data, on_key) or 1,
        has_permissions="permissions" in data,
        permissions=_plain(data.get("permissions")),
        permissions_line=_key_line(data, "permissions"),
        env=_plain(data.get("env")) if isinstance(data.get("env"), dict) else {},
        jobs=jobs,
    )


def _parse_steps(seq: Any, job_end: int) -> list[Step]:
    if not isinstance(seq, list):
        return []
    starts = [(_item_line(seq, i) or job_end) for i in range(len(seq))]
    steps: list[Step] = []
    for i, item in enumerate(seq):
        start = starts[i]
        end = starts[i + 1] - 1 if i + 1 < len(starts) else job_end
        if not isinstance(item, dict):
            continue
        name = item.get("name")
        step = Step(index=i + 1, name=str(name) if name else f"step {i + 1}",
                    start_line=start, end_line=end)
        ranges = _key_ranges(item, end)
        if isinstance(item.get("uses"), str):
            step.uses = item["uses"]
            step.uses_line = _key_line(item, "uses")
        if isinstance(item.get("run"), str):
            step.run = item["run"]
            step.run_lines = ranges.get("run")
        if isinstance(item.get("with"), dict):
            step.with_ = _plain(item["with"])
            step.with_ranges = _key_ranges(item["with"], ranges["with"][1])
        if isinstance(item.get("env"), dict):
            step.env = _plain(item["env"])
        if "if" in item:
            step.if_ = str(item["if"])
        steps.append(step)
    return steps


def job_yaml_with_lines(wf: Workflow, job_id: str) -> str | None:
    """The raw text of one job, each line prefixed with its line number."""
    for job in wf.jobs:
        if job.id == job_id:
            return "\n".join(f"{n:>4}: {wf.line_text(n)}"
                             for n in range(job.start_line, job.end_line + 1))
    return None
