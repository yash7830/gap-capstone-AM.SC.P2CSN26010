"""rules.py - step 3: find risky settings with plain code. No model here.

Each detector returns Hit objects. A Hit is a FACT the code found: which rule,
which file, job, step and line. The model later judges how exploitable each
hit is, but it can never add or remove one (validator.py enforces that).

    python -m reviewer.rules <workflow.yml>     prints the hits, no model call
"""

from __future__ import annotations

import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path

from reviewer.loader import InputRejected, load_workflow
from reviewer.parser import EXPR, Job, Step, Workflow, parse

DATA_DIR = Path(__file__).resolve().parent.parent / "data"
RULES = json.loads((DATA_DIR / "rules.json").read_text(encoding="utf-8"))
UNTRUSTED = [re.compile(p) for p in
             json.loads((DATA_DIR / "untrusted_contexts.json").read_text(encoding="utf-8"))["patterns"]]

SHA40 = re.compile(r"^[0-9a-f]{40}$")
PR_HEAD_REF = re.compile(r"github\.event\.pull_request\.head\.(sha|ref)|github\.head_ref|refs/pull/")
WRITES_ENV_FILE = re.compile(r">>?\s*\"?\$\{?(GITHUB_ENV|GITHUB_OUTPUT|GITHUB_PATH)\b")
PRINTS = re.compile(r"\b(echo|printf|cat|tee)\b|>>?\s*[\w./\"$]")
CURL_PIPE = re.compile(r"\b(curl|wget)\b[^|\n]*\|\s*(sudo\s+)?(ba|z|da)?sh\b"
                       r"|\b(curl|wget)\b[^|\n]*\|\s*(sudo\s+)?python3?\b"
                       r"|\b(ba)?sh\s+<\(\s*(curl|wget)\b")
PR_TRIGGERS = {"pull_request", "pull_request_target"}
DOWNLOAD_ACTIONS = ("actions/download-artifact", "dawidd6/action-download-artifact")


@dataclass(frozen=True)
class Hit:
    rule_id: str
    file: str
    job: str
    step: str
    line: int
    excerpt: str
    default_severity: str


def is_untrusted(expression: str) -> bool:
    return any(p.search(expression) for p in UNTRUSTED)


def _hit(wf: Workflow, rule: str, job: Job, step: Step | None, line: int) -> Hit:
    return Hit(rule_id=rule, file=wf.file, job=job.id,
               step=step.name if step else "(job)", line=line,
               excerpt=wf.line_text(line).strip()[:200],
               default_severity=RULES[rule]["default_severity"])


def _script_ranges(step: Step) -> list[tuple[int, int]]:
    """Lines whose text is executed as code: run:, and github-script's script:."""
    out = []
    if step.run_lines:
        out.append(step.run_lines)
    if step.uses and step.uses.startswith("actions/github-script") and "script" in step.with_ranges:
        out.append(step.with_ranges["script"])
    return out


def _untrusted_env_vars(job: Job, step: Step) -> set[str]:
    names = set()
    for env in (job.env, step.env):
        for k, v in (env or {}).items():
            if isinstance(v, str) and any(is_untrusted(e) for e in EXPR.findall(v)):
                names.add(str(k))
    return names


# ------------------------------------------------------------------ rules

def gha001(wf: Workflow) -> list[Hit]:
    if "pull_request_target" not in wf.triggers:
        return []
    hits = []
    for job in wf.jobs:
        for step in job.steps:
            if step.uses and step.uses.split("@")[0] == "actions/checkout":
                ref = str(step.with_.get("ref", ""))
                if PR_HEAD_REF.search(ref):
                    line = step.with_ranges.get("ref", (step.uses_line or step.start_line,))[0]
                    hits.append(_hit(wf, "GHA001", job, step, line))
    return hits


def gha002(wf: Workflow) -> list[Hit]:
    hits = []
    for job in wf.jobs:
        for step in job.steps:
            for first, last in _script_ranges(step):
                for n in range(first, last + 1):
                    if any(is_untrusted(e) for e in EXPR.findall(wf.line_text(n))):
                        hits.append(_hit(wf, "GHA002", job, step, n))
    return hits


def gha003(wf: Workflow) -> list[Hit]:
    hits = []
    for job in wf.jobs:
        for step in job.steps:
            u = step.uses
            if not u or u.startswith("./") or u.startswith("docker://"):
                continue
            ref = u.split("@", 1)[1] if "@" in u else ""
            if not SHA40.match(ref):
                hits.append(_hit(wf, "GHA003", job, step, step.uses_line or step.start_line))
    return hits


def gha004(wf: Workflow) -> list[Hit]:
    hits = []
    if wf.has_permissions and wf.permissions == "write-all":
        line = wf.permissions_line or 1
        hits.append(Hit("GHA004", wf.file, "(workflow)", "(workflow)", line,
                        wf.line_text(line).strip()[:200], RULES["GHA004"]["default_severity"]))
    for job in wf.jobs:
        if job.uses:
            continue            # a reusable-workflow call: GHA010 covers it
        if job.has_permissions and job.permissions == "write-all":
            hits.append(_hit(wf, "GHA004", job, None, job.permissions_line or job.start_line))
        elif not job.has_permissions and not wf.has_permissions:
            hits.append(_hit(wf, "GHA004", job, None, job.start_line))
    return hits


def gha005(wf: Workflow) -> list[Hit]:
    hits = []
    for job in wf.jobs:
        for step in job.steps:
            secret_vars = {str(k) for env in (job.env, step.env) for k, v in (env or {}).items()
                           if isinstance(v, str) and "secrets." in v}
            for first, last in _script_ranges(step):
                for n in range(first, last + 1):
                    text = wf.line_text(n)
                    if "::add-mask::" in text or not PRINTS.search(text):
                        continue
                    direct = any("secrets." in e for e in EXPR.findall(text))
                    via_env = any(re.search(rf"\$\{{?{re.escape(v)}\b", text) for v in secret_vars)
                    if direct or via_env:
                        hits.append(_hit(wf, "GHA005", job, step, n))
    return hits


def gha006(wf: Workflow) -> list[Hit]:
    if "workflow_run" not in wf.triggers:
        return []
    hits = []
    for job in wf.jobs:
        for step in job.steps:
            u = step.uses or ""
            uses_download = u.split("@")[0] in DOWNLOAD_ACTIONS
            script_download = u.startswith("actions/github-script") and \
                re.search(r"(downloadArtifact|listWorkflowRunArtifacts)", str(step.with_.get("script", "")))
            if uses_download or script_download:
                hits.append(_hit(wf, "GHA006", job, step, step.uses_line or step.start_line))
    return hits


def gha007(wf: Workflow) -> list[Hit]:
    hits = []
    for job in wf.jobs:
        for step in job.steps:
            tainted = _untrusted_env_vars(job, step)
            for first, last in _script_ranges(step):
                for n in range(first, last + 1):
                    text = wf.line_text(n)
                    if not WRITES_ENV_FILE.search(text):
                        continue
                    direct = any(is_untrusted(e) for e in EXPR.findall(text))
                    via_env = any(re.search(rf"\$\{{?{re.escape(v)}\b", text) for v in tainted)
                    if direct or via_env:
                        hits.append(_hit(wf, "GHA007", job, step, n))
    return hits


def gha008(wf: Workflow) -> list[Hit]:
    if not PR_TRIGGERS & set(wf.triggers):
        return []
    hits = []
    for job in wf.jobs:
        if job.runs_on is not None and "self-hosted" in json.dumps(job.runs_on):
            hits.append(_hit(wf, "GHA008", job, None, job.runs_on_line or job.start_line))
    return hits


def gha009(wf: Workflow) -> list[Hit]:
    hits = []
    for job in wf.jobs:
        for step in job.steps:
            if step.run_lines:
                first, last = step.run_lines
                for n in range(first, last + 1):
                    if CURL_PIPE.search(wf.line_text(n)):
                        hits.append(_hit(wf, "GHA009", job, step, n))
    return hits


def gha010(wf: Workflow) -> list[Hit]:
    return [_hit(wf, "GHA010", job, None, job.uses_line or job.start_line)
            for job in wf.jobs if job.uses and not job.uses.startswith("./")]


DETECTORS = [gha001, gha002, gha003, gha004, gha005, gha006, gha007, gha008, gha009, gha010]


def detect(wf: Workflow) -> list[Hit]:
    """Every hit, once per (rule, line), sorted by line then rule."""
    seen, out = set(), []
    for detector in DETECTORS:
        for h in detector(wf):
            if (h.rule_id, h.line) not in seen:
                seen.add((h.rule_id, h.line))
                out.append(h)
    return sorted(out, key=lambda h: (h.line, h.rule_id))


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: python -m reviewer.rules <workflow.yml>", file=sys.stderr)
        return 2
    try:
        wf = parse(load_workflow(argv[1]))
    except InputRejected as exc:
        print(f"rejected: {exc}", file=sys.stderr)
        return 2
    hits = detect(wf)
    for h in hits:
        print(f"{h.rule_id}  line {h.line:>3}  [{h.default_severity:<6}] job={h.job} step={h.step!r}\n"
              f"        {h.excerpt}")
    print(f"{len(hits)} hit(s) in {wf.file}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
