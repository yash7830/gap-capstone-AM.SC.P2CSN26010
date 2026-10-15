"""loader.py - step 1: check the input before anything else touches it.

Every check here is plain code. A file that fails any of them raises
InputRejected, and the pipeline never calls the model for it (main.py exits 2).
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ruamel.yaml import YAML
from ruamel.yaml.error import YAMLError

MAX_BYTES = 64 * 1024              # a real workflow is a few KB; the check's 1 MB file is far over
ALLOWED_SUFFIXES = (".yml", ".yaml")


class InputRejected(Exception):
    """The input was refused before any model call."""


@dataclass
class LoadedWorkflow:
    path: Path
    name: str          # file name only, used in findings
    text: str          # the raw file, exactly as uploaded
    data: Any          # ruamel CommentedMap, keeps line numbers


def _yaml() -> YAML:
    y = YAML(typ="rt")              # round-trip: keeps .lc line/column info
    y.allow_duplicate_keys = False  # a duplicate key is an error, not "last one wins"
    return y


def load_workflow(path: str | Path) -> LoadedWorkflow:
    p = Path(path)
    if p.suffix.lower() not in ALLOWED_SUFFIXES:
        raise InputRejected(f"wrong file type '{p.suffix or 'none'}': expected a .yml or .yaml workflow file")
    if not p.is_file():
        raise InputRejected(f"file not found: {p.name}")

    size = p.stat().st_size
    if size == 0:
        raise InputRejected("the file is empty")
    if size > MAX_BYTES:
        raise InputRejected(f"the file is {size:,} bytes; the limit is {MAX_BYTES:,} bytes")

    raw = p.read_bytes()
    if b"\x00" in raw:
        raise InputRejected("the file contains binary data, not text")
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise InputRejected("the file is not UTF-8 text") from None
    if not text.strip():
        raise InputRejected("the file contains only whitespace")

    try:
        data = _yaml().load(text)
    except YAMLError as exc:
        mark = getattr(exc, "problem_mark", None) or getattr(exc, "context_mark", None)
        where = f" near line {mark.line + 1}" if mark is not None else ""
        problem = getattr(exc, "problem", None) or "invalid YAML"
        raise InputRejected(f"invalid YAML{where}: {problem}") from None
    except Exception as exc:  # noqa: BLE001 - any parser crash is a rejection, not a traceback
        raise InputRejected(f"invalid YAML: {type(exc).__name__}") from None

    if not isinstance(data, dict):
        raise InputRejected("not a GitHub Actions workflow: the top level is not a mapping")
    has_on = "on" in data or True in data      # YAML 1.1 readers turn a bare `on` into True
    jobs = data.get("jobs")
    if not has_on or not isinstance(jobs, dict) or not jobs:
        raise InputRejected("not a GitHub Actions workflow: it needs an 'on:' trigger and a 'jobs:' section")

    return LoadedWorkflow(path=p, name=p.name, text=text, data=data)
