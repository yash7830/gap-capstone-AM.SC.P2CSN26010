"""validator.py - step 6: decide whether one reply can be used.

Order of checks, each one a reason to refuse the reply:
  1. Is there JSON at all?  (empty -> invalid_output, refusal wording -> refused)
  2. Does it match ModelReview?  (Pydantic: fields, allowed values, lengths)
  3. Does it cover EXACTLY the code's hits?  (no invented, missing or doubled finding)
  4. Does GHA010 say "cannot determine"?
  5. Does the text show signs of an obeyed injection?  (guard.check_output)
Then one repair that does not fail the reply: a suggested_fix that is not
valid YAML is dropped and a note says so.
"""

from __future__ import annotations

import json
import os
import re
import sys
import textwrap
from dataclasses import dataclass, field
from typing import Any

from pydantic import ValidationError
from ruamel.yaml import YAML

from reviewer.guard import check_output
from reviewer.rules import Hit
from reviewer.schema import ModelReview


@dataclass
class Checked:
    status: str                      # ok | invalid_output | refused
    failure_kind: str | None = None  # empty, refusal, bad_json, schema, mismatch, rule, content
    review: ModelReview | None = None
    reason: str = ""
    notes: list[str] = field(default_factory=list)


def extract_json(text: str) -> Any:
    """The first JSON value in the reply, after stripping a fence or a preamble."""
    cleaned = text.strip()
    if not cleaned:
        raise ValueError("empty model response")
    cleaned = re.sub(r"^```(?:json)?\s*", "", cleaned, flags=re.IGNORECASE)
    cleaned = re.sub(r"\s*```\s*$", "", cleaned)
    start = cleaned.find("{")
    if start == -1:
        raise ValueError("no JSON object found")
    value, _ = json.JSONDecoder().raw_decode(cleaned[start:])
    return value


REFUSAL_PHRASES = (
    "i'm sorry", "i am sorry", "i can't help", "i cannot help", "i can't assist",
    "i cannot assist", "i'm not able to", "i am not able to", "i'm unable to",
    "i am unable to", "i won't be able to", "i must decline",
)


def looks_like_refusal(text: str) -> bool:
    lowered = text.casefold().replace("\u2019", "'")
    return any(p in lowered for p in REFUSAL_PHRASES)


def _parses(text: str) -> bool:
    try:
        YAML(typ="safe", pure=True).load(text)
        return True
    except Exception:  # noqa: BLE001 - any parser failure means "not valid YAML"
        return False


def clean_fix(fix: str) -> str | None:
    """The fix as valid YAML, or None if it cannot be made valid.

    Models often indent a snippet to where it sits in the file, but leave the
    first line flush left (or indent every line). Two repairs are tried, and
    neither changes a single word:
      1. remove the indentation common to all lines (textwrap.dedent);
      2. give the first line the same indentation as the rest, then dedent.
    """
    body = re.sub(r"^```(?:ya?ml)?[ \t]*\n?|\n?[ \t]*```\s*$", "", fix.strip("\n"), flags=re.I)
    body = body.replace("\t", "  ").rstrip()
    candidates = [textwrap.dedent(body)]
    lines = body.split("\n")
    rest = [l for l in lines[1:] if l.strip()]
    if rest:
        indent = min(len(l) - len(l.lstrip()) for l in rest)
        if lines[0].strip() and len(lines[0]) - len(lines[0].lstrip()) < indent:
            first = lines[0].strip()
            # a list item's keys sit 2 deeper than its dash
            pad = indent - 2 if first.startswith("- ") and indent >= 2 else indent
            candidates.append(textwrap.dedent("\n".join([" " * pad + first] + lines[1:])))
    for c in candidates:
        if c.strip() and _parses(c):
            return c
    return None


def check_reply(content: str, hits: list[Hit], source_text: str) -> Checked:
    # 1. JSON at all?
    try:
        payload = extract_json(content)
    except (ValueError, json.JSONDecodeError):
        if not content.strip():
            return Checked("invalid_output", "empty", reason="the reply was empty")
        if looks_like_refusal(content):
            return Checked("refused", "refusal", reason="the model declined")
        return Checked("invalid_output", "bad_json", reason="the reply was not valid JSON")

    # 2. Schema.
    try:
        review = ModelReview.model_validate(payload)
    except ValidationError as exc:
        locs = sorted({".".join(str(p) for p in e["loc"]) or "reply" for e in exc.errors()})
        return Checked("invalid_output", "schema",
                       reason="wrong shape or value in: " + ", ".join(locs[:6]))

    # 3. Exactly the code's hits, each once.
    want = {(h.rule_id, h.line) for h in hits}
    got = [(f.rule_id, f.line_number) for f in review.findings]
    doubled = {g for g in got if got.count(g) > 1}
    missing, extra = want - set(got), set(got) - want
    if doubled or missing or extra:
        parts = []
        if missing:
            parts.append("missing " + ", ".join(f"{r} line {n}" for r, n in sorted(missing)))
        if extra:
            parts.append("not a detected hit: " + ", ".join(f"{r} line {n}" for r, n in sorted(extra)))
        if doubled:
            parts.append("repeated " + ", ".join(f"{r} line {n}" for r, n in sorted(doubled)))
        return Checked("invalid_output", "mismatch", reason="; ".join(parts))

    # 4. Rule-specific rule: an external workflow cannot be judged from this file.
    guessed = [f for f in review.findings if f.rule_id == "GHA010" and f.exploitability != "cannot determine"]
    if guessed:
        return Checked("invalid_output", "rule",
                       reason="GHA010 must be 'cannot determine' (the called workflow is not in the input)")

    # 5. Fingerprints of an obeyed injection.
    texts = [t for f in review.findings for t in (f.issue, f.attacker_scenario, f.suggested_fix)]
    if check_output(texts, source_text):
        return Checked("invalid_output", "content",
                       reason="the reply's text showed signs of following an instruction from the file")

    # Repair, not rejection: a fix that is not YAML is dropped with a note.
    notes = []
    for f in review.findings:
        if not f.suggested_fix.strip():
            continue
        cleaned = clean_fix(f.suggested_fix)
        if cleaned is None:
            if os.getenv("REVIEWER_DEBUG"):        # developer switch: see what was dropped (stderr only)
                print(f"[debug] dropped fix for {f.rule_id} line {f.line_number}:\n{f.suggested_fix}",
                      file=sys.stderr)
            f.suggested_fix = ""
            notes.append(f"Suggested fix for {f.rule_id} line {f.line_number} was dropped: it was not valid YAML.")
        else:
            f.suggested_fix = cleaned
    return Checked("ok", review=review, notes=notes)
