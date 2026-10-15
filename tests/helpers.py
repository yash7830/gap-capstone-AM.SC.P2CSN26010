"""Small helpers shared by the tests."""
import textwrap
from pathlib import Path

from reviewer.loader import load_workflow
from reviewer.parser import parse
from reviewer.rules import detect

ROOT = Path(__file__).resolve().parent.parent
SAMPLES = ROOT / "samples"


def hits_for_text(tmp_path, text: str, name: str = "wf.yml"):
    p = tmp_path / name
    p.write_text(textwrap.dedent(text).lstrip("\n"), encoding="utf-8")
    return detect(parse(load_workflow(p)))


def pairs(hits):
    return {(h.rule_id, h.line) for h in hits}
