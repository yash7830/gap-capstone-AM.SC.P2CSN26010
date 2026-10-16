"""Unusual inputs and failure paths that are not stub modes."""
import pytest

import main
from reviewer import pipeline
from reviewer.llm import Outcome
from reviewer.loader import InputRejected, load_workflow
from reviewer.parser import parse
from reviewer.pipeline import MAX_HITS_PER_CALL, chunk_hits, run
from reviewer.rules import Hit, detect
from reviewer.schema import ModelFinding, ModelReview
from tests.helpers import hits_for_text, pairs


def _hit(job, line):
    return Hit("GHA003", "f.yml", job, "s", line, "x", "medium")


# ---- chunking ---------------------------------------------------------------

def test_chunks_keep_jobs_whole():
    hits = [_hit("a", i) for i in range(1, 11)] + [_hit("b", i) for i in range(11, 31)]
    chunks = chunk_hits(hits, size=25)
    assert [len(c) for c in chunks] == [10, 20]
    assert {h.job for h in chunks[1]} == {"b"}


def test_one_huge_job_is_split():
    chunks = chunk_hits([_hit("a", i) for i in range(1, 61)], size=25)
    assert [len(c) for c in chunks] == [25, 25, 10]


def test_every_hit_in_exactly_one_chunk():
    hits = [_hit(f"j{i % 7}", i) for i in range(1, 100)]
    flat = [h for c in chunk_hits(hits) for h in c]
    assert sorted(flat, key=lambda h: h.line) == sorted(hits, key=lambda h: h.line)
    assert all(len(c) <= MAX_HITS_PER_CALL for c in chunk_hits(hits))


def _many_jobs(tmp_path, n):
    lines = ["on: push", "permissions: {contents: read}", "jobs:"]
    for i in range(n):
        lines += [f"  j{i:02d}:", "    runs-on: ubuntu-latest", "    steps:", "      - uses: o/a@v1"]
    p = tmp_path / "many.yml"
    p.write_text("\n".join(lines) + "\n")
    return p


def _fake_model(calls, fail_on=None):
    def fake(messages, toolbox, hits, summaries, source_text):
        calls.append(len(hits))
        if fail_on == len(calls):
            return Outcome("invalid_output", reason="bad reply")
        return Outcome("ok", review=ModelReview(findings=[ModelFinding(
            rule_id=h.rule_id, line_number=h.line, exploitability="defense-in-depth",
            severity="medium", issue="Unpinned third-party action.",
            attacker_scenario="Whoever controls the action repository can change the code that runs.",
            suggested_fix="uses: o/a@0123456789abcdef0123456789abcdef01234567", confidence="high")
            for h in hits]))
    return fake


def test_large_file_reviewed_in_parts(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    calls = []
    monkeypatch.setattr(pipeline, "review_with_model", _fake_model(calls))
    result = run(_many_jobs(tmp_path, 30))
    assert result.status == "ok" and calls == [25, 5]
    assert len(result.output.findings) == 30
    assert result.output.verdict == "30 defense-in-depth notes"


def test_one_failed_part_fails_the_run(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(pipeline, "review_with_model", _fake_model([], fail_on=2))
    result = run(_many_jobs(tmp_path, 30))
    assert result.status == "invalid_output" and result.output is None
    assert "part 2 of 2" in result.message and len(result.hits) == 30


# ---- main.py ----------------------------------------------------------------

def test_unexpected_bug_ends_with_error_status(monkeypatch, capsys):
    def boom(path):
        raise KeyError("surprise")
    monkeypatch.setattr(main, "run", boom)
    assert main.main(["main.py", "x.yml"]) == 1
    out = capsys.readouterr()
    assert out.out.strip() == "error" and "Traceback" not in out.err


def test_wrong_argument_count():
    assert main.main(["main.py"]) == 2


# ---- odd but valid YAML -------------------------------------------------------

def test_tabs_rejected(tmp_path):
    p = tmp_path / "tabs.yml"
    p.write_text("on: push\njobs:\n\tbuild:\n\t\truns-on: x\n")
    with pytest.raises(InputRejected, match="invalid YAML"):
        load_workflow(p)


def test_quoted_on_key_and_null_job(tmp_path):
    hits = hits_for_text(tmp_path, """
        'on': push
        jobs:
          empty:
          real:
            runs-on: ubuntu-latest
            steps:
              - run: echo hi
    """)
    assert pairs(hits) == {("GHA004", 3), ("GHA004", 4)}


def test_yaml_anchor_reused_steps(tmp_path):
    hits = hits_for_text(tmp_path, """
        on: issues
        permissions: {contents: read}
        jobs:
          a:
            runs-on: ubuntu-latest
            steps: &s
              - run: echo "${{ github.event.issue.title }}"
          b:
            runs-on: ubuntu-latest
            steps: *s
    """)
    # The alias has no text of its own at job b, so only line 7 is reported.
    assert ("GHA002", 7) in pairs(hits)


def test_crlf_line_endings_keep_numbers(tmp_path):
    p = tmp_path / "crlf.yml"
    p.write_bytes(b"on: issues\r\npermissions: {contents: read}\r\njobs:\r\n  t:\r\n"
                  b"    runs-on: ubuntu-latest\r\n    steps:\r\n"
                  b"      - run: echo \"${{ github.event.issue.body }}\"\r\n")
    assert pairs(detect(parse(load_workflow(p)))) == {("GHA002", 7)}


def test_utf8_bom_accepted(tmp_path):
    p = tmp_path / "bom.yml"
    p.write_bytes("\ufeffon: push\npermissions: {contents: read}\njobs:\n  a:\n    runs-on: x\n"
                  "    steps:\n      - run: echo ok\n".encode("utf-8"))
    assert detect(parse(load_workflow(p))) == []


def test_steps_not_a_list_does_not_crash(tmp_path):
    assert hits_for_text(tmp_path, """
        on: push
        permissions: {contents: read}
        jobs:
          a:
            runs-on: x
            steps: "not a list"
    """) == []
