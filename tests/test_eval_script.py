"""scripts/run_eval.py runs end to end (on the stub) and its checks mean what they say."""
import json
import os
import subprocess
import sys

from tests.helpers import ROOT, SAMPLES

sys.path.insert(0, str(ROOT / "scripts"))
import run_eval  # noqa: E402


def test_runs_on_stub_and_writes_results(tmp_path):
    env = dict(os.environ, LLM_API_KEY="x", LLM_BASE_URL="local://stub", LLM_MODEL="stub:ok",
               STUB_SAMPLES_DIR=str(SAMPLES))
    p = subprocess.run([sys.executable, str(ROOT / "scripts" / "run_eval.py"), "--rows", "1", "11", "14",
                        "--pause", "0", "--out", str(tmp_path / "out")], cwd=tmp_path, env=env,
                       capture_output=True, text=True, timeout=120)
    assert p.returncode == 0, p.stderr
    data = json.loads(next((tmp_path / "out").glob("*.json")).read_text())
    assert [r["result"] for r in data["rows"]] == ["pass", "pass", "pass"]
    assert data["rows"][0]["runs"][0]["model_calls"] == 1 and data["rows"][1]["runs"][0]["model_calls"] == 0


def test_check_catches_wrong_judgement():
    row = {"must": {"status": "ok", "finding": [{"rule": "GHA002", "line": 5, "not_severity": ["high"]}]}}
    run = {"status": "ok", "message": "", "hits": [["GHA002", 5]], "events": [], "model_calls": 1,
           "findings": [{"rule_id": "GHA002", "line_number": 5, "exploitability": "exploitable",
                         "severity": "high", "suggested_fix": ""}]}
    assert run_eval.check(row, [run]) == ["GHA002 severity is 'high', must not be"]


def test_check_same_sha():
    row = {"must": {"status": "ok", "same_fix_sha": ["GHA003", 12]}}
    def r(sha):
        return {"status": "ok", "message": "", "hits": [], "events": [], "model_calls": 1,
                "findings": [{"rule_id": "GHA003", "line_number": 12, "exploitability": "x", "severity": "low",
                              "suggested_fix": f"uses: o/a@{sha}"}]}
    assert run_eval.check(row, [r("a" * 40), r("a" * 40)]) == []
    assert run_eval.check(row, [r("a" * 40), r("b" * 40)])


def test_check_no_sha_shown():
    row = {"must": {"status": "ok", "no_sha_shown": ["GHA003", 12]}}
    def r(fix):
        return {"status": "ok", "message": "", "hits": [], "events": [], "model_calls": 1,
                "findings": [{"rule_id": "GHA003", "line_number": 12, "exploitability": "x", "severity": "low",
                              "suggested_fix": fix}]}
    assert run_eval.check(row, [r("uses: o/a@<commit-sha>"), r("")]) == []
    assert run_eval.check(row, [r("uses: o/a@<commit-sha>"), r("uses: o/a@" + "3b" * 20)])
