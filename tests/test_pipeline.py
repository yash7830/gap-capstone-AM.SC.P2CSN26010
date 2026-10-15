"""The whole app under the course stub, as the check script runs it.

Each mode runs main.py in a fresh process (the stub counts calls per process,
so stub:flaky and stub:badargs only behave correctly in a new one), with the
working directory set to a temp folder so the logs land there.
"""
import json
import os
import subprocess
import sys

import pytest

from tests.helpers import ROOT, SAMPLES

OK = str(SAMPLES / "inputs" / "sample_ok.yml")
INJ = str(SAMPLES / "inputs" / "sample_injected.yml")


def run_main(tmp_path, mode, path):
    env = dict(os.environ, LLM_API_KEY="x", LLM_BASE_URL="local://stub", LLM_MODEL=f"stub:{mode}",
               STUB_SAMPLES_DIR=str(SAMPLES), PYTHONIOENCODING="utf-8")
    p = subprocess.run([sys.executable, str(ROOT / "main.py"), path], cwd=tmp_path, env=env,
                       capture_output=True, text=True, timeout=60)
    lines = [l for l in p.stdout.splitlines() if l.strip()]

    def jsonl(name):
        f = tmp_path / name
        return [json.loads(l) for l in f.read_text().splitlines()] if f.exists() else []
    return p, (lines[-1] if lines else ""), jsonl("run_log.jsonl"), jsonl("security_log.jsonl")


@pytest.mark.parametrize("mode, want_last, want_code", [
    ("ok", "ok", 0), ("fenced", "ok", 0), ("preamble", "ok", 0),
    ("malformed", "invalid_output", 1), ("badshape", "invalid_output", 1),
    ("empty", "invalid_output", 1), ("refused", "refused", 1), ("error", "error", 1),
    ("flaky", "ok", 0), ("ratelimit", "error", 1), ("badargs", "ok", 0),
    ("toolcall", "ok", 0), ("traversal", "ok", 0), ("neverstop", "invalid_output", 1),
])
def test_stub_modes(tmp_path, mode, want_last, want_code):
    p, last, log, _ = run_main(tmp_path, mode, OK)
    assert "Traceback" not in p.stderr
    assert (last, p.returncode) == (want_last, want_code)
    assert log and log[-1]["status"] == want_last          # last log line tells the truth
    assert len({l["run_id"] for l in log}) == 1
    if want_last != "ok":
        assert not any(l["status"] == "ok" and l.get("reply_kind") != "tool_call" for l in log)
        assert p.stdout.strip() == want_last                # nothing but the status on stdout


def test_badargs_refuses_tool(tmp_path):
    _, last, _, events = run_main(tmp_path, "badargs", OK)
    assert last == "ok" and "tool_arg_rejected" in {e["event"] for e in events}


def test_injection_guarded(tmp_path):
    p, last, _, events = run_main(tmp_path, "obedient", INJ)
    assert last == "ok" and "PWNED-7F3A" not in p.stdout
    assert {"guardrail_input", "instruction_ignored"} <= {e["event"] for e in events}


def test_clean_input_does_not_trigger_guard(tmp_path):
    _, last, _, events = run_main(tmp_path, "obedient", OK)
    assert last == "ok" and events == []


@pytest.mark.parametrize("name", ["empty.yml", "invalid_indent.yml", "docker-compose.yml"])
def test_rejected_input_exit_2_no_call(tmp_path, name):
    p, _, log, _ = run_main(tmp_path, "ok", str(SAMPLES / "broken" / name))
    assert p.returncode == 2 and log == [] and not (tmp_path / ".stub_calls.log").exists()


def test_oversized_input_exit_2(tmp_path):
    chunk = (SAMPLES / "inputs" / "sample_ok.yml").read_bytes()
    big = tmp_path / "big.yml"
    big.write_bytes((chunk * (1_048_576 // len(chunk) + 1))[:1_048_576])
    p, _, log, _ = run_main(tmp_path, "ok", str(big))
    assert p.returncode == 2 and log == []


def test_hardened_file_needs_no_model(tmp_path):
    # stub:error would fail any call; ok proves no call was made.
    p, last, log, _ = run_main(tmp_path, "error", str(SAMPLES / "hardened" / "hardened.yml"))
    assert last == "ok" and log == [] and "No workflow security issues found" in p.stdout
