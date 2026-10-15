"""Step 2: jobs, steps and line numbers come out right."""
from reviewer.loader import load_workflow
from reviewer.parser import job_yaml_with_lines, parse
from tests.helpers import SAMPLES


def wf():
    return parse(load_workflow(SAMPLES / "inputs" / "sample_ok.yml"))


def test_triggers_and_permissions():
    w = wf()
    assert w.triggers == ["issues"]
    assert w.has_permissions is False


def test_job_and_steps():
    w = wf()
    assert [j.id for j in w.jobs] == ["triage"]
    job = w.jobs[0]
    assert job.start_line == 9
    assert job.runs_on == "ubuntu-latest" and job.runs_on_line == 10
    assert [s.name for s in job.steps] == [
        "Check out repository", "Print issue title", "Add triage label", "Welcome comment"]


def test_step_line_numbers():
    steps = wf().jobs[0].steps
    assert steps[0].uses == "actions/checkout@v4" and steps[0].uses_line == 13
    assert steps[1].run_lines[0] == 16          # the `run: |` line
    assert steps[1].run_lines[1] >= 18          # covers both echo lines
    assert steps[3].with_ranges["script"][0] == 29


def test_trigger_forms(tmp_path):
    for text, want in [("on: push", ["push"]), ("on: [push, pull_request]", ["push", "pull_request"]),
                       ("on:\n  workflow_dispatch:\n  schedule:\n    - cron: '0 0 * * *'",
                        ["workflow_dispatch", "schedule"])]:
        p = tmp_path / "t.yml"
        p.write_text(text + "\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: echo\n", encoding="utf-8")
        assert parse(load_workflow(p)).triggers == want


def test_job_yaml_with_lines():
    text = job_yaml_with_lines(wf(), "triage")
    assert text.splitlines()[0].strip().startswith("9:")
    assert "github.event.issue.title" in text
    assert job_yaml_with_lines(wf(), "no-such-job") is None


def test_many_jobs_all_parsed():
    w = parse(load_workflow(SAMPLES / "vulnerable" / "10_large_many_jobs.yml"))
    assert len(w.jobs) == 12
    assert all(len(j.steps) == 2 for j in w.jobs)
