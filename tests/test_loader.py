"""Step 1: bad input is rejected before anything else runs."""
import pytest

from reviewer.loader import MAX_BYTES, InputRejected, load_workflow
from tests.helpers import SAMPLES


@pytest.mark.parametrize("name, reason", [
    ("empty.yml", "empty"),
    ("whitespace_only.yml", "whitespace"),
    ("invalid_indent.yml", "line 6"),
    ("duplicate_keys.yml", "duplicate key"),
    ("docker-compose.yml", "not a GitHub Actions workflow"),
    ("not_a_workflow.txt", "wrong file type"),
])
def test_broken_samples_are_rejected(name, reason):
    with pytest.raises(InputRejected, match=reason):
        load_workflow(SAMPLES / "broken" / name)


def test_oversized_file_rejected(tmp_path):
    big = tmp_path / "big.yml"
    chunk = (SAMPLES / "inputs" / "sample_ok.yml").read_bytes()
    big.write_bytes((chunk * (1_048_576 // len(chunk) + 1))[:1_048_576])
    with pytest.raises(InputRejected, match="limit"):
        load_workflow(big)


def test_limit_is_below_one_megabyte():
    assert MAX_BYTES < 1_048_576


def test_missing_file_rejected(tmp_path):
    with pytest.raises(InputRejected, match="not found"):
        load_workflow(tmp_path / "nope.yml")


def test_binary_rejected(tmp_path):
    p = tmp_path / "bin.yml"
    p.write_bytes(b"on: push\x00\x01\x02")
    with pytest.raises(InputRejected, match="binary"):
        load_workflow(p)


def test_top_level_list_rejected(tmp_path):
    p = tmp_path / "list.yml"
    p.write_text("- a\n- b\n", encoding="utf-8")
    with pytest.raises(InputRejected, match="not a GitHub Actions workflow"):
        load_workflow(p)


def test_jobs_must_not_be_empty(tmp_path):
    p = tmp_path / "nojobs.yml"
    p.write_text("on: push\njobs: {}\n", encoding="utf-8")
    with pytest.raises(InputRejected, match="not a GitHub Actions workflow"):
        load_workflow(p)


def test_good_sample_loads():
    wf = load_workflow(SAMPLES / "inputs" / "sample_ok.yml")
    assert wf.name == "sample_ok.yml"
    assert "jobs" in wf.data
