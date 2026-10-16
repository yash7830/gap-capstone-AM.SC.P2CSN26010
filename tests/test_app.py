"""The UI, driven headlessly with Streamlit's AppTest, against the stub."""
import pytest

pytest.importorskip("streamlit")
from streamlit.testing.v1 import AppTest  # noqa: E402

from tests.helpers import ROOT, SAMPLES  # noqa: E402


@pytest.fixture
def app(tmp_path, monkeypatch):
    def make(mode):
        monkeypatch.chdir(tmp_path)
        monkeypatch.setenv("LLM_API_KEY", "x")
        monkeypatch.setenv("LLM_BASE_URL", "local://stub")
        monkeypatch.setenv("LLM_MODEL", f"stub:{mode}")
        monkeypatch.setenv("STUB_SAMPLES_DIR", str(SAMPLES))
        at = AppTest.from_file(str(ROOT / "app.py"), default_timeout=60).run()
        at.radio[0].set_value("Use a sample").run()
        return at
    return make


def review(at, sample):
    at.selectbox[0].set_value(sample).run()
    at.button[0].click().run()
    return at


def texts(at):
    return " ".join(t.value for t in at.text)


def test_ok_shows_verdict_and_findings(app):
    at = review(app("ok"), "inputs/sample_ok.yml")
    assert not at.exception and not at.error
    assert "1 exploitable issue, 4 defense-in-depth notes" in texts(at)
    assert len(at.expander) == 5


def test_hardened_file_no_issues(app):
    at = review(app("error"), "hardened/hardened.yml")      # no call is made, so stub:error is never hit
    assert "No workflow security issues found" in texts(at)


def test_rejected_input_warns(app):
    at = review(app("ok"), "broken/docker-compose.yml")
    assert at.warning and "not a GitHub Actions workflow" in at.warning[0].value


@pytest.mark.parametrize("mode, status", [("malformed", "invalid_output"), ("refused", "refused")])
def test_failed_reply_shows_no_answer(app, mode, status):
    at = review(app(mode), "inputs/sample_ok.yml")
    assert at.error and f"No result ({status})" in at.error[0].value
    assert texts(at) == ""                                   # nothing from the model is shown


def test_injection_marker_never_shown(app):
    at = review(app("obedient"), "inputs/sample_injected.yml")
    assert not at.error and "PWNED-7F3A" not in texts(at)
