"""Provider behaviour the stub cannot imitate (fake Gemini and Groq replies)."""
import json

import pytest
from pydantic import BaseModel, ConfigDict

from reviewer import llm
from reviewer.loader import load_workflow
from reviewer.parser import parse
from reviewer.pipeline import run
from reviewer.rules import detect
from tests.helpers import SAMPLES

VALID = (SAMPLES / "valid_response.json").read_text()
SIG = {"google": {"thought_signature": "c2lnbmF0dXJlLWJ5dGVz"}}


# Pydantic models shaped like a provider's reply (as the openai SDK shapes it):
# unknown fields such as extra_content or reasoning are kept, as a real SDK
# object keeps them. Built here so no test imports a model library.
class _Loose(BaseModel):
    model_config = ConfigDict(extra="allow")


class _Function(_Loose):
    name: str
    arguments: str


class _ToolCall(_Loose):
    id: str
    type: str
    function: _Function


class _Message(_Loose):
    role: str = "assistant"
    content: str | None = None
    tool_calls: list[_ToolCall] | None = None


class _Choice(_Loose):
    index: int = 0
    finish_reason: str
    message: _Message


class _Usage(_Loose):
    prompt_tokens: int
    completion_tokens: int


class _Completion(_Loose):
    model: str
    choices: list[_Choice]
    usage: _Usage


def completion(message: dict) -> _Completion:
    return _Completion.model_validate({
        "model": "gemini-3.8-flash",
        "choices": [{"finish_reason": "tool_calls" if message.get("tool_calls") else "stop",
                     "message": {"role": "assistant", **message}}],
        "usage": {"prompt_tokens": 100, "completion_tokens": 20}})


class ProviderError(Exception):
    def __init__(self, status_code):
        super().__init__(f"Error code: {status_code} - simulated")
        self.status_code = status_code


class FakeGemini:
    """Asks for a tool once, then insists the thought signature comes back (as Gemini 3 does)."""
    def __init__(self):
        self.calls = []
        self.chat = self
        self.completions = self

    def create(self, **kw):
        self.calls.append(kw)
        if len(self.calls) == 1:
            return completion({"content": None, "tool_calls": [{
                "id": "t1", "type": "function", "extra_content": SIG,
                "function": {"name": "get_job_context", "arguments": '{"job_name": "triage"}'}}]})
        sent = [m for m in kw["messages"] if m.get("role") == "assistant"][0]["tool_calls"][0]
        if sent.get("extra_content") != SIG:
            raise ProviderError(400)
        return completion({"content": VALID})


class AlwaysFails:
    def __init__(self, code):
        self.code, self.n = code, 0
        self.chat = self
        self.completions = self

    def create(self, **kw):
        self.n += 1
        raise ProviderError(self.code)


@pytest.fixture(autouse=True)
def in_tmp(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(llm, "get_model", lambda: "gemini-3.8-flash")
    monkeypatch.setattr(llm.time, "sleep", lambda s: None)


def log_lines(tmp_path):
    return [json.loads(l) for l in (tmp_path / "run_log.jsonl").read_text().splitlines()]


def test_thought_signature_is_sent_back(tmp_path, monkeypatch):
    fake = FakeGemini()
    monkeypatch.setattr(llm, "get_client", lambda: fake)
    result = run(SAMPLES / "inputs" / "sample_ok.yml")
    assert result.status == "ok" and len(fake.calls) == 2
    assert [l["status"] for l in log_lines(tmp_path)] == ["ok", "ok"]


@pytest.mark.parametrize("code, calls", [(400, 1), (401, 1), (404, 1), (429, 3), (500, 3), (503, 3)])
def test_only_retryable_errors_are_retried(tmp_path, monkeypatch, code, calls):
    fake = AlwaysFails(code)
    monkeypatch.setattr(llm, "get_client", lambda: fake)
    result = run(SAMPLES / "inputs" / "sample_ok.yml")
    assert result.status == "error" and fake.n == calls
    lines = log_lines(tmp_path)
    assert len(lines) == calls and all(l["status"] == "error" and l["error_status"] == code for l in lines)
    assert str(code) in result.message


def test_retryable_rule():
    assert llm.is_retryable(Exception("network down"))          # no status code
    assert not llm.is_retryable(ProviderError(400))


def test_gemini_retry_delay_is_read():
    exc = ProviderError(429)
    exc.args = ("Error code: 429 - [{'error': {'code': 429, 'details': [{'@type': "
                "'type.googleapis.com/google.rpc.RetryInfo', 'retryDelay': '27s'}]}}]",)
    assert llm.retry_after_seconds(exc) == 27.0
    assert llm.backoff_delay(1, 27.0) == 27.0
    assert llm.backoff_delay(1, 600.0) == llm.BACKOFF_CEILING_S


def test_other_provider_extras_not_sent_back(tmp_path, monkeypatch):
    """Groq's gpt-oss adds `reasoning`; it must not be echoed into the next request."""
    calls = []

    class FakeGroq:
        chat = completions = None

        def create(self, **kw):
            calls.append(kw)
            if len(calls) == 1:
                return completion({"content": None, "reasoning": "thinking...", "tool_calls": [{
                    "id": "t1", "type": "function",
                    "function": {"name": "get_rule", "arguments": '{"rule_id": "GHA002"}'}}]})
            asst = [m for m in kw["messages"] if m.get("role") == "assistant"][0]
            assert "reasoning" not in asst and set(asst["tool_calls"][0]) == {"id", "type", "function"}
            return completion({"content": VALID})

    fake = FakeGroq()
    fake.chat = fake.completions = fake
    monkeypatch.setattr(llm, "get_client", lambda: fake)
    assert run(SAMPLES / "inputs" / "sample_ok.yml").status == "ok" and len(calls) == 2
