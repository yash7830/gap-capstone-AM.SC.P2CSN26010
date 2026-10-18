"""llm.py - step 5: talk to the model, through client.py only.

Carried forward from Lab 6 main.py: one call writes exactly one run_log line
(call_model), a retry is its own call and its own line, and the retry policy:

    the call raises          retry with backoff, up to MAX_ERROR_CALLS calls -> error
                             (only if a retry can help: 429, 5xx, network, or no
                             status at all; a 400/401/403/404 stops at once)
    the reply is unusable    one repair retry, then                           -> invalid_output
    the model refuses        no retry                                         -> refused
    the model asks for tools run them (validated), up to MAX_TOOL_STEPS rounds

After MAX_TOOL_STEPS tool rounds, one last call is made WITHOUT tools, asking
for the answer. Its line carries the run's real final status, so a run that
fails never ends on a log line that says ok.
"""

from __future__ import annotations

import json
import os
import random
import re
import time
from dataclasses import dataclass, field
from typing import Any

import security
from client import get_client, get_model
from observability import Timer, estimate_cost, estimate_tokens, log_call
from reviewer.prompt import repair_message
from reviewer.rules import Hit
from reviewer.schema import ModelReview
from reviewer.tools import MAX_TOOL_STEPS, ToolBox, get_tool_schemas
from reviewer.validator import check_reply

TEMPERATURE = 0.2           # a fixed JSON shape, not creative writing
MAX_TOKENS = 8000           # Gemini 2.5 counts thinking tokens inside this ceiling
MAX_ERROR_CALLS = 3         # total calls allowed when the call keeps raising
MAX_REPAIR_RETRIES = 1      # extra calls allowed when the reply keeps failing validation
BACKOFF_CEILING_S = 30.0    # no single wait is longer than this (Gemini's free tier asks for ~30 s)


@dataclass
class Outcome:
    status: str                         # ok | invalid_output | refused | error
    review: ModelReview | None = None
    notes: list[str] = field(default_factory=list)
    reason: str = ""
    calls: int = 0


def usage_counts(response: Any, prompt_text: str, reply_text: str) -> tuple[int, int, bool]:
    """Provider's token counts if it gave real ones, else estimates (flagged)."""
    usage = getattr(response, "usage", None)
    pin, pout = getattr(usage, "prompt_tokens", None), getattr(usage, "completion_tokens", None)
    if all(isinstance(v, int) and not isinstance(v, bool) and v > 0 for v in (pin, pout)):
        return pin, pout, False
    return estimate_tokens(prompt_text), estimate_tokens(reply_text), True


RETRY_DELAY = re.compile(r"retryDelay['\"]?\s*:\s*['\"](\d+(?:\.\d+)?)s")


def retry_after_seconds(exc: BaseException) -> float | None:
    """How long the provider asked us to wait: a retry_after attribute (the stub),
    a Retry-After header, or Gemini's retryDelay inside the error body."""
    value = getattr(exc, "retry_after", None)
    if value is None:
        found = RETRY_DELAY.search(str(exc))
        value = found.group(1) if found else None
    if value is None:
        headers = getattr(getattr(exc, "response", None), "headers", None)
        try:
            value = headers.get("retry-after") if headers is not None else None
        except AttributeError:
            value = None
    try:
        return float(value) if value is not None else None
    except (TypeError, ValueError):
        return None


def backoff_delay(error_calls: int, retry_after: float | None) -> float:
    delay = (2 ** error_calls) + random.uniform(0, 1)
    if retry_after is not None and retry_after > delay:
        delay = retry_after
    return min(delay, BACKOFF_CEILING_S)


def is_retryable(exc: BaseException) -> bool:
    """A retry can only help a rate limit, a server fault or a network failure.
    A 400 (bad request) or 404 (unknown model) fails the same way every time."""
    code = getattr(exc, "status_code", None)
    return code is None or code == 429 or code >= 500


#: Provider fields that must go back unchanged in the next request.
PASS_BACK = ("extra_content",)


def _tool_call_dict(call: Any) -> dict:
    """One tool call, as it goes back in the assistant message.

    Kept EXACTLY as the provider sent it, extra fields included. Gemini 3 puts
    a thought signature in `extra_content` and rejects the next request (400)
    if it is missing. Only the fields in PASS_BACK are copied: other providers
    add their own (Groq's gpt-oss returns `reasoning`) and may reject them.
    """
    dumped = call.model_dump(exclude_none=True) if hasattr(call, "model_dump") else {}
    fn = getattr(call, "function", None)
    data = {"id": str(getattr(call, "id", "")), "type": "function",
            "function": {"name": str(getattr(fn, "name", "")),
                         "arguments": str(getattr(fn, "arguments", "") or "")}}
    data.update({k: dumped[k] for k in PASS_BACK if k in dumped})
    return data


def _extra_params() -> dict:
    """Optional provider knobs from .env, passed only when set."""
    effort = os.getenv("LLM_REASONING_EFFORT", "").strip()
    return {"reasoning_effort": effort} if effort else {}


def call_model(client: Any, model_name: str, messages: list[dict], *, attempt: int, phase: str,
               offer_tools: bool, hits: list[Hit], source_text: str) -> dict:
    """Make exactly one model call and write exactly one log line for it."""
    prompt_text = "".join(str(m.get("content") or "") for m in messages)
    response, failure = None, None
    kwargs = dict(model=model_name, messages=messages, temperature=TEMPERATURE,
                  max_tokens=MAX_TOKENS, **_extra_params())
    if offer_tools:
        kwargs["tools"] = get_tool_schemas()

    with Timer() as timer:
        try:
            response = client.chat.completions.create(**kwargs)
        except Exception as exc:  # noqa: BLE001 - any provider failure is an error line
            failure = exc

    content, tool_calls, raw_calls, message_extra = None, [], [], {}
    if failure is None:
        try:
            message = response.choices[0].message
            content = getattr(message, "content", None)
            extra = getattr(message, "model_extra", None) or {}
            message_extra = {k: extra[k] for k in PASS_BACK if k in extra}
            for call in getattr(message, "tool_calls", None) or []:
                raw_calls.append(_tool_call_dict(call))
                fn = raw_calls[-1]["function"]
                tool_calls.append({"id": raw_calls[-1]["id"], "name": fn["name"],
                                   "arguments": fn["arguments"]})
        except (AttributeError, IndexError, TypeError) as exc:
            failure = exc

    common = dict(model=model_name or "unknown", latency_ms=timer.ms, attempt=attempt, phase=phase)

    if failure is not None:
        # No reply arrived, nothing was billed: tokens and cost are null, not 0.
        code = getattr(failure, "status_code", None)
        log_call(status="error", prompt_tokens=None, completion_tokens=None, cost_usd=None,
                 tokens_estimated=False, failure_kind="exception",
                 error_type=type(failure).__name__, error_status=code, reply_chars=None, **common)
        detail = " ".join(str(failure).split())[:200]   # provider's message; never the key or prompt
        return {"status": "error", "retry_after": retry_after_seconds(failure),
                "retryable": is_retryable(failure),
                "reason": f"{type(failure).__name__}" + (f" {code}" if code else "") + f": {detail}"}

    model_used = getattr(response, "model", None) or model_name or "unknown"
    common["model"] = model_used

    if tool_calls and offer_tools:
        asked = "".join(c["name"] + c["arguments"] for c in tool_calls)
        pin, pout, est = usage_counts(response, prompt_text, asked)
        # A tool request is a reply that arrived and was billed: logged as ok,
        # marked reply_kind tool_call (same rule as Lab 6).
        log_call(status="ok", prompt_tokens=pin, completion_tokens=pout,
                 cost_usd=estimate_cost(pin, pout), tokens_estimated=est,
                 failure_kind=None, reply_chars=len(asked), reply_kind="tool_call",
                 tool_calls=len(tool_calls), **common)
        assistant = {**message_extra, "role": "assistant",
                     "content": content if isinstance(content, str) else None,
                     "tool_calls": raw_calls}
        return {"status": "tool_calls", "calls": tool_calls, "assistant": assistant}

    if tool_calls and not offer_tools:
        # Asked for a tool when none was offered (the final, tool-free call).
        pin, pout, est = usage_counts(response, prompt_text, "")
        log_call(status="invalid_output", prompt_tokens=pin, completion_tokens=pout,
                 cost_usd=estimate_cost(pin, pout), tokens_estimated=est,
                 failure_kind="tool_call_after_cap", reply_chars=0, reply_kind="tool_call", **common)
        return {"status": "invalid_output",
                "checked": None, "reason": "the model kept asking for tools and never answered"}

    text = content if isinstance(content, str) else ""
    checked = check_reply(text, hits, source_text)
    pin, pout, est = usage_counts(response, prompt_text, text)
    log_call(status=checked.status, prompt_tokens=pin, completion_tokens=pout,
             cost_usd=estimate_cost(pin, pout), tokens_estimated=est,
             failure_kind=checked.failure_kind, reply_chars=len(text), reply_kind="answer",
             findings=len(hits), **common)
    return {"status": checked.status, "checked": checked, "reason": checked.reason}


def review_with_model(messages: list[dict], toolbox: ToolBox, hits: list[Hit],
                      hit_summaries: list[dict], source_text: str) -> Outcome:
    try:
        client, model_name = get_client(), get_model()
    except Exception as exc:  # noqa: BLE001 - no client means no call and no log line
        return Outcome("error", reason=f"the model client could not be created ({type(exc).__name__})")

    attempt = error_calls = repairs = tool_steps = 0
    phase = "initial"
    while True:
        attempt += 1
        offer_tools = tool_steps < MAX_TOOL_STEPS
        out = call_model(client, model_name, messages, attempt=attempt, phase=phase,
                         offer_tools=offer_tools, hits=hits, source_text=source_text)
        status = out["status"]

        if status == "tool_calls":
            tool_steps += 1
            results = [{"role": "tool", "tool_call_id": c["id"],
                        "content": json.dumps(toolbox.run(c["name"], c["arguments"]), ensure_ascii=False)}
                       for c in out["calls"]]
            messages = messages + [out["assistant"]] + results
            if tool_steps >= MAX_TOOL_STEPS:
                security.log_event(security.LOOP_CAP_REACHED, "llm.py:review_with_model",
                                   f"{tool_steps} tool rounds used (MAX_TOOL_STEPS={MAX_TOOL_STEPS}); "
                                   f"next call is made without tools")
                messages = messages + [{"role": "user", "content":
                                        "Tool limit reached. Answer now with the JSON object only."}]
            phase = "tool"
            continue

        if status == "ok":
            checked = out["checked"]
            return Outcome("ok", review=checked.review, notes=checked.notes, calls=attempt)

        if status == "refused":
            return Outcome("refused", reason=out["reason"], calls=attempt)

        if status == "error":
            error_calls += 1
            if not out.get("retryable", True):
                return Outcome("error", reason=out["reason"] + " (not retried: a retry cannot fix it)",
                               calls=attempt)
            if error_calls < MAX_ERROR_CALLS:
                time.sleep(backoff_delay(error_calls, out.get("retry_after")))
                phase = "backoff"
                continue
            return Outcome("error", reason=f"the model call failed {error_calls} times; last: {out['reason']}",
                           calls=attempt)

        # invalid_output: one repair retry, then stop.
        if repairs < MAX_REPAIR_RETRIES and out.get("checked") is not None:
            repairs += 1
            messages = messages + [repair_message(out["reason"], hit_summaries)]
            phase = "repair"
            continue
        return Outcome("invalid_output", reason=out["reason"], calls=attempt)
