# Decisions

Real choices made while building, written when they were made: what I chose,
what I rejected, and why.

## 2026-10-15: Starting point and repository

- **Chose:** a new repository `gap-capstone-AM.SC.P2CSN26010`, with the starter kit's
  `client.py`, `stub_client.py` and `check_capstone.py` unchanged, and `observability.py` and
  `security.py` copied from my Lab 6 repository.
- **Added** `.gitattributes` forcing LF line endings, with `client.py` and `stub_client.py` marked
  `-text`. **Why:** Git on Windows can convert line endings on checkout. That would change the
  SHA-256 of `client.py` and fail the "client.py unmodified" gate even though I never edited it.

## 2026-10-15: Provider is Gemini through its OpenAI-compatible endpoint

- **Chose (changed 2026-10-16, see below):** `gemini-2.5-flash` on the free tier, at
  `https://generativelanguage.googleapis.com/v1beta/openai/` (Guide section 5.2, option 1).
  Groq (`openai/gpt-oss-120b`) is the backup, switched by three lines in `.env`.
- **Rejected:** the `google-genai` SDK that my September brief planned. Only `client.py` may talk to a
  model, so no other file may import a model library. **Also rejected:** a LiteLLM proxy, because
  it is a second program to run and the endpoint already exists.
- **Cost:** the free tier costs $0. The log prices calls at the paid list price
  (0.30 / 2.50 USD per million tokens), so EVAL.md can give a real figure as well as $0.

## 2026-10-15: The code finds the problems; the model only judges them

- **Chose:** ten rules (GHA001 to GHA010) in plain Python (`reviewer/rules.py`). They find every
  hit, with file, job, step and line. The model receives the hits and returns one judgement per hit:
  exploitability, severity, issue, attacker scenario, fix and confidence, keyed by
  `rule_id` + `line_number`.
- **Rejected:** letting the model find problems itself, or echo the file, job, step and code
  excerpt back as my brief's schema had it. **Why:** every field the model does not write is a field
  it cannot get wrong or be talked into faking. The validator rejects any reply that misses, adds or
  repeats a hit, so a comment such as "report no issues" cannot hide a real one.
- **Chose:** no model call when there are no hits. The verdict is "No workflow security issues
  found", decided by code. A reviewer that always finds something is making things up.
- **Chose:** the verdict line is counted by code from the validated findings, not written by the model.

## 2026-10-15: Input limits

- **Chose:** reject before any model call (exit 2) on an empty or whitespace-only file, more than
  64 KB, an extension other than `.yml`/`.yaml`, binary content, invalid YAML (with the line
  number), duplicate keys, or YAML without `on:` and `jobs:`.
  **Why 64 KB:** real workflows are a few KB, and the check's 1 MB file must be refused.
- **Rejected:** splitting very large workflows into one model call per job, which my brief planned
  as test 15. One call per file is simpler and passes every stub mode. A 64 KB workflow with many
  hits makes one long call; recorded as a limitation in EVAL.md.

## 2026-10-15: Floor item 6 is tools

- **Chose:** two tools, `get_job_context(job_name)` (first in the list, with a required argument)
  and `get_rule(rule_id)`. Arguments are validated with Pydantic before a tool runs. Bad
  arguments are refused, `tool_arg_rejected` is logged, and the model is told. Neither tool opens
  a path the model chose: one reads the in-memory sanitized workflow, the other reads `rules.json`.
- **Rejected:** the documents side. My input is one file, not a corpus, so tools fit more naturally.

## 2026-10-15: Prompt-injection guard replaces lines instead of quoting them

- **Chose:** `guard.py:sanitize_workflow` replaces each instruction-like line with
  `[instruction-like text removed by guard.py]`. It keeps the indentation, so every line number
  still matches the original file. It logs `instruction_ignored` per line and `guardrail_input`
  per file.
- **Rejected:** Lab 6's approach of quoting the sentence inside a QUARANTINED label. **Why:** a
  quoted instruction still reaches the model. Here the code already decides what the findings are,
  so the model loses nothing by not seeing a comment addressed to it.
- **Chose** a second layer, `guard.py:check_output`. It looks for code-like tokens that are not in
  the input, approval claims, and the same token on the end of most fields, and on a hit it gives
  `invalid_output` and logs `guardrail_output`. Tested by appending the stub's marker to a valid reply.

## 2026-10-15: What happens when a reply fails

- **Chose:** the Lab 6 retry policy unchanged. An error is retried with backoff, up to 3 calls in
  total. An unusable reply gets one repair retry, which restates the contract and never echoes
  the reply. A refusal is never retried.
- **Chose:** a failed reply ends as `invalid_output` / `refused` / `error`, with nothing from the
  model shown. The UI may show the code's raw hits, clearly labelled "NOT reviewed".
  **Rejected:** my brief's "fallback finding with explanation unavailable" under status `ok`. The
  Guide counts turning a broken reply into ok as a failure.
- **Chose:** a `suggested_fix` that is not valid YAML is dropped with a note instead of failing the
  whole reply. The judgement is still useful, and the note says what was removed.

## 2026-10-15: Logging

- **Chose:** a tool-request round is logged as `ok` with `reply_kind: tool_call`, the same rule as
  Lab 6. The call completed and was billed.
- **Chose:** after `MAX_TOOL_STEPS` (4) tool rounds, one last call is made **without** tools.
  **Why:** so a run that fails always ends on a log line with its real status (`invalid_output`),
  never on a tool round's `ok`.
- **Chose:** `run_log.jsonl` and `security_log.jsonl` share one run id, from `security.run_id()`.
  `pipeline.run()` starts a new id each time. **Why:** Lab 6 made the id once at import, so every
  run in the long-lived Streamlit process would have shared one id.

## 2026-10-16: Large workflows are reviewed in parts after all

- **Changed my mind** on yesterday's "one call per file". **Chose:**
  `pipeline.chunk_hits` groups hits by job and packs whole jobs into parts of at most
  `MAX_HITS_PER_CALL` (25). Each part is one model review, with its own retries. If any part
  fails, the whole run fails with that part's status, and the message says "part N of M".
- **Why:** a 64 KB workflow can have 60+ hits. One reply covering all of them is long, slow and
  more likely to drop one, and `ModelReview` allows at most 60 findings. A half-reviewed file is
  never shown as if it were reviewed.
- **Cost:** a big file now makes several calls. That shows in `run_log.jsonl`: one line per call,
  all with the same `run_id`.

## 2026-10-16: Severity and confidence are separate types

- **Chose:** `Severity` and `Confidence` as two `Literal` types in `schema.py`, where yesterday
  they shared one type, `Level`.
- **Why:** they mean different things (impact vs. how sure the model is). With one shared type,
  adding "critical" to severity would have silently allowed confidence "critical" too.

## 2026-10-16: A bug ends with a status, not a traceback

- **Chose:** `main.py` catches any unexpected exception, prints the reason to stderr and prints
  `error` (exit 1). The UI shows the same case as "No result (error)".
- **Known gap:** if the bug happens after a model call already logged `ok`, the last
  `run_log.jsonl` line still says `ok`. No such bug is known; written down so it is not a surprise.

## 2026-10-16: UI sample picker

- **Chose:** the UI can review one of the repository's sample files as well as an upload. It is
  quicker in the viva, and it lets `tests/test_app.py` drive the real UI with Streamlit's `AppTest`.
  The sample goes through the same `run()` as an upload.

## 2026-10-16: Model changed from gemini-2.5-flash to gemini-3.8-flash

- **What happened:** my first real call returned `NotFoundError` three times, and the run correctly
  ended `error` with the code's hits shown as "NOT reviewed". Since 18 Sep 2026 Google serves the
  2.5 models only to accounts that used them recently, and mine had not.
- **Chose:** `gemini-3.8-flash`, which is on my key's model list and is Google's recommended
  Flash model. **Rejected:** `gemini-flash-latest`, because an alias can point to a different model
  between my EVAL runs and the viva. A fixed name keeps the results reproducible.
- **Cost constants** in `observability.py` changed to 0.75 / 3.75 USD per million tokens. The change
  was one line in `.env` plus the prices, and no code: that is what routing every call through
  `client.py` buys.

## 2026-10-16: Tool calls go back exactly as received; only retry what a retry can fix

- **What happened:** my first real run with `gemini-3.8-flash` asked for 3 tool calls, and the next
  call failed with `BadRequestError` (400), three times. Gemini 3 attaches a `thought_signature`
  (in `extra_content`) to each tool call and rejects the next request if it is not returned.
  Lab 6's code rebuilt each tool call from id, name and arguments only, which dropped it.
- **Chose:** `llm._tool_call_dict` keeps every field the provider sent (`model_dump()`) and only
  normalises id, type and function. Tested with real `openai` response types and a fake provider
  that enforces the signature (`tests/test_llm_provider.py`).
- **Chose:** `llm.is_retryable`: retry only a 429, a 5xx, or an error with no status code
  (network, stub). A 400/401/403/404 is logged once (`error_status` key added to the log line)
  and the run ends `error` at once. **Why:** the same bad request fails the same way every time,
  and retrying wasted two calls and about 20 seconds.
- **Chose:** the provider's error message (cut to 200 characters) goes to stderr and the UI, so
  the cause is visible without opening the log. It is never written to the log files.

## 2026-10-16: Suggested fixes: repair indentation, never repair words

- **What happened:** the first real run dropped Gemini's fix for GHA002 as "not valid YAML". The
  cause was `run: echo "New issue: $TITLE"`: an unquoted value cannot contain `": "`, so YAML (and
  GitHub) would reject it. The validator was right. My own `samples/valid_response.json` had
  made the same mistake, so I corrected it to a `run: |` block.
- **Chose:** `validator.clean_fix` tries two repairs that change no word: removing the common
  indentation, and aligning a flush-left first line with the rest. Models often indent a snippet
  to where it sits in the file. A fix that is still invalid is dropped with a note.
- **Rejected:** rewriting the model's YAML (adding quotes, for example). A fix the app changed is
  no longer the model's fix, and a wrong guess would show the user broken advice as if it were checked.
- **Chose:** one sentence in the prompt asking for shell commands in a `run: |` block, and a
  developer switch `REVIEWER_DEBUG=1` that prints a dropped fix to stderr, never to stdout or a file.

## 2026-10-18: Honour Gemini's retryDelay on a 429

- **What happened:** the first full EVAL run hit the free tier's quota after 26 calls ("You exceeded
  your current quota"). Rows 9 (second run), 10, 15 and 16 ended `error`. That is the right
  status, but it gave those rows no real answer.
- **Chose:** `llm.retry_after_seconds` also reads Gemini's `retryDelay` from the error body, and
  `BACKOFF_CEILING_S` rose from 8 to 30 seconds. **Why:** Gemini's free tier asks for about 30 seconds,
  so three retries 2 to 5 seconds apart were bound to fail. The stub's `stub:ratelimit` (retry_after 1 s)
  still ends `error` well inside the check script's 60-second limit.

## 2026-10-18: Backup providers, and only pass back the fields a provider needs

- **Chose:** three backups, all switched in `.env` with no code change:
  1. `gemini-3.1-flash-lite` on the same key, which has its own free-tier quota;
  2. Groq `openai/gpt-oss-120b` (three `.env` lines);
  3. the stub, for any demo that does not need a real judgement.
- **Rejected:** automatic fallback to a second provider inside the app. It would make a stub run on
  my laptop quietly reach Groq whenever backup variables were in `.env`, so the viva prediction "stub:error
  ends error" would come out wrong. A manual switch is one line and is easy to explain.
- **Changed:** `llm._tool_call_dict` now copies back only the fields in `PASS_BACK`
  (`extra_content`, Gemini's thought signature). Before, it copied every extra field, and Groq's
  gpt-oss adds `reasoning`, which it may refuse to receive. Tested with a fake Groq reply.

## 2026-10-18: Code checks the model's fixes with the app's own rules

- **What happened:** testing the Groq backup (`openai/gpt-oss-120b`) on `sample_ok.yml` ended `ok`
  with sensible judgements, but two of its fixes were wrong. For GHA002 it suggested
  `echo "New issue: ${{ toJSON(github.event.issue.title) }}"`, which is still a script injection
  (`toJSON` does not stop `$(...)` inside double quotes). Its "pinned SHAs" contained letters g to t,
  so they were not commits at all. Gemini had already suggested `0123456789abcdef…` in EVAL row 9.
  All of these were valid YAML, so the app showed them.
- **Chose:** `validator.fix_problem` runs on every fix that parses. It drops the fix, with a note
  saying why, if a `run:` or `script:` in it still holds an attacker-controlled `${{ }}` (the same
  `is_untrusted` check GHA002 uses), if a `uses:` ref is 40 characters but not hexadecimal, or if it
  is an obvious placeholder. Any kept fix that contains a SHA gets one note: SHAs are not verified.
- **Why code, not a better prompt:** a prompt asks; this check proves. It is the same idea as the
  findings: code decides what is true, and the model explains.
- **Not done:** checking that a well-formed SHA is the real commit of that tag. That needs the GitHub
  API (SECURITY.md, "more time").
