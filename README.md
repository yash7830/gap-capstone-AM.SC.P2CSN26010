# GitHub Actions Workflow Security Reviewer

Upload a GitHub Actions workflow file (`.github/workflows/*.yml`). Plain code finds every risky
setting with its exact line, and a model judges how exploitable each one really is in *this*
workflow, then explains the attack and suggests a fix. Built for students and small teams who copy
workflows without knowing which lines are dangerous.

Capstone for 26SN601 Generative AI with Python. Gosai Yash Dharmendra, AM.SC.P2CSN26010.

## Setup

```bash
python -m venv .venv
.venv\Scripts\activate             # macOS/Linux: source .venv/bin/activate
python -m pip install -r requirements.txt
copy .env.example .env             # macOS/Linux: cp .env.example .env
```

Then put a Gemini API key (free, from Google AI Studio) in `.env`. The three settings are
`LLM_API_KEY`, `LLM_BASE_URL` and `LLM_MODEL`. To run with no key and no network, use the course stub:
`LLM_BASE_URL=local://stub` and `LLM_MODEL=stub:ok`. No second program is needed: Gemini is reached
through its OpenAI-compatible endpoint.

## Run

```bash
python main.py samples/inputs/sample_ok.yml     # no UI; the last line is the status
streamlit run app.py                            # the UI: upload a file or pick a sample
```

The last line is `ok`, `invalid_output`, `refused` or `error`. Exit code 0 means ok, 1 means the
other three, and 2 means the input was rejected before any model call.

## Check

```bash
python check_capstone.py .          # course check script (stub only)
python -m pytest -q                 # unit, pipeline, UI and provider tests
python scripts/run_eval.py          # EVAL rows against the real model in .env
```

## Where things are

| Path | What it does |
|---|---|
| `reviewer/loader.py` | Input checks (64 KB, type, YAML, is it a workflow) |
| `reviewer/parser.py` | Jobs and steps with line numbers |
| `reviewer/rules.py` | Rules GHA001 to GHA010, plain Python (`python -m reviewer.rules <file>` to see hits) |
| `reviewer/guard.py` | Input guard (instruction lines replaced) and output check |
| `reviewer/llm.py` | The model loop through `client.py`: retries, tools, one log line per call |
| `reviewer/validator.py` | Pydantic schema, exactly-the-hits cross-check, YAML check on fixes |
| `reviewer/pipeline.py` | `run()`, the one pipeline that `main.py` and `app.py` both call |
| `data/` | Rule descriptions and the list of attacker-controlled expressions |
| `samples/` | Inputs (vulnerable, hardened, broken, eval) and the stub's two reply files |

## Known limitations

- **Two attack patterns are not detected:** `gh pr checkout` under `pull_request_target`, and a script
  downloaded on one line and run on the next. The file is reported clean (EVAL rows 7, 8).
- **Pinning fixes can contain invented commit SHAs.** Check any SHA before using it (EVAL row 9).
- **The injection guard is phrase-based.** It misses wording it doesn't know and can flag an honest
  comment (EVAL rows 10, 16). Findings still come from code, so an instruction cannot remove one.
- **Actions from other repositories are not fetched**, so GHA010 is always "cannot determine".
- **Limits:** one file per run, at most 64 KB. On Gemini's free tier, a run can end `error` when the
  daily quota is used up.

See `EVAL.md` for the evaluation, `SECURITY.md` for the threat model, and `DECISIONS.md` for why
things are the way they are.
