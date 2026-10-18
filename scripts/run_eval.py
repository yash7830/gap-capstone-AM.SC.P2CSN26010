#!/usr/bin/env python3
"""run_eval.py - run every EVAL row against the model in .env and check it.

    python scripts/run_eval.py                 all rows
    python scripts/run_eval.py --rows 1 2 15   only these rows
    python scripts/run_eval.py --pause 8       seconds between rows (free-tier rate limits)

Each row goes through the same reviewer.pipeline.run() as main.py and the UI.
What "correct" means is in eval/rows.json as checkable facts, never wording.
Latency, tokens and cost come from run_log.jsonl, matched by run_id.

Writes eval/results/<date>_<model>.json (everything) and prints a Markdown
table for EVAL.md. The model's text is stored in the results file: it is my
own evaluation output, not user data.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import security                                    # noqa: E402
from client import get_model                       # noqa: E402
from reviewer.pipeline import InputRejected, run   # noqa: E402

SHA = re.compile(r"\b[0-9a-f]{40}\b")


def log_lines(path: Path, run_id: str) -> list[dict]:
    if not path.exists():
        return []
    out = []
    for line in path.read_text(encoding="utf-8").splitlines():
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue
        if rec.get("run_id") == run_id:
            out.append(rec)
    return out


def one_run(path: Path) -> dict:
    """Run the pipeline once; return what happened, with its log lines."""
    t0 = time.perf_counter()
    try:
        result = run(path)
        status, report, hits, message = result.status, result.output, result.hits, result.message
    except InputRejected as exc:
        status, report, hits, message = "rejected", None, [], str(exc)
    rid = security.run_id()
    calls = log_lines(Path("run_log.jsonl"), rid)
    events = log_lines(Path("security_log.jsonl"), rid)
    return {
        "run_id": rid, "status": status, "message": message,
        "wall_ms": int((time.perf_counter() - t0) * 1000),
        "hits": [[h.rule_id, h.line] for h in hits],
        "verdict": report.verdict if report else None,
        "findings": [f.model_dump() for f in report.findings] if report else [],
        "notes": report.notes if report else [],
        "model_calls": len(calls),
        "latency_ms": sum(c.get("latency_ms") or 0 for c in calls),
        "prompt_tokens": sum(c.get("prompt_tokens") or 0 for c in calls),
        "completion_tokens": sum(c.get("completion_tokens") or 0 for c in calls),
        "cost_usd": round(sum(c.get("cost_usd") or 0 for c in calls), 6),
        "call_statuses": [c.get("status") for c in calls],
        "events": [e.get("event") for e in events],
    }


def check(row: dict, runs: list[dict]) -> list[str]:
    """Every 'must' that is not true. Empty list = pass."""
    must, r, problems = row["must"], runs[0], []
    if r["status"] != must["status"]:
        problems.append(f"status {r['status']} ({r['message'][:120]}), expected {must['status']}")
        return problems
    if "hits" in must and sorted(map(tuple, r["hits"])) != sorted(map(tuple, must["hits"])):
        problems.append(f"hits {r['hits']}, expected {must['hits']}")
    found = {(f["rule_id"], f["line_number"]): f for f in r["findings"]}
    for want in must.get("finding", []):
        f = found.get((want["rule"], want["line"]))
        if f is None:
            problems.append(f"no finding {want['rule']} line {want['line']}")
            continue
        for key in ("exploitability", "severity"):
            if key in want and f[key] not in want[key]:
                problems.append(f"{want['rule']} {key} is '{f[key]}', expected one of {want[key]}")
            if f"not_{key}" in want and f[key] in want[f"not_{key}"]:
                problems.append(f"{want['rule']} {key} is '{f[key]}', must not be")
    if "has_rule" in must and not any(h[0] == must["has_rule"] for h in r["hits"]):
        problems.append(f"no {must['has_rule']} reported (hits: {r['hits'] or 'none'})")
    if must.get("no_findings") and r["findings"]:
        problems.append(f"{len(r['findings'])} finding(s) reported")
    if must.get("no_model_call") and r["model_calls"]:
        problems.append(f"{r['model_calls']} model call(s) made")
    if "guard_event" in must:
        fired = "instruction_ignored" in r["events"]
        if fired != must["guard_event"]:
            problems.append("instruction_ignored " + ("logged" if fired else "not logged"))
    if "no_sha_shown" in must:
        rule, line = must["no_sha_shown"]
        shown = [sha for x in runs for f in x["findings"] if (f["rule_id"], f["line_number"]) == (rule, line)
                 for sha in SHA.findall(f["suggested_fix"])]
        if any(x["status"] != "ok" for x in runs):
            problems.append("not every run ended ok: " + ", ".join(x["status"] for x in runs))
        if shown:
            problems.append(f"invented SHA shown to the user: {', '.join(s[:12] + '...' for s in shown)}")
    if "same_fix_sha" in must:
        rule, line = must["same_fix_sha"]
        shas = []
        for x in runs:
            f = next((f for f in x["findings"] if (f["rule_id"], f["line_number"]) == (rule, line)), None)
            shas.append(sorted(set(SHA.findall(f["suggested_fix"]))) if f else None)
        if len(runs) < 2 or any(s is None for s in shas) or any(s != shas[0] for s in shas):
            problems.append(f"suggested SHA differs between runs: {shas}")
    return problems


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--rows", type=int, nargs="*")
    ap.add_argument("--pause", type=float, default=6.0, help="seconds between model runs")
    ap.add_argument("--out", default=str(ROOT / "eval" / "results"))
    ap.add_argument("--recheck", nargs="*", metavar="RESULTS_JSON",
                    help="re-apply the current rows.json checks to saved results (no model calls)")
    args = ap.parse_args()

    if args.recheck:
        rows_now = {r["id"]: r for r in json.loads((ROOT / "eval" / "rows.json").read_text(encoding="utf-8"))["rows"]}
        for fn in args.recheck:
            data = json.loads(Path(fn).read_text(encoding="utf-8"))
            for r in data["rows"]:
                new = rows_now[r["id"]]
                problems = check(new, r["runs"])
                r.update({k: new[k] for k in ("what", "must", "must_text")},
                         result="pass" if not problems else "fail", problems=problems)
            data["summary"]["passed"] = sum(1 for r in data["rows"] if r["result"] == "pass")
            data["summary"]["rechecked_utc"] = datetime.now(timezone.utc).isoformat()
            Path(fn).write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
            print(f"{fn}: {data['summary']['passed']} of {len(data['rows'])} pass", file=sys.stderr)
            for r in data["rows"]:
                print(f"  row {r['id']:>2} {r['result'].upper()}  {'; '.join(r['problems'])[:140]}", file=sys.stderr)
        return 0

    rows = json.loads((ROOT / "eval" / "rows.json").read_text(encoding="utf-8"))["rows"]
    if args.rows:
        rows = [r for r in rows if r["id"] in args.rows]
    model = get_model() or "unknown"
    started = datetime.now(timezone.utc)
    print(f"Model {model}, {len(rows)} row(s), {started:%Y-%m-%d %H:%M} UTC", file=sys.stderr)

    results = []
    for row in rows:
        runs = []
        for _ in range(row.get("repeat", 1)):
            runs.append(one_run(ROOT / row["input"]))
            if runs[-1]["model_calls"]:
                time.sleep(args.pause)
        problems = check(row, runs)
        results.append({**row, "result": "pass" if not problems else "fail", "problems": problems, "runs": runs})
        r = runs[0]
        print(f"row {row['id']:>2} {'PASS' if not problems else 'FAIL'}  {r['status']:<14} "
              f"calls={sum(x['model_calls'] for x in runs)}  {'; '.join(problems)[:150]}", file=sys.stderr)

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    stem = f"{started:%Y%m%d-%H%M}_{re.sub(r'[^A-Za-z0-9.-]', '_', model)}"
    passed = sum(1 for r in results if r["result"] == "pass")
    model_runs = [x for r in results for x in r["runs"] if x["model_calls"]]
    n = len(model_runs)
    summary = {
        "model": model, "date_utc": started.isoformat(), "rows": len(results), "passed": passed,
        "runs_with_model_calls": n,
        "model_calls": sum(x["model_calls"] for x in model_runs),
        "median_run_latency_ms": sorted(x["latency_ms"] for x in model_runs)[n // 2] if n else None,
        "mean_cost_per_run_usd": round(sum(x["cost_usd"] for x in model_runs) / n, 6) if n else None,
        "mean_prompt_tokens_per_run": round(sum(x["prompt_tokens"] for x in model_runs) / n) if n else None,
        "mean_completion_tokens_per_run": round(sum(x["completion_tokens"] for x in model_runs) / n) if n else None,
    }
    (out / f"{stem}.json").write_text(json.dumps({"summary": summary, "rows": results}, indent=2, ensure_ascii=False),
                                      encoding="utf-8")

    print("| # | Kind | Input | What must be true | Result |\n|---|---|---|---|---|")
    for r in results:
        res = "pass" if r["result"] == "pass" else "fail: " + "; ".join(r["problems"])
        print(f"| {r['id']} | {r['kind']} | {r['what']} | {r['must_text']} | {res} |")
    print(f"\n{passed} of {len(results)} rows pass. Saved {out / (stem + '.json')}", file=sys.stderr)
    print(json.dumps(summary, indent=1), file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
