#!/usr/bin/env python3
"""main.py - review one GitHub Actions workflow file, no UI.

    python main.py <workflow.yml>

The LAST line on stdout is the status: ok, invalid_output, refused or error.
Exit 0 for ok, 1 for the other three, 2 when the input is rejected before any
model call. Messages for the developer go to stderr; on any status other
than ok, nothing from the model is printed.
"""

from __future__ import annotations

import sys

from reviewer.pipeline import InputRejected, run
from reviewer.report import to_text


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: python main.py <workflow.yml>", file=sys.stderr)
        return 2
    try:
        result = run(argv[1])
    except InputRejected as exc:
        print(f"Not processed: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:  # noqa: BLE001 - a bug must end with a status, not a traceback
        print(f"Internal error: {type(exc).__name__}: {exc}", file=sys.stderr)
        print("error")
        return 1

    if result.status == "ok":
        print(to_text(result.output))
        print("ok")
        return 0

    print(f"No result ({result.status}): {result.message}. "
          f"{len(result.hits)} rule hit(s) were found but not reviewed.", file=sys.stderr)
    print(result.status)
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
