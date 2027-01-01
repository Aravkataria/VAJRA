# app/evals/__main__.py

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from app.evals.runner import run_all_evals, save_eval_report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run VAJRA evaluation suites.")
    parser.add_argument(
        "--suite",
        choices=["all", "repair", "router"],
        default="all",
        help="Which evaluation suite to execute.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Optional path to write the JSON eval report.",
    )
    parser.add_argument(
        "--fail-on-threshold",
        action="store_true",
        help="Exit with non-zero status if any eval threshold gate fails.",
    )
    args = parser.parse_args(argv)

    report = run_all_evals(suite=args.suite)
    if args.output is not None:
        save_eval_report(report, args.output)

    print(json.dumps(report.summary, indent=2))
    if report.gate_failures:
        print("Gate failures:", report.gate_failures, file=sys.stderr)

    if args.fail_on_threshold and not report.passed:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
