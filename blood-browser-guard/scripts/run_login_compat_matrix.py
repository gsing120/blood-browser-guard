#!/usr/bin/env python3
"""Repeatable public/synthetic login compatibility matrix runner.

Runs strictly against local synthetic auth servers and public echo/test endpoints
(`httpbin.org`, `example.com`). Zero real accounts, zero secret values in output.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from blood_browser_guard.compat_matrix import format_compat_markdown, run_compat_matrix


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        description="Run Blood Browser persistent login compatibility matrix (synthetic + public test sites only)."
    )
    p.add_argument("--synthetic-only", action="store_true", help="Run local synthetic cases only.")
    p.add_argument("--public-only", action="store_true", help="Run public test-site cases only.")
    p.add_argument("--output", default=None, help="Write JSON matrix receipt to FILE.")
    p.add_argument("--markdown", action="store_true", help="Print Markdown table to stdout.")
    args = p.parse_args(argv)

    include_synthetic = not args.public_only
    include_public = not args.synthetic_only
    report = run_compat_matrix(
        include_synthetic=include_synthetic,
        include_public=include_public,
    )

    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    if args.markdown:
        print(format_compat_markdown(report))
    else:
        print(json.dumps(report, indent=2))

    counts = (report.get("summary") or {}).get("counts") or {}
    return 0 if int(counts.get("FAIL", 0)) == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
