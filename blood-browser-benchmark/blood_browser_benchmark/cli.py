"""Standalone CLI for blood-browser-benchmark (also wired into `blood-browser-guard benchmark`)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from blood_browser_benchmark import __version__
from blood_browser_benchmark.harness import DEFAULT_URLS, format_markdown, run_benchmark


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        prog="blood-browser-benchmark",
        description="Repeatable same-URL benchmark harness for Blood Browser and blood-browser-guard.",
    )
    p.add_argument("--urls", nargs="+", default=list(DEFAULT_URLS), help="Public URLs to benchmark.")
    p.add_argument("--runs", type=int, default=3, help="Number of iterations per mode/URL (default 3).")
    p.add_argument(
        "--profiles",
        default="static,auto",
        help="Comma-separated blood-browser-guard profiles to benchmark (default: static,auto).",
    )
    p.add_argument("--compare-sprawl", action="store_true", help="Compare 5 separate commands vs 1 multi-output render.")
    p.add_argument("--skip-serve", action="store_true", help="Skip raw `blood-browser serve` benchmark.")
    p.add_argument("--skip-guard", action="store_true", help="Skip blood-browser-guard cold/cached benchmarks (raw engine only).")
    p.add_argument("--allow-private", action="store_true", help="Explicitly allow private/loopback benchmark targets.")
    p.add_argument("--json", action="store_true", dest="as_json", help="Print JSON report to stdout.")
    p.add_argument("--markdown", action="store_true", dest="as_md", help="Print Markdown report to stdout.")
    p.add_argument("--out", default=None, help="Write JSON report to FILE.")
    p.add_argument("-V", "--version", action="version", version=f"blood-browser-benchmark {__version__}")

    args = p.parse_args(argv)
    if args.runs < 1:
        print("blood-browser-benchmark: --runs must be >= 1", file=sys.stderr)
        return 2

    profiles = [x.strip() for x in args.profiles.split(",") if x.strip()]

    try:
        report = run_benchmark(
            urls=args.urls,
            runs=args.runs,
            profiles=profiles,
            compare_sprawl=args.compare_sprawl,
            skip_serve=args.skip_serve,
            skip_guard=args.skip_guard,
            allow_private=args.allow_private,
        )
    except ValueError as exc:
        print(f"blood-browser-benchmark: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:
        print(f"blood-browser-benchmark: error: {exc}", file=sys.stderr)
        return 2

    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    if args.as_json:
        print(json.dumps(report, indent=2))
    else:
        print(format_markdown(report))

    return 0


if __name__ == "__main__":
    sys.exit(main())
