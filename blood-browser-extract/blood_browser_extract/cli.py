"""CLI for blood-browser-extract (also wired into `blood-browser-guard extract`)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from blood_browser_extract import __version__
from blood_browser_extract.engine import extract_from_url
from blood_browser_extract.presets import PRESETS


def _load_json_or_file(raw: str) -> dict[str, Any]:
    p = Path(raw)
    text = p.read_text(encoding="utf-8") if p.is_file() else raw
    parsed = json.loads(text)
    if not isinstance(parsed, dict):
        raise ValueError("Expected a JSON object.")
    return parsed


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        prog="blood-browser-extract",
        description="Preset and schema-validated extraction over blood-browser-guard cached HTML.",
    )
    p.add_argument("url", nargs="?", default=None, help="Public URL to extract from.")
    p.add_argument("--list-presets", action="store_true", help="List available built-in presets and exit.")
    p.add_argument("--preset", choices=tuple(PRESETS.keys()), default=None, help="Built-in preset name.")
    p.add_argument("--spec", default=None, help="Custom Blood Browser --spec JSON string or file path (runs locally on cached HTML).")
    p.add_argument("--schema", default=None, help="Custom validation schema JSON string or file path.")
    p.add_argument("--no-validate", action="store_true", help="Skip schema validation.")
    p.add_argument("--profile", default="auto", help="blood-browser-guard fetch profile (default: auto).")
    p.add_argument("--cache-dir", default=None, help="Override blood-browser-guard cache directory.")
    p.add_argument("--no-cache", action="store_true")
    p.add_argument("--refresh", action="store_true")
    p.add_argument("--allow-private", action="store_true")
    p.add_argument("--allow-unsafe", action="store_true")
    p.add_argument("--json", action="store_true", dest="as_json", help="Emit full JSON envelope including validation & receipt.")
    p.add_argument("-V", "--version", action="version", version=f"blood-browser-extract {__version__}")

    args = p.parse_args(argv)

    if args.list_presets:
        if args.as_json:
            print(json.dumps({k: v["description"] for k, v in PRESETS.items()}, indent=2))
        else:
            for name, info in PRESETS.items():
                print(f"{name:<10} {info['description']}")
        return 0

    if not args.url:
        p.print_help(sys.stderr)
        return 2

    spec_obj = None
    schema_obj = None
    try:
        if args.spec:
            spec_obj = _load_json_or_file(args.spec)
        if args.schema:
            schema_obj = _load_json_or_file(args.schema)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"blood-browser-extract: invalid --spec/--schema: {exc}", file=sys.stderr)
        return 2

    try:
        res = extract_from_url(
            args.url,
            preset=args.preset,
            spec=spec_obj,
            schema=schema_obj,
            validate=not args.no_validate,
            profile=args.profile,
            cache_dir=args.cache_dir,
            no_cache=args.no_cache,
            refresh=args.refresh,
            allow_private=args.allow_private,
            allow_unsafe=args.allow_unsafe,
        )
    except Exception as exc:
        if args.as_json:
            print(json.dumps({"ok": False, "error": str(exc)}, indent=2))
        else:
            print(f"blood-browser-extract: error: {exc}", file=sys.stderr)
        return 2

    if args.as_json:
        print(json.dumps(res, indent=2, ensure_ascii=False))
    else:
        if res.get("gate_blocked") or res.get("exit_code") == 2:
            print(f"blood-browser-extract: {res.get('error')}", file=sys.stderr)
        else:
            print(json.dumps(res.get("data"), indent=2, ensure_ascii=False))
            if not res.get("ok"):
                for err in res.get("validation", {}).get("errors") or []:
                    print(f"[VALIDATION ERROR] {err['field']}: {err['message']}", file=sys.stderr)

    return int(res.get("exit_code", 2))


if __name__ == "__main__":
    sys.exit(main())
