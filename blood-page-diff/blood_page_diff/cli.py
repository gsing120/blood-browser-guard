"""CLI for blood-page-diff (also wired into `blood-browser-guard diff`)."""

from __future__ import annotations

import argparse
import json
import sys

from blood_page_diff import __version__
from blood_page_diff.store import SnapshotStore, _canonical_url, check_url, diff_snapshots, take_snapshot


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        prog="blood-page-diff",
        description="Fetch, snapshot with SHA-256 provenance, diff, and alert on public web page changes.",
    )
    p.add_argument("-V", "--version", action="version", version=f"blood-page-diff {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    # snapshot
    ps = sub.add_parser("snapshot", help="Fetch URL via blood-browser-guard and save an immutable provenance snapshot.")
    ps.add_argument("url")
    ps.add_argument("--store", required=True, help="Directory for snapshot store.")
    ps.add_argument("--profile", default="auto", help="blood-browser-guard fetch profile (default: auto).")
    ps.add_argument("--allow-private", action="store_true")
    ps.add_argument("--allow-unsafe", action="store_true")
    ps.add_argument("--json", action="store_true", dest="as_json")

    # diff
    pd = sub.add_parser("diff", help="Diff two stored snapshots for URL.")
    pd.add_argument("url")
    pd.add_argument("--store", required=True)
    pd.add_argument("--from", dest="from_id", default=None, help="Source snapshot ID (default: previous).")
    pd.add_argument("--to", dest="to_id", default=None, help="Target snapshot ID (default: latest).")
    pd.add_argument("--field", choices=("markdown", "text"), default="markdown")
    pd.add_argument("--normalize", action="store_true", help="Normalize whitespace and ISO timestamps.")
    pd.add_argument("--json", action="store_true", dest="as_json")

    # check
    pc = sub.add_parser("check", help="Take new snapshot and diff against latest prior snapshot.")
    pc.add_argument("url")
    pc.add_argument("--store", required=True)
    pc.add_argument("--profile", default="auto")
    pc.add_argument("--field", choices=("markdown", "text"), default="markdown")
    pc.add_argument("--normalize", action="store_true")
    pc.add_argument("--init", action="store_true", help="Initialize baseline if no prior snapshot exists.")
    pc.add_argument("--allow-private", action="store_true")
    pc.add_argument("--allow-unsafe", action="store_true")
    pc.add_argument("--json", action="store_true", dest="as_json")

    # history
    ph = sub.add_parser("history", help="List stored snapshots with timestamps and SHA-256 hashes.")
    ph.add_argument("url")
    ph.add_argument("--store", required=True)
    ph.add_argument("--json", action="store_true", dest="as_json")

    args = p.parse_args(argv)
    store = SnapshotStore(args.store)

    if args.command == "snapshot":
        res = take_snapshot(
            args.url,
            store=store,
            profile=args.profile,
            allow_private=args.allow_private,
            allow_unsafe=args.allow_unsafe,
        )
        if args.as_json:
            print(json.dumps(res, indent=2))
        elif res["ok"]:
            s = res["snapshot"]
            print(f"snapshot: {s['id']}  status={s['status']}  md_sha256={s['markdown_sha256'][:16]}  url={s['url']}")
        else:
            print(f"blood-page-diff snapshot error: {res.get('error')}", file=sys.stderr)
        return int(res.get("exit_code", 0))

    if args.command == "diff":
        try:
            res = diff_snapshots(
                args.url,
                store=store,
                from_id=args.from_id,
                to_id=args.to_id,
                field=args.field,
                normalize=args.normalize,
            )
        except (ValueError, FileNotFoundError) as exc:
            if args.as_json:
                print(json.dumps({"ok": False, "error": str(exc)}, indent=2))
            else:
                print(f"blood-page-diff diff error: {exc}", file=sys.stderr)
            return 2
        if args.as_json:
            print(json.dumps(res, indent=2))
        else:
            if res["changed"]:
                print(res["unified_diff"], end="")
            else:
                print(f"unchanged ({res['from_id']} -> {res['to_id']}, sha256={res['to_sha256'][:16]})")
        return 1 if res["changed"] else 0

    if args.command == "check":
        res = check_url(
            args.url,
            store=store,
            profile=args.profile,
            field=args.field,
            normalize=args.normalize,
            init=args.init,
            allow_private=args.allow_private,
            allow_unsafe=args.allow_unsafe,
        )
        if args.as_json:
            print(json.dumps(res, indent=2))
        else:
            st = res.get("status")
            if st == "initialized":
                s = res["snapshot"]
                print(f"initialized baseline: {s['id']}  md_sha256={s['markdown_sha256'][:16]}")
            elif st == "unchanged":
                d = res["diff"]
                print(f"unchanged: {d['from_id']} -> {d['to_id']}  sha256={d['to_sha256'][:16]}")
            elif st == "changed":
                d = res["diff"]
                print(
                    f"CHANGED: +{d['lines_added']} -{d['lines_removed']} "
                    f"({d['from_sha256'][:12]} -> {d['to_sha256'][:12]})"
                )
                print(d["unified_diff"], end="")
            else:
                print(f"blood-page-diff check error: {res.get('error')}", file=sys.stderr)
        return int(res.get("exit_code", 2))

    # history
    canonical = _canonical_url(args.url)
    snaps = store.list_snapshots(canonical)
    if args.as_json:
        print(json.dumps({"url": canonical, "count": len(snaps), "snapshots": snaps}, indent=2))
    else:
        for s in snaps:
            print(
                f"{s['id']}  {s['fetched_at_utc']}  status={s['status']}  "
                f"profile={s['profile']}  md_sha256={s['markdown_sha256'][:16]}"
            )
    return 0


if __name__ == "__main__":
    sys.exit(main())
