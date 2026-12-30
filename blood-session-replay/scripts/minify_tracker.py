#!/usr/bin/env python3
"""Zero-dependency local JS minifier and size-budget verifier for bsr-tracker.js.

Asserts CLARITY-PLAN.md Gate C1:
  - bsr-tracker.min.js <= 12,288 bytes (12 KB) uncompressed
  - gzip -9(bsr-tracker.min.js) <= 4,608 bytes (4.5 KB)
"""
import gzip
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC_PATH = os.path.join(ROOT, "web", "tracker", "bsr-tracker.js")
OUT_PATH = os.path.join(ROOT, "web", "tracker", "bsr-tracker.min.js")

MAX_MIN_BYTES = 12_288
MAX_GZIP_BYTES = 4_608


def minify_js(src: str) -> str:
    """Safe token-preserving JS minifier (handles strings, regex literals, comments, whitespace)."""
    out = []
    i = 0
    n = len(src)
    prev_tok = ""

    def is_ident(ch: str) -> bool:
        return ch.isalnum() or ch in ("_", "$")

    while i < n:
        ch = src[i]
        # Single-line comment
        if ch == "/" and i + 1 < n and src[i + 1] == "/":
            i += 2
            while i < n and src[i] != "\n":
                i += 1
            continue
        # Block comment
        if ch == "/" and i + 1 < n and src[i + 1] == "*":
            i += 2
            while i + 1 < n and not (src[i] == "*" and src[i + 1] == "/"):
                i += 1
            i += 2
            continue
        # String literal
        if ch in ('"', "'"):
            q = ch
            buf = [ch]
            i += 1
            while i < n:
                c = src[i]
                buf.append(c)
                i += 1
                if c == "\\" and i < n:
                    buf.append(src[i])
                    i += 1
                elif c == q:
                    break
            tok = "".join(buf)
            out.append(tok)
            prev_tok = tok[-1]
            continue
        # Regex literal heuristic: after (, =, :, ,, !, ?, [, {, ;, return, or start
        if ch == "/" and (not prev_tok or prev_tok in "(=:,!?[{;&|"):
            buf = [ch]
            i += 1
            in_class = False
            while i < n:
                c = src[i]
                buf.append(c)
                i += 1
                if c == "\\" and i < n:
                    buf.append(src[i])
                    i += 1
                elif c == "[":
                    in_class = True
                elif c == "]":
                    in_class = False
                elif c == "/" and not in_class:
                    break
            while i < n and src[i].isalpha():
                buf.append(src[i])
                i += 1
            tok = "".join(buf)
            out.append(tok)
            prev_tok = "r"
            continue
        # Whitespace
        if ch.isspace():
            while i < n and src[i].isspace():
                i += 1
            if i < n and out:
                nxt = src[i]
                # Keep one space only if separating two identifier/number tokens or +/- sequences
                if (is_ident(prev_tok) and is_ident(nxt)) or (prev_tok in "+-" and nxt == prev_tok):
                    out.append(" ")
            continue
        out.append(ch)
        prev_tok = ch
        i += 1

    return "".join(out).strip() + "\n"


def main() -> int:
    with open(SRC_PATH, "r", encoding="utf-8") as f:
        src = f.read()

    minified = minify_js(src)
    with open(OUT_PATH, "w", encoding="utf-8") as f:
        f.write(minified)

    raw_bytes = len(src.encode("utf-8"))
    min_bytes = len(minified.encode("utf-8"))
    gz_bytes = len(gzip.compress(minified.encode("utf-8"), compresslevel=9))

    print(f"bsr-tracker.js:     {raw_bytes} bytes")
    print(f"bsr-tracker.min.js: {min_bytes} bytes (budget <= {MAX_MIN_BYTES})")
    print(f"gzip -9:            {gz_bytes} bytes (budget <= {MAX_GZIP_BYTES})")

    if min_bytes > MAX_MIN_BYTES:
        print(f"FAIL: minified size {min_bytes} exceeds {MAX_MIN_BYTES}", file=sys.stderr)
        return 1
    if gz_bytes > MAX_GZIP_BYTES:
        print(f"FAIL: gzip size {gz_bytes} exceeds {MAX_GZIP_BYTES}", file=sys.stderr)
        return 1
    print("OK: tracker size within budget")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
