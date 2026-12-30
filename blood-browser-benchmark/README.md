# blood-browser-benchmark

Repeatable same-URL benchmark harness for [Blood Browser](https://github.com/context-dot-dev/blood-browser) and [`blood-browser-guard`](../blood-browser-guard/) — preserves raw arrays, `p50`/`p95`, `md_bytes` trade-offs, and 5-command output sprawl ratios.

Runs **100% standalone** on Python 3.9+ stdlib as `blood-browser-benchmark` (benchmarking raw CLI and warm `serve` even without `blood-browser-guard`), and automatically adds `blood-browser-guard` profile cold/cached and multi-output sprawl rows when `blood-browser-guard` is importable. Also wired into `blood-browser-guard benchmark`.

## Honest Reporting Rules

Every `blood-browser-benchmark` receipt enforces:
- **Same URLs, same machine, same egress proxy** across every mode.
- **Raw arrays preserved** (`raw_wall_ms`) alongside `min`, `p50`, `p95`, and `max` — never cherry-picked single runs.
- **End-to-end cached timing:** cached repeat timings measure the full `fetch_urls` call (including safety gate + canonicalization + key hashing + disk read), not just `cache.get()`.
- **Trade-offs visible:** median `md_bytes`, `timeouts`, `errors`, and Blood Browser `notes` are reported next to latency so JS/CSS content differences (e.g., `static` profile skipping JS or CSS `display:none`) are never hidden behind a speedup number.
- **Public pages only:** fails closed on loopback/private/file/secret URLs by default.

## Worked Example (Public Pages)

```bash
# Run repeatable benchmark on https://example.com and https://docs.python.org/3/
PYTHONPATH=blood-browser-benchmark:blood-browser-guard python3 -m blood_browser_benchmark \
  --urls https://example.com https://docs.python.org/3/ \
  --runs 3 \
  --profiles static,auto \
  --compare-sprawl \
  --out receipts/stage4-benchmark.json

# Or via the flagship CLI:
PYTHONPATH=blood-browser-guard:blood-browser-benchmark python3 -m blood_browser_guard benchmark \
  --urls https://example.com --runs 2 --markdown
```

See the independently verified Stage 4 receipt in [`../receipts/stage4-benchmark.json`](../receipts/stage4-benchmark.json).

## Honest Limits

- Network RTT, remote server variance, and egress proxy latency dominate cold fetches (~700–3,000 ms on public pages). `serve` saves ~3–4 ms of process exec overhead per call, not hundreds of milliseconds on single network requests.
- Cached repeats (`<15 ms`) measure local safety gate + disk read + JSON parse and only apply to identical canonical URL + render options within TTL.

## Tests

```bash
cd blood-browser-benchmark && python3 -m unittest discover -s tests -v
```

## Contributing

See [`GOOD-FIRST-ISSUES.md`](GOOD-FIRST-ISSUES.md).

## Licence

MIT. See [`LICENSE`](LICENSE).
