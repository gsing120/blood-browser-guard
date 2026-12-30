# Good First Issues — `blood-browser-benchmark`

1. **Add receipt diffing (`blood-browser-benchmark compare baseline.json candidate.json`)**
   - Compare two saved JSON receipts and print p50/p95/`md_bytes` deltas per `(mode, url)` with a regression threshold flag.
   - Touch points: `blood_browser_benchmark/harness.py`, `blood_browser_benchmark/cli.py`, `tests/test_benchmark.py`.

2. **Add literal `--html` startup microbenchmark mode (`--startup-only`)**
   - Measure pure Blood Browser CLI vs `serve --warm-workers` latency on a fixed local HTML fixture with zero network variance to track binary release regressions.
   - Touch points: `blood_browser_benchmark/harness.py`, `blood_browser_benchmark/cli.py`, `tests/test_benchmark.py`.

3. **Add CSV export (`--csv FILE`)**
   - Export benchmark rows to a flat CSV file for spreadsheet or plotting workflows while keeping raw timing columns.
   - Touch points: `blood_browser_benchmark/harness.py`, `blood_browser_benchmark/cli.py`, `tests/test_benchmark.py`.
