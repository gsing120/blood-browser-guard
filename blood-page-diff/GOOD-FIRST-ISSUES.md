# Good First Issues — `blood-page-diff`

1. **Add batch watch list command (`blood-page-diff check-all urls.txt --store DIR`)**
   - Check a file of public URLs in one invocation, reusing `blood-browser-guard` concurrency and reporting a combined JSON summary of changed/unchanged/errored targets.
   - Touch points: `blood_page_diff/store.py`, `blood_page_diff/cli.py`, `tests/test_page_diff.py`.

2. **Add retention pruning (`blood-page-diff prune URL --store DIR --keep N`)**
   - Keep the latest `N` snapshots per URL and garbage-collect unreferenced blobs safely.
   - Touch points: `blood_page_diff/store.py`, `blood_page_diff/cli.py`, `tests/test_page_diff.py`.

3. **Add `--selector` passthrough for scoped monitoring**
   - Forward `--selector` to `blood-browser-guard` so callers can monitor a single element (e.g. `main` or `#changelog`) instead of the full page.
   - Touch points: `blood_page_diff/store.py`, `blood_page_diff/cli.py`, `tests/test_page_diff.py`.
