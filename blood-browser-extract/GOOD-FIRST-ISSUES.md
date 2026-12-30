# Good First Issues — `blood-browser-extract`

1. **Add `feed` / RSS-link discovery preset**
   - Extract `<link rel="alternate" type="application/rss+xml|application/atom+xml">` entries alongside page metadata with a built-in schema contract.
   - Touch points: `blood_browser_extract/presets.py`, `tests/test_extract.py`.

2. **Add regex pattern validation (`patterns: {field: regex}`) in `validator.py`**
   - Support optional regex matching on extracted string fields (e.g. semantic versions or ISO dates) using stdlib `re`.
   - Touch points: `blood_browser_extract/validator.py`, `tests/test_extract.py`.

3. **Support `--spec` on large HTML (>120 KB) via `ServePool` `/v1/extract`**
   - Automatically route local `--spec` extraction through loopback `blood-browser serve` when cached HTML exceeds safe CLI `argv` length.
   - Touch points: `blood_browser_extract/engine.py`, `tests/test_extract.py`.
