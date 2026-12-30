# blood-browser-extract

Preset-driven and schema-validated extraction over single-render [`blood-browser-guard`](../blood-browser-guard/) cached HTML, plus zero-extra-network local `--spec` pass-through to Blood Browser.

Available standalone as `blood-browser-extract` and through `blood-browser-guard extract`.

## Why It Exists

Blood Browser's `render --outputs` does not include `links`, `metadata`, or `tables`, and has no built-in schema validation. `blood-browser-extract` fetches a page **once** via `blood-browser-guard` (inheriting default-on safety gating, proxy hygiene, adaptive profiles, and disk caching), then runs reusable presets or custom Blood Browser `--spec` CSS selectors locally against the cached HTML.

## Built-In Presets (`--list-presets`)

| Preset | Output Summary | Default Validation Contract |
|---|---|---|
| `article` | `title`, `description`, `canonical`, `language`, `headings`, `markdown`, `word_count` | Non-empty `title` & `markdown`, typed `headings` & `word_count` |
| `links` | `count`, `internal_count`, `external_count`, resolved `links` | Required counts + `links` list |
| `metadata` | `title`, `description`, `canonical`, `language`, `author`, `robots`, `open_graph`, `twitter` | Non-empty `title`, `dict` `open_graph` & `twitter` |
| `tables` | Structured tables (`headers`, `rows`, `row_count`) | Required `tables` list + `count` |
| `docs-nav` | `title`, `headings`, `section_count`, `<nav>` (or internal) `nav_links` | Non-empty `title`, typed `headings` & `nav_links` |

Exit codes: `0` valid extraction, `1` schema validation failed (with structured errors), `2` fetch/gate/usage error.

## Worked Example (Public Pages)

```bash
# 1. Extract docs navigation from https://docs.python.org/3/ (1 network render, cached)
PYTHONPATH=blood-browser-extract:blood-browser-guard python3 -m blood_browser_extract \
  https://docs.python.org/3/ --preset docs-nav --profile static --json

# 2. Extract metadata from the SAME cached render (cache_hit: true, <5 ms!)
PYTHONPATH=blood-browser-extract:blood-browser-guard python3 -m blood_browser_extract \
  https://docs.python.org/3/ --preset metadata --profile static --json

# 3. Run a custom CSS --spec locally on cached HTML + custom schema check
PYTHONPATH=blood-browser-extract:blood-browser-guard python3 -m blood_browser_extract \
  https://example.com \
  --spec '{"title":"title","first_paragraph":"p","link":"a"}' \
  --schema '{"required":["title","first_paragraph","link"],"non_empty":["title","first_paragraph"]}' \
  --json
```

## Honest Limits

- Local `--spec` invokes `blood-browser extract --no-js --html ...` on already-rendered HTML and fails clearly if HTML exceeds 120 KB (Linux CLI `argv` limit); for larger pages, use built-in presets or scoped `--selector` fetches.
- Validation is intentionally lightweight stdlib (`required`, `types`, `non_empty`, `min_items`) rather than full JSON Schema Draft 2020-12.
- Public pages only (default-on safety gate blocks private/loopback/file/secret targets).

## Tests

```bash
cd blood-browser-extract && python3 -m unittest discover -s tests -v
```

## Contributing

See [`GOOD-FIRST-ISSUES.md`](GOOD-FIRST-ISSUES.md).

## Licence

MIT. See [`LICENSE`](LICENSE).
