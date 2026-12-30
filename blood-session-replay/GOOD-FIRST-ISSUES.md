# Good First Issues — `blood-session-replay`

Concrete, self-contained improvements after v1 lands (local workspace only; nothing published without approval):

1. **Streaming Canvas & CSS Font/Image Snapshot Fidelity**
   - Extend the `bsr/v1` snapshot serializer to optionally inline small same-origin `<style>` rules and SVG icons cleanly while keeping minified tracker gzip size <= 4.5 KB and preserving `<iframe sandbox="allow-same-origin">` (no `allow-scripts`).
2. **Configurable Retention Pruner (`blood-session-replay prune --older-than-days N`)**
   - Add an explicit CLI subcommand that removes session `.bsr` logs older than `N` days and compacts `index.jsonl` atomically (keeping `--retention-days 0` forever as the immutable default).
3. **Device / Viewport Segmentation for Heatmaps**
   - Split `/v1/heatmaps/click` and `/v1/heatmaps/scroll` by viewport bucket (`mobile < 768`, `tablet 768..1023`, `desktop >= 1024`) with a UI filter toggle in the dashboard.
4. **Rage-Click & Dead-Click Threshold Tuning via Config Flags**
   - Expose `--rage-clicks`, `--rage-window-ms`, `--rage-radius-px`, and `--dead-wait-ms` CLI options wired into `blood_replay_core.frustration.Config` with unit tests.
5. **Custom Funnel Builder UI & Exportable Markdown Report**
   - Add an interactive funnel step editor in `web/player/` backed by `POST /v1/funnels` and a one-click Markdown/JSON export button for bug reports.
6. **Optional Shadow DOM Traversal in Tracker**
   - Traverse open Shadow DOM roots (`el.shadowRoot`) in `bsr-tracker.js` with full masking parity and a synthetic Web Components test fixture.
