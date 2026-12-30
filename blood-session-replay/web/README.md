# Web Assets (`blood-session-replay`) — Stage 08 Scaffold

Stage 09 populates these zero-dependency first-party assets served directly by the Blood server:

- `web/tracker/bsr-tracker.js` — Readable clean-room tracker source (DOM snapshot + MutationObserver delta, throttled mouse/scroll/click, masked-only input events, batched beacon/fetch upload, sampling, consent gate, GPC check).
- `web/tracker/bsr-tracker.min.js` — Minified bundle produced by `scripts/minify_tracker.py` (budget gate: **<= 12 KB raw, <= 4.5 KB gzipped** vs Microsoft Clarity's ~25–28 KB gzipped).
- `web/player/` — Static replay player (`<iframe sandbox="allow-same-origin">` without `allow-scripts`) + Gaussian click/rage/dead heatmap overlay + scroll-depth fold overlay + session search/filter dashboard.
- `web/demo/index.html` — Local synthetic demo page (SaaS landing + password/email/card form + interactive pricing tabs + deliberate dead button + GDPR consent banner) for end-to-end verification.
