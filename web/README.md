# racemap web UI (Flask + vanilla JS)

A single-page front-end over the existing racemap pipeline. The core scanner,
triage, and reporter packages are unchanged -- this is purely a UI layer.

## Run

```bash
pip install flask
python web/server.py          # http://127.0.0.1:5005
```

The CLI (`python main.py scan ...`) continues to work exactly as before; the old
Streamlit app (`src/ui/app.py`) is kept but the Flask UI is primary.

## Endpoints

| Method | Path | Purpose |
|---|---|---|
| GET  | `/`                | SPA |
| POST | `/api/scan`        | `{path, llm, kernel_version, patch_gap, external_tools}` -> ranked candidates, plus `backend` (requested / effective / why it fell back) and `engines` (what was asked for, and every scanner warning) |
| POST | `/api/diff`        | `{old, new}` -> NEW/RESOLVED/PERSISTENT |
| POST | `/api/live-scan`   | multipart `.c` upload or `preset`, with the chosen `llm` |
| GET  | `/api/semgrep/<i>` | export candidate *i* as a Semgrep rule |
| GET  | `/api/source/<i>`  | source lines around candidate *i*, addressed by its index in the last report -- never by a caller-supplied path |
| POST | `/api/update-db`   | refresh patch-gap signature DB |
| GET  | `/api/db-status`   | last DB update |
| GET  | `/api/cache-status`, POST `/api/clear-cache` | triage cache |
| GET  | `/api/patch-gap`   | missing upstream patches from last scan |
| GET  | `/api/export/{json,csv,sarif}` | download last report |

## Notes

* Theme is held in a JS variable -- no `localStorage`. It starts **dark**;
  System and Light are in Settings -> Appearance.
* The external rule engines are opt-in and the page is told which ones the
  server can reach (`RM_BOOT.tools`), so the switch cannot offer a run the host
  cannot perform. A candidate's `engine` is the engine that produced it:
  `builtin`, `coccinelle` or `semgrep`.
* The call graph uses D3 v7.9.0, vendored at `static/d3.min.js` (unmodified
  upstream bundle, not loaded from a CDN) so the graph -- and the "runs
  fully offline" claim -- don't depend on network access. If it's ever
  removed or fails to load for some other reason, the graph falls back to
  a deterministic static SVG, so it always renders.

## Self-verification

`python web/verify.py` drives the UI with Playwright. It reuses a server already
on `127.0.0.1:5005`, or starts and stops its own, and exits non-zero if any check
fails. It must be run where a Chromium browser is available
(`playwright install chromium`).

It writes the two images `README.md` embeds to `docs/screenshots/`, a wider set
to `web/screenshots/` (gitignored), and asserts the invariants this UI has
actually broken before:

* a candidate never reports an engine that did not run -- the built-in matcher
  used to label itself `coccinelle` on hosts with no `spatch`
* the **Rule engines** switch matches what the server can reach
* the scan response carries `engines.warnings`, so a skipped engine is visible
* no emoji or box-drawing glyphs in the rendered DOM: every icon is an inline
  SVG, and a stray glyph means one did not load
* the theme starts dark without waiting for an OS preference
* the footer's cache and known-fix lines resolve past their `...` placeholder
* selecting a candidate fills the detail pane, and the call graph draws nodes
