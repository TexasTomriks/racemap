#!/usr/bin/env python3
"""Playwright self-verification for the racemap web UI, and the README screenshots.

    pip install playwright && playwright install chromium
    python web/verify.py

Reuses a server already listening on 127.0.0.1:5005; starts one only if nothing
answers, and then stops the one it started. Exits 1 if any check fails.

Writes:
  docs/screenshots/scan.png       the two images README.md embeds
  docs/screenshots/live_scan.png
  web/screenshots/*.png           a fuller set (gitignored, for local review)

The checks are deliberately tied to defects this UI has actually had, so each one
fails loudly rather than drifting back:

  * the engine a candidate reports must be an engine that ran. The built-in
    matcher used to label itself "coccinelle", so on a host with no spatch every
    finding claimed an engine that was never invoked -- in the same response that
    carried "spatch (Coccinelle) not found on PATH; skipping".
  * the external-rules switch must reflect what the server can reach, not offer a
    run the host cannot perform.
  * the rendered DOM must contain no emoji or box-drawing glyphs: every icon is an
    inline SVG from static/icons.svg, and a stray glyph means one did not load.
  * the theme must start dark without waiting for an OS preference.
  * the footer's cache / known-fix lines must resolve, not sit on their "..."
    placeholder, which is what a failed status fetch looks like.
"""
from __future__ import annotations

import json
import re
import socket
import subprocess
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT / "docs" / "screenshots"
SHOTS = ROOT / "web" / "screenshots"
BASE = "http://127.0.0.1:5005"
HOST, PORT = "127.0.0.1", 5005

# Emoji, arrow and box-drawing ranges. Icons are inline SVG, so any hit is a
# failure; arrows are caught too, because a typed arrow belongs in prose.
GLYPHS = re.compile("[\U0001F300-\U0001FAFF←-⇿─-╿▀-▟☀-➿]")


def _listening() -> bool:
    try:
        with socket.create_connection((HOST, PORT), timeout=0.5):
            return True
    except OSError:
        return False


def _api(path: str, payload=None, form=None):
    """GET, or POST either a JSON payload or a form body.

    /api/scan reads JSON; /api/live-scan reads request.form. Without the form branch the
    single-file check would raise before it could check anything.
    """
    url = BASE + path
    data = None
    headers = {}
    if form is not None:
        data = urllib.parse.urlencode(form).encode()
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    elif payload is not None:
        data = json.dumps(payload).encode()
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers,
                                 method="POST" if data is not None else "GET")
    with urllib.request.urlopen(req, timeout=300) as r:
        return json.loads(r.read().decode("utf-8", "replace"))


def main() -> int:
    from playwright.sync_api import sync_playwright

    DOCS.mkdir(parents=True, exist_ok=True)
    SHOTS.mkdir(parents=True, exist_ok=True)

    srv = None
    reused = _listening()
    # Say which server is under test. A reused one may be running code older than
    # the working tree -- that produced a false failure once, where the engine
    # check fired against a process started before the fix it was checking.
    print("server: %s" % ("reusing the one already on 127.0.0.1:5005 "
                          "(restart it if the tree has changed since)" if reused
                          else "starting a fresh one"))
    if not _listening():
        srv = subprocess.Popen([sys.executable, str(ROOT / "web" / "server.py")],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(60):
            if _listening():
                break
            time.sleep(0.5)
        if not _listening():
            print("server did not come up on %s:%s" % (HOST, PORT))
            srv.terminate()
            return 1

    issues: list[str] = []

    def check(ok, msg):
        if not ok:
            issues.append(msg)
        return ok

    try:
        # ---- server-side truth, so the UI can be compared against it ----------
        tools = {}
        try:
            page_html = urllib.request.urlopen(BASE, timeout=30).read().decode(
                "utf-8", "replace")
            m = re.search(r"tools:\s*(\{.*?\})", page_html)
            tools = json.loads(m.group(1)) if m else {}
        except Exception as exc:                       # noqa: BLE001
            issues.append(f"could not read boot data: {exc}")
        check(bool(tools), "boot data carries no tools block")

        # A scan straight off the API: the engine labels are checked here because
        # this is where a mislabel would reach SARIF/CSV consumers.
        api = _api("/api/scan", {"path": "tests/sample_kernel", "llm": "heuristic",
                                 "kernel_version": "6.12", "patch_gap": True})
        engines = {r.get("engine") for r in (api.get("results") or [])}
        check(engines and engines <= {"builtin", "coccinelle", "semgrep"},
              f"unexpected engine values: {sorted(engines)}")
        if "coccinelle" in engines and not tools.get("spatch"):
            issues.append("candidates claim engine=coccinelle but spatch is absent")
        eng_block = api.get("engines") or {}
        check("warnings" in eng_block,
              "scan response has no engines.warnings block (a skipped engine "
              "would be invisible)")
        api_n = len(api.get("results") or [])

        with sync_playwright() as p:
            b = p.chromium.launch()
            pg = b.new_page(viewport={"width": 1920, "height": 1080})
            pg.goto(BASE, wait_until="domcontentloaded")

            check(pg.locator("#startFrame").count() == 1,
                  "the start page iframe is missing")
            boot = pg.evaluate("window.RM_BOOT || null")
            check(bool(boot and boot.get("engines")), "RM_BOOT.engines missing")
            check(bool(boot and "tools" in boot), "RM_BOOT.tools missing")

            # ---- the landing form, where a first scan is actually launched ----
            # The rule engines switch lived only in the in-app edit bar, which appears
            # after a scan, so a first run could never enable them. Checked here in the
            # iframe, and then checked again by reading the request that leaves the
            # browser: a field present in the form but wired to nothing would pass the
            # first check and fail the second.
            frame = pg.frame_locator("#startFrame")
            any_tool = bool(tools.get("spatch") or tools.get("semgrep"))
            check(frame.locator("#ext").count() == 1,
                  "the landing form has no rule-engines field (#ext)")
            if frame.locator("#ext").count() == 1:
                land_disabled = frame.locator("#ext").is_disabled()
                check(land_disabled == (not any_tool),
                      f"landing #ext disabled={land_disabled} but tools={tools}")


            # The intro plays once per load; RM is the bridge the start page uses.
            pg.evaluate("window.RM && window.RM.go('scan')")
            pg.wait_for_selector("#app:not([hidden])", timeout=30000)
            pg.wait_for_timeout(250)

            theme = pg.evaluate("document.documentElement.dataset.theme")
            check(theme == "dark", f"theme did not start dark (got {theme!r})")

            for sel in ("#ePath", "#runScan", "#ePatch", "#eExt"):
                check(pg.locator(sel).count() == 1, f"scan form is missing {sel}")

            # The switch must agree with the server about what it can run.
            ext_disabled = pg.eval_on_selector("#eExt", "e => e.disabled")
            any_tool = bool(tools.get("spatch") or tools.get("semgrep"))
            check(ext_disabled == (not any_tool),
                  f"#eExt disabled={ext_disabled} but tools={tools}")

            pg.fill("#ePath", "tests/sample_kernel")
            pg.click("#runScan")
            pg.wait_for_selector("#rStats .stat", timeout=180000)
            pg.wait_for_selector("#cList", timeout=60000)
            pg.wait_for_timeout(500)

            rows = pg.eval_on_selector("#cList", "e => e.children.length")
            check(rows > 0, "the candidate list rendered no rows")
            if rows and api_n:
                check(rows <= api_n,
                      f"list shows {rows} rows for {api_n} candidates")

            # Selecting a row has to populate the detail pane; an empty #dTop is
            # what a broken selection looks like.
            pg.eval_on_selector("#cList", "e => e.children[0] && "
                                "e.children[0].querySelector('button,[data-act]') "
                                "? (e.children[0].querySelector('button,[data-act]')"
                                ".click()) : e.children[0].click()")
            pg.wait_for_timeout(600)
            check(bool(pg.eval_on_selector("#dTop", "e => e.textContent.trim()")),
                  "#dTop stayed empty after selecting a candidate")

            # Call graph: d3 is vendored, so nodes must be drawn offline.
            if pg.locator("#graph").count():
                nodes = pg.eval_on_selector("#graph", "e => e.querySelectorAll('*').length")
                check(nodes > 1, "the call graph svg drew nothing")

            foot = pg.eval_on_selector("#foot", "e => e.textContent")
            check("Cache: ..." not in foot and "Known-fix list: ..." not in foot,
                  "footer status lines never resolved past their placeholder")

            body = pg.eval_on_selector("body", "e => e.innerText")
            stray = sorted(set(GLYPHS.findall(body)))
            check(not stray, f"emoji/box glyphs in the rendered DOM: {stray}")

            pg.screenshot(path=str(DOCS / "scan.png"), full_page=False)
            pg.screenshot(path=str(SHOTS / "scan_dark.png"), full_page=False)

            # ---- does the landing field reach the server ----------------------
            # Run last, because it leaves a completed scan behind and the read-only bar
            # that follows one has no #eExt for the earlier checks to inspect. A field
            # present in the form but wired to nothing passes a structural check and
            # fails this one, which is the state it was in.
            any_tool = bool(tools.get("spatch") or tools.get("semgrep"))
            if any_tool and pg.frame_locator("#startFrame").locator("#ext").count() == 1:
                sent = {}

                def _grab(req):
                    if req.url.endswith("/api/scan") and req.method == "POST":
                        try:
                            sent.update(req.post_data_json or {})
                        except Exception:                          # noqa: BLE001
                            pass

                pg.on("request", _grab)
                pg.evaluate("window.RM && window.RM.go('start')")
                pg.wait_for_timeout(600)
                # The landing page animates on scroll and keeps its form out of layout
                # until the scroll reaches it, so a pointer click cannot reach the field.
                # This asserts the data path, not the affordance: set the field, invoke
                # the page's own run handler, and read the request that leaves.
                pg.evaluate(
                    "(() => { const w = document.getElementById('startFrame').contentWindow;"
                    " const d = w.document;"
                    " if (w.rmToForm) w.rmToForm();"
                    " d.getElementById('kpath').value = 'tests/sample_kernel';"
                    " d.getElementById('ext').checked = true;"
                    " d.getElementById('runScan').click(); })()")
                pg.wait_for_selector("#rStats .stat", timeout=180000)
                pg.wait_for_timeout(400)
                pg.remove_listener("request", _grab)
                check(sent.get("external_tools") is True,
                      "ticking the landing rule-engines field did not send "
                      f"external_tools (body keys: {sorted(sent)})")
            elif not any_tool:
                print("note: neither rule engine on PATH, landing send check skipped")

            # ---- driver view, for the README's second image -------------------
            pg.evaluate("window.RM && window.RM.go('driver')")
            pg.wait_for_timeout(400)

            # The single-file endpoint has always read an engine from the form; the
            # browser never sent one, so this view's bar printed a fixed string while
            # every check ran on the heuristic. The control has to exist, and a run
            # through here has to come back with a backend block for the bar to read.
            check(pg.locator("#liveEng").count() == 1,
                  "the single-file view has no triage-engine control (#liveEng)")
            # PRESETS keys are the names the menu shows, not slugs. Wrapped, because a
            # check that raises ends the run and hides every check after it.
            try:
                live_api = _api("/api/live-scan", None,
                                form={"preset": "Vulnerable driver (tls_sw.c)",
                                      "llm": "heuristic"})
            except Exception as exc:                               # noqa: BLE001
                live_api = None
                issues.append(f"/api/live-scan call failed: {exc}")
            if isinstance(live_api, dict):
                check(isinstance(live_api.get("backend"), dict),
                      "/api/live-scan returned no backend block")
                # Not named b: that is the browser object this function closes later,
                # and shadowing it broke the teardown rather than the check.
                bk = live_api.get("backend") or {}
                check(bk.get("effective") == "heuristic",
                      f"live-scan backend.effective={bk.get('effective')!r} for a "
                      "heuristic request")
            try:
                if pg.locator('[data-act="presetMenu"]').count():
                    pg.click('[data-act="presetMenu"]')
                    pg.wait_for_timeout(300)
                    # The menu's first entry is ["", "None"], so taking .first
                    # selects nothing and leaves #runLive disabled. Pick the first
                    # entry that actually carries a preset name.
                    chosen = pg.evaluate(
                        "() => { const b = [...document.querySelectorAll("
                        "'#pop [data-act=\\\"setPreset\\\"]')]"
                        ".find(e => (e.dataset.v || '').length > 0);"
                        " if (b) { b.click(); return b.dataset.v; } return null; }"
                    )
                    print(f"note: driver preset = {chosen!r}")
                    pg.wait_for_timeout(400)
                    if chosen and pg.locator("#runLive").count():
                        pg.wait_for_selector("#runLive:not([disabled])", timeout=15000)
                        pg.click("#runLive")
                        pg.wait_for_selector("#rStats .stat", timeout=180000)
                        pg.wait_for_timeout(600)
            except Exception as exc:                   # noqa: BLE001
                # A screenshot of the input state is still better than one of the
                # previous interface; record why rather than failing the run.
                print(f"note: driver preset run skipped ({exc})")
            pg.screenshot(path=str(DOCS / "live_scan.png"), full_page=False)
            pg.screenshot(path=str(SHOTS / "driver_dark.png"), full_page=False)

            # ---- light theme, for local review --------------------------------
            pg.evaluate("window.RM && window.RM.go('scan')")
            pg.wait_for_timeout(300)
            pg.evaluate("document.documentElement.setAttribute('data-theme','light')")
            pg.wait_for_timeout(300)
            pg.screenshot(path=str(SHOTS / "scan_light.png"), full_page=False)

            b.close()
    finally:
        if srv is not None:
            srv.terminate()

    print("\n=== racemap UI verification ===")
    for name in ("scan.png", "live_scan.png"):
        f = DOCS / name
        print(f"  {name:<16} {f.stat().st_size if f.exists() else 'MISSING':>9} bytes")
    if issues:
        print("ISSUES:")
        for i in issues:
            print("  -", i)
        return 1
    print(f"PASS -- README images in {DOCS}, review set in {SHOTS}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
