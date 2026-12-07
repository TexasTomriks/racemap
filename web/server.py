"""racemap -- Flask web backend.

Thin HTTP layer over the existing scanner / triage / reporter pipeline. No core
logic lives here; every endpoint reuses src.* unchanged. The last scan report is
held module-level so the export endpoints can serialise it.
"""

from __future__ import annotations

import csv
import io
import json
import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from flask import Flask, jsonify, request, send_from_directory, Response, render_template

from src import __version__
from src.env import load_dotenv
from src.models import ScanReport, Verdict
from src.scanner import Scanner, diff_mode, patch_gap as _pg, db_updater
from src.triage import TriagePipeline, LLM_CHOICES
from src.reporter import Reporter
from src.reporter.sarif import to_sarif
from src.reporter.semgrep_exporter import export_yaml, filename_for
from src.ui import live_scan

# Honour a .env in the project root, as the README and the sidebar hint promise.
load_dotenv()

RULES_DIR = ROOT / "rules"
KERNEL_VERSIONS = ["4.9", "5.4", "5.10", "5.15", "5.16", "6.0", "6.1",
                   "6.6", "6.8", "6.9", "6.10", "6.12"]

app = Flask(__name__, template_folder=str(ROOT / "web" / "templates"),
            static_folder=str(ROOT / "web" / "static"))
# /api/live-scan reads an uploaded file fully into memory (f.read()); cap it
# so a large upload can't be used to exhaust memory. 16 MiB comfortably
# covers any single kernel source file.
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024 * 1024

# Module-level last scan (for export endpoints).
LAST_REPORT: ScanReport | None = None


# Optional sandbox for deployments that expose the web UI beyond localhost:
# when set, every scan/diff path must resolve under this directory. Unset by
# default, matching the tool's normal local-dev use (scanning an arbitrary
# kernel tree elsewhere on disk) -- there is no authentication in front of
# these endpoints, so anyone relying on RACEMAP_HOST=0.0.0.0 for more than
# loopback access should set this too.
_ALLOWED_ROOT = os.environ.get("RACEMAP_ROOT")
_ALLOWED_ROOT = Path(_ALLOWED_ROOT).resolve() if _ALLOWED_ROOT else None


def _resolve(path: str) -> Path:
    p = Path(path)
    resolved = p if p.is_absolute() else (ROOT / path)
    if _ALLOWED_ROOT is not None:
        try:
            resolved.resolve().relative_to(_ALLOWED_ROOT)
        except ValueError:
            raise PermissionError(
                f"Path is outside RACEMAP_ROOT ({_ALLOWED_ROOT})"
            )
    return resolved


def _report_json(report: ScanReport) -> dict:
    ranked = report.ranked()
    rows = [Reporter._result_dict(r) for r in ranked]
    races = sum(1 for r in ranked if r.verdict == Verdict.LIKELY_RACE)
    exo = sum(1 for r in ranked if r.verdict == Verdict.LIKELY_SAFE)
    esc = sum(1 for r in ranked if r.candidate.container_escape_potential)
    fpf = sum(1 for r in ranked if r.candidate.caller_lock_held
              or r.candidate.annotation_protected or r.candidate.barrier_protected)
    clean = sum(1 for r in ranked if r.candidate.mitigation_present is True)
    fp = sum(1 for r in ranked if r.candidate.mitigation_present is True
             and r.verdict == Verdict.LIKELY_RACE)
    by_sub: dict[str, dict] = {}
    for r in ranked:
        d = by_sub.setdefault(r.candidate.subsystem or "other",
                              {"likely_race": 0, "likely_safe": 0, "needs_review": 0})
        d[r.verdict.value] = d.get(r.verdict.value, 0) + 1
    return {
        "target": report.target,
        "kernel_version": report.kernel_version,
        "summary": {"candidates": len(ranked), "races": races, "exonerated": exo,
                    "escape": esc, "fp_filtered": fpf,
                    "fp_rate": round(fp / clean * 100, 1) if clean else 0.0},
        "by_subsystem": by_sub,
        "results": rows,
    }


def _effective_backend(requested: str, results, pipeline) -> dict:
    """Report which triage backend actually produced the verdicts.

    The selected backend always falls back to the offline heuristic when it is
    unavailable (no API key / no local Ollama). Surfacing this prevents silent
    fallback confusion in the UI.
    """
    models = {(r.model or "") for r in results}
    fell_back = bool(pipeline.warnings) or any("fallback" in m for m in models)
    effective = "heuristic" if (requested != "heuristic" and fell_back) else requested
    if requested == "heuristic":
        note = "offline heuristic backend"
    elif fell_back:
        reason = pipeline.warnings[0] if pipeline.warnings else \
            f"{requested} unavailable"
        note = f"{requested} unavailable -- fell back to heuristic ({reason})"
    else:
        note = f"ran on {requested}"
    return {"requested": requested, "effective": effective,
            "fell_back": fell_back, "note": note}


def _backend_from_results(requested: str, results) -> dict:
    """The same report as _effective_backend, derived from the verdicts alone.

    The single-file path does not hold the pipeline, but every result carries the
    model string the pipeline stamped on it, and a fallback is written into that
    string as "<engine> (fallback: heuristic)". Reading the report off the results
    avoids a second source of truth that could disagree with the first.
    """
    models = sorted({(getattr(r, "model", "") or "") for r in results} - {""})
    fell_back = any("fallback" in m for m in models)
    effective = "heuristic" if (requested != "heuristic" and fell_back) else requested
    if requested == "heuristic":
        note = "offline heuristic backend"
    elif fell_back:
        note = f"{requested} unavailable, fell back to heuristic"
    elif models:
        note = "ran on " + ", ".join(models)
    else:
        note = f"ran on {requested}"
    return {"requested": requested, "effective": effective,
            "fell_back": fell_back, "note": note, "models": models}


def _engine_status() -> dict:
    """Display-only: which triage engines look usable right now, so the UI can
    grey out the ones that would only fall back. Reads the same environment
    keys the backends read; no endpoint or JSON payload is changed."""
    import socket

    def _ollama_up() -> bool:
        try:
            with socket.create_connection(("127.0.0.1", 11434), timeout=0.12):
                return True
        except OSError:
            return False

    def _key(*names) -> bool:
        return any(os.environ.get(n) for n in names)

    status = {
        "heuristic": (True, "Ready"),
        "auto": (True, "First ready engine"),
        "anthropic": (_key("ANTHROPIC_API_KEY"), None),
        "openai": (_key("OPENAI_API_KEY"), None),
        "gemini": (_key("GEMINI_API_KEY", "GOOGLE_API_KEY"), None),
    }
    up = _ollama_up()
    status["ollama"] = (up, "Ready" if up else "Not running")
    return {k: {"ready": ok, "note": note or ("Ready" if ok else "No key in .env")}
            for k, (ok, note) in status.items()}


def _tool_status() -> dict:
    """Display-only: which external rule engines are on PATH.

    The shipped Coccinelle and Semgrep rules are opt-in, and Coccinelle has no
    Windows build, so a switch that offers them without saying which one is
    actually reachable would promise a scan the host cannot run. Same checks the
    scanner itself uses, so the UI and the scan agree.
    """
    import shutil

    return {"spatch": bool(shutil.which("spatch")),
            "semgrep": bool(shutil.which("semgrep"))}


# --------------------------------------------------------------------------- #
@app.route("/")
def index():
    return render_template("index.html", version=__version__,
                           llm_choices=LLM_CHOICES,
                           engine_status=_engine_status(),
                           tool_status=_tool_status(),
                           kernel_versions=KERNEL_VERSIONS,
                           presets=list(live_scan.PRESETS.keys()))


@app.route("/api/scan", methods=["POST"])
def api_scan():
    global LAST_REPORT
    data = request.get_json(force=True, silent=True) or {}
    path = (data.get("path") or "tests/sample_kernel").strip()
    llm = data.get("llm") or "heuristic"
    kver = (data.get("kernel_version") or "").strip()
    if not kver:
        return jsonify({"error": "Kernel version is required."}), 400
    patch_gap = bool(data.get("patch_gap", True))
    subs = data.get("subsystems") or None
    # The shipped Coccinelle/Semgrep rules are opt-in (the CLI's --external-tools).
    # Without this the browser could only ever reach the built-in matcher, which is a
    # different and weaker detector than the one the rule set represents.
    external_tools = bool(data.get("external_tools", False))

    try:
        target = _resolve(path)
    except PermissionError as exc:
        return jsonify({"error": str(exc)}), 403
    if not target.exists():
        return jsonify({"error": f"Path not found: {path}"}), 400
    try:
        scanner = Scanner(rules_dir=RULES_DIR, subsystems=subs, git_cross_ref=True,
                          external_tools=external_tools)
        cands = scanner.scan(target)
        if patch_gap:
            _pg.apply_all(cands, target)
        # Cache only the offline heuristic; for a selected LLM backend we run it
        # live so the *effective* backend (and any fallback) is reported honestly
        # rather than masked by a candidate-keyed cache entry.
        pipeline = TriagePipeline(backend=llm, cache_enabled=(llm == "heuristic"))
        results = pipeline.triage(cands)
        report = ScanReport(target=str(target), kernel_version=kver,
                            subsystems=subs or [], candidates_found=len(cands),
                            results=results)
    except Exception as exc:  # pragma: no cover
        return jsonify({"error": f"Scan failed: {exc}"}), 500
    LAST_REPORT = report
    out = _report_json(report)
    out["backend"] = _effective_backend(llm, results, pipeline)
    # The scanner's own warnings never reached the browser, so a skipped engine looked
    # exactly like a clean scan that happened to find less: "spatch (Coccinelle) not
    # found on PATH; skipping" and "semgrep failed: ..." were both invisible. Report
    # them next to what was actually asked for, so the two can be told apart.
    out["engines"] = {"external_tools_requested": external_tools,
                      "warnings": list(scanner.warnings)}
    return jsonify(out)


@app.route("/api/diff", methods=["POST"])
def api_diff():
    data = request.get_json(force=True, silent=True) or {}
    old, new = data.get("old", ""), data.get("new", "")
    try:
        old_p, new_p = _resolve(old), _resolve(new)
    except PermissionError as exc:
        return jsonify({"error": str(exc)}), 403
    if not old_p.exists() or not new_p.exists():
        return jsonify({"error": "Both paths must exist."}), 400
    entries = diff_mode.compare(old_p, new_p, RULES_DIR)
    counts = diff_mode.summary(entries)
    return jsonify({
        "summary": {"new": counts[diff_mode.NEW], "resolved": counts[diff_mode.RESOLVED],
                    "persistent": counts[diff_mode.PERSISTENT]},
        "results": [{"file": e.file, "line": e.line, "pattern": e.pattern,
                     "status": e.status, "score": e.score, "cve_id": e.cve_id}
                    for e in entries],
    })


@app.route("/api/live-scan", methods=["POST"])
def api_live_scan():
    global LAST_REPORT
    preset = (request.form.get("preset") or "").strip()
    origin = None
    if "file" in request.files and request.files["file"].filename:
        f = request.files["file"]
        source = f.read().decode("utf-8", errors="ignore")
        # Basename only: the browser supplies this string and it becomes the
        # report's target, which other endpoints read back.
        name = Path(f.filename).name
    elif preset and preset in live_scan.PRESETS:
        source = live_scan.preset_source(preset)
        # Keep the fixture path, not just the basename: a preset is a bundled
        # fixture and /api/source resolves it against that path.
        origin = live_scan.PRESETS[preset]
        name = Path(origin).name
    else:
        return jsonify({"error": "Choose a preset or upload a .c file."}), 400
    # Honour the engine the caller picked. This path used to be hardcoded to the
    # heuristic, so choosing Ollama in the UI and then scanning a single driver
    # silently produced heuristic verdicts.
    llm = (request.form.get("llm") or "heuristic").strip()
    if llm not in LLM_CHOICES:
        llm = "heuristic"
    report, secs = live_scan.scan_source(source, name, patch_gap=True,
                                         origin=origin, backend=llm)
    LAST_REPORT = report
    out = _report_json(report)
    out["filename"] = name
    out["elapsed_ms"] = round(secs * 1000, 1)
    # Which engine actually ran, on the same terms the tree scan reports it.
    out["backend"] = _backend_from_results(llm, report.ranked())
    return jsonify(out)


@app.route("/api/semgrep/<int:idx>")
def api_semgrep(idx: int):
    if LAST_REPORT is None:
        return jsonify({"error": "No scan yet."}), 400
    ranked = LAST_REPORT.ranked()
    if idx < 0 or idx >= len(ranked):
        return jsonify({"error": "Index out of range."}), 400
    c = ranked[idx].candidate
    return Response(export_yaml(c), mimetype="text/yaml",
                    headers={"Content-Disposition": f"attachment; filename={filename_for(c)}"})


@app.route("/api/source/<int:idx>")
def api_source(idx: int):
    """Read-only: the source lines around one candidate of the last report.

    Addressed by the candidate's index in the ranked report (same as
    /api/semgrep/<idx>), never by a caller-supplied path. The file must lie
    inside the tree that was scanned, or be one of the bundled demo presets;
    for an uploaded file nothing is read from disk (the report's target is then
    just the upload's file name, which the client controls).
    """
    if LAST_REPORT is None:
        return jsonify({"error": "No scan yet."}), 400
    ranked = LAST_REPORT.ranked()
    if idx < 0 or idx >= len(ranked):
        return jsonify({"error": "Index out of range."}), 400
    c = ranked[idx].candidate
    ctx = min(max(request.args.get("context", 2, type=int) or 0, 0), 80)
    unavailable = (jsonify({"error": "Source file is not available on this machine."}), 404)
    target = Path(LAST_REPORT.target)
    if not target.is_absolute():
        target = ROOT / target
    path = None
    try:
        if target.is_dir():
            root = target.resolve()
            rel = Path(c.file)
            for cand in ([rel] if rel.is_absolute() else [root / rel, root.parent / rel]):
                p = cand.resolve()
                if p.is_file() and root in p.parents:
                    path = p
                    break
        else:
            presets = {(ROOT / v).resolve() for v in live_scan.PRESETS.values()}
            p = target.resolve()
            if p in presets and p.is_file():
                path = p
    except OSError:
        return unavailable
    if path is None:
        return unavailable
    try:
        text = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return unavailable
    lines = text.splitlines()
    start = max(1, c.line - ctx)
    end = min(len(lines), c.line + ctx)
    chunk = lines[start - 1:end]
    return jsonify({"line": c.line, "start": start, "total": len(lines), "lines": chunk})


@app.route("/api/update-db", methods=["POST"])
def api_update_db():
    # source/requests/unchanged are part of the answer, not debug detail: the same
    # button either reads a local clone and makes no request at all, or goes to the
    # GitHub API, and the UI used to claim the second unconditionally.
    result = db_updater.fetch_latest_signatures(
        source=(request.form.get("source") or request.args.get("source") or "auto"))
    db_updater.update_local_db(result)
    audit = result.get("audit") or {}
    return jsonify({"updated": result["updated"], "new": result.get("new", 0),
                    "timestamp": result["timestamp"], "errors": result.get("errors", []),
                    "source": result.get("source"), "requests": result.get("requests", 0),
                    "unchanged": bool(result.get("unchanged")),
                    "note": result.get("note", ""), "leads": result.get("leads", 0),
                    # Shipped signatures that do not fire after the fix and stay
                    # silent before it cannot tell patched from unpatched code.
                    "weak_signatures": sorted(k for k, v in audit.items()
                                              if not v.get("discriminates"))})


@app.route("/api/db-status")
def api_db_status():
    info = db_updater.last_update_info()
    return jsonify({"last_updated": info["timestamp"], "age_days": info["age_days"]})


@app.route("/api/cache-status")
def api_cache_status():
    from src.triage.cache import TriageCache, DEFAULT_DB
    cache = TriageCache()
    n = cache._conn.execute("SELECT COUNT(*) FROM triage_cache").fetchone()[0]
    return jsonify({"count": n, "path": str(DEFAULT_DB)})


@app.route("/api/clear-cache", methods=["POST"])
def api_clear_cache():
    from src.triage.cache import TriageCache
    return jsonify({"cleared": TriageCache().clear()})


@app.route("/api/patch-gap")
def api_patch_gap():
    if LAST_REPORT is None:
        return jsonify({"missing": []})
    cands = [r.candidate for r in LAST_REPORT.results]
    missing = _pg.missing_patches(cands)
    return jsonify({"missing": missing})


# -- exports ---------------------------------------------------------------- #
@app.route("/api/export/json")
def export_json():
    if LAST_REPORT is None:
        return jsonify({"error": "No scan yet."}), 400
    payload = {"target": LAST_REPORT.target, "kernel_version": LAST_REPORT.kernel_version,
               "results": [Reporter._result_dict(r) for r in LAST_REPORT.ranked()]}
    return Response(json.dumps(payload, indent=2), mimetype="application/json",
                    headers={"Content-Disposition": "attachment; filename=racemap_report.json"})


@app.route("/api/export/csv")
def export_csv():
    if LAST_REPORT is None:
        return jsonify({"error": "No scan yet."}), 400
    buf = io.StringIO()
    rows = [{"file": r.candidate.file, "line": r.candidate.line,
             "pattern": r.candidate.pattern_name, "verdict": r.verdict.value,
             "score": r.score, "cve": r.candidate.cve_id or "",
             "escape": r.candidate.container_escape_potential}
            for r in LAST_REPORT.ranked()]
    if rows:
        w = csv.DictWriter(buf, fieldnames=list(rows[0].keys()))
        w.writeheader(); w.writerows(rows)
    return Response(buf.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": "attachment; filename=racemap_report.csv"})


@app.route("/api/export/sarif")
def export_sarif():
    if LAST_REPORT is None:
        return jsonify({"error": "No scan yet."}), 400
    return Response(json.dumps(to_sarif(LAST_REPORT), indent=2), mimetype="application/json",
                    headers={"Content-Disposition": "attachment; filename=scan.sarif"})


@app.route("/static/<path:p>")
def static_files(p):
    return send_from_directory(app.static_folder, p)


if __name__ == "__main__":
    # Defaults to loopback-only for safety on a bare-metal / local run. Inside
    # Docker, RACEMAP_HOST=0.0.0.0 is required for the -p 5005:5005 port
    # mapping to actually reach the process (binding to 127.0.0.1 inside the
    # container is only reachable from within the container's own netns).
    host = os.environ.get("RACEMAP_HOST", "127.0.0.1")
    app.run(host=host, port=5005, debug=False)
