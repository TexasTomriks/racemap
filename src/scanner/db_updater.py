"""Patch-signature DB updater: one bulk pass, then incremental.

What this refreshes. The patch-gap check asks "does this file already contain the
upstream fix?" and answers it with a regex per tracked CVE. Those regexes are the
only thing worth updating, and the way to derive one honestly is to read the
*added lines* of the commit that fixed the bug.

Why the source changed. The previous version asked the GitHub commits API for the
50 newest commits of torvalds/linux, once per tracked CVE, and grepped their
messages for the CVE id. Three measurements retired that design:

  1. Over 798,455 commits of local Linux history, 452 mention a CVE id at all
     (0.057%). CVE-2022-0847 -- Dirty Pipe, the headline entry in the built-in
     list -- is mentioned by none of them, and its actual fix commit
     ("lib/iov_iter: initialize \"flags\" in new pipe_buffer") carries zero CVE
     lines in its message. POS control for the same command: 13,346 commits
     mention "Linux", 22 mention "pipe_buffer". So the grep works and the corpus
     simply does not hold the data. No fetch strategy rescues that.
  2. The commits *list* endpoint does not carry per-file patches at all, so
     _signature_from_commit() always fell through to the built-in value. Even a
     message hit could not change a signature.
  3. 50 commits is roughly two days of mainline. A fix from 2022 was never in
     the window being searched.

So the CVE -> commit edge is curated (CVE_FIX_SUBJECTS below), and the part that
can be automated -- turning that commit into a signature -- is what this module
does. The anchor is the commit *subject*, not a sha: a sha identifies one commit
in one tree, while the subject resolves in mainline, in stable, and in a distro
fork alike. Measured: the Dirty Pipe subject resolves to 3 commits in the local
clone (mainline plus two backports) and the same text would resolve in any of
them.

Transport. Two sources, both bulk-once-then-incremental:

  local-git  Reads a local clone. A full-history resolve runs once; the clone's
             HEAD is recorded, and a later run with the same HEAD does no work at
             all. When HEAD has moved, only the CVEs still unresolved are looked
             at, over the new range. Zero requests, ever.
  github     One paginated bulk pass over the commit list, with the ETag of the
             first page stored. A later run sends If-None-Match first: an
             unchanged head answers 304 with no body and the pass stops there.
             All tracked CVEs are matched in a single walk instead of one request
             each, and a matched commit costs one extra request for its patch --
             per match, not per tracked CVE.

The local DB lives at ~/.racemap/patch_db.json and is considered fresh for 7 days.
Every failure path keeps the built-in signatures and records the reason.
"""

from __future__ import annotations

import datetime
import json
import os
import re
import subprocess
from pathlib import Path
from typing import Iterable, Optional

DB_PATH = Path.home() / ".racemap" / "patch_db.json"
TTL_DAYS = 7
GITHUB_COMMITS = "https://api.github.com/repos/torvalds/linux/commits"
GITHUB_PAGES = 5          # bulk pass depth, 100 commits per page
GITHUB_PER_PAGE = 100

# Canonical built-in signatures (single source of truth; patch_gap imports these).
BUILTIN_SIGNATURES: dict[str, str] = {
    "CVE-2022-0847": r"buf->flags\s*=\s*0",          # Dirty Pipe: flags zero-init
    "CVE-2022-2590": r"\bvma_lookup\b",              # mmap race: VMA re-validate
    "ctx->iv": r"memcpy\s*\([^;]*ctx->iv",           # algif: per-request IV snapshot
    "ctx->info": r"memcpy\s*\([^;]*ctx->info",
    "pipe->bufs[].page": r"\bpipe_buf_get\b",        # splice: take a page ref
    "req->imu": r"\bunpin_user_page\b",              # io_uring: unpin after copy
    "gup pages": r"\bset_page_dirty\b",              # vmsplice: dirty + put
    "skb_shared_info": r"\bskb_unshare\b",           # zerocopy: unshare before write
}

# CVEs we try to refresh from upstream.
CVES = [k for k in BUILTIN_SIGNATURES if k.startswith("CVE-")]

# The curated edge: CVE -> the subject line of the upstream commit that fixed it.
# A subject rather than a sha, because a sha names one commit in one tree while the
# subject resolves in mainline, stable and forks alike. Entries without a subject
# fall back to a CVE-id message grep, which is all the old code ever did.
CVE_FIX_SUBJECTS: dict[str, str] = {
    "CVE-2022-0847": 'lib/iov_iter: initialize "flags" in new pipe_buffer',
    "CVE-2022-2590": "mm/gup: fix FOLL_FORCE COW security issue and remove FOLL_COW",
}


def _now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _age_days(ts: str) -> Optional[float]:
    try:
        t = datetime.datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ").replace(
            tzinfo=datetime.timezone.utc)
        return (datetime.datetime.now(datetime.timezone.utc) - t).total_seconds() / 86400
    except Exception:
        return None


# -- signature derivation ---------------------------------------------------

_IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]{3,}")

# Keywords and plain types carry no fix-specific information, so they are never a
# signature however often a diff adds them.
_NOISE = {"return", "static", "const", "void", "unsigned", "struct", "else", "while",
          "break", "continue", "goto", "sizeof", "true", "false", "NULL", "bool",
          "long", "char", "int", "inline", "case", "switch", "default", "size_t",
          "flags", "page", "vma", "pte", "addr", "args", "data", "size", "len"}


def _line_regex(line: str) -> str:
    """Escape an added line into a whitespace-tolerant regex.

    Reflowing is the most likely way a line drifts between trees, so runs of
    whitespace become \\s*. Measured: 'buf->flags = 0' comes out as
    buf\\->flags\\s*=\\s*0, which is the hand-written signature for CVE-2022-0847
    character for character apart from a harmless escaped hyphen.
    """
    return r"\s*".join(re.escape(tok) for tok in line.split())


def _candidates_from_patch(patch: str) -> list[tuple[str, str]]:
    """Ordered (regex, why) candidates derived from a unified diff's added lines.

    Identifiers come first because a new function or macro name survives
    reformatting, and a whole line is the fallback for a fix that introduces no
    new name -- which is exactly the Dirty Pipe case, where every identifier on
    the added line already existed in the file.

    Comment-only added lines are skipped. They produced a measured false
    candidate ('Maybe', absent before the fix and present twice after) that would
    have passed the gate while carrying no information about the fix at all.
    """
    idents: list[tuple[str, str]] = []
    lines: list[tuple[str, str]] = []
    seen: set[str] = set()
    for raw in (patch or "").splitlines():
        if not raw.startswith("+") or raw.startswith("+++"):
            continue
        body = raw[1:]
        stripped = body.strip()
        if stripped.startswith(("*", "//", "/*")) or not stripped:
            continue
        for m in _IDENT.finditer(body):
            w = m.group(0)
            if w in _NOISE or re.escape(w) in seen:
                continue
            seen.add(re.escape(w))
            idents.append((re.escape(w), f"new identifier {w}"))
        s = stripped.rstrip(";")
        if 6 <= len(s) <= 60:
            rx = _line_regex(s)
            if rx not in seen:
                seen.add(rx)
                lines.append((rx, f"added line {s!r}"))
    return idents + lines


def _gate_counts(repo: Path, sha: str, files: Iterable[str], rx: str) -> tuple[int, int]:
    """(hits before the fix, hits after the fix) summed over the touched files.

    This is the predicate patch_gap relies on, stated as its own docstring does:
    "a unique code signature that is present once the upstream patch is applied".
    A signature that already fires BEFORE the fix makes an unpatched file look
    patched, which clears patch_missing and removes 0.15 from the risk score --
    a silent suppression, the worst direction for this check to fail in.
    """
    nb = na = 0
    try:
        pat = re.compile(rx)
    except re.error:
        return (1, 0)        # an uncompilable candidate must never be adopted
    for f in files:
        try:
            after = _git(repo, "show", f"{sha}:{f}", timeout=60)
            before = _git(repo, "show", f"{sha}^:{f}", timeout=60)
        except Exception:
            continue
        nb += len(pat.findall(before))
        na += len(pat.findall(after))
    return nb, na


def _touched_files(repo: Path, sha: str) -> list[str]:
    try:
        out = _git(repo, "show", "--format=", "--name-only", sha)
    except Exception:
        return []
    return [f for f in out.split() if f.endswith((".c", ".h"))]


def _derive_gated(repo: Path, sha: str, cve: str) -> Optional[dict]:
    """Derive a signature and adopt it only if it discriminates. Measured, not assumed.

    Returns a record with the chosen regex and its before/after counts, or None
    when no candidate passes -- in which case the built-in is kept and the reason
    is reported, because no signature is better than one that hides findings.
    """
    files = _touched_files(repo, sha)
    if not files:
        return None
    patch = _patch_local(repo, sha)
    for rx, why in _candidates_from_patch(patch):
        nb, na = _gate_counts(repo, sha, files, rx)
        if nb == 0 and na >= 1:
            return {"signature": rx, "why": why, "before": nb, "after": na,
                    "files": files[:6]}
    return None


def _signature_from_patch(patch: str, cve: str) -> Optional[str]:
    """Ungated derivation, kept only for the github source and for tests.

    Returns the first candidate without checking whether it discriminates, which
    is why the local source does not use it: measured on the two tracked CVEs the
    first candidate was 'flags' (11 hits before the fix, 13 after) and
    'FOLL_FORCE' (14 before, 16 after). Both would mark unpatched code patched.
    """
    cands = _candidates_from_patch(patch)
    return cands[0][0] if cands else BUILTIN_SIGNATURES.get(cve)


def _signature_from_commit(commit: dict, cve: str) -> Optional[str]:
    """Derive a signature from a GitHub commit object's files, else the built-in.

    Kept for the github source and for callers that already hold a commit object.
    Note that the commits *list* endpoint omits "files"; only the single-commit
    endpoint carries them, which is why the github source fetches the matched
    commit separately.
    """
    for f in commit.get("files", []) or []:
        sig = _signature_from_patch(f.get("patch", "") or "", cve)
        if sig and sig != BUILTIN_SIGNATURES.get(cve):
            return sig
    return BUILTIN_SIGNATURES.get(cve)


# -- local git source -------------------------------------------------------

def kernel_git_dir(explicit: Optional[str] = None) -> Optional[Path]:
    """The local kernel clone to resolve fix commits in, or None.

    Taken from the argument, else $RACEMAP_KERNEL_GIT. Never hardcoded: the path
    differs per machine and a literal one would carry a username into the repo.
    """
    cand = explicit or os.environ.get("RACEMAP_KERNEL_GIT") or ""
    if not cand:
        return None
    p = Path(cand).expanduser()
    return p if (p / ".git").exists() or (p / "HEAD").exists() else None


def _git(repo: Path, *args: str, timeout: int = 120) -> str:
    out = subprocess.run(["git", "-C", str(repo), *args], capture_output=True,
                         text=True, timeout=timeout, errors="replace")
    if out.returncode != 0:
        raise RuntimeError((out.stderr or "git failed").strip().splitlines()[0][:200])
    return out.stdout


def _resolve_local(repo: Path, cve: str, rev_range: Optional[str]) -> Optional[tuple]:
    """Find (sha, subject) for one CVE in a local clone.

    Tries the curated subject first because that is the only anchor that exists
    for a fix whose message never names the CVE. ``rev_range`` narrows an
    incremental run to the commits that arrived since the last pass.
    """
    scope = [rev_range] if rev_range else ["HEAD"]
    subject = CVE_FIX_SUBJECTS.get(cve)
    attempts = []
    if subject:
        attempts.append(["--fixed-strings", f"--grep={subject}"])
    attempts.append([f"--grep={cve}"])
    for extra in attempts:
        try:
            # --no-merges is load-bearing, not hygiene. A merge that pulls the fix
            # in quotes the subject in its own message and carries a later date, so
            # it sorts ahead of the fix under -n 1 -- measured for CVE-2022-2590,
            # where the subject resolves to the merge 95607ad99b5a and the fix
            # 5535be309971 in that order. `git show` on a merge prints no diff by
            # default, so the signature would silently come back empty.
            out = _git(repo, "log", "--format=%H%x1f%s", "-n", "1", "--no-merges",
                       *extra, *scope)
        except Exception:
            continue
        line = out.strip().splitlines()[0] if out.strip() else ""
        if line and "\x1f" in line:
            sha, subj = line.split("\x1f", 1)
            return sha, subj
    return None


def _patch_local(repo: Path, sha: str) -> str:
    try:
        return _git(repo, "show", "--format=", "--unified=0", sha)
    except Exception:
        return ""


def _fetch_local(repo: Path, cached: dict, result: dict) -> dict:
    """Bulk-once / incremental resolve against a local clone. No network at all."""
    head = _git(repo, "rev-parse", "HEAD").strip()
    prev_head = (cached.get("clone_head") or "").strip()
    resolved = dict(cached.get("resolved") or {})
    audit: dict = {}
    result["source"] = "local-git"
    result["clone_head"] = head
    result["requests"] = 0

    if prev_head == head and all(c in resolved for c in CVES):
        # Nothing moved and nothing is missing: an incremental run with no work is
        # the correct outcome, and saying so is better than reporting a refresh.
        result["unchanged"] = True
        result["note"] = f"clone HEAD unchanged ({head[:12]}); nothing to resolve"
        # The bookmarks have to be handed back even on a no-op run: update_local_db
        # writes only the keys it is given, so leaving them out would make a
        # successful no-op erase the record that makes the NEXT run incremental.
        result["resolved"] = resolved
        for cve, rec in resolved.items():
            if rec.get("signature"):
                result["signatures"][cve] = rec["signature"]
        return result

    # Only the still-unresolved CVEs are looked at, and when HEAD merely moved we
    # look at the new range only.
    rev_range = f"{prev_head}..{head}" if prev_head and prev_head != head else None
    for cve in CVES:
        if cve in resolved and resolved[cve].get("signature") and prev_head:
            result["signatures"][cve] = resolved[cve]["signature"]
            continue
        found = _resolve_local(repo, cve, rev_range)
        if not found and rev_range:
            found = _resolve_local(repo, cve, None)   # first full pass for this CVE
        if not found:
            result["errors"].append(f"{cve}: local clone has no commit for it")
            continue
        sha, subj = found

        # What the built-in signature scores on the same gate. Reported whether or
        # not a replacement is adopted, because a shipped signature that does not
        # discriminate is a defect in its own right: measured, \bvma_lookup\b for
        # CVE-2022-2590 reads 2 hits before the fix and 2 after in mm.h, 0 and 0 in
        # gup.c, so patch_missing for it tracks nothing about the patch.
        files = _touched_files(repo, sha)
        builtin = BUILTIN_SIGNATURES.get(cve)
        if builtin and files:
            nb, na = _gate_counts(repo, sha, files, builtin)
            audit[cve] = {"signature": builtin, "before": nb, "after": na,
                          "discriminates": bool(nb == 0 and na >= 1),
                          "fix": sha[:12]}

        rec = _derive_gated(repo, sha, cve)
        if not rec:
            # No candidate discriminated, so the built-in stays. Keeping a signature
            # that cannot tell patched from unpatched would clear patch_missing on
            # unpatched files, which suppresses findings instead of producing them.
            result["errors"].append(
                f"{cve}: {sha[:12]} yielded no signature that fires after the fix "
                "and not before; built-in kept")
            continue
        was = cve in resolved
        resolved[cve] = {"sha": sha, "subject": subj, "signature": rec["signature"],
                         "why": rec["why"], "gate_before": rec["before"],
                         "gate_after": rec["after"], "files": rec["files"]}
        result["signatures"][cve] = rec["signature"]
        if was or cve in BUILTIN_SIGNATURES:
            result["updated"] += 1
        else:
            result["new"] += 1
    result["resolved"] = resolved
    result["audit"] = audit
    return result


# -- github source ----------------------------------------------------------

def _fetch_github(cached: dict, result: dict) -> dict:
    """One bulk paginated pass, then incremental via ETag + a known newest sha.

    Request budget: 1 when the head has not moved (304, empty body), otherwise at
    most GITHUB_PAGES plus one per *matched* CVE. The old code spent one full
    request per tracked CVE every time and could not use any of them.
    """
    result["source"] = "github"
    result["requests"] = 0
    try:
        import requests
    except Exception as exc:
        result["errors"].append(f"requests unavailable: {exc}")
        return result

    hdrs = {"Accept": "application/vnd.github+json"}
    etag = (cached.get("etag") or "") if cached.get("source") == "github" else ""
    known = (cached.get("newest_sha") or "") if cached.get("source") == "github" else ""
    resolved = dict(cached.get("resolved") or {})
    session = requests.Session()

    if etag:
        try:
            probe = session.get(GITHUB_COMMITS,
                                params={"per_page": 1},
                                headers={**hdrs, "If-None-Match": etag}, timeout=15)
            result["requests"] += 1
            if probe.status_code == 304:
                result["unchanged"] = True
                result["note"] = "304 Not Modified; no commits downloaded"
                result["etag"] = etag
                result["newest_sha"] = known
                result["resolved"] = resolved
                for cve, rec in resolved.items():
                    if rec.get("signature"):
                        result["signatures"][cve] = rec["signature"]
                return result
        except Exception as exc:
            result["errors"].append(f"etag probe: {exc}")

    commits: list[dict] = []
    new_etag = ""
    try:
        for page in range(1, GITHUB_PAGES + 1):
            resp = session.get(GITHUB_COMMITS,
                               params={"per_page": GITHUB_PER_PAGE, "page": page},
                               headers=hdrs, timeout=20)
            result["requests"] += 1
            resp.raise_for_status()
            batch = resp.json() or []
            if page == 1:
                new_etag = resp.headers.get("ETag", "") if hasattr(resp, "headers") else ""
            hit_known = False
            for c in batch:
                if known and c.get("sha") == known:
                    hit_known = True
                    break
                commits.append(c)
            if hit_known or len(batch) < GITHUB_PER_PAGE:
                break
    except Exception as exc:
        result["errors"].append(f"bulk pass: {exc}")

    result["etag"] = new_etag or etag
    result["downloaded_commits"] = len(commits)
    if commits and commits[0].get("sha"):
        result["newest_sha"] = commits[0]["sha"]
    else:
        result["newest_sha"] = known

    # One walk for every tracked CVE, instead of one request for each.
    for cve in CVES:
        match = None
        for c in commits:
            if cve in ((c.get("commit") or {}).get("message", "") or ""):
                match = c
                break
        if not match:
            continue
        sig = None
        sha = match.get("sha") or ""
        if sha:
            # The list response has no patches; the single-commit endpoint does.
            try:
                one = session.get(f"{GITHUB_COMMITS}/{sha}", headers=hdrs, timeout=20)
                result["requests"] += 1
                one.raise_for_status()
                sig = _signature_from_commit(one.json() or {}, cve)
            except Exception as exc:
                result["errors"].append(f"{cve}: patch fetch: {exc}")
        sig = sig or _signature_from_commit(match, cve)
        if not sig:
            continue
        # Recorded as a LEAD, never adopted. Deciding whether a signature
        # discriminates needs the file before and after the fix, and this source
        # has neither; adopting an ungated candidate is how the check would come to
        # mark unpatched code patched. Measured on the two tracked CVEs, the
        # ungated pick was 'flags' (11 hits before the fix, 13 after) and
        # 'FOLL_FORCE' (14 before, 16 after) -- both would do exactly that.
        resolved[cve] = {"sha": sha,
                         "subject": ((match.get("commit") or {}).get("message", "")
                                     or "").splitlines()[:1][0] if match else "",
                         "candidate_signature": sig, "adopted": False,
                         "why_not": "ungated: needs a local clone to test the fix "
                                    "boundary"}
        result["leads"] = result.get("leads", 0) + 1
    result["resolved"] = resolved
    if result.get("leads"):
        result["note"] = (f"{result['leads']} commit lead(s) recorded; signatures "
                          "unchanged until a local clone can gate them "
                          "(RACEMAP_KERNEL_GIT)")
    return result


# -- public entry point -----------------------------------------------------

def fetch_latest_signatures(source: str = "auto",
                            kernel_git: Optional[str] = None) -> dict:
    """Refresh the tracked signatures, bulk once and incrementally after.

    ``source`` is ``"local-git"``, ``"github"`` or ``"auto"``. Auto prefers the
    local clone when one is configured, because it needs no requests and can see
    the whole history rather than the newest page.

    Returns ``{"updated": N, "new": M, "errors": [...], "timestamp": ISO,
    "signatures": {...}, "source": ..., "requests": K, ...}``. Always a valid
    structure; on any failure the built-in signatures are preserved and the
    reason is recorded.
    """
    result: dict = {"updated": 0, "new": 0, "errors": [], "timestamp": _now_iso(),
                    "signatures": dict(BUILTIN_SIGNATURES), "requests": 0,
                    "unchanged": False}
    cached = _load_db_raw()
    repo = kernel_git_dir(kernel_git)

    if source == "auto":
        source = "local-git" if repo else "github"
    if source == "local-git":
        if not repo:
            result["source"] = "local-git"
            result["errors"].append(
                "no local kernel clone: set RACEMAP_KERNEL_GIT to a clone path")
            return result
        try:
            return _fetch_local(repo, cached, result)
        except Exception as exc:
            result["source"] = "local-git"
            result["errors"].append(f"local git: {exc}")
            return result
    return _fetch_github(cached, result)


def _load_db_raw() -> dict:
    try:
        if DB_PATH.exists():
            data = json.loads(DB_PATH.read_text())
            return data if isinstance(data, dict) else {}
    except Exception:
        pass
    return {}


def update_local_db(result: dict) -> Path:
    """Persist refreshed signatures plus the incremental bookmarks."""
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "timestamp": result.get("timestamp", _now_iso()),
        "signatures": result.get("signatures", dict(BUILTIN_SIGNATURES)),
        "source": result.get("source", ""),
    }
    # Bookmarks are what make the next run incremental, so they are part of the
    # record rather than run-local state.
    for k in ("clone_head", "etag", "newest_sha", "resolved"):
        if result.get(k):
            payload[k] = result[k]
    DB_PATH.write_text(json.dumps(payload, indent=2))
    return DB_PATH


def get_db() -> dict:
    """Return the local DB if present and fresh (<7 days); else the built-in DB."""
    try:
        if DB_PATH.exists():
            data = json.loads(DB_PATH.read_text())
            ts = data.get("timestamp")
            age = _age_days(ts) if ts else None
            sigs = data.get("signatures")
            if age is not None and age < TTL_DAYS and isinstance(sigs, dict) and sigs:
                return sigs
    except Exception:
        pass
    return dict(BUILTIN_SIGNATURES)


def last_update_info() -> dict:
    """Metadata for the UI: timestamp, age in days, source and resolved count."""
    try:
        if DB_PATH.exists():
            data = json.loads(DB_PATH.read_text())
            ts = data.get("timestamp")
            return {"timestamp": ts, "age_days": _age_days(ts) if ts else None,
                    "source": data.get("source") or None,
                    "resolved": len(data.get("resolved") or {})}
    except Exception:
        pass
    return {"timestamp": None, "age_days": None, "source": None, "resolved": 0}
