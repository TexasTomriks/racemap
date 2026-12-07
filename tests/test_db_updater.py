"""Patch-DB updater tests: the discrimination gate, and bulk-then-incremental.

The github path is mocked. The local-git path runs against a real repository built
in a temp dir, because what is under test is a property of commits -- a signature
must fire on the file after the fix and stay silent before it -- and a mocked git
would only prove the mock agrees with itself.

Two of these tests are negative controls. A gate that is never exercised by a
candidate it must REJECT looks exactly like a gate that is not there, so one test
hands it a token that is present before the fix and requires the built-in to
survive untouched.
"""

import json
import shutil
import subprocess
from unittest import mock

import pytest

from src.scanner import db_updater

HAVE_GIT = shutil.which("git") is not None
needs_git = pytest.mark.skipif(not HAVE_GIT, reason="git not on PATH")


# -- helpers ----------------------------------------------------------------

def _fake_commits(messages_with_files):
    """Build a fake GitHub commits-list response."""
    commits = []
    for i, (msg, patch) in enumerate(messages_with_files):
        c = {"commit": {"message": msg}, "sha": f"{i:040x}"}
        if patch is not None:
            c["files"] = [{"patch": patch}]
        commits.append(c)
    return commits


def _resp(json_data, status=200, headers=None):
    r = mock.MagicMock()
    r.status_code = status
    r.raise_for_status.return_value = None
    r.json.return_value = json_data
    r.headers = headers or {}
    return r


def _fake_requests(response):
    fake = mock.MagicMock()
    fake.Session.return_value.get.return_value = response
    fake.get.return_value = response
    return fake


def _git(repo, *args):
    out = subprocess.run(["git", "-C", str(repo), *args], capture_output=True,
                         text=True)
    assert out.returncode == 0, out.stderr
    return out.stdout


def _make_repo(tmp_path, before_text, after_text, subject):
    """A repository with one file and one commit that changes it."""
    repo = tmp_path / "tree"
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main")
    _git(repo, "config", "user.email", "t@example.invalid")
    _git(repo, "config", "user.name", "t")
    src = repo / "drv.c"
    src.write_text(before_text, newline="\n")
    _git(repo, "add", "drv.c")
    _git(repo, "commit", "-q", "-m", "initial")
    src.write_text(after_text, newline="\n")
    _git(repo, "add", "drv.c")
    _git(repo, "commit", "-q", "-m", subject)
    return repo


# -- github source ----------------------------------------------------------

@mock.patch("src.scanner.db_updater.DB_PATH")
def test_github_records_leads_but_never_adopts(mock_db, monkeypatch):
    """A match over the API is a lead, not a signature.

    Whether a candidate discriminates can only be decided against the file before
    and after the fix, which this source does not have. Measured on the two
    tracked CVEs, the ungated pick was 'flags' (11 hits before the real fix, 13
    after) and 'FOLL_FORCE' (14 before, 16 after): adopting either would mark
    unpatched code patched and clear patch_missing.
    """
    commits = _fake_commits([(f"net: fix {c}", "@@\n+\tnew_helper();\n")
                             for c in db_updater.CVES])
    monkeypatch.setitem(__import__("sys").modules, "requests",
                        _fake_requests(_resp(commits)))

    result = db_updater.fetch_latest_signatures(source="github")
    assert set(result.keys()) >= {"updated", "new", "errors", "timestamp",
                                 "signatures", "requests", "source"}
    assert result["source"] == "github"
    assert result["leads"] == len(db_updater.CVES)
    assert result["updated"] == 0
    # The built-ins are untouched, which is the whole point of not adopting.
    assert result["signatures"] == db_updater.BUILTIN_SIGNATURES
    for cve in db_updater.CVES:
        assert result["resolved"][cve]["adopted"] is False


@mock.patch("src.scanner.db_updater.DB_PATH")
def test_github_request_count_is_bounded(mock_db, monkeypatch):
    """One walk for all CVEs, not one request each."""
    commits = _fake_commits([("unrelated commit", None)])
    monkeypatch.setitem(__import__("sys").modules, "requests",
                        _fake_requests(_resp(commits)))
    result = db_updater.fetch_latest_signatures(source="github")
    # A short page ends the bulk pass, so a tree with nothing to match costs one
    # request in total -- the old code spent one per tracked CVE every run.
    assert result["requests"] == 1


def test_github_incremental_stops_on_304(tmp_path, monkeypatch):
    """A stored ETag turns an unchanged head into a single bodyless request."""
    db = tmp_path / "patch_db.json"
    monkeypatch.setattr(db_updater, "DB_PATH", db)
    db.write_text(json.dumps({
        "timestamp": db_updater._now_iso(), "source": "github",
        "signatures": dict(db_updater.BUILTIN_SIGNATURES),
        "etag": 'W/"abc"', "newest_sha": "deadbeef",
        "resolved": {"CVE-2022-0847": {"signature": r"x\s*=\s*1"}},
    }))
    monkeypatch.setitem(__import__("sys").modules, "requests",
                        _fake_requests(_resp([], status=304)))
    result = db_updater.fetch_latest_signatures(source="github")
    assert result["unchanged"] is True
    assert result["requests"] == 1
    assert "304" in result["note"]
    # A no-op must not lose the bookmarks that make the NEXT run incremental.
    db_updater.update_local_db(result)
    assert json.loads(db.read_text())["etag"] == 'W/"abc"'


def test_github_graceful_on_network_error(tmp_path, monkeypatch):
    monkeypatch.setattr(db_updater, "DB_PATH", tmp_path / "nope.json")
    fake = mock.MagicMock()
    fake.Session.return_value.get.side_effect = Exception("no network")
    monkeypatch.setitem(__import__("sys").modules, "requests", fake)
    result = db_updater.fetch_latest_signatures(source="github")
    assert result["updated"] == 0
    assert result["errors"]                       # error recorded, no crash
    assert result["signatures"] == db_updater.BUILTIN_SIGNATURES


# -- local git source -------------------------------------------------------

@needs_git
def test_local_adopts_only_a_discriminating_signature(tmp_path, monkeypatch):
    repo = _make_repo(
        tmp_path,
        "void f(void)\n{\n\tint flags = 0;\n}\n",
        "void f(void)\n{\n\tint flags = 0;\n\tcan_change_pte_writable();\n}\n",
        "mm: add can_change_pte_writable")
    monkeypatch.setattr(db_updater, "DB_PATH", tmp_path / "db.json")
    monkeypatch.setitem(db_updater.CVE_FIX_SUBJECTS, "CVE-2022-0847",
                        "mm: add can_change_pte_writable")
    result = db_updater.fetch_latest_signatures(source="local-git",
                                                kernel_git=str(repo))
    assert result["source"] == "local-git"
    assert result["requests"] == 0                 # never goes online
    rec = result["resolved"]["CVE-2022-0847"]
    assert rec["gate_before"] == 0 and rec["gate_after"] >= 1
    assert "can_change_pte_writable" in rec["signature"]
    assert result["signatures"]["CVE-2022-0847"] == rec["signature"]


@needs_git
def test_local_rejects_a_token_present_before_the_fix(tmp_path, monkeypatch):
    """NEGATIVE CONTROL: the gate must refuse a candidate that already fires.

    The fix here adds a line whose only identifier, `already_there`, is in the
    file before the change too, so every candidate derived from it fails the
    gate. The built-in signature has to survive and the reason has to be stated:
    adopting it would clear patch_missing on unpatched files.
    """
    before = "void f(void)\n{\n\talready_there();\n}\n"
    after = "void f(void)\n{\n\talready_there();\n\talready_there();\n}\n"
    repo = _make_repo(tmp_path, before, after, "drv: call it twice")
    monkeypatch.setattr(db_updater, "DB_PATH", tmp_path / "db.json")
    monkeypatch.setitem(db_updater.CVE_FIX_SUBJECTS, "CVE-2022-0847",
                        "drv: call it twice")
    result = db_updater.fetch_latest_signatures(source="local-git",
                                                kernel_git=str(repo))
    assert "CVE-2022-0847" not in (result.get("resolved") or {})
    assert result["signatures"]["CVE-2022-0847"] == \
        db_updater.BUILTIN_SIGNATURES["CVE-2022-0847"]
    assert any("no signature that fires after the fix" in e
               for e in result["errors"])


@needs_git
def test_local_audits_the_shipped_signature(tmp_path, monkeypatch):
    """The built-in is scored on the same gate, adopted or not."""
    repo = _make_repo(
        tmp_path,
        "void f(void)\n{\n\tint x;\n}\n",
        "void f(void)\n{\n\tint x;\n\tbrand_new_guard();\n}\n",
        "drv: add brand_new_guard")
    monkeypatch.setattr(db_updater, "DB_PATH", tmp_path / "db.json")
    monkeypatch.setitem(db_updater.CVE_FIX_SUBJECTS, "CVE-2022-0847",
                        "drv: add brand_new_guard")
    result = db_updater.fetch_latest_signatures(source="local-git",
                                                kernel_git=str(repo))
    a = result["audit"]["CVE-2022-0847"]
    # buf->flags = 0 appears in neither version of this synthetic file, so the
    # shipped signature cannot discriminate here and the audit must say so.
    assert a["discriminates"] is False
    assert a["before"] == 0 and a["after"] == 0


@needs_git
def test_local_second_run_is_a_no_op(tmp_path, monkeypatch):
    repo = _make_repo(
        tmp_path,
        "void f(void)\n{\n\tint x;\n}\n",
        "void f(void)\n{\n\tint x;\n\tbrand_new_guard();\n}\n",
        "drv: add brand_new_guard")
    db = tmp_path / "db.json"
    monkeypatch.setattr(db_updater, "DB_PATH", db)
    monkeypatch.setitem(db_updater.CVE_FIX_SUBJECTS, "CVE-2022-0847",
                        "drv: add brand_new_guard")
    monkeypatch.setattr(db_updater, "CVES", ["CVE-2022-0847"])
    first = db_updater.fetch_latest_signatures(source="local-git",
                                               kernel_git=str(repo))
    db_updater.update_local_db(first)
    second = db_updater.fetch_latest_signatures(source="local-git",
                                                kernel_git=str(repo))
    assert second["unchanged"] is True
    assert second["requests"] == 0
    assert second["updated"] == 0
    db_updater.update_local_db(second)
    stored = json.loads(db.read_text())
    assert stored["resolved"]["CVE-2022-0847"]["signature"]
    assert stored["clone_head"] == first["clone_head"]


def test_local_without_a_clone_is_reported(tmp_path, monkeypatch):
    """NEGATIVE CONTROL: a missing clone is an error, not a silent success."""
    monkeypatch.setattr(db_updater, "DB_PATH", tmp_path / "db.json")
    monkeypatch.delenv("RACEMAP_KERNEL_GIT", raising=False)
    result = db_updater.fetch_latest_signatures(source="local-git",
                                                kernel_git=str(tmp_path / "none"))
    assert result["errors"]
    assert result["signatures"] == db_updater.BUILTIN_SIGNATURES


# -- gate and derivation internals -----------------------------------------

def test_line_regex_is_whitespace_tolerant():
    rx = db_updater._line_regex("buf->flags = 0")
    import re
    assert re.search(rx, "buf->flags=0")
    assert re.search(rx, "\tbuf->flags   =  0;")


def test_candidates_skip_comment_only_lines():
    """'Maybe' passed the gate on the real Dirty COW fix purely from a comment."""
    patch = "@@\n+\t/* Maybe we should warn here */\n+\treal_call();\n"
    cands = [why for _, why in db_updater._candidates_from_patch(patch)]
    assert not any("Maybe" in w for w in cands)
    assert any("real_call" in w for w in cands)


# -- persistence ------------------------------------------------------------

def test_update_local_db_writes_json(tmp_path, monkeypatch):
    db = tmp_path / "patch_db.json"
    monkeypatch.setattr(db_updater, "DB_PATH", db)
    result = {"timestamp": db_updater._now_iso(),
              "signatures": {"CVE-2022-0847": r"buf->flags\s*=\s*0"}}
    db_updater.update_local_db(result)
    data = json.loads(db.read_text())
    assert data["signatures"]["CVE-2022-0847"] == r"buf->flags\s*=\s*0"
    assert "timestamp" in data


def test_get_db_returns_local_when_fresh(tmp_path, monkeypatch):
    db = tmp_path / "patch_db.json"
    monkeypatch.setattr(db_updater, "DB_PATH", db)
    db.write_text(json.dumps({"timestamp": db_updater._now_iso(),
                              "signatures": {"X": "sig"}}))
    assert db_updater.get_db() == {"X": "sig"}


def test_get_db_falls_back_when_stale(tmp_path, monkeypatch):
    db = tmp_path / "patch_db.json"
    monkeypatch.setattr(db_updater, "DB_PATH", db)
    db.write_text(json.dumps({"timestamp": "2000-01-01T00:00:00Z",
                              "signatures": {"X": "sig"}}))
    assert db_updater.get_db() == db_updater.BUILTIN_SIGNATURES


def test_get_db_falls_back_when_missing(tmp_path, monkeypatch):
    monkeypatch.setattr(db_updater, "DB_PATH", tmp_path / "nope.json")
    assert db_updater.get_db() == db_updater.BUILTIN_SIGNATURES
