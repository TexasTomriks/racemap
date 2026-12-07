"""What an export is allowed to carry out of the machine.

The committer's email address is read from git log for every candidate and used
to be written into the JSON export. Scanning this repository's own fixtures put
the address of whoever ran the scan into the ranked JSON once per triaged
candidate -- 23 of 23, measured -- and an export is the artifact that gets
attached to a ticket, uploaded to a code-scanning dashboard or mailed to a
colleague, so whatever is in it travels.

Both directions are asserted on purpose. A test that only checks the field is
absent would pass just as well if the field had been deleted from the model
altogether, which is a different change with different consequences: the address
is still wanted in-process, for ranking and for "who should review this". So the
opt-in has to be shown to put it back.
"""

from pathlib import Path

import pytest

from src.models import ScanReport
from src.reporter import reporter as reporter_mod
from src.reporter.reporter import Reporter
from src.scanner import Scanner
from src.triage import TriagePipeline

TESTS_DIR = Path(__file__).parent
RULES_DIR = TESTS_DIR.parent / "rules"
SAMPLE = TESTS_DIR / "sample_kernel"


@pytest.fixture(scope="module")
def report():
    scanner = Scanner(rules_dir=RULES_DIR, subsystems=None)
    triage = TriagePipeline(backend="heuristic")
    cands = scanner.scan(SAMPLE)
    return ScanReport(
        target=str(SAMPLE), kernel_version="6.8",
        candidates_found=len(cands), results=triage.triage(cands),
    )


def test_export_omits_author_email_by_default(report, monkeypatch):
    monkeypatch.setattr(reporter_mod, "EXPORT_AUTHOR_EMAIL", False)
    rows = [Reporter._result_dict(r) for r in report.ranked()]
    assert rows, "fixture produced no results, so this asserts nothing"
    assert all("last_author_email" not in row for row in rows)
    # The question the field was there to answer is still answered.
    assert any("git_age_note" in row for row in rows)
    assert any("last_commit_date" in row for row in rows)


def test_export_includes_author_email_when_opted_in(report, monkeypatch):
    monkeypatch.setattr(reporter_mod, "EXPORT_AUTHOR_EMAIL", True)
    rows = [Reporter._result_dict(r) for r in report.ranked()]
    assert rows
    assert all("last_author_email" in row for row in rows)


def test_no_at_sign_reaches_the_default_export(report, monkeypatch):
    """Nothing else in a default row may carry an address either.

    git_log already keeps the address out of age_note; this is the end-to-end
    statement of the same rule, over every string in every exported row.
    """
    monkeypatch.setattr(reporter_mod, "EXPORT_AUTHOR_EMAIL", False)
    for row in (Reporter._result_dict(r) for r in report.ranked()):
        for key, val in row.items():
            if isinstance(val, str):
                assert "@" not in val, f"{key} carries an address: {val!r}"
