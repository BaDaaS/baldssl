"""Publishing: a run with nothing new writes nothing, a report already in
the open issue writes nothing, and the monitor keeps one issue."""

import pytest
from monitor_fakes import Tracker
from platform_versions.errors import MonitorError
from platform_versions.findings import Change, Finding
from platform_versions.issues import Issue, Publication, publish
from platform_versions.manifest import PlatformId
from platform_versions.report import MARKER, TITLE, Report

# A report with one finding of each change.
REPORT = Report(
    (
        Finding(Change.NEWER, PlatformId.BSD, "freebsd 15.2"),
        Finding(Change.UNAVAILABLE, PlatformId.GLIBC, "Debian 10 (buster)"),
    )
)
BODY = REPORT.body_opt()
# An open issue that is not the monitor's.
OTHER = Issue(7, "an unrelated issue")


def test_the_body_lists_newer_releases_first() -> None:
    assert BODY is not None
    assert BODY.startswith(MARKER)
    newer = BODY.index("## Newer releases")
    gone = BODY.index("## No longer available")
    assert newer < BODY.index("- bsd: freebsd 15.2") < gone
    assert gone < BODY.index("- glibc: Debian 10 (buster)")


def test_nothing_new_writes_nothing() -> None:
    tracker = Tracker([Issue(3, f"{MARKER}\nold findings")])
    assert publish(Report(()), tracker) is Publication.NOTHING
    assert (tracker.created, tracker.edited) == ([], [])
    assert Report(()).body_opt() is None


def test_the_first_report_opens_an_issue() -> None:
    tracker = Tracker([OTHER])
    assert publish(REPORT, tracker) is Publication.CREATED
    assert tracker.created == [(TITLE, BODY)]
    assert tracker.edited == []


def test_a_report_already_published_writes_nothing() -> None:
    assert BODY is not None
    tracker = Tracker([OTHER, Issue(3, BODY)])
    assert publish(REPORT, tracker) is Publication.UNCHANGED
    assert (tracker.created, tracker.edited) == ([], [])


def test_a_new_report_replaces_the_body() -> None:
    tracker = Tracker([OTHER, Issue(3, f"{MARKER}\nold findings")])
    assert publish(REPORT, tracker) is Publication.UPDATED
    assert tracker.edited == [(3, BODY)]
    assert tracker.created == []


def test_two_open_issues_of_the_monitor_are_an_error() -> None:
    tracker = Tracker([Issue(3, MARKER), Issue(4, MARKER)])
    with pytest.raises(MonitorError, match="#3, #4"):
        publish(REPORT, tracker)
    assert (tracker.created, tracker.edited) == ([], [])
