"""Publishing the report: one open issue, created, updated or left alone.

`publish` is a function of the report and the open issues the tracker
lists: no findings touch nothing, a report already in the issue touches
nothing, and two open issues of the monitor are an error rather than a
guess. `Gh` is the tracker on GitHub, through the `gh` command.
"""

from __future__ import annotations

import abc
import enum
import json
import subprocess
from dataclasses import dataclass
from typing import override

from .errors import MonitorError
from .report import MARKER, TITLE, Report


@dataclass(frozen=True)
class Issue:
    """An open issue: its number and its body."""

    number: int
    body: str

    def is_monitors(self) -> bool:
        """Whether the monitor opened it (its body has the marker)."""
        return MARKER in self.body


class Publication(enum.Enum):
    """What publishing did."""

    # No findings: nothing written.
    NOTHING = "nothing"
    # A new issue.
    CREATED = "created"
    # The open issue's body replaced.
    UPDATED = "updated"
    # The open issue already said it: nothing written.
    UNCHANGED = "unchanged"


class IssueTracker(abc.ABC):
    """Where the report is published."""

    @abc.abstractmethod
    def open_issues(self) -> list[Issue]:
        """The open issues, pull requests excluded."""

    @abc.abstractmethod
    def create(self, title: str, body: str) -> None:
        """Opens an issue."""

    @abc.abstractmethod
    def edit(self, number: int, body: str) -> None:
        """Replaces the body of issue `number`."""


def publish(report: Report, tracker: IssueTracker) -> Publication:
    """Publishes `report` in the monitor's open issue, or a new one.

    Raises `MonitorError` when the monitor has two open issues.
    """
    body = report.body_opt()
    if body is None:
        return Publication.NOTHING
    mine = [issue for issue in tracker.open_issues() if issue.is_monitors()]
    match mine:
        case []:
            tracker.create(TITLE, body)
            return Publication.CREATED
        case [issue] if issue.body == body:
            return Publication.UNCHANGED
        case [issue]:
            tracker.edit(issue.number, body)
            return Publication.UPDATED
        case _:
            numbers = ", ".join(f"#{issue.number}" for issue in mine)
            raise MonitorError(
                f"the monitor has several open issues: {numbers}"
            )


class Gh(IssueTracker):
    """The issues of `repository` (`owner/name`), through `gh api`, which
    reads the token from GH_TOKEN and fails on an HTTP error."""

    def __init__(self, repository: str) -> None:
        self.repository = repository

    def api(self, arguments: list[str], payload_opt: object = None) -> object:
        """What `gh api` prints for `arguments`, decoded, given
        `payload_opt` as the request's JSON body when it is not `None`."""
        command = ["gh", "api", *arguments]
        if payload_opt is not None:
            command += ["--input", "-"]
        try:
            done = subprocess.run(  # noqa: S603 - a fixed program, no shell
                command,
                input=None if payload_opt is None else json.dumps(payload_opt),
                capture_output=True,
                text=True,
                check=True,
            )
        except (OSError, subprocess.CalledProcessError) as error:
            raise MonitorError(f"gh api: {error}") from None
        try:
            decoded: object = json.loads(done.stdout)
        except json.JSONDecodeError as error:
            raise MonitorError(f"gh api: {error}") from None
        return decoded

    @override
    def open_issues(self) -> list[Issue]:
        pages = self.api(
            [
                "--paginate",
                "--slurp",
                f"repos/{self.repository}/issues?state=open&per_page=100",
            ]
        )
        if not isinstance(pages, list):
            raise MonitorError("gh api: not a list of pages")
        issues: list[Issue] = []
        for page in pages:
            if not isinstance(page, list):
                raise MonitorError("gh api: a page is not a list")
            issues += [
                Issue(item["number"], item.get("body") or "")
                for item in page
                if isinstance(item, dict)
                and isinstance(item.get("number"), int)
                and "pull_request" not in item
            ]
        return issues

    @override
    def create(self, title: str, body: str) -> None:
        self.api(
            ["--method", "POST", f"repos/{self.repository}/issues"],
            {"title": title, "body": body},
        )

    @override
    def edit(self, number: int, body: str) -> None:
        self.api(
            ["--method", "PATCH", f"repos/{self.repository}/issues/{number}"],
            {"body": body},
        )
