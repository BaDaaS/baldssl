"""The issue's text: the findings, newer releases first, then the
unavailable ones. No findings, no text, so that a run with nothing new
writes nothing."""

from __future__ import annotations

from dataclasses import dataclass

from .findings import Change, Finding

# The issue's title.
TITLE = "Platform versions to review"
# What marks the monitor's issue among the open ones, in its body.
MARKER = "<!-- platform-versions-monitor -->"
# What the issue asks, above the findings.
PREAMBLE = (
    "Upstream changed since `website/src/platforms.json` was last edited. "
    "Review each before changing the file: a new release can fail, and an "
    "unavailable one may still be the minimum CI tests on purpose."
)
# Each change's heading.
HEADINGS = {
    Change.NEWER: "Newer releases",
    Change.UNAVAILABLE: "No longer available",
}


@dataclass(frozen=True)
class Report:
    """The findings of one run, in the report's order."""

    findings: tuple[Finding, ...]

    def body_opt(self) -> str | None:
        """The issue's body, `None` when nothing changed."""
        if not self.findings:
            return None
        parts = [MARKER, PREAMBLE]
        for change in Change:
            found = [f for f in self.findings if f.change is change]
            if found:
                parts += ["", f"## {HEADINGS[change]}", ""]
                parts += [f"- {f.platform.value}: {f.text}" for f in found]
        return "\n".join(parts) + "\n"

    def summary(self) -> str:
        """What a run prints: the body, or that nothing changed."""
        body_opt = self.body_opt()
        return "Nothing changed upstream.\n" if body_opt is None else body_opt
