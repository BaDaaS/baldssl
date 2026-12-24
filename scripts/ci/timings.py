#!/usr/bin/env python3
"""Prints how long a CI run took and where its time went.

Reads the run's jobs, one JSON object per line, as GitHub's REST API gives
them (`gh api repos/{owner}/{repo}/actions/runs/<id>/jobs --paginate --jq
'.jobs[]'`, which `make ci-timings RUN=<id>` runs), and prints:

- the wall clock, from the first job queued to the last one finished;
- the runner minutes, the sum of the jobs' durations, which is what the run
  costs;
- the longest wait in the queue, from a job queued to a runner taking it;
- the slowest jobs, which set the critical path.

A job that never started (skipped, or cancelled while queued) has no start
and counts in none of these.

Usage: ... | scripts/ci/timings.py
"""

import json
import sys
from dataclasses import dataclass
from datetime import datetime

# How many of the slowest jobs to list.
SLOWEST = 5


@dataclass(frozen=True)
class Job:
    """One job of a run, with the times GitHub records for it."""

    name: str
    created: datetime
    started: datetime
    completed: datetime

    @classmethod
    def from_api_opt(cls, data: dict[str, object]) -> "Job | None":
        """The job, or None when it never ran on a runner."""
        times = [
            data.get(k) for k in ("created_at", "started_at", "completed_at")
        ]
        if not all(isinstance(t, str) for t in times):
            return None
        created, started, completed = (
            datetime.fromisoformat(str(t)) for t in times
        )
        return cls(str(data.get("name")), created, started, completed)

    def minutes(self) -> float:
        """How long the job ran, in minutes."""
        return (self.completed - self.started).total_seconds() / 60

    def queued_minutes(self) -> float:
        """How long the job waited for a runner, in minutes."""
        return (self.started - self.created).total_seconds() / 60


@dataclass(frozen=True)
class Run:
    """The jobs of a run that ran."""

    jobs: tuple[Job, ...]

    def wall_clock_minutes(self) -> float:
        """From the first job queued to the last one finished."""
        first = min(j.created for j in self.jobs)
        last = max(j.completed for j in self.jobs)
        return (last - first).total_seconds() / 60

    def runner_minutes(self) -> float:
        """The sum of the jobs' durations."""
        return sum(j.minutes() for j in self.jobs)

    def longest_queue(self) -> Job:
        """The job that waited longest for a runner."""
        return max(self.jobs, key=Job.queued_minutes)

    def slowest(self) -> list[Job]:
        """The slowest jobs, slowest first."""
        return sorted(self.jobs, key=Job.minutes, reverse=True)[:SLOWEST]

    def report(self) -> str:
        """The text `main` prints."""
        queue = self.longest_queue()
        lines = [
            f"jobs: {len(self.jobs)}",
            f"wall clock: {self.wall_clock_minutes():.0f} min",
            f"runner minutes: {self.runner_minutes():.0f}",
            f"longest queue: {queue.queued_minutes():.0f} min ({queue.name})",
            "slowest jobs:",
        ]
        lines += [f"  {j.minutes():5.0f} min  {j.name}" for j in self.slowest()]
        return "\n".join(lines)


def parse(text: str) -> Run:
    """The run whose jobs `text` holds, one JSON object per line."""
    jobs = (
        Job.from_api_opt(json.loads(line)) for line in text.splitlines() if line
    )
    return Run(tuple(j for j in jobs if j is not None))


def main() -> int:
    run = parse(sys.stdin.read())
    if not run.jobs:
        print("no job of this run ran", file=sys.stderr)
        return 1
    print(run.report())
    return 0


if __name__ == "__main__":
    sys.exit(main())
