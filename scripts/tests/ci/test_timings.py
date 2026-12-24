"""The timings of a CI run."""

import json

from conftest import load

timings = load("ci/timings")


def job(
    name: str, created: str, started: str | None, completed: str | None
) -> str:
    """One job as the API gives it, as a JSON line."""
    return json.dumps(
        {
            "name": name,
            "created_at": f"2026-12-24T{created}:00Z",
            "started_at": started and f"2026-12-24T{started}:00Z",
            "completed_at": completed and f"2026-12-24T{completed}:00Z",
        }
    )


RUN = "\n".join(
    [
        job("gate", "10:00", "10:01", "10:06"),
        job("test (macos)", "10:06", "10:36", "10:50"),
        job("interop", "10:06", "10:07", "10:30"),
        job("coverage", "10:06", None, None),
    ]
)


def test_a_job_that_never_ran_counts_in_nothing() -> None:
    run = timings.parse(RUN)
    assert [j.name for j in run.jobs] == ["gate", "test (macos)", "interop"]


def test_wall_clock_runs_from_the_first_queued_to_the_last_finished() -> None:
    assert timings.parse(RUN).wall_clock_minutes() == 50


def test_runner_minutes_sum_the_durations() -> None:
    assert timings.parse(RUN).runner_minutes() == 5 + 14 + 23


def test_longest_queue_and_slowest_jobs() -> None:
    run = timings.parse(RUN)
    assert run.longest_queue().name == "test (macos)"
    assert [j.name for j in run.slowest()] == [
        "interop",
        "test (macos)",
        "gate",
    ]


def test_report_names_each_figure() -> None:
    report = timings.parse(RUN).report()
    assert "wall clock: 50 min" in report
    assert "runner minutes: 42" in report
    assert "longest queue: 30 min (test (macos))" in report
