"""Discover framework result CSVs and expose a normalized read-only index."""

from __future__ import annotations

import csv
import json
import re
import threading
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from pathlib import Path

BENCHMARK_SUFFIX = "_benchmark_summary.csv"
TRIAL_SUFFIX = "_trial_metrics.csv"
RUN_TIMESTAMP = re.compile(r"^(?:run-)?(\d{8})-(\d{6})(?:-(\d{6}))?$")


def _value(value: str | None) -> str | int | float | None:
    """Convert CSV scalars while retaining identifiers as strings."""
    if value is None:
        return None
    text = value.strip()
    if not text or text.upper() == "NA":
        return None
    if re.fullmatch(r"-?\d+", text):
        try:
            return int(text)
        except ValueError:
            return text
    try:
        return float(text)
    except ValueError:
        return text


def _read_csv(path: Path) -> tuple[list[str], list[dict[str, Any]]]:
    with path.open(encoding="utf-8", newline="") as stream:
        reader = csv.DictReader(stream)
        if not reader.fieldnames:
            raise ValueError("CSV has no header")
        columns = [column.strip() for column in reader.fieldnames]
        rows = []
        for raw in reader:
            rows.append({column: _value(raw.get(column)) for column in columns})
    return columns, rows


def _run_id(directory_name: str) -> str:
    return (
        directory_name if directory_name.startswith("run-") else f"run-{directory_name}"
    )


def _run_started_at(directory_name: str) -> str | None:
    match = RUN_TIMESTAMP.fullmatch(directory_name)
    if not match:
        return None
    timestamp = "".join(match.group(1, 2))
    try:
        return (
            datetime.strptime(timestamp, "%Y%m%d%H%M%S").replace(tzinfo=UTC).isoformat()
        )
    except ValueError:
        return None


def _latest_mtime(run_dir: Path) -> float:
    candidates = [
        run_dir,
        run_dir / "logs" / "run.log",
        run_dir / "logs" / "worker.log",
    ]
    mtimes = []
    for path in candidates:
        try:
            mtimes.append(path.stat().st_mtime)
        except OSError:
            pass
    return max(mtimes, default=0.0)


def _run_status(run_dir: Path, *, now: float, stale_seconds: float) -> dict[str, Any]:
    exit_path = run_dir / "runner.exit"
    if exit_path.is_file():
        try:
            exit_code = int(exit_path.read_text(encoding="utf-8").strip())
        except (OSError, ValueError):
            return {"state": "unknown", "exit_code": None, "updated_at": None}
        return {
            "state": "completed" if exit_code == 0 else "failed",
            "exit_code": exit_code,
            "updated_at": datetime.fromtimestamp(
                exit_path.stat().st_mtime, UTC
            ).isoformat(),
        }

    manifest = run_dir / "run-status.json"
    if manifest.is_file():
        try:
            data = json.loads(manifest.read_text(encoding="utf-8"))
            updated = data.get("updated_at")
            updated_ts = datetime.fromisoformat(
                str(updated).replace("Z", "+00:00")
            ).timestamp()
            if now - updated_ts <= stale_seconds:
                return {
                    "state": "in_progress",
                    "exit_code": None,
                    "updated_at": updated,
                    "progress": {
                        key: data.get(key)
                        for key in (
                            "expected_trials",
                            "queued_trials",
                            "running_trials",
                            "completed_trials",
                            "failed_trials",
                        )
                        if data.get(key) is not None
                    },
                }
        except (OSError, ValueError, TypeError, json.JSONDecodeError):
            pass

    latest = _latest_mtime(run_dir)
    updated_at = datetime.fromtimestamp(latest, UTC).isoformat() if latest else None
    state = "in_progress" if latest and now - latest <= stale_seconds else "interrupted"
    return {"state": state, "exit_code": None, "updated_at": updated_at}


@dataclass
class RunData:
    """One framework run and its paired result files."""

    run_id: str
    directory: str
    started_at: str | None
    status: dict[str, Any]
    benchmark_columns: list[str] = field(default_factory=list)
    benchmarks: list[dict[str, Any]] = field(default_factory=list)
    trial_columns: list[str] = field(default_factory=list)
    trials: list[dict[str, Any]] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    def public(self, *, include_trials: bool = False) -> dict[str, Any]:
        result = {
            "run_id": self.run_id,
            "directory": self.directory,
            "started_at": self.started_at,
            "status": self.status,
            "benchmark_columns": self.benchmark_columns,
            "benchmarks": self.benchmarks,
            "trial_columns": self.trial_columns,
            "warnings": self.warnings,
        }
        if include_trials:
            result["trials"] = self.trials
        return result


class ResultIndex:
    """Thread-safe, periodically refreshed view of framework run archives."""

    def __init__(
        self,
        results_dir: Path,
        *,
        refresh_seconds: float = 30,
        stale_seconds: float = 300,
    ):
        self.results_dir = results_dir.resolve()
        self.runs_dir = self.results_dir / "framework-runs"
        self.refresh_seconds = refresh_seconds
        self.stale_seconds = stale_seconds
        self._lock = threading.Lock()
        self._runs: dict[str, RunData] = {}
        self._refreshed_at = 0.0

    def refresh(self, *, force: bool = False) -> None:
        now = time.time()
        with self._lock:
            if not force and now - self._refreshed_at < self.refresh_seconds:
                return
            runs: dict[str, RunData] = {}
            if self.runs_dir.is_dir():
                for run_dir in sorted(self.runs_dir.iterdir(), reverse=True):
                    if run_dir.is_dir():
                        run = self._load_run(run_dir, now=now)
                        runs[run.run_id] = run
            self._runs = runs
            self._refreshed_at = now

    def summary(self) -> dict[str, Any]:
        self.refresh()
        with self._lock:
            benchmark_rows = []
            statuses = []
            for run in self._runs.values():
                statuses.append(
                    {
                        "run_id": run.run_id,
                        "started_at": run.started_at,
                        **run.status,
                    }
                )
                for row in run.benchmarks:
                    benchmark_rows.append(
                        {
                            "run_id": run.run_id,
                            "run_started_at": run.started_at,
                            "run_status": run.status["state"],
                            **row,
                        }
                    )
            return {
                "generated_at": datetime.fromtimestamp(
                    self._refreshed_at, UTC
                ).isoformat(),
                "benchmark_rows": benchmark_rows,
                "runs": statuses,
            }

    def run(self, run_id: str) -> RunData | None:
        self.refresh()
        with self._lock:
            return self._runs.get(run_id)

    def _load_run(self, run_dir: Path, *, now: float) -> RunData:
        run = RunData(
            run_id=_run_id(run_dir.name),
            directory=run_dir.name,
            started_at=_run_started_at(run_dir.name),
            status=_run_status(run_dir, now=now, stale_seconds=self.stale_seconds),
        )
        csv_dir = run_dir / "csv"
        if not csv_dir.is_dir():
            return run

        benchmark_files = sorted(csv_dir.glob(f"*{BENCHMARK_SUFFIX}"))
        trial_files = sorted(csv_dir.glob(f"*{TRIAL_SUFFIX}"))
        if len(benchmark_files) > 1:
            run.warnings.append(
                "Multiple benchmark CSVs found; rows from all files are shown."
            )
        if len(trial_files) > 1:
            run.warnings.append(
                "Multiple trial CSVs found; rows from all files are shown."
            )

        for path in benchmark_files:
            try:
                columns, rows = _read_csv(path)
                dataset_id = path.name.removesuffix(BENCHMARK_SUFFIX)
                run.benchmark_columns = list(
                    dict.fromkeys([*run.benchmark_columns, *columns])
                )
                for row in rows:
                    row["dataset_id"] = dataset_id
                    row["source_file"] = path.name
                    run.benchmarks.append(row)
            except (OSError, ValueError, csv.Error) as exc:
                run.warnings.append(f"Could not read {path.name}: {exc}")

        for path in trial_files:
            try:
                columns, rows = _read_csv(path)
                dataset_id = path.name.removesuffix(TRIAL_SUFFIX)
                run.trial_columns = list(dict.fromkeys([*run.trial_columns, *columns]))
                for row in rows:
                    row["dataset_id"] = dataset_id
                    row["source_file"] = path.name
                    run.trials.append(row)
            except (OSError, ValueError, csv.Error) as exc:
                run.warnings.append(f"Could not read {path.name}: {exc}")
        return run
