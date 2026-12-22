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

CRS_PREFIXES = (
    ("crs-bug-finding-claude-code-", "Claude Code"),
    ("crs-bug-finding-codex-", "Codex"),
    ("crs-bug-finding-opencode-", "OpenCode"),
    ("atlantis-multilang-wo-concolic-", "Atlantis"),
    ("discver-", "Discver"),
)
MODEL_NAMES = (
    (re.compile(r"^claude-opus-(\d+)-(\d+)$"), "Claude Opus {0}.{1}"),
    (re.compile(r"^claude-sonnet-(\d+)-(\d+)$"), "Claude Sonnet {0}.{1}"),
    (re.compile(r"^gpt-(\d+)-(\d+)-sol$"), "GPT-{0}.{1} Sol"),
    (re.compile(r"^gpt-(\d+)-(\d+)$"), "GPT-{0}.{1}"),
    (re.compile(r"^grok-(\d+)-(\d+)$"), "Grok {0}.{1}"),
)
FINDING_COLUMNS = (
    "known_cpv_ids_found",
    "known_cpv_names_found",
    "known_cpv_descriptions_found",
    "known_cpv_cwes_found",
    "known_cpv_pov_hashes",
)
BENCHMARK_LABELS = {
    "afc-shadowsocks-full-01": "Shadowsocks",
    "asc-nginx-delta-01": "Nginx",
    "atlanta-activemq-delta-01": "ActiveMQ",
    "atlanta-file-delta-01": "File",
    "atlanta-imaging-delta-01": "Imaging",
    "atlanta-jenkins-delta-01": "Jenkins",
    "atlanta-keycloak-delta-01": "Keycloak",
}
INVENTORY_FIELDS = {
    "Benchmark": "id",
    "Type": "type",
    "Total Harnesses": "total_harnesses",
    "Vulnerable Harnesses": "vulnerable_harnesses",
    "Total POVs": "total_povs",
    "Unique CPVs": "unique_cpvs",
    "Num Patches": "patches",
    "Repo URL": "repository",
    "Language": "language",
    "Homepage": "homepage",
}


def _humanize(value: str) -> str:
    """Turn an unknown slug into a stable display label."""
    return " ".join(
        part.upper() if part in {"gpt", "llm"} else part.title()
        for part in value.split("-")
    )


def parse_crs_name(value: object) -> tuple[str, str]:
    """Split a configured CRS service name into framework and model labels."""
    raw = str(value or "").strip()
    framework = "Unknown CRS"
    model_slug = ""
    for prefix, label in CRS_PREFIXES:
        if raw.startswith(prefix):
            framework = label
            model_slug = raw.removeprefix(prefix)
            break
    else:
        return (_humanize(raw) if raw else framework, "Unknown model")

    for pattern, template in MODEL_NAMES:
        match = pattern.fullmatch(model_slug)
        if match:
            return framework, template.format(*match.groups())
    return framework, _humanize(model_slug) if model_slug else "Unknown model"


def _json_list(value: object) -> list[Any]:
    if isinstance(value, list):
        return value
    if not isinstance(value, str):
        return []
    try:
        parsed = json.loads(value)
    except json.JSONDecodeError:
        return []
    return parsed if isinstance(parsed, list) else []


def _findings(row: dict[str, Any]) -> list[dict[str, Any]]:
    values = [_json_list(row.get(column)) for column in FINDING_COLUMNS]
    return [
        {
            "id": cpv_id,
            "name": values[1][index] if index < len(values[1]) else None,
            "description": values[2][index] if index < len(values[2]) else None,
            "cwes": values[3][index] if index < len(values[3]) else [],
            "pov_hashes": values[4][index] if index < len(values[4]) else [],
        }
        for index, cpv_id in enumerate(values[0])
    ]


def _benchmark_label(benchmark_id: str) -> str:
    if benchmark_id in BENCHMARK_LABELS:
        return BENCHMARK_LABELS[benchmark_id]
    parts = benchmark_id.split("-")
    if parts and parts[0] in {"afc", "asc", "atlanta", "sanity"}:
        parts = parts[1:]
    while parts and (parts[-1].isdigit() or parts[-1] in {"delta", "full"}):
        parts.pop()
    return _humanize("-".join(parts)) or benchmark_id


def _benchmark_inventory(path: Path) -> tuple[dict[str, dict[str, Any]], list[str]]:
    """Load optional portable benchmark metadata from the results directory."""
    if not path.is_file():
        return {}, [f"Benchmark inventory not found: {path.name}"]
    try:
        columns, rows = _read_csv(path)
    except (OSError, ValueError, csv.Error) as exc:
        return {}, [f"Could not read {path.name}: {exc}"]
    inventory = {}
    for source in rows:
        benchmark_id = str(source.get("Benchmark") or "")
        if not benchmark_id:
            continue
        item = {
            INVENTORY_FIELDS.get(column, column): source.get(column)
            for column in columns
        }
        item["id"] = benchmark_id
        item["display_name"] = _benchmark_label(benchmark_id)
        inventory[benchmark_id] = item
    return inventory, []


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

    def leaderboard(self) -> dict[str, Any]:
        """Return normalized trial rows for client-side filtering and aggregation."""
        self.refresh()
        with self._lock:
            trials = []
            columns: list[str] = []
            runs = []
            warnings = []
            for run in self._runs.values():
                runs.append(
                    {
                        "run_id": run.run_id,
                        "started_at": run.started_at,
                        **run.status,
                    }
                )
                warnings.extend(f"{run.run_id}: {warning}" for warning in run.warnings)
                columns = list(dict.fromkeys([*columns, *run.trial_columns]))
                for source in run.trials:
                    row = dict(source)
                    crs, model = parse_crs_name(row.get("crs_name"))
                    row.update(
                        {
                            "run_id": run.run_id,
                            "run_started_at": run.started_at,
                            "run_status": run.status["state"],
                            "crs": crs,
                            "model": model,
                            "system_id": str(row.get("crs_name") or ""),
                            "cpv_findings": _findings(row),
                        }
                    )
                    trials.append(row)
            inventory, inventory_warnings = _benchmark_inventory(
                self.results_dir / "benchmark_inventory_audit.csv"
            )
            benchmark_ids = sorted(
                {str(row.get("benchmark_name") or "") for row in trials} - {""}
            )
            benchmarks = []
            for benchmark_id in benchmark_ids:
                item = inventory.get(
                    benchmark_id,
                    {
                        "id": benchmark_id,
                        "display_name": _benchmark_label(benchmark_id),
                    },
                )
                benchmark_trials = [
                    row for row in trials if row.get("benchmark_name") == benchmark_id
                ]
                item = dict(item)
                item["evaluated_harnesses"] = len(
                    {row.get("harness_name") for row in benchmark_trials}
                )
                item["sanitizers"] = sorted(
                    {
                        str(row["sanitizer"])
                        for row in benchmark_trials
                        if row.get("sanitizer")
                    }
                )
                item["run_modes"] = sorted(
                    {
                        str(row["run_mode"])
                        for row in benchmark_trials
                        if row.get("run_mode")
                    }
                )
                item["trial_count"] = len(benchmark_trials)
                benchmarks.append(item)
            return {
                "generated_at": datetime.fromtimestamp(
                    self._refreshed_at, UTC
                ).isoformat(),
                "trials": trials,
                "trial_columns": columns,
                "runs": runs,
                "benchmarks": benchmarks,
                "warnings": [*warnings, *inventory_warnings],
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
