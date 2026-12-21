"""Compact terminal CRSBench trials into metadata-only framework results."""

from __future__ import annotations

import json
import logging  # noqa: TID251 - standalone wrapper uses stdlib logging
import os
import shutil
import subprocess
from typing import TYPE_CHECKING, Any

import yaml

from framework import results
from framework.errors import FrameworkError

if TYPE_CHECKING:
    from pathlib import Path

log = logging.getLogger(__name__)

RESULT_NAME = "trial-result.json"
RESULT_SCHEMA_VERSION = 1
RETAINED_NAMES = {".success", ".fail", "metadata.json", RESULT_NAME}
TRIAL_RESULT_FIELDS = {
    "experiment_name",
    "crs_name",
    "benchmark_name",
    "harness_name",
    "run_mode",
    "sanitizer",
    "trial_number",
    "trial_status",
    "build_duration_seconds",
    "run_duration_seconds",
    "snapshot_count",
}


def _vulnerability_metadata(
    benchmarks_dir: Path, benchmark: str, harness: str, cpv_id: str
) -> dict[str, Any]:
    path = benchmarks_dir / benchmark / ".aixcc" / harness / cpv_id / "vuln.yaml"
    try:
        value = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except FileNotFoundError:
        return {"metadata_status": "missing"}
    except (OSError, yaml.YAMLError):
        return {"metadata_status": "invalid"}
    if not isinstance(value, dict):
        return {"metadata_status": "invalid"}
    return {
        "metadata_status": "available",
        "name": value.get("name"),
        "description": value.get("description"),
        "cwes": value.get("cwes") if isinstance(value.get("cwes"), list) else [],
        "origin": value.get("origin"),
        "references": (
            value.get("references") if isinstance(value.get("references"), list) else []
        ),
    }


def _finite_number(value: Any) -> int | float | None:
    return value if isinstance(value, (int, float)) else None


def _required_json(path: Path, description: str) -> dict[str, Any]:
    """Load required authoritative JSON without converting corruption to emptiness."""
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise FrameworkError(
            f"trial is missing required {description}: {path}"
        ) from exc
    except (OSError, json.JSONDecodeError) as exc:
        raise FrameworkError(
            f"trial has unreadable {description}: {path}: {exc}"
        ) from exc
    if not isinstance(value, dict):
        raise FrameworkError(f"trial has invalid {description}: {path}")
    return value


def build_compact_result(
    trial_dir: Path,
    benchmarks_dir: Path,
    experiment_name: str,
) -> dict[str, Any]:
    """Build the complete metadata record while raw trial artifacts still exist."""
    row, _found, signatures = results.parse_trial(
        trial_dir, benchmarks_dir, experiment_name
    )
    metadata = _required_json(trial_dir / "metadata.json", "metadata")
    store_path = trial_dir / "povs" / "pov_store.json"
    if store_path.exists():
        store = _required_json(store_path, "POV store")
        raw_povs = store.get("povs")
        if not isinstance(raw_povs, dict):
            raise FrameworkError("trial POV store is missing its POV mapping")
        pov_store_status = "available"
    elif (trial_dir / ".fail").is_file():
        store = {}
        raw_povs = {}
        pov_store_status = "not_created_before_failure"
    else:
        raise FrameworkError(f"trial is missing required POV store: {store_path}")

    povs: list[dict[str, Any]] = []
    hashes_by_cpv: dict[str, list[str]] = {}
    for pov_hash, raw_entry in sorted(raw_povs.items()):
        if not isinstance(raw_entry, dict):
            continue
        matched = sorted(str(item) for item in (raw_entry.get("cpv_matched") or []))
        hash_text = str(pov_hash)
        for cpv_id in matched:
            hashes_by_cpv.setdefault(cpv_id, []).append(hash_text)
        povs.append(
            {
                "hash": hash_text,
                "status": raw_entry.get("status"),
                "cpv_matched": matched,
                "file_size": int(raw_entry.get("file_size", 0) or 0),
                "first_seen_timestamp": _finite_number(raw_entry.get("first_seen_ts")),
                "file_timestamp": _finite_number(raw_entry.get("file_mtime")),
                "crash_signature": raw_entry.get("crash_signature"),
            }
        )

    expected = results._expected_cpvs(
        benchmarks_dir, str(row["benchmark_name"]), str(row["harness_name"])
    )
    found_cpvs = sorted(cpv_id for cpv_id in hashes_by_cpv if cpv_id in expected)
    first_by_cpv = store.get("cpv_to_first_pov") or {}
    if not isinstance(first_by_cpv, dict):
        first_by_cpv = {}
    cpvs_found: list[dict[str, Any]] = []
    for cpv_id in found_cpvs:
        first = first_by_cpv.get(cpv_id)
        first = first if isinstance(first, dict) else {}
        cpvs_found.append(
            {
                "id": cpv_id,
                **_vulnerability_metadata(
                    benchmarks_dir,
                    str(row["benchmark_name"]),
                    str(row["harness_name"]),
                    cpv_id,
                ),
                "pov_hashes": sorted(set(hashes_by_cpv[cpv_id])),
                "first_pov_hash": first.get("pov_hash"),
                "first_discovery_timestamp": _finite_number(first.get("discovery_ts")),
                "time_to_first_discovery_seconds": _finite_number(
                    first.get("relative_time")
                ),
            }
        )

    llm_path = trial_dir / "llm-usage.json"
    llm_usage = _required_json(llm_path, "LLM usage") if llm_path.exists() else {}
    return {
        "schema_version": RESULT_SCHEMA_VERSION,
        "trial": {
            key: row[key]
            for key in (
                "experiment_name",
                "crs_name",
                "benchmark_name",
                "harness_name",
                "run_mode",
                "sanitizer",
                "trial_number",
                "trial_status",
                "build_duration_seconds",
                "run_duration_seconds",
                "snapshot_count",
            )
        },
        "metrics": {
            key: row[key]
            for key in results.TRIAL_COLUMNS
            if key
            not in {
                "experiment_name",
                "crs_name",
                "benchmark_name",
                "harness_name",
                "run_mode",
                "sanitizer",
                "trial_number",
                "trial_status",
                "build_duration_seconds",
                "run_duration_seconds",
                "snapshot_count",
            }
        },
        "cpvs_found": cpvs_found,
        "povs": povs,
        "pov_store_status": pov_store_status,
        "unintended_crash_signatures": sorted(signatures),
        "llm_usage": {
            "total_cost_usd": _finite_number(llm_usage.get("total_cost_usd")),
            "request_count": _finite_number(llm_usage.get("request_count")),
        },
        "failure": {
            "error": metadata.get("error"),
            "error_type": metadata.get("error_type"),
        },
    }


def validate_compact_result(value: Any) -> dict[str, Any]:
    """Reject partial or incompatible compact records before deleting raw data."""
    if not isinstance(value, dict) or value.get("schema_version") != 1:
        raise FrameworkError("compact trial result has an unsupported schema")
    for section in ("trial", "metrics"):
        if not isinstance(value.get(section), dict):
            raise FrameworkError(f"compact trial result is missing {section}")
    trial = value["trial"]
    if TRIAL_RESULT_FIELDS - set(trial):
        raise FrameworkError("compact trial result has incomplete trial identity")
    expected_metrics = set(results.TRIAL_COLUMNS) - TRIAL_RESULT_FIELDS
    if expected_metrics - set(value["metrics"]):
        raise FrameworkError("compact trial result has incomplete report metrics")
    if not isinstance(value.get("cpvs_found"), list) or not isinstance(
        value.get("povs"), list
    ):
        raise FrameworkError("compact trial result has invalid finding lists")
    return value


def write_compact_result(trial_dir: Path, value: dict[str, Any]) -> Path:
    """Atomically publish and read-back validate a compact result."""
    path = trial_dir / RESULT_NAME
    temporary = trial_dir / f".{RESULT_NAME}.{os.getpid()}.tmp"
    try:
        with temporary.open("w", encoding="utf-8") as handle:
            json.dump(value, handle, indent=2, sort_keys=True)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        validate_compact_result(json.loads(temporary.read_text(encoding="utf-8")))
        temporary.replace(path)
        directory_fd = os.open(trial_dir, os.O_RDONLY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
        validate_compact_result(json.loads(path.read_text(encoding="utf-8")))
    finally:
        temporary.unlink(missing_ok=True)
    return path


def _remove_path(path: Path) -> None:
    try:
        if path.is_dir() and not path.is_symlink():
            shutil.rmtree(path)
        else:
            path.unlink(missing_ok=True)
        return
    except PermissionError:
        pass

    parent = path.parent.resolve()
    completed = subprocess.run(
        [
            "docker",
            "run",
            "--rm",
            "-v",
            f"{parent}:/mnt",
            "alpine",
            "rm",
            "-rf",
            f"/mnt/{path.name}",
        ],
        capture_output=True,
        text=True,
        errors="replace",
        timeout=300,
        check=False,
    )
    if completed.returncode != 0:
        raise FrameworkError(
            f"could not remove {path}: {completed.stderr.strip() or 'docker rm failed'}"
        )


def compact_trial(trial_dir: Path, benchmarks_dir: Path, experiment_name: str) -> bool:
    """Compact one terminal trial. Return False when it is not ready."""
    if not ((trial_dir / ".success").is_file() or (trial_dir / ".fail").is_file()):
        return False
    if (trial_dir / ".verification-undrained.json").is_file():
        log.warning(
            "skipping compact result with undrained verification: %s", trial_dir
        )
        return False
    if not (trial_dir / "metadata.json").is_file():
        return False

    result_path = trial_dir / RESULT_NAME
    if result_path.is_file():
        validate_compact_result(json.loads(result_path.read_text(encoding="utf-8")))
        if all(child.name in RETAINED_NAMES for child in trial_dir.iterdir()):
            return False
    else:
        value = build_compact_result(trial_dir, benchmarks_dir, experiment_name)
        write_compact_result(trial_dir, value)

    for child in list(trial_dir.iterdir()):
        if child.name not in RETAINED_NAMES:
            _remove_path(child)
    log.info("compacted terminal trial to metadata only: %s", trial_dir)
    return True


def compact_terminal_trials(
    experiment_dir: Path, benchmarks_dir: Path, experiment_name: str
) -> tuple[int, list[str]]:
    """Compact every ready trial and return successes plus non-destructive errors."""
    if not experiment_dir.is_dir():
        return 0, []
    compacted = 0
    errors: list[str] = []
    for trial_dir in sorted(experiment_dir.rglob("trial-*")):
        if not trial_dir.is_dir():
            continue
        try:
            compacted += int(compact_trial(trial_dir, benchmarks_dir, experiment_name))
        except Exception as exc:
            message = f"{trial_dir}: {exc}"
            errors.append(message)
            log.warning(
                "could not compact terminal trial; raw data retained: %s", message
            )
    return compacted, errors
