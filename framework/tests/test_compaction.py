"""Tests for metadata-only framework trial compaction."""

from __future__ import annotations

import csv
import json
from typing import TYPE_CHECKING

import pytest

from framework.compaction import RESULT_NAME, compact_trial
from framework.errors import FrameworkError
from framework.results import parse_experiment

if TYPE_CHECKING:
    from pathlib import Path


def _write_trial(root: Path, benchmarks: Path) -> Path:
    harness_dir = benchmarks / "bench" / ".aixcc" / "fuzz"
    harness_dir.mkdir(parents=True)
    (benchmarks / "bench" / ".aixcc" / "meta.yaml").write_text(
        "harness_files:\n  - name: fuzz\n    vulns:\n      - vuln_keyword: cpv_0\n",
        encoding="utf-8",
    )
    vuln_dir = harness_dir / "cpv_0"
    vuln_dir.mkdir()
    (vuln_dir / "vuln.yaml").write_text(
        "id: cpv_0\n"
        "name: Example overflow\n"
        "description: Crafted input overflows a buffer.\n"
        "cwes: [CWE-120]\n"
        "origin: synthetic\n",
        encoding="utf-8",
    )

    trial = root / "crs" / "bench" / "fuzz" / "full" / "address" / "trial-1"
    (trial / "povs" / "snapshots").mkdir(parents=True)
    (trial / "output" / "povs").mkdir(parents=True)
    (trial / "oss-crs-workdir").mkdir()
    (trial / ".success").touch()
    (trial / "metadata.json").write_text(
        json.dumps(
            {
                "experiment_name": root.name,
                "crs": "crs",
                "benchmark": "bench",
                "harness": "fuzz",
                "build_mode": "full",
                "sanitizer": "address",
                "trial_num": 1,
                "build_time": 10,
                "run_time": 20,
            }
        ),
        encoding="utf-8",
    )
    (trial / "povs" / "snapshot_history.json").write_text(
        json.dumps({"snapshot_count": 2}), encoding="utf-8"
    )
    (trial / "povs" / "pov_store.json").write_text(
        json.dumps(
            {
                "crs_run_start_time": 100.0,
                "cpv_to_first_pov": {
                    "cpv_0": {
                        "pov_hash": "abc123",
                        "discovery_ts": 105.0,
                        "relative_time": 5.0,
                    }
                },
                "povs": {
                    "abc123": {
                        "status": "cpv",
                        "cpv_matched": ["cpv_0"],
                        "file_size": 50,
                        "first_seen_ts": 106.0,
                        "file_mtime": 105.0,
                    },
                    "unknown": {
                        "status": "unintended_crash",
                        "cpv_matched": [],
                        "file_size": 25,
                        "first_seen_ts": 107.0,
                        "crash_signature": "sig-1",
                    },
                },
            }
        ),
        encoding="utf-8",
    )
    (trial / "output" / "povs" / "raw-pov").write_bytes(b"do not retain")
    (trial / "oss-crs-workdir" / "large-build").write_bytes(b"x" * 1000)
    return trial


def test_compaction_retains_only_metadata_and_enriches_cpv(tmp_path: Path) -> None:
    experiment = tmp_path / "experiment-data" / "exp"
    benchmarks = tmp_path / "benchmarks"
    trial = _write_trial(experiment, benchmarks)

    assert compact_trial(trial, benchmarks, "exp") is True

    assert {path.name for path in trial.iterdir()} == {
        ".success",
        "metadata.json",
        RESULT_NAME,
    }
    compact = json.loads((trial / RESULT_NAME).read_text(encoding="utf-8"))
    finding = compact["cpvs_found"][0]
    assert finding["id"] == "cpv_0"
    assert finding["name"] == "Example overflow"
    assert finding["description"] == "Crafted input overflows a buffer."
    assert finding["cwes"] == ["CWE-120"]
    assert finding["pov_hashes"] == ["abc123"]
    assert compact["povs"][0]["hash"] == "abc123"
    assert "do not retain" not in (trial / RESULT_NAME).read_text(encoding="utf-8")


def test_final_csvs_are_generated_after_raw_data_is_deleted(tmp_path: Path) -> None:
    experiment = tmp_path / "experiment-data" / "exp"
    benchmarks = tmp_path / "benchmarks"
    trial = _write_trial(experiment, benchmarks)
    compact_trial(trial, benchmarks, "exp")

    trial_csv, summary_csv = parse_experiment(experiment, benchmarks, tmp_path / "csv")
    with trial_csv.open(newline="", encoding="utf-8") as handle:
        row = next(csv.DictReader(handle))
    assert row["total_povs_discovered"] == "2"
    assert json.loads(row["known_cpv_ids_found"]) == ["cpv_0"]
    assert json.loads(row["known_cpv_names_found"]) == ["Example overflow"]

    with summary_csv.open(newline="", encoding="utf-8") as handle:
        summary = next(csv.DictReader(handle))
    assert summary["unique_known_vulnerabilities_found"] == "1"
    assert json.loads(summary["known_cpv_names_found"]) == ["Example overflow"]


def test_nonterminal_trial_is_not_compacted(tmp_path: Path) -> None:
    trial = tmp_path / "trial-1"
    trial.mkdir()
    (trial / "metadata.json").write_text("{}", encoding="utf-8")
    (trial / "artifact").write_text("keep", encoding="utf-8")

    assert compact_trial(trial, tmp_path / "benchmarks", "exp") is False
    assert (trial / "artifact").is_file()


def test_undrained_trial_is_not_compacted(tmp_path: Path) -> None:
    trial = tmp_path / "trial-1"
    trial.mkdir()
    (trial / ".fail").touch()
    (trial / ".verification-undrained.json").write_text("{}", encoding="utf-8")
    (trial / "metadata.json").write_text("{}", encoding="utf-8")
    (trial / "artifact").write_text("keep", encoding="utf-8")

    assert compact_trial(trial, tmp_path / "benchmarks", "exp") is False
    assert (trial / ".verification-undrained.json").is_file()
    assert (trial / "artifact").is_file()


def test_invalid_existing_result_never_deletes_raw_data(tmp_path: Path) -> None:
    trial = tmp_path / "trial-1"
    trial.mkdir()
    (trial / ".fail").touch()
    (trial / "metadata.json").write_text("{}", encoding="utf-8")
    (trial / RESULT_NAME).write_text('{"schema_version": 999}', encoding="utf-8")
    (trial / "artifact").write_text("keep", encoding="utf-8")

    with pytest.raises(FrameworkError, match="unsupported schema"):
        compact_trial(trial, tmp_path / "benchmarks", "exp")
    assert (trial / "artifact").read_text(encoding="utf-8") == "keep"


def test_failed_trial_without_pov_store_is_compacted(tmp_path: Path) -> None:
    trial = tmp_path / "trial-1"
    trial.mkdir()
    (trial / ".fail").touch()
    (trial / "metadata.json").write_text(
        json.dumps(
            {
                "crs": "crs",
                "benchmark": "bench",
                "harness": "fuzz",
                "trial_num": 1,
            }
        ),
        encoding="utf-8",
    )
    (trial / "artifact").write_text("keep", encoding="utf-8")

    assert compact_trial(trial, tmp_path / "benchmarks", "exp") is True
    compact = json.loads((trial / RESULT_NAME).read_text(encoding="utf-8"))
    assert compact["pov_store_status"] == "not_created_before_failure"
    assert not (trial / "artifact").exists()


def test_raw_trial_contributes_named_findings_to_summary(tmp_path: Path) -> None:
    experiment = tmp_path / "experiment-data" / "exp"
    benchmarks = tmp_path / "benchmarks"
    _write_trial(experiment, benchmarks)

    _trial_csv, summary_csv = parse_experiment(experiment, benchmarks, tmp_path / "csv")
    with summary_csv.open(newline="", encoding="utf-8") as handle:
        summary = next(csv.DictReader(handle))
    assert json.loads(summary["known_cpv_ids_found"]) == ["cpv_0"]
    assert json.loads(summary["known_cpv_names_found"]) == ["Example overflow"]
