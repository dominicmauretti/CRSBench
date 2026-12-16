import csv
import json
import time
from pathlib import Path

from leaderboard.indexer import ResultIndex, _run_status


def _csv(path: Path, header: list[str], rows: list[list[object]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as stream:
        writer = csv.writer(stream)
        writer.writerow(header)
        writer.writerows(rows)


def test_index_pairs_summary_and_trials(tmp_path: Path) -> None:
    run = tmp_path / "framework-runs" / "20261120-180331-095512"
    _csv(
        run / "csv" / "example_benchmark_summary.csv",
        ["benchmark_name", "known_vulnerability_recall", "pooled_known_pov_precision"],
        [["bench-a", "0.25", "NA"]],
    )
    _csv(
        run / "csv" / "example_trial_metrics.csv",
        ["benchmark_name", "trial_number", "trial_status"],
        [["bench-a", "1", "completed"], ["bench-b", "1", "failed"]],
    )
    (run / "runner.exit").write_text("0", encoding="utf-8")

    index = ResultIndex(tmp_path, refresh_seconds=0)
    summary = index.summary()
    assert summary["benchmark_rows"][0]["run_id"] == "run-20261120-180331-095512"
    assert summary["benchmark_rows"][0]["known_vulnerability_recall"] == 0.25
    assert summary["benchmark_rows"][0]["pooled_known_pov_precision"] is None
    loaded = index.run("run-20261120-180331-095512")
    assert loaded is not None
    assert len(loaded.trials) == 2
    assert loaded.benchmarks[0]["dataset_id"] == "example"
    assert loaded.trials[0]["dataset_id"] == "example"
    assert loaded.status["state"] == "completed"


def test_live_manifest_and_stale_status(tmp_path: Path) -> None:
    run = tmp_path / "run"
    run.mkdir()
    (run / "run-status.json").write_text(
        json.dumps(
            {
                "updated_at": "2026-11-23T18:30:00+00:00",
                "expected_trials": 10,
                "completed_trials": 3,
            }
        ),
        encoding="utf-8",
    )
    current = 1795458700.0
    status = _run_status(run, now=current, stale_seconds=600)
    assert status["state"] == "in_progress"
    assert status["progress"]["completed_trials"] == 3

    status = _run_status(run, now=current + 1000, stale_seconds=600)
    assert status["state"] == "interrupted"


def test_exit_marker_takes_precedence(tmp_path: Path) -> None:
    (tmp_path / "runner.exit").write_text("7", encoding="utf-8")
    status = _run_status(tmp_path, now=time.time(), stale_seconds=300)
    assert status == {
        "state": "failed",
        "exit_code": 7,
        "updated_at": status["updated_at"],
    }


def test_multiple_csv_pairs_keep_dataset_identity(tmp_path: Path) -> None:
    run = tmp_path / "framework-runs" / "20261120-180331-095512"
    for dataset in ("original", "reevaluated"):
        _csv(
            run / "csv" / f"{dataset}_benchmark_summary.csv",
            ["benchmark_name", "known_vulnerability_recall"],
            [["bench-a", "0.5"]],
        )
        _csv(
            run / "csv" / f"{dataset}_trial_metrics.csv",
            ["benchmark_name", "trial_number"],
            [["bench-a", "1"]],
        )

    index = ResultIndex(tmp_path, refresh_seconds=0)
    loaded = index.run("run-20261120-180331-095512")
    assert loaded is not None
    assert {row["dataset_id"] for row in loaded.benchmarks} == {
        "original",
        "reevaluated",
    }
    assert {row["dataset_id"] for row in loaded.trials} == {
        "original",
        "reevaluated",
    }
