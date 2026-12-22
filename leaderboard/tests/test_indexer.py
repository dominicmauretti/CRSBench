import csv
import json
import time
from pathlib import Path

from leaderboard.indexer import (
    ResultIndex,
    _benchmark_inventory,
    _benchmark_label,
    _run_status,
    parse_crs_name,
)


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


def test_parse_current_crs_and_model_names() -> None:
    assert parse_crs_name("crs-bug-finding-opencode-claude-opus-5-5") == (
        "OpenCode",
        "Claude Opus 5.5",
    )
    assert parse_crs_name("crs-bug-finding-claude-code-gpt-5-6-sol") == (
        "Claude Code",
        "GPT-5.6 Sol",
    )
    assert parse_crs_name("crs-bug-finding-codex-gpt-5-1") == (
        "Codex",
        "GPT-5.1",
    )
    assert parse_crs_name("atlantis-multilang-wo-concolic-grok-4-7") == (
        "Atlantis",
        "Grok 4.7",
    )
    assert parse_crs_name("discver-claude-opus-4-8") == (
        "Discver",
        "Claude Opus 4.8",
    )


def test_parse_unknown_names_has_readable_fallback() -> None:
    assert parse_crs_name("future-crs") == ("Future Crs", "Unknown model")
    assert parse_crs_name("discver-future-model-2") == (
        "Discver",
        "Future Model 2",
    )


def test_leaderboard_normalizes_trials_and_findings(tmp_path: Path) -> None:
    run = tmp_path / "framework-runs" / "20261218-164234-997423"
    _csv(
        run / "csv" / "results_trial_metrics.csv",
        [
            "experiment_name",
            "crs_name",
            "benchmark_name",
            "harness_name",
            "trial_number",
            "trial_status",
            "known_cpv_ids_found",
            "known_cpv_names_found",
            "known_cpv_descriptions_found",
            "known_cpv_cwes_found",
            "known_cpv_pov_hashes",
            "future_metric",
        ],
        [
            [
                "run-20261218-164234-997423",
                "discver-grok-4-7",
                "bench-a",
                "harness-a",
                1,
                "completed",
                '["cpv_1"]',
                '["Overflow"]',
                '["A useful description"]',
                '[["CWE-120"]]',
                '[["abc"]]',
                "preserved",
            ]
        ],
    )

    index = ResultIndex(tmp_path, refresh_seconds=0)
    result = index.leaderboard()
    trial = result["trials"][0]
    assert trial["crs"] == "Discver"
    assert trial["model"] == "Grok 4.7"
    assert trial["system_id"] == "discver-grok-4-7"
    assert trial["future_metric"] == "preserved"
    assert trial["cpv_findings"] == [
        {
            "id": "cpv_1",
            "name": "Overflow",
            "description": "A useful description",
            "cwes": ["CWE-120"],
            "pov_hashes": ["abc"],
        }
    ]


def test_benchmark_inventory_is_limited_to_evaluated_benchmarks(
    tmp_path: Path,
) -> None:
    _csv(
        tmp_path / "benchmark_inventory_audit.csv",
        [
            "Benchmark",
            "Type",
            "Total Harnesses",
            "Vulnerable Harnesses",
            "Unique CPVs",
            "Language",
            "Future Field",
        ],
        [
            ["asc-nginx-delta-01", "Both", 3, 3, 14, "c", "preserved"],
            ["not-evaluated", "Full", 1, 1, 1, "jvm", "other"],
        ],
    )
    run = tmp_path / "framework-runs" / "20261218-164234-997423"
    _csv(
        run / "csv" / "results_trial_metrics.csv",
        [
            "experiment_name",
            "crs_name",
            "benchmark_name",
            "harness_name",
            "trial_status",
            "sanitizer",
            "run_mode",
        ],
        [
            [
                "run-20261218-164234-997423",
                "discver-grok-4-7",
                "asc-nginx-delta-01",
                "pov_harness",
                "completed",
                "address",
                "full",
            ]
        ],
    )

    result = ResultIndex(tmp_path, refresh_seconds=0).leaderboard()
    assert len(result["benchmarks"]) == 1
    benchmark = result["benchmarks"][0]
    assert benchmark["id"] == "asc-nginx-delta-01"
    assert benchmark["display_name"] == "Nginx"
    assert benchmark["unique_cpvs"] == 14
    assert benchmark["Future Field"] == "preserved"
    assert benchmark["evaluated_harnesses"] == 1
    assert benchmark["sanitizers"] == ["address"]


def test_benchmark_inventory_fallbacks(tmp_path: Path) -> None:
    inventory, warnings = _benchmark_inventory(tmp_path / "missing.csv")
    assert inventory == {}
    assert warnings == ["Benchmark inventory not found: missing.csv"]
    assert _benchmark_label("atlanta-activemq-delta-01") == "ActiveMQ"
    assert _benchmark_label("afc-new-project-full-01") == "New Project"
