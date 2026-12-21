"""Tests for crsbench.evaluation.cleanup module."""

import json
from pathlib import Path

from crsbench.evaluation.cleanup import (
    cleanup_trial_directory,
    cleanup_trial_for_framework_results,
    copy_trial_results,
    publish_framework_results_atomic,
    remove_published_trial,
)


class TestCopyTrialResults:
    """Tests for copy_trial_results()."""

    def test_copies_regular_files(self, tmp_path: Path) -> None:
        """Regular files are copied to destination."""
        trial_dir = tmp_path / "trial-1"
        trial_dir.mkdir()
        (trial_dir / "metadata.json").write_text('{"status": "ok"}')
        (trial_dir / "log.txt").write_text("some log")

        dest = tmp_path / "dest"
        copy_trial_results(trial_dir, dest)

        assert (dest / "metadata.json").read_text() == '{"status": "ok"}'
        assert (dest / "log.txt").read_text() == "some log"

    def test_excludes_crs_compose_workdir(self, tmp_path: Path) -> None:
        """oss-crs-workdir/ directory is excluded from copy."""
        trial_dir = tmp_path / "trial-1"
        trial_dir.mkdir()
        (trial_dir / "metadata.json").write_text("{}")
        workdir = trial_dir / "oss-crs-workdir"
        workdir.mkdir()
        (workdir / "big-artifact").write_text("x" * 1000)

        dest = tmp_path / "dest"
        copy_trial_results(trial_dir, dest)

        assert (dest / "metadata.json").exists()
        assert not (dest / "oss-crs-workdir").exists()

    def test_excludes_staged(self, tmp_path: Path) -> None:
        """staged/ directory is excluded from copy."""
        trial_dir = tmp_path / "trial-1"
        trial_dir.mkdir()
        (trial_dir / "metadata.json").write_text("{}")
        staged = trial_dir / "staged"
        staged.mkdir()
        (staged / "benchmark-copy").write_text("benchmark data")

        dest = tmp_path / "dest"
        copy_trial_results(trial_dir, dest)

        assert (dest / "metadata.json").exists()
        assert not (dest / "staged").exists()

    def test_resolves_symlink_to_excluded_dir(self, tmp_path: Path) -> None:
        """Symlinks pointing into excluded dirs are resolved and copied as real files."""
        trial_dir = tmp_path / "trial-1"
        trial_dir.mkdir()

        # Create oss-crs-workdir/out/ with actual content
        workdir = trial_dir / "oss-crs-workdir"
        workdir.mkdir()
        out_real = workdir / "out"
        out_real.mkdir()
        (out_real / "fuzzer_output.txt").write_text("crash data")
        (out_real / "seeds").mkdir()
        (out_real / "seeds" / "seed1").write_text("seed")

        # output/ is a symlink to oss-crs-workdir/out/
        output_link = trial_dir / "output"
        output_link.symlink_to(out_real)

        dest = tmp_path / "dest"
        copy_trial_results(trial_dir, dest)

        # oss-crs-workdir/ excluded
        assert not (dest / "oss-crs-workdir").exists()
        # output/ copied as real directory with content
        assert (dest / "output").exists()
        assert not (dest / "output").is_symlink()
        assert (dest / "output" / "fuzzer_output.txt").read_text() == "crash data"
        assert (dest / "output" / "seeds" / "seed1").read_text() == "seed"

    def test_resolves_file_symlink_to_excluded_dir(self, tmp_path: Path) -> None:
        """File symlinks pointing into excluded dirs are resolved and copied."""
        trial_dir = tmp_path / "trial-1"
        trial_dir.mkdir()

        workdir = trial_dir / "oss-crs-workdir"
        workdir.mkdir()
        (workdir / "result.log").write_text("log content")

        # Symlink a file into oss-crs-workdir/
        link = trial_dir / "result.log"
        link.symlink_to(workdir / "result.log")

        dest = tmp_path / "dest"
        copy_trial_results(trial_dir, dest)

        assert not (dest / "oss-crs-workdir").exists()
        assert (dest / "result.log").read_text() == "log content"
        assert not (dest / "result.log").is_symlink()

    def test_nonexistent_trial_dir(self, tmp_path: Path) -> None:
        """Non-existent trial dir logs warning and returns without error."""
        dest = tmp_path / "dest"
        copy_trial_results(tmp_path / "nonexistent", dest)
        assert not dest.exists()

    def test_symlink_not_pointing_to_excluded_is_preserved(
        self, tmp_path: Path
    ) -> None:
        """Symlinks not pointing to excluded dirs are copied normally."""
        trial_dir = tmp_path / "trial-1"
        trial_dir.mkdir()

        # Create a regular dir and symlink to it (not excluded)
        data_dir = trial_dir / "data"
        data_dir.mkdir()
        (data_dir / "file.txt").write_text("hello")

        link = trial_dir / "data-link"
        link.symlink_to(data_dir)

        dest = tmp_path / "dest"
        copy_trial_results(trial_dir, dest)

        assert (dest / "data" / "file.txt").read_text() == "hello"
        assert (dest / "data-link").exists()


class TestCleanupTrialDirectory:
    """Tests for cleanup_trial_directory()."""

    def test_deletes_excluded_dirs(self, tmp_path: Path) -> None:
        """Excluded directories are deleted."""
        trial_dir = tmp_path / "trial-1"
        trial_dir.mkdir()
        (trial_dir / "metadata.json").write_text("{}")
        (trial_dir / "oss-crs-workdir").mkdir()
        (trial_dir / "oss-crs-workdir" / "artifact").write_text("big")
        (trial_dir / "staged").mkdir()

        cleanup_trial_directory(trial_dir)

        assert (trial_dir / "metadata.json").exists()
        assert not (trial_dir / "oss-crs-workdir").exists()
        assert not (trial_dir / "staged").exists()

    def test_resolves_symlink_before_cleanup(self, tmp_path: Path) -> None:
        """Symlinks to excluded dirs are resolved before excluded dirs are deleted."""
        trial_dir = tmp_path / "trial-1"
        trial_dir.mkdir()

        workdir = trial_dir / "oss-crs-workdir"
        workdir.mkdir()
        out_real = workdir / "out"
        out_real.mkdir()
        (out_real / "result.txt").write_text("important")

        output_link = trial_dir / "output"
        output_link.symlink_to(out_real)

        cleanup_trial_directory(trial_dir)

        # oss-crs-workdir deleted
        assert not (trial_dir / "oss-crs-workdir").exists()
        # output/ resolved to real dir and preserved
        assert (trial_dir / "output" / "result.txt").read_text() == "important"
        assert not (trial_dir / "output").is_symlink()


class TestCleanupTrialForFrameworkResults:
    """Tests for immediate framework metadata-only cleanup."""

    def test_keeps_report_inputs_and_removes_bulk_data(self, tmp_path: Path) -> None:
        trial_dir = tmp_path / "trial-1"
        trial_dir.mkdir()
        for name in (".success", "metadata.json", "worker.log", "llm-usage.json"):
            (trial_dir / name).write_text("{}")
        (trial_dir / "snapshot-0001.tar.gz").write_bytes(b"large snapshot")
        (trial_dir / "snapshot-0001.complete").touch()
        povs = trial_dir / "povs"
        (povs / "cpvs" / "cpv_0" / "blobs").mkdir(parents=True)
        (povs / "cpvs" / "cpv_0" / "blobs" / "hash.blob").write_bytes(b"pov")
        (povs / "cpvs" / "cpv_0" / "crash.log").write_text("large log")
        (povs / "pov_store.json").write_text('{"povs": {}}')
        (povs / "snapshot_history.json").write_text('{"snapshot_count": 2}')
        (povs / "snapshots").mkdir()
        (povs / "snapshots" / "snapshot--01.json").write_text("{}")
        (trial_dir / "oss-crs-workdir").mkdir()
        (trial_dir / "oss-crs-workdir" / "build").write_bytes(b"x" * 1000)
        (trial_dir / "output").mkdir()
        (trial_dir / "output" / "raw-pov").write_bytes(b"raw")

        cleanup_trial_for_framework_results(trial_dir)

        assert (trial_dir / "metadata.json").is_file()
        assert not (trial_dir / "snapshot-0001.tar.gz").exists()
        assert not (trial_dir / "snapshot-0001.complete").exists()
        assert (povs / "pov_store.json").is_file()
        assert (
            json.loads((povs / "snapshot_history.json").read_text())[
                "framework_snapshot_count"
            ]
            == 1
        )
        assert not (povs / "snapshots").exists()
        assert not (povs / "cpvs" / "cpv_0" / "blobs" / "hash.blob").exists()
        assert not (trial_dir / "oss-crs-workdir").exists()
        assert not (trial_dir / "output").exists()

    def test_unlinks_output_symlink_without_materializing_workdir(
        self, tmp_path: Path
    ) -> None:
        trial_dir = tmp_path / "trial-1"
        trial_dir.mkdir()
        (trial_dir / "metadata.json").write_text("{}")
        workdir = trial_dir / "oss-crs-workdir"
        output = workdir / "output"
        output.mkdir(parents=True)
        (output / "large").write_bytes(b"x" * 1000)
        (trial_dir / "output").symlink_to(output)

        cleanup_trial_for_framework_results(trial_dir)

        assert not (trial_dir / "output").exists()
        assert not workdir.exists()

    def test_skips_cleanup_when_verification_is_undrained(self, tmp_path: Path) -> None:
        trial_dir = tmp_path / "trial-1"
        trial_dir.mkdir()
        (trial_dir / "metadata.json").write_text("{}")
        (trial_dir / ".verification-undrained.json").write_text("{}")
        (trial_dir / "raw-pov").write_bytes(b"keep until verified")

        assert cleanup_trial_for_framework_results(trial_dir) is False
        assert (trial_dir / "raw-pov").is_file()

    def test_skips_cleanup_without_metadata(self, tmp_path: Path) -> None:
        trial_dir = tmp_path / "trial-1"
        trial_dir.mkdir()
        (trial_dir / "diagnostic.log").write_text("keep")

        assert cleanup_trial_for_framework_results(trial_dir) is False
        assert (trial_dir / "diagnostic.log").is_file()

    def test_success_requires_valid_authoritative_json(self, tmp_path: Path) -> None:
        trial_dir = tmp_path / "trial-1"
        (trial_dir / "povs").mkdir(parents=True)
        (trial_dir / ".success").touch()
        (trial_dir / "metadata.json").write_text("{}")
        (trial_dir / "povs" / "pov_store.json").write_text("{broken")
        (trial_dir / "povs" / "snapshot_history.json").write_text(
            '{"snapshot_count": 1}'
        )
        (trial_dir / "raw-pov").write_bytes(b"keep")

        assert cleanup_trial_for_framework_results(trial_dir) is False
        assert (trial_dir / "raw-pov").is_file()

    def test_failed_trial_rejects_structurally_invalid_pov_store(
        self, tmp_path: Path
    ) -> None:
        trial_dir = tmp_path / "trial-1"
        (trial_dir / "povs").mkdir(parents=True)
        (trial_dir / ".fail").touch()
        (trial_dir / "metadata.json").write_text("{}")
        (trial_dir / "povs" / "pov_store.json").write_text("{}")
        (trial_dir / "raw-pov").write_bytes(b"keep")

        assert cleanup_trial_for_framework_results(trial_dir) is False
        assert (trial_dir / "raw-pov").is_file()

    def test_atomic_copy_replaces_stale_terminal_state(self, tmp_path: Path) -> None:
        source = tmp_path / "source"
        (source / "povs").mkdir(parents=True)
        (source / ".success").touch()
        (source / "metadata.json").write_text('{"success": true}')
        (source / "povs" / "pov_store.json").write_text('{"povs": {}}')
        (source / "povs" / "snapshot_history.json").write_text('{"snapshot_count": 1}')
        destination = tmp_path / "destination"
        destination.mkdir()
        (destination / ".fail").touch()
        (destination / "stale").write_text("old")

        publish_framework_results_atomic(source, destination)

        assert (destination / ".success").is_file()
        assert not (destination / ".fail").exists()
        assert not (destination / "stale").exists()

    def test_remove_published_trial_prunes_empty_parents(self, tmp_path: Path) -> None:
        experiment = tmp_path / "experiment"
        trial = experiment / "crs" / "bench" / "trial-1"
        trial.mkdir(parents=True)
        (trial / "metadata.json").write_text("{}")

        remove_published_trial(trial, experiment)

        assert not trial.exists()
        assert not experiment.exists()
