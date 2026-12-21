"""Cleanup utilities for managing disk space during experiments.

This module handles artifact cleanup to manage disk space using a whitelist approach:
- Keep only essential files needed for reporting and analysis
- Delete all other files to free disk space
"""

import ctypes
import json
import os
import shutil
import subprocess
from pathlib import Path

from crsbench.utils.logger import get_logger

logger = get_logger(__name__)


def _rmtree_with_docker(path: Path) -> bool:
    """Remove directory using Docker for root-owned files.

    Docker containers often create files owned by root that cannot be deleted
    by regular users. This function uses a Docker container to delete such files.

    Args:
        path: Directory to remove

    Returns:
        True if deletion succeeded, False otherwise
    """
    try:
        # Use alpine image to delete the directory
        # Mount parent directory and delete the target
        parent = path.parent.resolve()
        name = path.name
        result = subprocess.run(
            [
                "docker",
                "run",
                "--rm",
                "-v",
                f"{parent}:/mnt",
                "alpine",
                "rm",
                "-rf",
                f"/mnt/{name}",
            ],
            capture_output=True,
            text=True,
            errors="replace",
            timeout=300,
        )
        if result.returncode == 0:
            logger.debug(f"Deleted with Docker: {path}")
            return True
        logger.warning(f"Docker rm failed: {result.stderr}")
        return False
    except subprocess.TimeoutExpired:
        logger.warning(f"Docker rm timed out for {path}")
        return False
    except FileNotFoundError:
        logger.warning("Docker not available for cleanup")
        return False
    except Exception as e:
        logger.warning(f"Docker rm failed for {path}: {e}")
        return False


# Directories to EXCLUDE from copying (blacklist)
# These contain large build artifacts that aren't needed for results
EXCLUDE_PATTERNS: list[str] = [
    "oss-crs-workdir",
    "staged",
    "retries",
]

# Small top-level inputs consumed by framework CSV/metadata compaction.
FRAMEWORK_RESULT_INPUT_NAMES = {
    ".success",
    ".fail",
    "metadata.json",
    "llm-usage.json",
    "povs",
}
POV_RESULT_JSON_NAMES = {"pov_store.json", "snapshot_history.json"}


def _resolve_symlinks_pointing_to_excluded(trial_dir: Path) -> None:
    """Resolve symlinks that point to excluded directories.

    Some items (e.g., output/) may be symlinks to locations inside
    excluded dirs (oss-crs-workdir/, staged/).  Before cleanup,
    we convert these to real files/directories so deleting the
    excluded dirs does not break the symlinks.

    Args:
        trial_dir: Path to trial output directory
    """
    for item in trial_dir.iterdir():
        if not item.is_symlink():
            continue

        # Check if symlink points to an excluded directory
        try:
            target = item.resolve()
            target_rel = target.relative_to(trial_dir)
            # Check if target is inside an excluded directory
            if any(part in EXCLUDE_PATTERNS for part in target_rel.parts):
                logger.info(f"Resolving symlink {item.name} -> {target}")
                item.unlink()
                if target.is_dir():
                    shutil.copytree(target, item)
                elif target.exists():
                    shutil.copy2(target, item)
                logger.debug(f"Converted symlink to real: {item.name}")
        except (ValueError, OSError):
            # Target not relative to trial_dir or other error
            pass


def cleanup_trial_directory(trial_dir: Path) -> None:
    """Clean up a trial directory by removing blacklisted items.

    Uses blacklist approach: deletes only items matching EXCLUDE_PATTERNS.

    Args:
        trial_dir: Path to trial output directory
    """
    if not trial_dir.exists():
        logger.warning(f"Trial directory not found for cleanup: {trial_dir}")
        return

    logger.info(f"Cleaning up trial directory: {trial_dir}")

    # Resolve symlinks pointing to excluded directories before cleanup
    _resolve_symlinks_pointing_to_excluded(trial_dir)

    deleted_count = 0

    for pattern in EXCLUDE_PATTERNS:
        item = trial_dir / pattern
        if not item.exists():
            continue

        try:
            if item.is_dir():
                # Try normal deletion first
                try:
                    shutil.rmtree(item)
                    logger.debug(f"Deleted directory: {item.name}")
                except PermissionError:
                    # Try Docker for root-owned files (e.g., from Docker containers)
                    if _rmtree_with_docker(item):
                        logger.debug(f"Deleted directory with Docker: {item.name}")
                    else:
                        logger.warning(
                            f"Failed to delete {item.name} (permission denied, Docker fallback failed)"
                        )
                        continue
            else:
                item.unlink()
                logger.debug(f"Deleted file: {item.name}")
            deleted_count += 1
        except Exception as e:
            logger.warning(f"Failed to delete {item}: {e}")

    if deleted_count > 0:
        logger.info(f"Cleaned {deleted_count} items in {trial_dir.name}")
    else:
        logger.debug(f"No items to delete in {trial_dir.name}")


def _remove_item(item: Path) -> bool:
    """Remove one item, using Docker for root-owned directories when needed."""
    try:
        if item.is_dir() and not item.is_symlink():
            try:
                shutil.rmtree(item)
            except PermissionError:
                return _rmtree_with_docker(item)
        else:
            item.unlink(missing_ok=True)
        return True
    except Exception as exc:
        logger.warning(f"Failed to delete {item}: {exc}")
        return False


def _load_json_object(path: Path) -> dict:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"expected JSON object in {path}")
    return value


def _prepare_framework_result_inputs(trial_dir: Path) -> None:
    """Validate authoritative inputs and persist derived CSV metadata."""
    metadata_path = trial_dir / "metadata.json"
    _load_json_object(metadata_path)
    povs_dir = trial_dir / "povs"
    history_path = povs_dir / "snapshot_history.json"
    store_path = povs_dir / "pov_store.json"
    if (trial_dir / ".success").is_file():
        store = _load_json_object(store_path)
        history = _load_json_object(history_path)
        if not isinstance(store.get("povs"), dict):
            raise ValueError(f"missing POV mapping in {store_path}")
        if "snapshot_count" not in history:
            raise ValueError(f"missing snapshot_count in {history_path}")
    else:
        for optional_path in (store_path, history_path):
            if optional_path.exists():
                value = _load_json_object(optional_path)
                if optional_path == store_path and not isinstance(
                    value.get("povs"), dict
                ):
                    raise ValueError(f"missing POV mapping in {store_path}")

    final_snapshot = povs_dir / "snapshots" / "snapshot--01.json"
    if history_path.is_file():
        history = _load_json_object(history_path)
        count = int(history.get("snapshot_count", 0) or 0)
        history["framework_snapshot_count"] = max(
            0, count - int(final_snapshot.is_file())
        )
        history_path.write_text(json.dumps(history, indent=2) + "\n", encoding="utf-8")


def _prune_pov_store(povs_dir: Path) -> int:
    """Keep POV JSON metadata while deleting blobs and crash logs."""
    if not povs_dir.is_dir():
        return 0
    deleted = 0
    for item in sorted(
        povs_dir.rglob("*"), key=lambda path: len(path.parts), reverse=True
    ):
        if item.is_dir() and not item.is_symlink():
            try:
                item.rmdir()
            except OSError:
                pass
            continue
        if item.parent == povs_dir and item.name in POV_RESULT_JSON_NAMES:
            continue
        deleted += int(_remove_item(item))
    return deleted


def cleanup_trial_for_framework_results(trial_dir: Path) -> bool:
    """Immediately remove bulk data while preserving framework result inputs.

    This runs only after verification and terminal metadata publication. It
    retains only terminal metadata, LLM usage, POV JSON metadata, and
    ``snapshot_history.json``. Snapshot archives, raw POVs, builds, source trees, and logs are not
    needed by the framework CSVs or compact CPV inventory.
    """
    if not trial_dir.is_dir():
        logger.warning(
            f"Trial directory not found for framework-result cleanup: {trial_dir}"
        )
        return False
    metadata_path = trial_dir / "metadata.json"
    if not metadata_path.is_file():
        logger.warning(
            f"Skipping framework-result cleanup without metadata.json: {trial_dir}"
        )
        return False
    if (trial_dir / ".verification-undrained.json").is_file():
        logger.warning(
            f"Skipping framework-result cleanup with undrained verification: {trial_dir}"
        )
        return False

    try:
        _prepare_framework_result_inputs(trial_dir)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        logger.warning(f"Skipping unsafe framework-result cleanup: {exc}")
        return False

    deleted = _prune_pov_store(trial_dir / "povs")
    for item in list(trial_dir.iterdir()):
        if item.name in FRAMEWORK_RESULT_INPUT_NAMES:
            continue
        deleted += int(_remove_item(item))
    allowed_top_level = FRAMEWORK_RESULT_INPUT_NAMES
    unexpected_top_level = [
        item for item in trial_dir.iterdir() if item.name not in allowed_top_level
    ]
    unexpected_povs = []
    povs_dir = trial_dir / "povs"
    if povs_dir.is_dir():
        unexpected_povs = [
            item
            for item in povs_dir.rglob("*")
            if item.is_file()
            and not (item.parent == povs_dir and item.name in POV_RESULT_JSON_NAMES)
        ]
    if unexpected_top_level or unexpected_povs:
        logger.warning(
            f"Framework-result cleanup left prohibited artifacts in {trial_dir}"
        )
        return False
    logger.info(
        f"Framework-result cleanup removed {deleted} bulky item(s) from {trial_dir}"
    )
    return True


def _fsync_tree(root: Path) -> None:
    """Flush copied files and their containing directory before publication."""
    for path in root.rglob("*"):
        if path.is_file():
            with path.open("rb") as handle:
                os.fsync(handle.fileno())
    directories = [root, *(path for path in root.rglob("*") if path.is_dir())]
    for directory in reversed(directories):
        directory_fd = os.open(directory, os.O_RDONLY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)


def _exchange_directories(first: Path, second: Path) -> None:
    """Atomically exchange two directories using Linux renameat2."""
    libc = ctypes.CDLL(None, use_errno=True)
    renameat2 = libc.renameat2
    renameat2.argtypes = [
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_uint,
    ]
    renameat2.restype = ctypes.c_int
    result = renameat2(-100, os.fsencode(first), -100, os.fsencode(second), 2)
    if result != 0:
        error_number = ctypes.get_errno()
        raise OSError(error_number, os.strerror(error_number))


def publish_framework_results_atomic(trial_dir: Path, dest_dir: Path) -> None:
    """Durably publish only allowlisted metadata, atomically replacing retries."""
    _prepare_framework_result_inputs(trial_dir)
    temporary = dest_dir.with_name(f".{dest_dir.name}.tmp")
    if temporary.exists():
        shutil.rmtree(temporary)
    temporary.parent.mkdir(parents=True, exist_ok=True)
    try:
        temporary.mkdir()
        for name in FRAMEWORK_RESULT_INPUT_NAMES:
            source = trial_dir / name
            if not source.exists() or name == "povs":
                continue
            shutil.copy2(source, temporary / name)
        source_povs = trial_dir / "povs"
        if source_povs.is_dir():
            target_povs = temporary / "povs"
            target_povs.mkdir()
            for name in POV_RESULT_JSON_NAMES:
                source = source_povs / name
                if source.is_file():
                    shutil.copy2(source, target_povs / name)
        _fsync_tree(temporary)
        if dest_dir.exists():
            _exchange_directories(temporary, dest_dir)
            shutil.rmtree(temporary)
        else:
            temporary.replace(dest_dir)
        parent_fd = os.open(dest_dir.parent, os.O_RDONLY)
        try:
            os.fsync(parent_fd)
        finally:
            os.close(parent_fd)
    except Exception:
        if temporary.exists():
            shutil.rmtree(temporary, ignore_errors=True)
        raise


def remove_published_trial(trial_dir: Path, experiment_dir: Path) -> None:
    """Remove a published source trial and any now-empty experiment parents."""
    if not trial_dir.is_relative_to(experiment_dir):
        raise ValueError(f"trial path escapes experiment directory: {trial_dir}")
    if trial_dir.exists() and not _remove_item(trial_dir):
        raise OSError(f"failed to remove published source trial: {trial_dir}")
    parent = trial_dir.parent
    while parent != experiment_dir.parent:
        try:
            parent.rmdir()
        except OSError:
            break
        if parent == experiment_dir:
            break
        parent = parent.parent


def copy_trial_results(trial_dir: Path, dest_dir: Path) -> None:
    """Copy trial directory to destination, excluding blacklisted patterns.

    Uses blacklist approach: copies everything except EXCLUDE_PATTERNS.

    Args:
        trial_dir: Source trial directory
        dest_dir: Destination directory
    """
    if not trial_dir.exists():
        logger.warning(f"Trial directory not found for copying: {trial_dir}")
        return

    logger.info(f"Copying trial results from {trial_dir} to {dest_dir}")

    # Resolve symlinks pointing to excluded directories (e.g., output/ -> crs-build/...)
    # so their content is copied as real files instead of broken symlinks.
    _resolve_symlinks_pointing_to_excluded(trial_dir)

    def ignore_patterns(_directory: str, files: list[str]) -> set[str]:
        """Return set of files/directories to ignore."""
        return {f for f in files if f in EXCLUDE_PATTERNS}

    try:
        shutil.copytree(
            trial_dir,
            dest_dir,
            ignore=ignore_patterns,
            dirs_exist_ok=True,
        )
        logger.info(f"Copied trial results to {dest_dir}")
    except Exception as e:
        logger.warning(f"Failed to copy trial results: {e}")
