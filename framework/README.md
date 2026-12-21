# CRSBench experiment wrapper

`framework/` is a local usability wrapper around CRSBench. It selects benchmarks,
models, and CRSs; renders a standard experiment; prepares local Valkey; checks the
LLM endpoint; and launches the native CRSBench evaluator, worker, and runner in
tmux. CRSBench remains responsible for execution, queues, evaluation, reports, and
trial artifacts.

The wrapper assumes one local experiment at a time.

## Configuration

`framework/cfg.json` contains only run-specific selections:

```json
{
  "llm_host": "http://127.0.0.1:4000",
  "models": ["claude-opus-4-8"],
  "crses": ["crs-bug-finding-claude-code"],
  "benchmarks": ["sanity-mock-c-delta-01"],
  "storage": "results"
}
```

Stable settings such as timeouts, worker sizing, evaluator sizing, task, and mode
live in `framework/experiment-template.yaml`.

CRS-specific environment variables live in `framework/cfg_crs_env.yaml`. Every
selected CRS is expanded across every selected model. Supported placeholders are
`{model}`, `{llm_host}`, and `{repo_root}`. To add another CRS, add its canonical
registry entry, add an `additional_env` mapping, and select its name in `cfg.json`.

Private or machine-local CRS profiles may be placed in the ignored
`framework/cfg_crs_env.local.yaml`; its `crses` mapping is merged with the tracked
profiles, and duplicate CRS names are rejected.

A profile may optionally enforce a completion reserve between an environment
timeout and `runtime.run_timeout`:

```yaml
crses:
  custom-crs:
    additional_env:
      WORK_TIMEOUT: "7000"
    run_timeout_reserve:
      timeout_env: WORK_TIMEOUT
      minimum_seconds: 3600
```

## Run

From the repository root:

```bash
uv run python framework/run.py --config framework/cfg.json --dry-run
uv run python framework/run.py --config framework/cfg.json
```

A dry run renders and validates all generated files and checks Caddy/models, but
does not stop workers, modify Valkey, create a durable archive, or launch tmux.

For a fresh run, the wrapper validates the configuration first, stops stale local
CRSBench workers, restarts the repository-owned loopback Valkey, flushes its
database, requires `PONG`, checks Caddy/models, archives the configuration, and
launches CRSBench. Valkey remains running afterward.

Destructive Valkey management is refused unless `runtime.redis_host` in the
template resolves to `localhost:6379` or `127.0.0.1:6379`. Remote and shared
services are never restarted or flushed.

## Logs and results

Each run archive is stored at:

```text
<storage>/framework-runs/<timestamp>/
├── experiment.yaml
├── runner.exit
├── logs/
│   ├── evaluator.log
│   ├── worker.log
│   └── run.log
├── csv/
│   ├── <experiment-name>_trial_metrics.csv
│   └── <experiment-name>_benchmark_summary.csv
└── support/
    ├── benchmark-suite.yaml
    ├── framework.json
    └── registry/
```

The two CSVs are convenience views generated from compact per-trial metadata.
CSV errors are logged but do not replace CRSBench's runner exit status.

While a trial is running, CRSBench saves its complete working data beneath:

```text
<storage>/experiment-data/<experiment-name>/.../trial-*/output/logs/crs/
└── <generated-crs-name>/log_dir/
```

Immediately after each job finishes verification, CRSBench's
`storage.metadata_only_after_trial` policy deletes its work/build trees, staged
source, raw output, POV blobs, snapshot archives, and logs. It retains only
terminal metadata, LLM usage, `pov_store.json`, and `snapshot_history.json`—the
small inputs required by the framework CSVs and CPV inventory.
Those inputs are copied to the deterministic
`<storage>/compact-results/experiment-data/<experiment>/` tree before the worker
returns, so remote workers and the local orchestrator use the same final source.
After a successful trial is durably published, its original
`experiment-data/.../trial-*` directory and any empty parent directories are
removed completely. Failed, undrained, or unpublished trials retain their source
directory so they remain diagnosable and retryable.

After the CRSBench runner exits, the wrapper writes
an atomic `trial-result.json` for each terminal trial and removes those remaining
report inputs. The compact result records the CSV metrics,
POV hashes and verdicts,
and each matched CPV's name, description, CWEs, origin, and references from
`benchmarks/<benchmark>/.aixcc/<harness>/<cpv>/vuln.yaml`. It does **not** retain
POV bytes, builds, source copies, snapshots, or trial logs. A compact trial keeps
only its terminal marker, `metadata.json`, and `trial-result.json`.

Final compaction is fail-safe: if `trial-result.json` cannot be created and
validated, the retained JSON inputs are left in place. Metadata-only runs support the framework CSVs but
cannot later replay or re-verify discovered POVs, or use them as inputs to a
bug-fixing experiment.

The foreground wrapper prints exact `tmux attach` and `tail -f` commands while a
run is active. These are run-level tmux logs and remain in the framework archive.

## Retry

Retry an archived experiment with:

```bash
uv run python framework/run.py \
  --config framework/cfg.json \
  --retry <storage>/framework-runs/<timestamp>/experiment.yaml
```

Retry mode restores archived suite and registry support files, stops stale local
workers, performs a non-destructive Valkey connectivity check, checks Caddy, and
runs CRSBench with `--queue-mode continue --retry-failed`. It never restarts or
flushes Valkey. Retry CSVs are written beneath that retry's archive directory.
Metadata-compacted failed trials can be retried. The new attempt starts from a
clean work directory and atomically replaces the prior durable trial metadata.

## Reparse existing results

```bash
uv run python -m framework.results \
  <storage>/experiment-data/run-YYYYMMDD-HHMMSS \
  --benchmarks-dir benchmarks \
  --output-dir <storage>/framework-runs/YYYYMMDD-HHMMSS/csv
```

## Cleanup behavior

The wrapper removes only transient files it generated for the current invocation:

- `benchmark-suites/custom/<run-id>.yaml`
- `oss-crs/registry/<crs>-<model>.yaml`
- `experiment-<run-id>.yaml`

Archived configuration, run-level tmux logs, CSVs, and compact trial metadata
remain durable. Most per-trial storage is released immediately after each job;
the remaining small JSON inputs are deleted after framework result generation.
CRSBench's native snapshot-based HTML/JSON reports are intentionally unavailable
in this metadata-only mode.
