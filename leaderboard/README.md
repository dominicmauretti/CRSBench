# Framework Leaderboard

A portable, read-only website for the CSV reports produced by `framework/`.
It combines historical `*_trial_metrics.csv` reports into a system leaderboard
and retains every original CSV field for trial-level inspection.

Features:

- normalized known-vulnerability recall ranking with deterministic tie-breakers;
- dynamic benchmark, harness, status, CRS, model, and text filters;
- summary cards, leading-system cards, analytics, and responsive tables;
- a home-page metric glossary and benchmark metric tooltips;
- CRS/model detail drawers with trial history, CPV findings, and raw data;
- all original CSV columns, including fields introduced by future schemas;
- automatic discovery of new and updated runs;
- completed, failed, in-progress, and interrupted run status;
- private invitation URL that exchanges the token for an HTTP-only cookie;
- no database, JavaScript toolchain, or third-party Python package.

The home page shows the winning CRS/model for each evaluated benchmark and a
**Runtime vs. findings** plot with per-trial averages for each CRS and model
across all runs and benchmarks. Each benchmark also has a bookmarkable page at
`/benchmarks/<benchmark-id>` where all
cards, rankings, charts, and details are restricted to that benchmark. The top
navigation uses compact project names while benchmark profiles retain full IDs.
Benchmark pages provide a **Download HTML** action that embeds the benchmark's
trial data, styles, and application code in one standalone file. The downloaded
snapshot can be opened and shared without the server or invitation token; its
filters, charts, rankings, and detail drawers continue to work offline.

**Runtime vs. findings** starts with faded points. Select a CRS or model to
highlight all matching points. Select one of each to narrow the highlight and
show the point's label, or select a point directly to choose both. Axis ticks show
elapsed time and average known findings. The selected label includes both
averages and trial and benchmark coverage. Selecting overlapping icons opens a
list of the systems at that spot.
Click empty plot space to clear both selections. In **Trial status by CRS**, each bar
pools matching trials across all runs and models for that CRS.
Select a CRS to display a second chart grouped by its models. Both charts follow
the benchmark filters; hover or focus a bar to see counts and percentages.

Optional benchmark profile metadata is loaded from
`benchmark_inventory_audit.csv` in the selected results directory. It supplies
language, benchmark type, harness and CPV counts, patch counts, repository, and
homepage information. If it is absent, benchmark pages continue to work using
metadata derived from trial CSVs.

## Ranking and aggregation

Each leaderboard row represents one unique `crs_name`, displayed as separate
CRS framework and model labels. Results for that configuration are merged across
all discovered framework runs. The run's `experiment_name` remains available as
provenance but is not used as the system identity because a framework run may
contain multiple CRS/model configurations.

The primary ranking metric is normalized known-vulnerability recall:

```text
sum(unique_known_vulnerabilities_found) / sum(total_known_vulnerabilities)
```

This keeps results comparable across benchmarks containing different numbers of
known vulnerabilities. Ties are resolved by pooled known-PoV precision, lower
failed-trial rate, average known vulnerabilities found, fastest first CPV,
and finally the system label. The CSV field `unique_vulnerability_precision` is
shown as recall in the UI because the framework computes it as found known
vulnerabilities divided by total known vulnerabilities.

Filters are applied to trial rows before aggregation, so summary cards, ranks,
charts, and detail metrics always describe the active filtered dataset. Missing
numeric values (`NA` or blank) are excluded from averages, while actual zeroes
remain zeroes. Failed and timed-out trials remain part of recall calculations.
Failure rate counts only explicitly failed trials divided by all matching
trials; timed-out trials are tracked separately and do not count as failures.
Pooled PoV precision is:

```text
sum(known_pov_count) / sum(verified_non_error_pov_count)
```

Older reports without CPV name, description, CWE, or PoV hash columns continue
to load; their detail drawers simply have less finding metadata.

## Run locally

From the repository root:

```bash
export LEADERBOARD_ACCESS_TOKEN="$(uv run python -c 'import secrets; print(secrets.token_urlsafe(32))')"
uv run python -m framework.leaderboard.app \
  --results-dir /testvol/crsbench/results \
  --host 127.0.0.1 \
  --port 8080
```

The application uses only the Python standard library. After copying the
`leaderboard/` directory out of this repository, it can also run directly from
inside that copied directory:

```bash
export LEADERBOARD_ACCESS_TOKEN="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
python3 app.py --results-dir /path/to/results --port 8080
```

The command prints the private invitation URL. Opening it stores a session
cookie and redirects to `/`, so the token does not remain in the address bar.
Anyone who receives the invitation URL can access the dashboard and can forward
it, so treat it as a password.

The results directory must contain:

```text
framework-runs/
  <run>/
    runner.exit
    csv/
      *_benchmark_summary.csv
      *_trial_metrics.csv
benchmark_inventory_audit.csv  # optional benchmark profile metadata
```

## Share a temporary HTTPS link

Keep the leaderboard bound to loopback and run a tunnel:

```bash
cloudflared tunnel --url http://127.0.0.1:8080
```

Append the printed `/access/<token>` path to the HTTPS hostname from
`cloudflared`. Both processes and the host must remain running. For a stable
address, configure a named Cloudflare Tunnel and run both processes as managed
services. Do not expose the Python server directly to the public internet.

## Configuration

Environment variables:

| Variable | Purpose |
|---|---|
| `LEADERBOARD_ACCESS_TOKEN` | Required invitation token, at least 24 characters |
| `LEADERBOARD_SESSION_SECRET` | Optional independent cookie-signing secret |
| `LEADERBOARD_RESULTS_DIR` | Default results directory |
| `LEADERBOARD_HOST` | Default bind host |
| `LEADERBOARD_PORT` | Default port |

CLI options include `--refresh-seconds` (default 30), `--stale-seconds`
(default 300), and `--session-hours` (default 168).

## Run status

- `runner.exit` containing `0`: completed
- `runner.exit` containing another integer: failed
- no exit marker and recent run/log activity: in progress
- no exit marker and stale activity: interrupted

For a stronger live signal, a runner may atomically maintain `run-status.json`
in the run directory with an ISO-8601 `updated_at` heartbeat and optional trial
counts. Final `runner.exit` always takes precedence.

```json
{
  "state": "in_progress",
  "updated_at": "2026-11-23T18:30:00Z",
  "expected_trials": 72,
  "running_trials": 4,
  "completed_trials": 31,
  "failed_trials": 1
}
```

Only aggregate CSV content is served. Raw trial logs and model conversations are
not exposed.
