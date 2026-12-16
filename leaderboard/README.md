# Framework Leaderboard

A portable, read-only website for the CSV reports produced by `framework/`.
It combines every `*_benchmark_summary.csv` into one leaderboard and links each
benchmark row to the matching rows in that run's `*_trial_metrics.csv`.

Features:

- user-selectable ranking by known-vulnerability recall or pooled precision;
- all original CSV columns, with sorting, search, and readable formatting;
- run-and-benchmark-specific trial pages;
- automatic discovery of new and updated runs;
- completed, failed, in-progress, and interrupted run status;
- private invitation URL that exchanges the token for an HTTP-only cookie;
- no database, JavaScript toolchain, or third-party Python package.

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
