"""Small authenticated HTTP server for the framework CSV leaderboard."""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import mimetypes
import os
import secrets
import sys
import time
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import quote, unquote, urlparse

if __package__ in {None, ""}:
    from indexer import ResultIndex
else:
    from leaderboard.indexer import ResultIndex

ROOT = Path(__file__).resolve().parent
COOKIE_NAME = "crsbench_leaderboard"


def _signature(token: str, expires: int, secret: str) -> str:
    message = f"{token}:{expires}".encode()
    return hmac.new(secret.encode(), message, hashlib.sha256).hexdigest()


def _valid_session(cookie_header: str | None, *, token: str, secret: str) -> bool:
    if not cookie_header:
        return False
    cookie = SimpleCookie()
    try:
        cookie.load(cookie_header)
        value = cookie[COOKIE_NAME].value
        expires_text, signature = value.split(".", 1)
        expires = int(expires_text)
    except (KeyError, ValueError):
        return False
    expected = _signature(token, expires, secret)
    return expires >= int(time.time()) and hmac.compare_digest(signature, expected)


class LeaderboardServer(ThreadingHTTPServer):
    """HTTP server carrying immutable application configuration."""

    def __init__(self, address, handler, *, index, token, secret, session_seconds):
        super().__init__(address, handler)
        self.index = index
        self.access_token = token
        self.session_secret = secret
        self.session_seconds = session_seconds


class Handler(BaseHTTPRequestHandler):
    server: LeaderboardServer

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        path = unquote(parsed.path)

        if path.startswith("/access/"):
            supplied = path.removeprefix("/access/")
            if hmac.compare_digest(supplied, self.server.access_token):
                self._grant_access()
            else:
                self._text(HTTPStatus.FORBIDDEN, "Invalid access link")
            return

        if not _valid_session(
            self.headers.get("Cookie"),
            token=self.server.access_token,
            secret=self.server.session_secret,
        ):
            self._text(
                HTTPStatus.UNAUTHORIZED,
                "Use the private invitation link to access this dashboard.",
            )
            return

        if path == "/" or path.startswith("/runs/") or path.startswith("/benchmarks/"):
            self._file(ROOT / "static" / "index.html", "text/html; charset=utf-8")
        elif path == "/api/index":
            self._json(HTTPStatus.OK, self.server.index.summary())
        elif path == "/api/leaderboard":
            self._json(HTTPStatus.OK, self.server.index.leaderboard())
        elif path == "/api/status":
            summary = self.server.index.summary()
            self._json(
                HTTPStatus.OK,
                {
                    "generated_at": summary["generated_at"],
                    "runs": summary["runs"],
                },
            )
        elif path.startswith("/api/runs/"):
            self._run_api(path)
        elif path.startswith("/static/"):
            relative = path.removeprefix("/static/")
            if "/" in relative or relative.startswith("."):
                self._text(HTTPStatus.NOT_FOUND, "Not found")
            else:
                self._file(ROOT / "static" / relative)
        else:
            self._text(HTTPStatus.NOT_FOUND, "Not found")

    def _run_api(self, path: str) -> None:
        parts = path.strip("/").split("/")
        if len(parts) != 3:
            self._text(HTTPStatus.NOT_FOUND, "Not found")
            return
        run = self.server.index.run(parts[2])
        if run is None:
            self._text(HTTPStatus.NOT_FOUND, "Run not found")
            return
        self._json(HTTPStatus.OK, run.public(include_trials=True))

    def _grant_access(self) -> None:
        expires = int(time.time()) + self.server.session_seconds
        signature = _signature(
            self.server.access_token, expires, self.server.session_secret
        )
        secure = "; Secure" if self.headers.get("X-Forwarded-Proto") == "https" else ""
        self.send_response(HTTPStatus.SEE_OTHER)
        self.send_header("Location", "/")
        self.send_header(
            "Set-Cookie",
            f"{COOKIE_NAME}={expires}.{signature}; Path=/; HttpOnly; SameSite=Lax; Max-Age={self.server.session_seconds}{secure}",
        )
        self.send_header("Cache-Control", "no-store")
        self.end_headers()

    def _file(self, path: Path, content_type: str | None = None) -> None:
        try:
            body = path.read_bytes()
        except OSError:
            self._text(HTTPStatus.NOT_FOUND, "Not found")
            return
        self.send_response(HTTPStatus.OK)
        self.send_header(
            "Content-Type",
            content_type
            or mimetypes.guess_type(path.name)[0]
            or "application/octet-stream",
        )
        self.send_header("Content-Length", str(len(body)))
        self.send_header(
            "Cache-Control",
            "no-store" if path.name == "index.html" else "public, max-age=300",
        )
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.end_headers()
        self.wfile.write(body)

    def _json(self, status: HTTPStatus, value: object) -> None:
        body = json.dumps(value, separators=(",", ":"), allow_nan=False).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def _text(self, status: HTTPStatus, message: str) -> None:
        body = message.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:
        del format
        status = args[1] if len(args) > 1 else "?"
        route = (
            "/access/<redacted>"
            if self.path.startswith("/access/")
            else urlparse(self.path).path
        )
        sys.stderr.write(
            f'{self.address_string()} - "{self.command} {route}" {status}\n'
        )


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Serve the CRSBench CSV leaderboard")
    parser.add_argument(
        "--results-dir",
        type=Path,
        default=Path(os.environ.get("LEADERBOARD_RESULTS_DIR", "results")),
        help="Directory containing framework-runs/ (default: results)",
    )
    parser.add_argument(
        "--host", default=os.environ.get("LEADERBOARD_HOST", "127.0.0.1")
    )
    parser.add_argument(
        "--port", type=int, default=int(os.environ.get("LEADERBOARD_PORT", "8080"))
    )
    parser.add_argument("--refresh-seconds", type=float, default=30)
    parser.add_argument("--stale-seconds", type=float, default=300)
    parser.add_argument("--session-hours", type=float, default=168)
    return parser


def main() -> int:
    args = _parser().parse_args()
    token = os.environ.get("LEADERBOARD_ACCESS_TOKEN")
    if not token or len(token) < 24:
        sys.stderr.write(
            "LEADERBOARD_ACCESS_TOKEN must be set to at least 24 characters.\n"
        )
        sys.stderr.write(f"Example token: {secrets.token_urlsafe(32)}\n")
        return 2
    secret = (
        os.environ.get("LEADERBOARD_SESSION_SECRET")
        or hashlib.sha256(f"leaderboard:{token}".encode()).hexdigest()
    )
    index = ResultIndex(
        args.results_dir,
        refresh_seconds=args.refresh_seconds,
        stale_seconds=args.stale_seconds,
    )
    if not index.runs_dir.is_dir():
        sys.stderr.write(
            f"Expected a framework-runs directory under {args.results_dir.resolve()}\n"
        )
        return 2
    index.refresh(force=True)
    server = LeaderboardServer(
        (args.host, args.port),
        Handler,
        index=index,
        token=token,
        secret=secret,
        session_seconds=int(args.session_hours * 3600),
    )
    encoded_token = quote(token, safe="")
    sys.stdout.write(
        f"Leaderboard: http://{args.host}:{args.port}/access/{encoded_token}\n"
    )
    sys.stdout.write(f"Results: {args.results_dir.resolve()}\n")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
