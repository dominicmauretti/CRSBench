import time

from leaderboard.app import _signature, _valid_session


def test_signed_session_cookie() -> None:
    expires = int(time.time()) + 60
    signature = _signature("invite-token", expires, "secret")
    cookie = f"crsbench_leaderboard={expires}.{signature}"
    assert _valid_session(cookie, token="invite-token", secret="secret")
    assert not _valid_session(cookie, token="different-token", secret="secret")


def test_expired_or_malformed_session_cookie() -> None:
    expires = int(time.time()) - 1
    signature = _signature("invite-token", expires, "secret")
    assert not _valid_session(
        f"crsbench_leaderboard={expires}.{signature}",
        token="invite-token",
        secret="secret",
    )
    assert not _valid_session("crsbench_leaderboard=bad", token="x", secret="y")
