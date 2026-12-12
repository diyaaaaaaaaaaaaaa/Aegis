"""Moto admin calls reach loopback only, and checks-off is confirmed (R6-5)."""

import pytest

from aegis.proofs import moto_admin as ma


@pytest.mark.parametrize(
    "endpoint",
    [
        "http://localhost:5001",
        "http://10.0.0.5:5001",
        "https://127.0.0.1:5001",
        "http://127.0.0.1",
        "http://example.com:5001",
    ],
)
def test_only_loopback_endpoints(endpoint):
    with pytest.raises(ma.AdminError, match="127.0.0.1"):
        ma.set_checks(endpoint, False)


def test_set_checks_reports_the_previous_state(monkeypatch):
    sent = []

    def fake(endpoint, path, data=b""):
        sent.append((path, data))
        return b'{"status": "ok", "PREVIOUS_INITIAL_NO_AUTH_ACTION_COUNT": "0.0"}'

    monkeypatch.setattr(ma, "_post", fake)
    assert ma.set_checks("http://127.0.0.1:5001", False) is True
    assert sent == [("/moto-api/reset-auth", b"inf")]


def test_checks_off_must_be_confirmed(monkeypatch):
    monkeypatch.setattr(ma, "_post", lambda *a, **k: b'{"PREVIOUS_INITIAL_NO_AUTH_ACTION_COUNT": "0"}')
    with pytest.raises(ma.AdminError, match="did not switch off"):
        ma.checks_off_confirmed("http://127.0.0.1:5001")


def test_unknown_recorder_action_refused():
    with pytest.raises(ma.AdminError):
        ma.recorder("http://127.0.0.1:5001", "replay-recording")


def test_requests_are_sent_as_plain_text(monkeypatch):
    """Moto reads reset-auth's raw body; a form content type makes it empty (live failure, 2026-12-11)."""
    seen = {}

    class Reply:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def read(self):
            return b'{"PREVIOUS_INITIAL_NO_AUTH_ACTION_COUNT": "inf"}'

    def fake_urlopen(req, timeout):
        seen["ct"], seen["body"], seen["method"] = req.get_header("Content-type"), req.data, req.get_method()
        return Reply()

    monkeypatch.setattr(ma.urllib.request, "urlopen", fake_urlopen)
    assert ma.set_checks("http://127.0.0.1:5001", True) is False
    assert seen == {"ct": "text/plain", "body": b"0", "method": "POST"}
