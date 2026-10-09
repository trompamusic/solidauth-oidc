from unittest.mock import Mock, patch

import pytest
import requests

from solidauth import httpclient


@patch("solidauth.httpclient.requests.request")
def test_request_adds_configured_user_agent_and_default_timeout(mock_request):
    httpclient.set_user_agent("CLARA/1.0")

    httpclient.HttpClient().request("POST", "https://example.com/token", headers={"Accept": "application/json"})

    mock_request.assert_called_once_with(
        "POST",
        "https://example.com/token",
        headers={"Accept": "application/json", "User-Agent": "CLARA/1.0"},
        timeout=httpclient.DEFAULT_TIMEOUT,
    )


@patch("solidauth.httpclient.requests.request")
def test_request_preserves_user_agent_and_timeout_overrides(mock_request):
    httpclient.HttpClient().request(
        "GET",
        "https://example.com",
        headers={"user-agent": "Caller/2.0"},
        timeout=(10, 60),
    )

    headers = mock_request.call_args.kwargs["headers"]
    assert headers["User-Agent"] == "Caller/2.0"
    assert len(headers) == 1
    assert mock_request.call_args.kwargs["timeout"] == (10, 60)


def response(status, retry_after=None):
    r = requests.Response()
    r.status_code = status
    r._content = b"{}"
    r._content_consumed = True
    if retry_after is not None:
        r.headers["Retry-After"] = retry_after
    return r


def test_window_paces_starts_and_expires_at_exact_boundary(clock):
    httpclient.set_default_rate_limit(2, 10)
    httpclient.acquire("https://a.example/file")
    clock.now = 4
    httpclient.acquire("https://a.example/file")
    httpclient.acquire("https://b.example/file")
    assert not clock.waits
    httpclient.acquire("https://a.example/file")
    httpclient.acquire("https://a.example/file")
    assert clock.waits == [6, 4]


@pytest.mark.parametrize(
    "url,bucket,rate",
    [
        ("https://example.org/file", "example.org", httpclient.RateLimit(1, 5)),
        ("https://a.example.org/file", "example.org", httpclient.RateLimit(1, 5)),
        ("https://a.special.example.org/file", "special.example.org", httpclient.RateLimit(1, 2)),
        ("https://example.org.evil/file", "example.org.evil", None),
    ],
)
def test_bucket_uses_longest_matching_suffix(url, bucket, rate):
    httpclient.set_rate_limit("EXAMPLE.ORG", 1, 5)
    httpclient.set_rate_limit("special.example.org", 1, 2)
    assert httpclient._bucket_for(url) == (bucket, rate)


def test_sibling_hosts_share_budget(clock):
    httpclient.set_rate_limit("example.org", 1, 5)
    httpclient.acquire("https://a.example.org/file")
    httpclient.acquire("https://b.example.org/file")
    assert clock.waits == [5]


def test_retry_after_date(monkeypatch):
    monkeypatch.setattr(httpclient, "_wall_time", lambda: 1_700_000_000)
    assert httpclient.retry_after_seconds(response(429, "Tue, 14 Nov 2023 22:13:27 GMT")) == 7


def test_clients_share_rate_limit_budget(clock, monkeypatch):
    httpclient.set_default_rate_limit(1, 10)
    monkeypatch.setattr(httpclient.requests, "request", lambda *a, **kw: response(200))
    httpclient.HttpClient().get("https://pod.org/file")
    httpclient.HttpClient().get("https://pod.org/other")
    assert clock.waits == [10]


def test_429_pauses_host_even_when_retries_are_disabled(clock, monkeypatch):
    rejected = response(429, "5")
    send = Mock(return_value=rejected)
    monkeypatch.setattr(httpclient.requests, "request", send)
    assert httpclient.HttpClient().get("https://example.org/file", retry=False) is rejected
    send.assert_called_once()
    assert clock.now == 0
    httpclient.acquire("https://example.org/other")
    assert clock.waits == [5]


def test_long_retry_after_stops_retries_and_caps_pause(clock, monkeypatch):
    rejected = response(429, "3600")
    send = Mock(return_value=rejected)
    monkeypatch.setattr(httpclient.requests, "request", send)
    assert httpclient.HttpClient().get("https://example.org/file") is rejected
    send.assert_called_once()
    assert clock.now == 0
    httpclient.acquire("https://example.org/other")
    assert clock.waits == [60]


def test_retry_budget(clock, monkeypatch):
    send = Mock(return_value=response(429, "2"))
    monkeypatch.setattr(httpclient.requests, "request", send)
    assert httpclient.HttpClient().get("https://example.org/file").status_code == 429
    assert send.call_count == 4


def test_reset_disables_default_and_host_limits(clock):
    httpclient.set_default_rate_limit(1, 10)
    httpclient.set_rate_limit("example.org", 1, 20)
    httpclient.acquire("https://example.org/file")
    httpclient.reset_rate_limits()
    for host in ("example.org", "other.org"):
        httpclient.acquire(f"https://{host}/file")
        httpclient.acquire(f"https://{host}/file")
    assert not clock.waits


@pytest.mark.parametrize("header", [None, "bad"])
def test_429_without_valid_retry_after_returns_immediately(clock, monkeypatch, header):
    httpclient.set_rate_limit("example.org", 1, 7)
    rejected = response(429, header)
    send = Mock(return_value=rejected)
    monkeypatch.setattr(httpclient.requests, "request", send)
    assert httpclient.HttpClient().get("https://example.org/file") is rejected
    assert send.call_count == 1
    assert not clock.waits
