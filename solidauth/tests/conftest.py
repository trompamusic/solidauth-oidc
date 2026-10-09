from types import SimpleNamespace

import pytest

from solidauth import httpclient


@pytest.fixture(autouse=True)
def reset_user_agent():
    """Reset the user agent after each test."""
    original = httpclient.get_user_agent()
    yield
    httpclient.set_user_agent(original)


@pytest.fixture(autouse=True)
def reset_rate_limits():
    httpclient.reset_rate_limits()
    yield
    httpclient.reset_rate_limits()


@pytest.fixture
def clock(monkeypatch):
    clock = SimpleNamespace(now=0.0, epoch=1_700_000_000.0, waits=[])

    def sleep(seconds):
        clock.waits.append(seconds)
        clock.now += seconds

    monkeypatch.setattr(httpclient, "_monotonic", lambda: clock.now)
    monkeypatch.setattr(httpclient, "_wall_time", lambda: clock.epoch + clock.now)
    monkeypatch.setattr(httpclient, "_sleep", sleep)
    return clock
