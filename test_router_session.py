"""Shared API session: polls must not login/logout on the router every time."""
import pytest
from librouteros.exceptions import ConnectionClosed

import router_client
from router_client import RouterConfig, session

CFG = RouterConfig(host="192.0.2.1", username="test", password="secret")


class FakePath:
    def __init__(self, api):
        self.api = api

    def select(self, *fields):
        if self.api.dead:
            raise ConnectionClosed("gone")
        return [{"name": "router"}]


class FakeApi:
    def __init__(self):
        self.dead = False
        self.closed = False

    def path(self, *parts):
        return FakePath(self)

    def close(self):
        self.closed = True


@pytest.fixture(autouse=True)
def fake_connect(monkeypatch):
    made = []

    def connect(cfg):
        api = FakeApi()
        made.append(api)
        return api

    monkeypatch.setattr(router_client, "_connect", connect)
    router_client._drop_session()
    yield made
    router_client._drop_session()


def test_session_reuses_one_connection(fake_connect):
    with session(CFG) as a:
        pass
    with session(CFG) as b:
        pass
    with session(CFG) as c:
        pass
    assert a is b is c
    assert len(fake_connect) == 1  # one login for three polls
    assert not a.closed


def test_dead_cached_connection_reconnects(fake_connect):
    with session(CFG) as a:
        pass
    a.dead = True  # router rebooted / idle drop
    with session(CFG) as b:
        pass
    assert b is not a
    assert a.closed
    assert len(fake_connect) == 2


def test_failure_mid_use_drops_session(fake_connect):
    with pytest.raises(ConnectionClosed):
        with session(CFG):
            raise ConnectionClosed("dropped mid-read")
    with session(CFG) as b:
        pass
    assert len(fake_connect) == 2
    assert b is fake_connect[1]


def test_config_change_reconnects(fake_connect):
    other = RouterConfig(host="192.0.2.2", username="test", password="secret")
    with session(CFG) as a:
        pass
    with session(other) as b:
        pass
    assert a is not b
    assert a.closed
    assert len(fake_connect) == 2


def test_dedicated_always_new_and_closed(fake_connect):
    with session(CFG) as shared:
        pass
    with session(CFG, dedicated=True) as d1:
        pass
    with session(CFG, dedicated=True) as d2:
        pass
    assert d1 is not d2 and d1 is not shared
    assert d1.closed and d2.closed and not shared.closed
    assert len(fake_connect) == 3
