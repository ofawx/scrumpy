from base64 import b64encode

import pytest

from scrumpy.registration import Registration

ADMIN = [
    "/dashboard",
    "/dashboard/data",
    "/status",
    "/trace",
    "/receipts",
    "/aiqaReceipts",
    "/flush",
    "/flushPersonal",
    "/flushShared",
    "/reregister",
    "/pushTest",
]
OPEN = ["/", "/capabilities"]


def login(password):
    return "Basic " + b64encode(f"admin:{password}".encode()).decode()


@pytest.fixture
def from_elsewhere(monkeypatch):
    monkeypatch.setattr("scrumpy.auth.ip_address", lambda _: type("IP", (), {"is_loopback": False}))


@pytest.mark.parametrize("path", ADMIN)
def test_needs_the_password(ask, server, path):
    server.password = "cidér"
    reply = ask(path, "POST")
    assert reply.status == 401
    assert reply.headers["WWW-Authenticate"].startswith("Basic")
    for wrong in (login("perry"), login(""), "Basic !", "Basic", "Bearer cidér"):
        assert ask(path, "POST", Authorization=wrong).status == 401
    server.registration = Registration(None, None)
    assert ask(path, "POST", Authorization=login("cidér")).status == 200


@pytest.mark.parametrize("path", ADMIN)
def test_only_this_machine_without_a_password(ask, from_elsewhere, path):
    assert ask(path, "POST").status == 403


def test_password_works_from_elsewhere(ask, server, from_elsewhere):
    server.password = "cider"
    assert ask("/status", Authorization=login("cider")).status == 200


@pytest.mark.parametrize("path", OPEN)
def test_devices_dont_need_the_password(ask, server, origin, from_elsewhere, path):
    server.password = "cider"
    assert ask(path).status == 200
    assert ask(origin.source()).status == 200


def test_other_websites_are_kept_out(ask, server):
    host = f"127.0.0.1:{server.server_port}"
    assert ask("/flush", "POST", Origin="http://evil.test").status == 403
    assert ask("/flush", "POST", Origin="null").status == 403
    assert ask("/flush", "POST", Origin=f"http://{host}").status == 200
    assert ask("/status", Host="evil.test:49558").status == 403
    assert ask("/status", Host=f"localhost:{server.server_port}").status == 200
    assert ask("/status", Host="localhost").status == 200
