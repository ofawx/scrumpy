import json
import time
from base64 import b64decode, b64encode
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from ipaddress import IPv4Interface, IPv4Network

import pytest
from conftest import eventually, run

from scrumpy import registration
from scrumpy.network import dns_records, netmask, parse_range
from scrumpy.registration import Registration, RegistrationError, Session, describe, server_guid


class Apple(ThreadingHTTPServer):
    def __init__(self):
        super().__init__(("127.0.0.1", 0), AppleHandler)
        self.requests = []
        self.status = 200
        self.cookies = iter(f"token-{i}" for i in range(100))
        self.replies = {
            "session": b64encode(b"challenge").decode(),
            "register": {
                "heartbeat-interval-seconds": 3300,
                "region": "abc",
                "public-ip-address": "192.0.2.10",
            },
            "deregister": {"status": True},
        }

    @property
    def actions(self):
        return [action for action, *_ in self.requests]


class AppleHandler(BaseHTTPRequestHandler):
    def do_POST(self):
        apple, action = self.server, self.path.rpartition("/")[2]
        body = b64decode(self.rfile.read(int(self.headers["Content-Length"])))
        apple.requests.append((action, body, self.headers))
        self.send_response(apple.status)
        if cookie := next(apple.cookies, None):
            self.send_header("Set-Cookie", f"LCDN-Session={cookie}; Path=/lcdn; Secure; HTTPOnly")
        self.end_headers()
        self.wfile.write(json.dumps(apple.replies[action]).encode())

    def log_message(self, *args):
        pass


class FakeSigner:
    def start(self):
        return b"hello"

    def finish(self, reply):
        assert reply == b"challenge"

    def sign(self, payload):
        return b"signed:" + payload


@pytest.fixture
def apple():
    yield from run(Apple())


@pytest.fixture
def connect(apple):
    return lambda: Session(FakeSigner(), "GUID", f"http://127.0.0.1:{apple.server_port}/lcdn")


@pytest.fixture
def registered(connect):
    registration = Registration(connect, lambda: {"push-token": "x"})
    registration.start()
    yield registration
    registration.stop()


def test_register_then_deregister(apple, connect):
    session = connect()
    assert session.register({"push-token": "x"})["region"] == "abc"
    session.deregister()

    (_, hello, first), (_, register, second), (_, deregister, third) = apple.requests
    assert apple.actions == ["session", "register", "deregister"]
    assert hello == b"hello"
    assert first["X-Protocol-Version"] == "3"
    assert [r["Cookie"] for r in (first, second, third)] == [
        None,
        "LCDN-Session=token-0",
        "LCDN-Session=token-1",
    ]
    assert json.loads(register.removeprefix(b"signed:")) == {
        "push-token": "x",
        "guid": "GUID",
        "session-token": "token-0",
    }
    assert json.loads(deregister.removeprefix(b"signed:")) == {
        "guid": "GUID",
        "session-token": "token-1",
    }


def test_refused(apple, connect):
    session = connect()
    apple.status = 400
    apple.replies["register"] = "SIGNATURE_VERIFICATION_FAILURE"
    with pytest.raises(RegistrationError, match=r"400.*SIGNATURE_VERIFICATION_FAILURE"):
        session.register({})


@pytest.mark.parametrize("reply", [None, 5, {}, "not base64"])
def test_odd_session_replies(apple, connect, reply):
    apple.replies["session"] = reply
    with pytest.raises(RegistrationError):
        connect()


def test_no_token(apple, connect):
    apple.cookies = iter(())
    with pytest.raises(RegistrationError, match="token"):
        connect()


def test_nobody_home():
    with pytest.raises(RegistrationError, match="refused"):
        Session(FakeSigner(), "GUID", "http://127.0.0.1:1")


def test_stays_registered(apple, registered):
    assert eventually(lambda: registered.session)
    assert registered.status == {
        "Registered": True,
        "Region": "abc",
        "PublicAddress": "192.0.2.10",
        "RegistrationError": "",
    }
    registered.renew()
    assert eventually(lambda: len(apple.requests) == 4)
    registered.stop()
    assert apple.actions == ["session", "register"] * 2 + ["deregister"]
    assert not registered.status["Registered"]


def test_tries_again(apple, connect, monkeypatch):
    monkeypatch.setattr(registration, "FIRST_RETRY", 0.05)
    apple.status = 500
    r = Registration(connect, dict)
    r.start()
    assert eventually(lambda: len(apple.requests) > 1)
    assert "500" in r.status["RegistrationError"]
    apple.status = 200
    assert eventually(lambda: r.status["Registered"])
    assert r.status["RegistrationError"] == ""
    r.stop()


def test_stops_promptly_when_never_registered(apple, connect):
    apple.status = 500
    r = Registration(connect, dict)
    r.start()
    assert eventually(lambda: r.error)
    started = time.monotonic()
    r.stop()
    assert time.monotonic() - started < 5
    assert "deregister" not in apple.actions


def test_details():
    details = describe([IPv4Interface("10.0.7.5/22")], [], 49558, 1000, personal=False)
    assert details["local-addresses"] == [
        {"address": "10.0.7.5", "netmask": "255.255.252.0", "port": "49558"}
    ]
    assert details["local-ranges"] == [{"first": "10.0.4.0", "last": "10.0.7.255"}]
    assert details["details"]["cache-size"] == 1000
    assert details["details"]["capabilities"]["pc"] is False
    assert len(b64decode(details["push-token"])) == 32


def test_other_networks():
    others = [IPv4Network("10.0.2.0/24"), IPv4Network("10.0.1.0/24")]
    details = describe([IPv4Interface("10.0.1.5/24")], others, 49558, 1000, personal=True)
    assert len(details["local-addresses"]) == 1
    assert details["local-ranges"] == [
        {"first": "10.0.1.0", "last": "10.0.1.255"},
        {"first": "10.0.2.0", "last": "10.0.2.255"},
    ]


def test_fallback_and_public_ranges():
    here, public = [IPv4Interface("10.0.1.5/24")], [parse_range("192.0.2.1-192.0.2.9")]
    plain = describe(here, [], 49558, 1000, personal=True)
    assert plain["local-ranges-only"] is True
    assert "public-ranges" not in plain
    details = describe(here, [], 49558, 1000, True, fallback=True, public=public)
    assert details["local-ranges-only"] is False
    assert details["public-ranges"] == [{"first": "192.0.2.1", "last": "192.0.2.9"}]


def test_reports_peers_and_limits_renewals(apple, connect, monkeypatch):
    apple.replies["register"]["peer-servers"] = [{"address": "10.0.1.6"}]
    seen = []
    r = Registration(connect, dict, seen.append)
    r.register()
    assert seen == [[{"address": "10.0.1.6"}]]
    monkeypatch.setattr(registration, "MIN_RENEWAL", 0.3)
    r.register()
    r.notified()
    r.notified()
    assert not r.wake.is_set()
    assert eventually(r.wake.is_set)  # deferred, not dropped
    r.wake.clear()
    r.notified()
    assert r.wake.is_set()


def test_notifications_do_not_skip_the_backoff(apple, connect):
    apple.status = 500
    r = Registration(connect, dict)
    r.start()
    assert eventually(lambda: r.error)
    for _ in range(20):
        r.notified()
    time.sleep(0.1)
    assert len(apple.requests) == 1
    r.stop()


def test_dns_records():
    ranges = [parse_range(r) for r in ("192.0.2.1", "192.0.2.4-192.0.2.6", "198.51.100.0/30")]
    assert dns_records(ranges) == [
        '_aaplcache._tcp 10800 IN TXT "prs=192.0.2.1,192.0.2.4-192.0.2.6,198.51.100.0-198.51.100.3"'
    ]
    many = [parse_range(f"192.0.2.{i}") for i in range(1, 51)]
    records = dns_records(many)
    assert len(records) == 3
    assert [r.split()[0] for r in records[1:]] == ["_aaplcache1._tcp", "_aaplcache2._tcp"]
    assert [r.endswith(',more"') for r in records] == [True, True, False]
    assert all(len(r.split('"')[1]) <= 255 for r in records)
    assert "".join(records).count("192.0.2.") == 50
    with pytest.raises(ValueError):
        dns_records(many * 12)


def test_guid_is_kept(tmp_path):
    guid = server_guid(tmp_path)
    assert server_guid(tmp_path) == guid == guid.upper()
    (tmp_path / "server-guid").write_text("nonsense")
    assert server_guid(tmp_path) not in (guid, "NONSENSE")


def test_netmask():
    assert netmask("127.0.0.1") == "255.0.0.0"
    assert netmask("192.0.2.77") == "255.255.255.0"
