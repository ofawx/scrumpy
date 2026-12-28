import json
import plistlib

from conftest import eventually

from scrumpy.registration import Registration


def test_locator_probe(ask):
    for method in ("GET", "HEAD"):
        reply = ask("/", method, Max_Forwards="0", X_Apple_Locator_Tag="#1234abcd")
        assert (reply.status, reply.body) == (200, b"")
        assert reply.headers["Accept-Ranges"] == "bytes"
        assert reply.headers["Content-Length"] == "0"


def test_plist_or_json(ask):
    reply = ask("/capabilities")
    assert reply.headers.get_all("Content-Type") == ["application/xml"]
    caps = plistlib.loads(reply.body)
    assert caps["capabilities"]["ur"] is True
    assert json.loads(ask("/capabilities?format=json").body) == caps
    assert json.loads(ask("/capabilities", Accept="application/json").body) == caps


def test_status(ask, origin, server):
    ask(origin.source())
    ask(origin.source(), Range="bytes=0-9")
    assert eventually(lambda: server.cache.totals()["bytes_served"] == 1034)
    assert eventually(lambda: not server.assets.live)
    status = plistlib.loads(ask("/status").body)
    assert (status["Requests"], status["CacheHits"], status["CacheMisses"]) == (2, 1, 1)
    assert (status["BytesFetched"], status["BytesServed"]) == (1024, 1034)
    assert status["CacheUsed"] == 1024
    assert status["CacheDetails"][0]["size"] == 1024
    assert json.loads(ask("/trace").body) == status


def test_receipts(ask):
    assert plistlib.loads(ask("/receipts").body)["metrics"]["requests"] == 0
    assert plistlib.loads(ask("/aiqaReceipts").body) == {"receipts": []}


def test_affinity(ask):
    assert ask("/affinity", X_Apple_Persistent_Identifier="x").status == 404


def test_flush(ask, origin, server):
    ask(origin.source())
    assert ask("/flush").status == 405
    assert server.cache.files()
    assert ask("/flush", "POST").status == 200
    assert not server.cache.files()


def test_registration(ask, server):
    status = json.loads(ask("/status?format=json").body)
    assert not status["Registered"]
    assert ask("/reregister", "POST").status == 409
    assert json.loads(ask("/dashboard/data").body)["registration"] is None

    server.registration = Registration(None, None)
    server.registration.error = "no luck"
    status = plistlib.loads(ask("/status").body)
    assert (status["Registered"], status["RegistrationError"]) == (False, "no luck")
    assert ask("/reregister").status == 405
    assert not server.registration.wake.is_set()
    assert ask("/reregister", "POST").status == 200
    assert server.registration.wake.is_set()


def test_routes_dont_hide_files(ask, origin):
    assert ask(origin.source("/status")).body == origin.body
    assert ask(f"http://127.0.0.1:{origin.server_port}/status").body == origin.body


def test_dashboard(ask):
    reply = ask("/dashboard")
    assert reply.headers["Content-Type"].startswith("text/html")
    assert b"<title>scrumpy</title>" in reply.body


def test_dashboard_data(ask, origin, server):
    ask(origin.source())
    ask(origin.source())
    assert eventually(lambda: server.cache.totals()["bytes_served"] == 2048)
    assert eventually(lambda: not server.assets.live)
    server.cache.query("INSERT INTO traffic (hour, client, requests) VALUES (0, 'old', 1)")

    data = json.loads(ask("/dashboard/data?since=3600").body)
    counts = {"requests": 2, "hits": 1, "bytes_served": 2048, "bytes_fetched": 1024}
    assert data["clients"] == [{"client": "127.0.0.1", **counts}]
    assert sum(hour["bytes_served"] for hour in data["hourly"]) == 2048
    assert (data["used"], data["file_count"]) == (1024, 1)
    assert data["files"][0]["url"].endswith("/file.bin")
    assert data["files"][0]["saved"] == 1024
    assert data["personal"]["count"] == 0


def test_dashboard_splits_public_and_personal(ask, origin, server):
    for path, times in (("/a", 2), ("/b", 3), ("/c", 1)):
        for _ in range(times):
            ask(origin.source(path))
    assert eventually(lambda: server.cache.totals()["bytes_served"] == 6 * 1024)
    assert eventually(lambda: not server.assets.live)
    for start in (0, 5):
        file = server.cache.tmp / "download"
        file.write_bytes(b"x" * 5)
        server.cache.add_part("object", start, 10, {}, file)
    part = server.cache.get_part("object", 0, 4)
    server.cache.sent(part.url, 5)

    reply = ask("/dashboard/data")
    data = json.loads(reply.body)
    assert [(f["url"][-2:], f["saved"]) for f in data["files"]] == [
        ("/b", 2048),
        ("/a", 1024),
        ("/c", 0),
    ]
    assert data["file_count"] == 3
    assert data["personal"].pop("last_access")
    assert data["personal"] == {"count": 2, "reused": 1, "size": 10, "saved": 5, "hits": 1}
    assert b"icloud:" not in reply.body
