import socket
import time
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import quote

import pytest
from conftest import eventually

from scrumpy.server import Server, origin_url, parse_range


@pytest.mark.parametrize(
    "target, url",
    [
        ("/a.pkg?source=x.test&sourceScheme=https", "https://x.test/a.pkg"),
        ("/a.pkg?source=x.test", "http://x.test/a.pkg"),
        ("/a?source=x.test:81&b=%2f+c&sourcePort=9&url=d", "http://x.test:81/a?b=%2f+c&url=d"),
        ("http://x.test/a?b=1", "http://x.test/a?b=1"),
        ("/fetch?url=" + quote("https://x.test/a?b=1", safe=""), "https://x.test/a?b=1"),
        ("/a?source=x.test&sourceScheme=ftp", None),
        ("/a?source=https://x.test/", None),
        ("/a?source=me@x.test", None),
        ("/fetch?url=file:///etc/passwd", None),
        ("/a", None),
    ],
)
def test_origin_url(target, url):
    assert origin_url(target) == url


@pytest.mark.parametrize(
    "header, expected",
    [
        ("bytes=0-9", (0, 9)),
        ("bytes=10-", (10, 99)),
        ("bytes=-10", (90, 99)),
        ("bytes=-200", (0, 99)),
        ("bytes=99-999", (99, 99)),
    ],
)
def test_parse_range(header, expected):
    assert parse_range(header, 100) == expected


@pytest.mark.parametrize(
    "header", ["items=0-1", "bytes=0-1,3-4", "bytes=100-", "bytes=5-2", "bytes=x", "bytes=-0"]
)
def test_bad_ranges(header):
    with pytest.raises(ValueError):
        parse_range(header, 100)


def test_miss_then_hit(ask, origin):
    for _ in range(2):
        reply = ask(origin.source())
        assert reply.status == 200
        assert reply.body == origin.body
        assert reply.headers["ETag"] == '"v1"'
        assert reply.headers["Accept-Ranges"] == "bytes"
        assert reply.headers["X-Apple-Cached-Ranges"] == "0-1023"
        assert reply.headers["X-Apple-Cache-Session"]
    assert len(origin.requests) == 1


def test_range_miss_fetches_everything(ask, origin):
    reply = ask(origin.source(), Range="bytes=100-199")
    assert reply.status == 206
    assert reply.body == origin.body[100:200]
    assert reply.headers["Content-Range"] == "bytes 100-199/1024"
    assert "Range" not in origin.requests[0].headers
    assert ask(origin.source()).body == origin.body
    assert len(origin.requests) == 1


def test_range_past_the_end(ask, origin):
    reply = ask(origin.source(), Range="bytes=9999-")
    assert reply.status == 416
    assert reply.headers["Content-Range"] == "bytes */1024"


def test_head(ask, origin, server):
    for _ in range(2):  # a miss, then a hit
        reply = ask(origin.source(), "HEAD")
        assert (reply.status, reply.body) == (200, b"")
        assert reply.headers["Content-Length"] == "1024"
        assert origin.requests[0].command == "HEAD"
        ask(origin.source())
    assert len(origin.requests) == 2
    assert ask(origin.source(), "HEAD", Range="bytes=-50").headers["Content-Length"] == "50"


def test_not_modified(ask, origin):
    ask(origin.source())
    reply = ask(origin.source(), If_None_Match='"v1"')
    assert (reply.status, reply.body) == (304, b"")
    assert reply.headers["ETag"] == '"v1"'


def test_no_store_is_served_but_not_kept(ask, origin, server):
    origin.reply_headers = {"Cache-Control": "no-store"}
    reply = ask(origin.source())
    assert reply.body == origin.body
    assert "X-Apple-Cached-Ranges" not in reply.headers
    assert ask(origin.source(), Range="bytes=0-6").body == origin.body[:7]
    assert len(origin.requests) == 2
    assert not server.cache.files()
    assert eventually(lambda: not list(server.cache.tmp.iterdir()))


def test_bigger_than_the_cache(ask, origin, server):
    server.cache.limit = 100
    assert ask(origin.source()).body == origin.body
    assert not server.cache.files()


def test_empty_file(ask, origin):
    origin.body = b""
    assert ask(origin.source()).status == 200
    assert ask(origin.source()).headers["Content-Length"] == "0"
    assert ask(origin.source(), Range="bytes=0-0").status == 416


def test_passes_on_errors(ask, origin, server):
    origin.status, origin.body = 404, b"missing"
    reply = ask(origin.source())
    assert (reply.status, reply.body) == (404, b"missing")
    assert not server.cache.files()


def test_origin_down(ask, origin):
    origin.shutdown()
    origin.server_close()
    reply = ask(origin.source())
    assert reply.status == 502
    assert b"upstream fetch failed" in reply.body
    assert ask(origin.source(), "HEAD").status == 502


def test_origin_hangs_up_early(ask, origin, server):
    origin.length = 5000
    assert ask(origin.source()).status == 502
    assert not server.cache.files()
    assert not list(server.cache.tmp.iterdir())


def test_redirects_stay_on_the_allow_list(ask, origin):
    origin.status, origin.reply_headers = 302, {"Location": "http://evil.test/"}
    assert ask(origin.source()).status == 502


def test_denied(ask, origin):
    assert ask("/a?source=evil.test").status == 403
    assert ask("http://evil.test/").status == 403
    assert not origin.requests


def test_proxy_request(ask, origin):
    assert ask(f"http://127.0.0.1:{origin.server_port}/a").body == origin.body


@pytest.mark.parametrize(
    "target", ["/a", "/fetch?url=http://[bad/", "/a?source=x.test&sourceScheme=ftp"]
)
def test_no_origin(ask, target):
    assert ask(target).status == 400


def test_other_methods(ask, origin):
    assert ask(origin.source(), "PUT", b"x" * 100_000).status == 501
    assert ask(origin.source(), "DELETE").status == 405


def test_many_ranges_one_download(ask, origin, server):
    origin.delay = 0.3
    with ThreadPoolExecutor(8) as pool:
        starts = range(0, 800, 100)
        replies = pool.map(lambda n: ask(origin.source(), Range=f"bytes={n}-{n + 99}"), starts)
        for n, reply in zip(starts, replies, strict=True):
            assert reply.status == 206
            assert reply.body == origin.body[n : n + 100]
    assert len(origin.requests) == 1
    assert not server.fetching


def test_many_devices_at_once(ask):
    with ThreadPoolExecutor(60) as pool:
        assert {reply.status for reply in pool.map(ask, ["/"] * 300)} == {200}


def test_slow_client_holds_nobody_up(ask, origin, server):
    server.cache.limit = 100 * 1024**2
    origin.body = b"x" * 50 * 1024**2  # larger than the socket buffers
    with socket.create_connection(("127.0.0.1", server.server_port)) as slow:
        slow.sendall(f"GET {origin.source()} HTTP/1.1\r\nHost: x\r\n\r\n".encode())
        slow.recv(100)
        began = time.monotonic()
        assert ask(origin.source(), Range="bytes=0-9").status == 206
        assert time.monotonic() - began < 2


def test_clears_leftover_downloads(tmp_path, server):
    leftover = server.cache.tmp / "half-a-download"
    leftover.touch()
    Server(("127.0.0.1", 0), server.cache, server.allow).server_close()
    assert not leftover.exists()
