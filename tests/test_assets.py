"""Sending files while they download, and only downloading what's asked for."""

import random
import socket
import threading
from concurrent.futures import ThreadPoolExecutor
from http.client import IncompleteRead

import pytest
from conftest import eventually

from scrumpy import assets
from scrumpy.cache import Cache, add_span
from scrumpy.neighbours import Neighbours
from scrumpy.server import Server


def asked(origin):
    return [r.headers.get("Range") for r in origin.requests]


def fetched(server):
    return server.cache.totals()["bytes_fetched"]


def settled(server):
    return eventually(lambda: not server.assets.live)


def open_get(server, origin, **headers):
    sock = socket.create_connection(("127.0.0.1", server.server_port), timeout=5)
    lines = "".join(f"{k}: {v}\r\n" for k, v in headers.items())
    sock.sendall(f"GET {origin.source()} HTTP/1.1\r\nHost: x\r\n{lines}\r\n".encode())
    return sock


def read_until(sock, size):
    data = b""
    while b"\r\n\r\n" not in data or len(data.partition(b"\r\n\r\n")[2]) < size:
        data += sock.recv(65536)
    return data.partition(b"\r\n\r\n")[2]


def test_add_span():
    spans = []
    for start, stop in [(10, 20), (30, 40), (0, 5), (20, 25), (39, 50)]:
        spans = add_span(spans, start, stop)
    assert spans == [(0, 5), (10, 25), (30, 50)]
    assert add_span(spans, 3, 31) == [(0, 50)]


def test_only_downloads_the_range(ask, origin, server):
    reply = ask(origin.source(), Range="bytes=100-199")
    assert (reply.status, reply.body) == (206, origin.body[100:200])
    assert reply.headers["Content-Range"] == "bytes 100-199/1024"
    assert asked(origin) == ["bytes=100-199"]
    assert settled(server)
    assert server.cache.used == fetched(server) == 100
    assert not server.cache.get(origin.url())


def test_stitches_ranges(ask, origin, server):
    for wanted in ("100-199", "300-399", "150-349", "120-380"):
        start, end = map(int, wanted.split("-"))
        assert ask(origin.source(), Range=f"bytes={wanted}").body == origin.body[start : end + 1]
        assert settled(server)
    assert asked(origin) == ["bytes=100-199", "bytes=300-399", "bytes=200-299"]
    assert server.cache.held(origin.url())[2] == [(100, 400)]
    assert server.cache.totals()["hits"] == 1
    assert ask(origin.source()).body == origin.body
    assert asked(origin)[3:] == ["bytes=0-99", "bytes=400-1023"]
    assert settled(server)
    assert server.cache.get(origin.url()).size == 1024
    assert fetched(server) == 1024


def test_open_ended_ranges(ask, origin, server):
    assert ask(origin.source(), Range="bytes=-24").body == origin.body[-24:]
    assert ask(origin.source(), Range="bytes=900-").body == origin.body[900:]
    assert asked(origin) == ["bytes=-24", "bytes=900-999"]
    assert ask(origin.source(), Range="bytes=2000-").status == 416


def test_ranges_survive_restart(ask, origin, server):
    ask(origin.source(), Range="bytes=0-499")
    assert settled(server)
    again = Cache(server.cache.data_dir)
    assert again.held(origin.url())[1:] == (1024, [(0, 500)])
    assert again.used == 500


def test_sends_while_downloading(origin, server):
    origin.pace = threading.Event()
    with open_get(server, origin) as sock:
        assert read_until(sock, 512) == origin.body[:512]  # the rest isn't out yet
        origin.pace.set()
        assert sock.recv(4096) == origin.body[512:]


def test_devices_share_a_download(ask, origin, server):
    origin.pace = threading.Event()
    with ThreadPoolExecutor(8) as pool:
        replies = [pool.submit(ask, origin.source()) for _ in range(8)]
        assert eventually(lambda: any(len(a.readers) == 8 for a in server.assets.live.values()))
        origin.pace.set()
        assert all(r.result().body == origin.body for r in replies)
    assert len(origin.requests) == 1
    assert settled(server)
    assert fetched(server) == 1024


def test_stops_when_nobody_wants_it(origin, server):
    server.cache.limit = 200 * 1024**2
    origin.body = bytes(100 * 1024**2)
    origin.pace = threading.Event()
    with open_get(server, origin) as sock:
        read_until(sock, 1000)
    origin.pace.set()
    assert settled(server)
    held = server.cache.used
    assert 0 < held == fetched(server) < len(origin.body)


def test_far_ahead_does_not_wait(ask, origin, server, monkeypatch):
    monkeypatch.setattr(assets, "NEAR", 100)
    origin.pace = threading.Event()
    with open_get(server, origin) as sock:
        read_until(sock, 512)
        origin.pace, held_up = None, origin.pace
        reply = ask(origin.source(), Range="bytes=900-949")
        assert reply.body == origin.body[900:950]
        held_up.set()
        assert read_until_closed_or(sock, 512) == origin.body[512:]
    assert asked(origin)[:2] == [None, "bytes=900-949"]
    assert settled(server)
    assert fetched(server) <= 1024 + 50  # the first may already be reading past 900


def read_until_closed_or(sock, size):
    data = b""
    while len(data) < size:
        data += sock.recv(4096)
    return data


def test_changed_file_is_never_mixed(ask, origin, server):
    ask(origin.source(), Range="bytes=0-99")
    assert settled(server)
    origin.body = bytes(reversed(origin.body))
    origin.reply_headers = {"ETag": '"v2"'}
    with pytest.raises(IncompleteRead):  # it had already sent some of the old one
        ask(origin.source(), Range="bytes=50-199")
    reply = ask(origin.source(), Range="bytes=50-199")
    assert (reply.body, reply.headers["ETag"]) == (origin.body[50:200], '"v2"')


def test_changed_file_starts_again(ask, origin, server):
    ask(origin.source(), Range="bytes=0-99")
    assert settled(server)
    origin.body = bytes(reversed(origin.body))
    origin.reply_headers = {"ETag": '"v2"'}
    reply = ask(origin.source(), Range="bytes=100-199")
    assert (reply.body, reply.headers["ETag"]) == (origin.body[100:200], '"v2"')
    assert settled(server)
    assert server.cache.held(origin.url())[2] == [(100, 200)]


@pytest.mark.parametrize("etag", [{}, {"ETag": 'W/"weak"'}])
def test_ranges_without_versions_are_not_kept(ask, origin, server, etag):
    origin.reply_headers = etag
    assert ask(origin.source(), Range="bytes=0-9").body == origin.body[:10]
    assert not server.cache.files()
    for _ in range(2):
        assert ask(origin.source()).body == origin.body
    assert len(origin.requests) == 2


def test_origin_without_ranges(ask, origin, server):
    origin.ranges = False
    assert ask(origin.source(), Range="bytes=100-199").body == origin.body[100:200]
    assert ask(origin.source(), Range="bytes=500-599").body == origin.body[500:600]
    assert ask(origin.source()).body == origin.body


def test_if_range(ask, origin):
    ask(origin.source())
    assert ask(origin.source(), Range="bytes=0-9", If_Range='"v1"').status == 206
    reply = ask(origin.source(), Range="bytes=0-9", If_Range='"old"')
    assert (reply.status, reply.body) == (200, origin.body)


def test_parent_gets_the_range(ask, origin, server, tmp_path):
    parent = Server(("127.0.0.1", 0), Cache(tmp_path / "parent"), server.allow)
    threading.Thread(target=parent.serve_forever, args=(0.02,), daemon=True).start()
    server.neighbours = Neighbours(server.guid, parents=[("127.0.0.1", parent.server_port)])
    assert ask(origin.source(), Range="bytes=5-9").body == origin.body[5:10]
    assert ask(origin.source(), Range="bytes=0-19").body == origin.body[:20]
    assert asked(origin) == ["bytes=5-9", "bytes=0-4", "bytes=10-19"]
    assert fetched(server) == 0
    parent.shutdown()
    parent.server_close()


def test_flushed_while_downloading(origin, server):
    origin.pace = threading.Event()
    with open_get(server, origin) as sock:
        read_until(sock, 512)
        server.cache.flush()
        origin.pace.set()
        assert sock.recv(4096) == origin.body[512:]
    assert settled(server)
    assert not server.cache.files()


def test_asked_again_after_a_flush(ask, origin, server):
    origin.pace = threading.Event()
    with open_get(server, origin) as sock:
        read_until(sock, 512)
        server.cache.flush()
        origin.pace, held_up = None, origin.pace
        assert ask(origin.source()).body == origin.body
        held_up.set()
        assert sock.recv(4096) == origin.body[512:]
    assert settled(server)
    assert server.cache.get(origin.url())
    assert server.cache.path(origin.url()).read_bytes() == origin.body


@pytest.mark.parametrize(("near", "twice"), [(10**9, 0), (50_000, 40 * 4096)])
def test_random_ranges_at_once(ask, origin, server, monkeypatch, near, twice):
    monkeypatch.setattr(assets, "NEAR", near)
    monkeypatch.setattr(assets, "CHUNK", 4096)
    monkeypatch.setattr(assets, "RECORD_EVERY", 20_000)
    server.cache.limit = 100 * 1024**2
    rng = random.Random(1)
    for round in range(10):
        origin.body = rng.randbytes(1_000_000)
        path = f"/{round}"

        def get(span, path=path, body=origin.body):
            start, end = span
            reply = ask(origin.source(path), Range=f"bytes={start}-{end}")
            return reply.status == 206 and reply.body == body[start : end + 1]

        spans = [sorted(rng.sample(range(1_000_000), 2)) for _ in range(40)]
        with ThreadPoolExecutor(16) as pool:
            assert all(pool.map(get, spans))
        assert ask(origin.source(path)).body == origin.body
        assert settled(server)
        assert server.cache.path(origin.url(path)).read_bytes() == origin.body
        assert 0 <= fetched(server) - 1_000_000 * (round + 1) <= twice * (round + 1)
