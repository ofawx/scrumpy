import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from ipaddress import IPv4Network
from urllib.request import urlopen

import pytest
from conftest import eventually, run

from scrumpy import neighbours
from scrumpy.allow import AllowList
from scrumpy.cache import Cache
from scrumpy.neighbours import Neighbours, has_whole_file, neighbour_target, shareable
from scrumpy.server import Server, origin_url


@pytest.fixture
def other(tmp_path, origin):
    allow = AllowList(hosts=(f"127.0.0.1:{origin.server_port}",))
    yield from run(Server(("127.0.0.1", 0), Cache(tmp_path / "other", 1024**2), allow))


@pytest.fixture
def dead_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    return port  # closed, so refuses at once


def peer_of(server, **extra):
    return {
        "address": "127.0.0.1",
        "port": str(server.server_port),
        "guid": server.guid,
        "version": "265.40.2",
        **extra,
    }


def fill(server, origin, path="/file.bin"):
    file = server.cache.tmp / "x"
    file.write_bytes(origin.body)
    url = f"http://127.0.0.1:{origin.server_port}{path}"
    server.cache.add(url, 200, {"ETag": '"peer"'}, file)


def add_parents(server, *ports, policy="first-available"):
    parents = [("127.0.0.1", port) for port in ports]
    server.neighbours = Neighbours(server.guid, parents=parents, policy=policy)


@pytest.mark.parametrize(
    "url",
    [
        "http://a.test/f",
        "https://a.test:8443/a%20b?x=1&y=%2F",
        "https://a.test/?x",
        "http://a.test/?x&&y&",
    ],
)
def test_target_round_trip(url):
    assert origin_url(neighbour_target(url)) == url


@pytest.mark.parametrize(
    ("reply", "whole"),
    [
        ("v=1; bytes=10/10; downloading=0", True),
        ("v=1;bytes=5/10;downloading=1", False),
        ("v=1; bytes=0/0; downloading=1", False),
        ("v=2; bytes=10/10", False),
        ("v=1; bytes=x/x", False),
        ("", False),
    ],
)
def test_replies(reply, whole):
    assert has_whole_file(reply) is whole


def test_uses_a_peer(server, other, origin, ask):
    fill(other, origin)
    server.neighbours.update([peer_of(other)])
    reply = ask(origin.source())
    assert (reply.status, reply.body, reply.headers["ETag"]) == (200, origin.body, '"peer"')
    assert not origin.requests
    assert server.cache.totals()["bytes_fetched"] == 0
    assert ask(origin.source()).body == origin.body
    assert other.cache.totals()["requests"] == 1


def test_peer_without_the_file(server, other, origin, ask):
    server.neighbours.update([peer_of(other)])
    assert ask(origin.source()).body == origin.body
    assert len(origin.requests) == 1
    assert not other.cache.files()


def test_dead_peer(server, origin, ask, dead_port):
    server.neighbours.update([peer_of(server, port=dead_port, guid="OTHER")])
    for i in range(4):
        assert ask(origin.source(f"/{i}")).body == origin.body
    assert not server.neighbours.peers[0].available


def test_peers_do_not_ask_other_peers(server, other, origin, ask):
    fill(other, origin)
    server.neighbours.update([peer_of(other)])
    assert ask(origin.source(), Via="1.1 X (Apple Caching Server 265)").status == 200
    assert len(origin.requests) == 1


def test_answers_peers(server, origin, ask):
    query = {"X-Apple-Cache-Query": "v=1; guid=X"}
    assert ask(origin.source(), "HEAD", **query).status == 404
    fill(server, origin)
    reply = ask(origin.source(), "HEAD", **query)
    assert reply.headers["X-Apple-Cache-Reply"] == "v=1; bytes=1024/1024; downloading=0"
    assert ask("/x?source=evil.test", "HEAD", **query).status == 404
    assert ask(origin.source(), "HEAD", **query, X_Apple_Cache_iCloud="{}").status == 404
    assert ask(origin.source(), "HEAD", X_Apple_Cache_Query="v=2").status == 400
    assert not origin.requests


def test_uses_a_parent(server, other, origin, ask):
    add_parents(server, other.server_port)
    assert ask(origin.source()).body == origin.body
    assert len(origin.requests) == 1
    assert other.cache.files()
    assert server.cache.totals()["bytes_fetched"] == 0


def test_skips_a_dead_parent(server, other, origin, ask, dead_port):
    add_parents(server, dead_port, other.server_port)
    assert ask(origin.source()).body == origin.body
    assert other.cache.files()


def test_all_parents_down(server, origin, ask, dead_port):
    add_parents(server, dead_port)
    assert ask(origin.source()).body == origin.body
    assert len(origin.requests) == 1


def test_parent_refuses(server, other, origin, ask):
    other.allow = AllowList(hosts=("a.test",))
    add_parents(server, other.server_port)
    assert ask(origin.source()).body == origin.body
    assert len(origin.requests) == 1


def test_parents_of_each_other(server, other, origin, ask):
    add_parents(server, other.server_port)
    add_parents(other, server.server_port)
    assert ask(origin.source()).body == origin.body
    assert len(origin.requests) == 1


def test_parents_of_each_other_at_once(server, other, origin, ask):
    add_parents(server, other.server_port)
    add_parents(other, server.server_port)
    origin.delay = 0.1
    replies = []

    def get(port):
        with urlopen(f"http://127.0.0.1:{port}{origin.source()}", timeout=5) as resp:
            replies.append(resp.read())

    barrier = threading.Barrier(2)
    for cache in (server, other):
        sources = cache.neighbours.sources

        def together(url, headers, wanted, sources=sources):
            if "Via" not in headers:
                barrier.wait(5)  # both hold the URL before asking
            yield from sources(url, headers, wanted)

        cache.neighbours.sources = together
    threads = [threading.Thread(target=get, args=(s.server_port,)) for s in (server, other)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(6)
    assert replies == [origin.body] * 2


@pytest.mark.parametrize(
    "url", ["http://a/f?sourceVersion=2", "http://a//x/y", "http://a/\xe9", "http://a/\x01"]
)
def test_not_shareable(url):
    assert not shareable(url)
    group = Neighbours(parents=[("127.0.0.1", 1)])
    assert not list(group.sources(url, {}))
    assert group.parents[0].failures == 0


def test_truncating_parent_is_avoided(server, origin, ask):
    class Truncates(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Length", "100")
            self.end_headers()
            self.wfile.write(b"short")

        def log_message(self, *args):
            pass

    for bad in run(ThreadingHTTPServer(("127.0.0.1", 0), Truncates)):
        add_parents(server, bad.server_port)
        for i in range(5):
            assert ask(origin.source(f"/{i}")).body == origin.body
        assert not server.neighbours.parents[0].available


def test_evicted_before_it_is_sent(server, origin, ask, monkeypatch):
    ask(origin.source())
    assert eventually(lambda: server.cache.get(origin.url()))
    get = server.cache.get

    def get_then_evict(url):
        if entry := get(url):
            server.cache.flush()
        return entry

    monkeypatch.setattr(server.cache, "get", get_then_evict)
    assert ask(origin.source()).body == origin.body
    assert len(origin.requests) == 2


def test_route_limit(server, other, origin, ask):
    add_parents(server, other.server_port)
    route = ";".join("ABCDEFGH")
    assert ask(origin.source(), X_Apple_Cache_Route=route).body == origin.body
    assert not other.cache.files()


@pytest.mark.parametrize(
    ("policy", "picks"),
    [("round-robin", [0, 1, 2, 0]), ("first-available", [0] * 4), ("sticky-available", [0] * 4)],
)
def test_policies(policy, picks):
    group = Neighbours(parents=[("10.0.0.1", port) for port in (1, 2, 3)], policy=policy)
    assert [next(group.parents_for("http://a/b")).port - 1 for _ in range(4)] == picks


def test_sticky_and_hash():
    parents = [("10.0.0.1", port) for port in (1, 2, 3)]
    group = Neighbours(parents=parents, policy="sticky-available")
    group.parents[0].avoid()
    assert next(group.parents_for("http://a/b")).port == 2
    group.parents[0].retry_at = 0
    assert next(group.parents_for("http://a/b")).port == 2

    group = Neighbours(parents=parents, policy="url-path-hash")
    assert len({next(group.parents_for(f"http://a/b?{i}")).port for i in range(9)}) == 1
    assert len({next(group.parents_for(f"http://a/{i}")).port for i in range(30)}) == 3


def test_choosing_peers(monkeypatch):
    monkeypatch.setattr(Neighbours, "notify", lambda group, peers: None)
    group = Neighbours("ME", [IPv4Network("10.0.0.0/24")], ["10.0.0.1"], parents=[("10.0.0.9", 1)])

    def server(address, guid="X", **extra):
        return {"address": address, "port": 1, "guid": guid, "version": "265", **extra}

    group.update(
        [
            server("10.0.0.1"),
            server("10.0.0.2", "me"),
            server("10.0.0.9"),
            server("10.1.0.3"),
            server("10.0.0.4", rank=1),
            server("10.0.0.5", rank=2),
            {"address": "10.0.0.6"},
            "nonsense",
        ]
    )
    assert [p.address for p in group.peers] == ["10.0.0.4"]
    group.peers[0].failures = 2
    group.update([server("10.0.0.4"), server("10.0.0.5")])
    assert [p.failures for p in group.peers] == [2, 0]
    group.update(None)
    assert not group.peers


def test_notify(server, other, ask):
    class Registration:
        count = 0

        def notified(self):
            self.count += 1

    other.registration = Registration()
    server.neighbours.update([peer_of(other)])
    assert eventually(lambda: other.registration.count == 1)
    server.neighbours.update([peer_of(other)])
    server.neighbours.notify()
    assert other.registration.count == 2


def test_refuse_other_networks(server, origin, ask, monkeypatch):
    server.refuse_others = True
    assert ask(origin.source()).status == 200
    monkeypatch.setattr(server.neighbours, "includes", lambda address: False)
    assert ask(origin.source()).status == 403
    assert ask(origin.source(), "PUT", b"x", X_Apple_Cache_iCloud="{}").status == 403
    assert ask("/").status == 200
    assert ask("/", X_Apple_Cache_Notify="v=1").status == 403


def test_slow_peer(server, other, origin, ask, monkeypatch):
    monkeypatch.setattr(neighbours, "CONNECT_TIMEOUT", 0.2)
    with socket.create_server(("127.0.0.1", 0)) as silent:
        port = silent.getsockname()[1]
        server.neighbours.update([peer_of(server, port=port, guid="OTHER")])
        assert ask(origin.source()).body == origin.body
