import threading
import time
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace

import pytest

from scrumpy.allow import AllowList
from scrumpy.cache import Cache
from scrumpy.server import Server


class Origin(ThreadingHTTPServer):
    def __init__(self):
        super().__init__(("127.0.0.1", 0), OriginHandler)
        self.status = 200
        self.body = bytes(range(256)) * 4
        self.reply_headers = {"Content-Type": "application/octet-stream", "ETag": '"v1"'}
        self.delay = 0
        self.length = None
        self.requests = []

    def source(self, path="/file.bin"):
        return f"{path}?source=127.0.0.1:{self.server_port}&sourceScheme=http"


class OriginHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        origin = self.server
        origin.requests.append(self)
        time.sleep(origin.delay)
        self.send_response(origin.status)
        for name, value in origin.reply_headers.items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(origin.length or len(origin.body)))
        self.end_headers()
        if self.command == "GET":
            self.wfile.write(origin.body)
        self.close_connection = True

    do_HEAD = do_GET

    def log_message(self, *args):
        pass


def eventually(check):
    deadline = time.monotonic() + 5
    while not check() and time.monotonic() < deadline:
        time.sleep(0.01)
    return check()


def run(server):
    threading.Thread(target=server.serve_forever, args=(0.02,), daemon=True).start()
    yield server
    server.shutdown()
    server.server_close()


@pytest.fixture
def origin():
    yield from run(Origin())


@pytest.fixture
def server(tmp_path, origin):
    allow = AllowList(hosts=(f"127.0.0.1:{origin.server_port}",))
    yield from run(Server(("127.0.0.1", 0), Cache(tmp_path, 1024**2), allow))


@pytest.fixture
def ask(server):
    def ask(target, method="GET", body=None, **headers):
        conn = HTTPConnection("127.0.0.1", server.server_port, timeout=10)
        conn.request(method, target, body, {k.replace("_", "-"): v for k, v in headers.items()})
        resp = conn.getresponse()
        reply = SimpleNamespace(status=resp.status, headers=resp.headers, body=resp.read())
        conn.close()
        return reply

    return ask
