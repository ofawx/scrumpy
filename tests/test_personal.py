import json
import logging
import re
import socket
import threading
import time
from base64 import b64encode
from hashlib import sha256
from http.client import IncompleteRead
from urllib.parse import urlsplit

import pytest
from conftest import Origin, OriginHandler, eventually, run

from scrumpy import icloud
from scrumpy.cache import Cache

ALPHABET = bytes(range(256)) * 4


class ICloud(Origin):
    def __init__(self):
        super().__init__()
        self.RequestHandlerClass = ICloudHandler
        self.ranges = True
        self.uploads = []
        self.hang_up = False

    def url(self, path="/chunk?x-client-request-id=a,b"):
        return f"http://127.0.0.1:{self.server_port}{path}"


class ICloudHandler(OriginHandler):
    def do_GET(self):
        whole = self.server.body
        match = re.fullmatch(r"bytes=(\d+)-(\d*)", self.headers.get("Range") or "")
        if not (match and self.server.ranges and self.server.status == 200):
            return super().do_GET()
        start, end = int(match[1]), min(int(match[2] or len(whole)), len(whole) - 1)
        self.server.requests.append(self)
        time.sleep(self.server.delay)
        self.send_response(206)
        self.send_header("Cache-Control", "private, no-store")
        self.send_header("Content-Range", f"bytes {start}-{end}/{len(whole)}")
        self.send_header("Content-Length", str(self.server.length or end - start + 1))
        self.end_headers()
        self.wfile.write(whole[start : end + 1])
        self.close_connection = True

    def do_PUT(self):
        self.server.requests.append(self)
        self.close_connection = True
        if self.server.hang_up:
            return
        self.server.uploads.append(self.rfile.read(int(self.headers["Content-Length"])))
        time.sleep(self.server.delay)
        self.send_response(self.server.status)
        self.send_header("X-Receipt", "r1")
        self.send_header("Content-Length", "4")
        self.end_headers()
        self.wfile.write(b"body")

    do_POST = do_PUT


def multiply(n, point):
    total = None
    for bit in bin(n)[2:]:
        total = icloud.add(total, total)
        if bit == "1":
            total = icloud.add(total, point)
    return total


SECRET, NONCE = 0x1234567890ABCDEF, 987654321
PUBLIC, R = multiply(SECRET, icloud.G), multiply(NONCE, icloud.G)[0] % icloud.N


def der(tag, value):
    return bytes([tag, len(value)]) + value


def make_token(url, object_id="object-1", expiry="9999999999999"):
    message = icloud.signed_message(url, object_id, expiry)
    digest = int.from_bytes(sha256(message).digest(), "big")
    s = pow(NONCE, -1, icloud.N) * (digest + R * SECRET) % icloud.N
    numbers = b"".join(der(2, n.to_bytes(n.bit_length() // 8 + 1, "big")) for n in (R, s))
    signature = b64encode(der(0x30, numbers)).decode()
    part = {"fingerprint": "test", "signature": signature}
    return json.dumps({"1": part, "objectId": object_id, "urlExpiry": expiry})


@pytest.fixture
def cloud(server):
    server.allow.apple.keys = {"test": PUBLIC}
    yield from run(ICloud())


@pytest.fixture
def fetch(ask, cloud, server):

    def fetch(url=None, bytes=None, token=None, method="GET", body=None, **headers):
        url = url or cloud.url()
        if bytes:
            headers["Range"] = f"bytes={bytes}"
        headers["X-Apple-Cache-iCloud"] = make_token(url) if token is None else token
        reply = ask(target(url), method, body, **headers)
        assert eventually(lambda: not server.pieces)  # it's cached just after it's sent
        return reply

    return fetch


def target(url):
    parts = urlsplit(url)
    return f"{parts.path}?{parts.query}&source={parts.netloc}&sourceScheme=http"


@pytest.fixture
def nothing_kept(server):
    yield
    assert not server.cache.files()
    assert eventually(lambda: not list(server.cache.tmp.iterdir()))


def test_part_is_shared_between_urls(fetch, cloud):
    reply = fetch(bytes="100-299")
    assert (reply.status, reply.body) == (206, ALPHABET[100:300])
    assert reply.headers["Content-Range"] == "bytes 100-299/1024"

    reply = fetch(cloud.url("/elsewhere?id=c"), bytes="150-160")
    assert (reply.status, reply.body) == (206, ALPHABET[150:161])
    assert reply.headers["Content-Range"] == "bytes 150-160/1024"
    assert len(cloud.requests) == 1

    fetch(token=make_token(cloud.url(), "object-2"), bytes="100-299")
    assert len(cloud.requests) == 2


def test_open_ended_range(fetch, cloud):
    for _ in range(2):
        reply = fetch(bytes="1000-")
        assert (reply.status, reply.body) == (206, ALPHABET[1000:])
        assert reply.headers["Content-Range"] == "bytes 1000-1023/1024"
    assert len(cloud.requests) == 1


def test_whole_object(fetch, cloud):
    for _ in range(2):
        reply = fetch()
        assert (reply.status, reply.body) == (200, ALPHABET)
    assert fetch(bytes="5-9").body == ALPHABET[5:10]
    assert len(cloud.requests) == 1


def test_slices_named_in_the_url_are_separate(fetch, cloud):
    for piece in ("0-9", "10-19"):
        cloud.body = piece.encode()
        assert fetch(cloud.url(f"/chunk?content-byte-range={piece}")).body == piece.encode()
    assert len(cloud.requests) == 2


def test_passes_on_headers(fetch, cloud):
    fetch(bytes="0-9", Authorization="secret", X_Mme="m", X_Apple_Cache_Session="s")
    sent = cloud.requests[0].headers
    assert (sent["Authorization"], sent["X-Mme"], sent["Range"]) == ("secret", "m", "bytes=0-9")
    assert sent["Host"] == f"127.0.0.1:{cloud.server_port}"
    assert not [name for name in sent if name.lower().startswith("x-apple-cache-")]


def test_denied(fetch, cloud, server):
    fetch(bytes="0-9")
    expired = make_token(cloud.url(), expiry="1000")
    for token in ("", "junk", expired, make_token(cloud.url("/other?x=1"))):
        reply = fetch(token=token, bytes="0-9")
        assert reply.status == 403
        assert b"chunk" not in reply.body
    server.allow.deny_hosts = (f"127.0.0.1:{cloud.server_port}",)
    assert fetch(bytes="0-9").status == 403
    server.allow.deny_hosts = ()
    server.personal = False
    assert fetch(bytes="0-9").status == 403
    assert fetch(method="PUT", body=b"x").status == 403
    assert len(cloud.requests) == 1


def test_unclear_replies_arent_kept(fetch, cloud, nothing_kept):
    cloud.ranges = False
    assert fetch(bytes="0-9").body == ALPHABET
    for odd in ("-5", "9-5", "0-1,5-6"):
        assert fetch(bytes=odd).status == 200
    assert fetch(method="HEAD").headers["Content-Length"] == "1024"
    cloud.status = 403
    assert fetch(bytes="0-9").status == fetch().status == 403


def test_redirects_arent_followed(fetch, cloud, nothing_kept):
    cloud.status, cloud.reply_headers = 302, {"Location": cloud.url("/other")}
    assert fetch().status == 502
    assert len(cloud.requests) == 1


def test_cut_short(fetch, cloud, nothing_kept):
    cloud.length = 2000
    with pytest.raises(IncompleteRead):
        fetch()
    assert fetch(bytes="0-9").status == 502


def test_many_requests_one_download(fetch, cloud):
    cloud.delay = 0.3
    bodies = []
    threads = [
        threading.Thread(target=lambda: bodies.append(fetch(bytes="5-50").body)) for _ in range(5)
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert bodies == [ALPHABET[5:51]] * 5
    assert len(cloud.requests) == 1


def paced_get(server, cloud):
    url = cloud.url()
    sock = socket.create_connection(("127.0.0.1", server.server_port), timeout=5)
    head = f"GET {target(url)} HTTP/1.1\r\nX-Apple-Cache-iCloud: {make_token(url)}\r\n\r\n"
    sock.sendall(head.encode())
    data = b""
    while len(data.partition(b"\r\n\r\n")[2]) < 512:
        data += sock.recv(4096)
    assert data.partition(b"\r\n\r\n")[2] == ALPHABET[:512]  # the rest isn't out yet
    return sock


def test_sends_while_downloading(fetch, cloud, server):
    cloud.pace = threading.Event()
    cloud.reply_headers = {"Content-Disposition": "secret.pdf", "ETag": '"v1"'}
    replies = []
    with paced_get(server, cloud) as sock:
        second = threading.Thread(target=lambda: replies.append(fetch()))
        second.start()
        assert eventually(lambda: [p.users for p in server.pieces.values()] == [3])
        cloud.pace.set()
        assert sock.recv(4096) == ALPHABET[512:]
        second.join(5)
    assert replies[0].body == ALPHABET
    assert replies[0].headers["ETag"] == '"v1"'
    assert "Content-Disposition" not in replies[0].headers  # as if it was cached
    assert len(cloud.requests) == 1
    assert eventually(lambda: server.cache.files()[0]["saved"] == 1024)
    assert not list(server.cache.tmp.iterdir())


def test_finishes_after_the_device_leaves(fetch, cloud, server):
    cloud.pace = threading.Event()
    paced_get(server, cloud).close()
    cloud.pace.set()
    assert eventually(lambda: server.cache.files())
    assert fetch().body == ALPHABET
    assert len(cloud.requests) == 1


@pytest.mark.parametrize("bytes", [None, "0-99"])
def test_unknown_length(fetch, cloud, monkeypatch, bytes):
    # Sent without a Content-Length, so it ends when the connection does
    monkeypatch.setattr(ICloudHandler, "send_header", without_length)
    for _ in range(2):
        assert fetch(bytes=bytes).body == (ALPHABET[:100] if bytes else ALPHABET)
    assert len(cloud.requests) == 1


def without_length(handler, name, value):
    if name != "Content-Length":
        OriginHandler.send_header(handler, name, value)


def test_nothing_personal_is_written_down(fetch, server, caplog):
    caplog.set_level(logging.DEBUG)
    fetch(bytes="0-9")
    fetch(bytes="0-9")
    fetch(bytes="0-9", token="junk")
    fetch(method="PUT", body=b"new")
    rows = str([tuple(row) for row in server.cache.query("SELECT * FROM files JOIN parts")])
    assert "GET iCloud" in caplog.text
    for text in (caplog.text, rows):
        assert "object-1" not in text
        assert "chunk" not in text


@pytest.mark.parametrize("method", ["PUT", "POST"])
def test_upload(fetch, cloud, method):
    data = ALPHABET * 1000
    reply = fetch(method=method, body=data, X_Mme="m")
    assert (reply.status, reply.body, reply.headers["X-Receipt"]) == (200, b"", "r1")
    assert cloud.uploads == [data]
    assert cloud.requests[0].headers["X-Mme"] == "m"
    assert "X-Apple-Cache-iCloud" not in cloud.requests[0].headers

    assert fetch().body == data
    assert fetch(bytes="5-9").body == data[5:10]
    assert len(cloud.requests) == 1


def test_uploading_in_parts(fetch, cloud, server):
    def put(data, where):
        return fetch(method="PUT", body=data, Content_Range=f"bytes {where}")

    for letter, where in ((b"a", "0-9"), (b"b", "10-19"), (b"c", "50-59")):
        assert put(letter * 10, f"{where}/100").status == 200
    assert cloud.requests[0].headers["Content-Range"] == "bytes 0-9/100"

    reply = put(b"d" * 40, "15-54/100")
    assert (reply.status, reply.headers["X-Apple-Conflict-Offset"]) == (409, "15")
    assert reply.headers["X-Apple-Cached-Ranges"] == f"{server.guid} bytes=0-19;50-59"
    reply = put(b"d" * 40, "20-59/100")
    assert (reply.status, reply.headers["X-Apple-Conflict-Offset"]) == (409, "50")

    assert put(b"e" * 10, "60-69/999").status == 400
    assert len(cloud.uploads) == 3
    assert fetch(bytes="12-14").body == b"bbb"


@pytest.mark.parametrize("where", ["junk", "0-9/*", "0-8/100", "9-0/100", "95-104/100", "*/11"])
def test_bad_upload_ranges(fetch, cloud, where):
    assert fetch(method="PUT", body=b"x" * 10, Content_Range=f"bytes {where}").status == 400
    assert not cloud.requests


def test_refused_uploads(fetch, cloud, server):
    assert fetch(method="PUT", body=b"x", token="junk").status == 403
    assert fetch(method="PUT", body=b"").status == 400
    assert fetch(method="PUT", body=b"x", Transfer_Encoding="chunked").status == 411
    server.cache.limit = 5
    assert fetch(method="PUT", body=b"x" * 6).status == 503
    assert not cloud.requests


@pytest.mark.parametrize("problem", ["refused", "hangs up", "nobody there", "too slow"])
def test_failed_uploads(fetch, cloud, server, nothing_kept, problem):
    expected, url = 502, None
    server.cache.limit = 10_000_000
    if problem == "refused":
        cloud.status = expected = 403
    elif problem == "hangs up":
        cloud.hang_up = True
    elif problem == "nobody there":
        url = "http://127.0.0.1:1/chunk?x=1"
    else:
        cloud.delay, server.upstream_timeout, expected = 1, 0.3, 504
    # Larger than the socket buffers
    assert fetch(url, method="PUT", body=b"x" * 8_000_000).status == expected


def test_upload_works_when_caching_doesnt(fetch, cloud, monkeypatch):
    def broken(*args, **kwargs):
        raise OSError("disk full")

    monkeypatch.setattr(Cache, "add_part", broken)
    assert fetch(method="PUT", body=b"data").status == 200
    monkeypatch.setattr("scrumpy.personal.NamedTemporaryFile", broken)
    assert fetch(method="PUT", body=b"more").status == 200
    assert cloud.uploads == [b"data", b"more"]


def test_interrupted_upload(cloud, server, nothing_kept):
    url = cloud.url()
    with socket.create_connection(("127.0.0.1", server.server_port)) as client:
        head = f"PUT {target(url)} HTTP/1.1\r\nX-Apple-Cache-iCloud: {make_token(url)}\r\n"
        client.sendall(f"{head}Content-Length: 100\r\n\r\n".encode() + b"x" * 50)
    assert eventually(lambda: cloud.uploads) == [b"x" * 50]


def test_capabilities(ask, server):
    for server.personal in (True, False):
        caps = json.loads(ask("/capabilities?format=json").body)["capabilities"]
        assert caps["im"] is caps["pc"] is server.personal


def test_flush_personal(ask, fetch, origin, server):
    fetch()
    ask(origin.source())
    assert json.loads(ask("/status?format=json").body)["PersonalCacheUsed"] == 1024
    ask("/flushShared", "POST")
    assert [f["url"].split(":")[0] for f in server.cache.files()] == ["icloud"]
    ask(origin.source())
    ask("/flushPersonal", "POST")
    assert [f["url"].split(":")[0] for f in server.cache.files()] == ["http"]


def test_saved(ask, fetch, origin, server):
    def saved():
        return sorted(f["saved"] for f in server.cache.files())

    # Ranges of one download only count once the whole size has been sent
    for part in ("0-511", "512-1023", "0-99"):
        ask(origin.source(), Range=f"bytes={part}")
    assert eventually(lambda: saved() == [100])
    fetch()
    fetch(bytes="0-9")
    assert eventually(lambda: saved() == [10, 100])


def test_upload_is_saved_once_downloaded(fetch, server):
    fetch(method="PUT", body=ALPHABET)
    assert server.cache.files()[0]["saved"] == 0
    fetch()
    assert eventually(lambda: server.cache.files()[0]["saved"] == 1024)
