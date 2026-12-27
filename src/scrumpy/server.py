from __future__ import annotations

import json
import logging
import plistlib
import re
import shutil
import sys
import threading
import uuid
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from email.message import Message
from errno import ENOSPC
from http.client import HTTPException
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from tempfile import NamedTemporaryFile
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qsl, unquote_plus, urlsplit
from urllib.request import (
    HTTPRedirectHandler,
    OpenerDirector,
    ProxyHandler,
    Request,
    build_opener,
)

from . import personal
from .allow import AllowList
from .cache import KEEP_HEADERS, Cache, Entry
from .icloud import TokenError, check_token
from .manage import ROUTES
from .neighbours import NOTIFY, QUERY, REPLY, SERVER, Neighbours, fields
from .registration import Registration, server_guid

log = logging.getLogger("scrumpy")

CHUNK = 256 * 1024
MAX_IGNORED_BODY = 16 * 1024**2
ICLOUD = "X-Apple-Cache-iCloud"


def origin_url(target: str) -> str | None:
    # Apple devices use /path?source=host&sourceScheme=https, proxy clients a full URL
    parts = urlsplit(target)
    query = dict(parse_qsl(parts.query, keep_blank_values=True))
    if source := query.get("source", "").strip():
        scheme = (query.get("sourceScheme") or "http").strip().lower()
        if scheme not in ("http", "https") or re.search(r"[/?#@\s]", source):
            return None
        # iCloud signs the raw query, so don't re-encode it
        kept = [p for p in parts.query.split("&") if not unquote_plus(p).startswith("source")]
        return f"{scheme}://{source}{parts.path or '/'}" + ("?" + "&".join(kept) if kept else "")

    for url in (target, query.get("url", "")):
        parts = urlsplit(url)
        if parts.scheme in ("http", "https") and parts.netloc:
            return url
    return None


def parse_range(header: str, size: int) -> tuple[int, int]:
    match = re.fullmatch(r"bytes=(\d*)-(\d*)", header.strip(), re.ASCII | re.IGNORECASE)
    if not match or not any(match.groups()):
        raise ValueError(f"bad range: {header}")
    first, last = match.groups()
    if first:
        start, end = int(first), min(int(last or size), size - 1)
    else:
        start, end = max(0, size - int(last)), size - 1
    if start > end:
        raise ValueError(f"range outside {size} bytes: {header}")
    return start, end


def relayed(headers: Message) -> dict[str, str]:
    names = KEEP_HEADERS | {"content-range"}
    return {k.lower(): v for k, v in headers.items() if k.lower() in names}


@dataclass
class Download:
    status: int
    headers: dict[str, str]
    file: Path
    size: int
    fetched: int  # from Apple, not a neighbour


class CheckRedirects(HTTPRedirectHandler):
    def __init__(self, allow: AllowList):
        self.allow = allow

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not self.allow.allows(newurl):
            raise URLError(f"redirect to {newurl} not allowed")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class NoRedirects(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise URLError("unexpected iCloud redirect")


class Server(ThreadingHTTPServer):
    request_queue_size = 128  # default of 5 drops connections under load

    def __init__(
        self,
        address: tuple[str, int],
        cache: Cache,
        allow: AllowList,
        timeout: float = 30,
        password: str = "",
        personal: bool = True,
        refuse_others: bool = False,
    ):
        super().__init__(address, Handler)
        self.cache = cache
        self.allow = allow
        self.password = password
        self.personal = personal
        self.registration: Registration | None = None
        self.guid = server_guid(cache.data_dir)
        self.neighbours = Neighbours(self.guid)
        self.refuse_others = refuse_others
        self.upstream_timeout = timeout
        self.opener = build_opener(ProxyHandler({}), CheckRedirects(allow))
        self.no_redirects = build_opener(ProxyHandler({}), NoRedirects())
        self.lock = threading.Lock()
        self.fetching: dict[str, threading.Event] = {}
        for leftover in cache.tmp.iterdir():
            leftover.unlink()

    @contextmanager
    def first_in(self, url: str, wait: bool = True) -> Iterator[None]:
        # Concurrent requests for a URL share one download
        with self.lock:
            if not (busy := self.fetching.get(url)):
                mine = self.fetching[url] = threading.Event()
        if busy:
            if not wait:
                raise Busy
            busy.wait()
            yield
            return
        try:
            yield
        finally:
            with self.lock:
                del self.fetching[url]
            mine.set()

    def handle_error(self, request, client_address) -> None:
        if isinstance(sys.exc_info()[1], ConnectionError):
            log.debug("%s disconnected", client_address[0])
        else:
            log.exception("request from %s failed", client_address[0])


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server: Server

    def do_GET(self) -> None:
        if NOTIFY in self.headers:
            return self.notified()
        if route := self.route():
            return route(self)
        if self.refused():
            return
        try:
            self.serve()
        except FileNotFoundError:  # evicted before it was opened
            try:
                self.serve()
            except FileNotFoundError:
                self.reply(503, "cache is full\n")

    do_HEAD = do_GET

    def serve(self) -> None:
        if not (url := self.origin()):
            self.reply(400, "no origin: use ?source=host&sourceScheme=https or a full URL\n")
        elif QUERY in self.headers:
            self.answer_peer(url)
        elif self.server.neighbours.is_loop(self.headers):
            self.reply(403, "request loop\n")
        elif ICLOUD in self.headers:
            self.icloud(personal.download, url)
        else:
            self.send_asset(url)

    def do_PUT(self) -> None:
        if ICLOUD in self.headers and self.refused():
            return
        if ICLOUD in self.headers and (url := self.origin()):
            return self.icloud(personal.upload, url)
        self.skip_body()
        if self.command == "POST" and (route := self.route()):
            return route(self)
        self.reply(501, "only iCloud uploads are supported\n")

    do_POST = do_PUT

    def do_DELETE(self) -> None:
        self.reply(405, "method not allowed\n")

    def refused(self) -> bool:
        client = self.client_address[0]
        if not self.server.refuse_others or self.server.neighbours.includes(client):
            return False
        log.warning("refused %s, not in networks", client)
        self.skip_body()
        self.reply(403, "not in this cache's networks\n")
        return True

    def notified(self) -> None:
        # Sent by peers when they start or stop
        if not self.server.neighbours.includes(self.client_address[0]):
            return self.reply(403)
        if self.server.registration:
            self.server.registration.notified()
        self.reply(200)

    def answer_peer(self, url: str) -> None:
        if fields(self.headers[QUERY]).get("v") != "1":
            return self.reply(400)
        # iCloud files stay on one cache. A 403 would stop the peer asking about other files.
        if ICLOUD in self.headers or not self.server.allow.allows(url):
            return self.reply(404)
        try:
            size = self.server.cache.path(url).stat().st_size
        except FileNotFoundError:
            return self.reply(404)
        self.reply(200, headers={REPLY: f"v=1; bytes={size}/{size}; downloading=0"})

    def route(self) -> Callable[[Handler], None] | None:
        # With a source, it's an asset even if the path matches a route
        path, _, query = self.path.partition("?")
        if any(name.startswith("source") for name, _ in parse_qsl(query, keep_blank_values=True)):
            return None
        return ROUTES.get(path)

    def origin(self) -> str | None:
        try:
            return origin_url(self.path)
        except ValueError:
            return None

    def icloud(self, handle: Callable[[Handler, str, str], None], url: str) -> None:
        try:
            if not self.server.personal:
                raise TokenError("personal caching is disabled")
            if self.server.allow.denies(url):
                raise TokenError("not an allowed origin")
            handle(self, url, check_token(self.headers[ICLOUD], url, self.server.allow.apple.keys))
        except TokenError as e:
            log.warning("denied iCloud to %s: %s", self.client_address[0], e)
            self.skip_body()
            self.reply(403, f"iCloud request denied: {e}\n")
        except UpstreamError as e:
            self.reply(502, f"upstream fetch failed: {e}\n")

    def send_asset(self, url: str) -> None:
        cache, client = self.server.cache, self.client_address[0]
        if not self.server.allow.allows(url):
            log.warning("denied %s to %s", url, client)
            return self.reply(403, f"not an allowed origin: {url}\n")
        log.info("%s %s for %s", self.command, url, client)

        try:
            if self.command == "HEAD":
                entry = cache.get(url)
                cache.count(client, requests=1, hits=int(bool(entry)))
                return self.send_entry(entry) if entry else self.relay_head(self.open(url))
            # Caches with each other as parents would wait forever
            may_loop = SERVER in self.headers.get("Via", "") and self.server.neighbours.parents
            with self.server.first_in(url, wait=not may_loop):
                entry = cache.get(url)
                cache.count(client, requests=1, hits=int(bool(entry)))
                if not entry:
                    got = self.fetch(url)
                    entry = cache.add(url, got.status, got.headers, got.file, got.fetched)
        except Busy:
            return self.reply(503, "already downloading\n")
        except UpstreamError as e:
            return self.reply(502, f"upstream fetch failed: {e}\n")

        if entry:
            return self.send_entry(entry)
        try:
            self.send_file(got.file, got.size, got.headers, got.status)
        finally:
            got.file.unlink()

    def fetch(self, url: str) -> Download:
        for neighbour, resp in self.server.neighbours.sources(url, self.headers):
            try:
                got = self.download(resp, from_origin=False)
            except UpstreamError as e:
                log.warning("%s failed: %s", neighbour, e)
                if getattr(e.__cause__, "errno", None) != ENOSPC:
                    neighbour.failed()
                continue
            neighbour.failures = 0
            log.info("fetched %s from %s", url, neighbour)
            return got
        return self.download(self.open(url))

    def open(self, url: str, headers: dict | None = None, opener: OpenerDirector | None = None):
        if headers is None:
            headers = {"User-Agent": "scrumpy", "Accept-Encoding": "identity"}
            headers |= {k: v for k in ("Accept", "Accept-Language") if (v := self.headers.get(k))}
        try:
            request = Request(url, headers=headers, method=self.command)
            opener = opener or self.server.opener
            return opener.open(request, timeout=self.server.upstream_timeout)
        except HTTPError as e:
            return e  # pass error responses through
        except (OSError, HTTPException, ValueError) as e:
            raise UpstreamError(getattr(e, "reason", e)) from e

    def relay_head(self, resp) -> None:
        with resp:
            headers = relayed(resp.headers) | {"Accept-Ranges": "bytes"}
            if length := resp.headers.get("Content-Length"):
                headers["Content-Length"] = length
            self.start(resp.status, headers)

    def download(self, resp, from_origin: bool = True) -> Download:
        cache = self.server.cache
        with resp, NamedTemporaryFile(dir=cache.tmp, delete=False) as f:
            try:
                cache.make_room(int(resp.headers.get("Content-Length") or 0))
                shutil.copyfileobj(resp, f, CHUNK)
                size = f.tell()
                # A dropped connection looks like EOF
                if (length := resp.headers.get("Content-Length")) and int(length) != size:
                    raise ValueError(f"got {size} of {length} bytes")
            except BaseException as e:
                Path(f.name).unlink()
                if isinstance(e, (OSError, HTTPException, ValueError)):
                    raise UpstreamError(e) from e
                raise
        if from_origin:
            cache.count(self.client_address[0], bytes_fetched=size)
        return Download(
            resp.status, relayed(resp.headers), Path(f.name), size, size if from_origin else 0
        )

    def send_entry(self, entry: Entry) -> None:
        etag = entry.headers.get("etag")
        if etag and self.headers.get("If-None-Match") == etag:
            names = ("etag", "last-modified", "cache-control", "expires")
            return self.start(304, {k: v for k, v in entry.headers.items() if k in names})
        headers = dict(entry.headers)
        if entry.size:
            headers["X-Apple-Cached-Ranges"] = f"0-{entry.size - 1}"
        self.send_file(self.server.cache.path(entry.url), entry.size, headers, url=entry.url)

    def send_file(
        self, file: Path, size: int, headers: dict[str, str], status: int = 200, url: str = ""
    ) -> None:
        start, end = 0, size - 1
        headers = headers | {"Accept-Ranges": "bytes"}
        if status == 200 and (wanted := self.headers.get("Range")):
            try:
                start, end = parse_range(wanted, size)
            except ValueError as e:
                return self.reply(416, f"{e}\n", {"Content-Range": f"bytes */{size}"})
            status = 206
            headers["Content-Range"] = f"bytes {start}-{end}/{size}"
        self.send_bytes(file, status, headers, start, end - start + 1, url)

    def send_bytes(
        self,
        file: Path,
        status: int,
        headers: dict[str, str],
        start: int,
        length: int,
        url: str = "",
    ) -> None:
        with file.open("rb") as f:
            self.start(status, headers | {"Content-Length": str(length)})
            if self.command == "HEAD" or not length:
                return
            f.seek(start)
            try:
                self.connection.sendfile(f, start, length)
            finally:
                sent = f.tell() - start
                if url:
                    self.server.cache.sent(url, sent)
                self.server.cache.count(self.client_address[0], bytes_served=sent)

    def reply_plist(self, data: dict) -> None:
        query = dict(parse_qsl(urlsplit(self.path).query))
        if query.get("format") == "json" or "application/json" in self.headers.get("Accept", ""):
            body, kind = json.dumps(data, indent=2, sort_keys=True), "application/json"
        else:
            body, kind = plistlib.dumps(data).decode(), "application/xml"
        self.reply(200, body, {"Content-Type": kind})

    def reply(self, status: int, body: str = "", headers: dict[str, str] | None = None) -> None:
        data = body.encode()
        self.close_connection |= status >= 400
        types = {"Content-Type": "text/plain; charset=utf-8"} if data else {}
        self.start(status, {**types, "Content-Length": str(len(data)), **(headers or {})})
        if self.command != "HEAD":
            self.wfile.write(data)

    def start(self, status: int, headers: dict[str, str]) -> None:
        self.send_response(status)
        session = self.headers.get("X-Apple-Cache-Session") or uuid.uuid4().hex
        self.send_header("X-Apple-Cache-Session", session)
        if test_id := self.headers.get("X-TestID"):
            self.send_header("X-TestID", test_id)
        for name, value in headers.items():
            self.send_header(name, value)
        if self.close_connection:
            self.send_header("Connection", "close")
        self.end_headers()

    def skip_body(self) -> None:
        # Closing with unread data can lose the reply
        length = self.headers.get("Content-Length", "")
        if length.isdecimal():
            self.rfile.read(min(int(length), MAX_IGNORED_BODY))
        self.close_connection = True

    def log_message(self, format: str, *args) -> None:
        if ICLOUD not in getattr(self, "headers", ()):
            log.debug(format, *args)


class UpstreamError(Exception):
    pass


class Busy(Exception):
    pass
