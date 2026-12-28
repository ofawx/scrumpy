"""iCloud downloads and uploads. Never log or store their URLs or object IDs."""

from __future__ import annotations

import logging
import os
import re
import sqlite3
import threading
from contextlib import closing
from hashlib import sha256
from http.client import HTTPConnection, HTTPException, HTTPSConnection
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import TYPE_CHECKING
from urllib.parse import parse_qs, urlsplit

from .assets import UpstreamError, body_span
from .cache import KEEP_PART_HEADERS, relayed

if TYPE_CHECKING:
    from .cache import Part
    from .server import Download, Handler, Server

log = logging.getLogger("scrumpy")

CHUNK = 256 * 1024
THE_END = 10**18
HOP_BY_HOP = {
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
}


class Interrupted(Exception):
    pass


def object_name(object_id: str, url: str, ranged: bool) -> str:
    # content-byte-range without a Range header: offset unknown, cache separately
    piece = parse_qs(urlsplit(url).query).get("content-byte-range")
    if piece and not ranged:
        object_id += "\0" + ",".join(piece)
    return sha256(object_id.encode()).hexdigest()


def client_headers(req: Handler, url: str) -> dict[str, str]:
    connection = req.headers.get("Connection", "").lower().split(",")
    dropped = HOP_BY_HOP | {"host", "content-length", "accept-encoding", "expect"}
    dropped |= {name.strip() for name in connection}
    headers = {
        name: value
        for name, value in req.headers.items()
        if name.lower() not in dropped and not name.lower().startswith("x-apple-cache-")
    }
    parts = urlsplit(url)
    host = parts.netloc.removesuffix(":443" if parts.scheme == "https" else ":80")
    return headers | {"Host": host, "Accept-Encoding": "identity"}


def download(req: Handler, url: str, object_id: str) -> None:
    cache, client = req.server.cache, req.client_address[0]
    asked = req.headers.get("Range")
    name = object_name(object_id, url, ranged=bool(asked))
    log.info("%s iCloud %s %s for %s", req.command, name[:12], asked or "", client)

    wanted = re.fullmatch(r"bytes=(\d{1,18})-(\d{0,18})", asked or "bytes=0-", re.ASCII)
    start, end = (int(wanted[1]), int(wanted[2] or THE_END)) if wanted else (0, -1)
    if req.command == "HEAD" or end < start:
        cache.count(client, requests=1)
        resp = open_icloud(req, url)
        return req.relay_head(resp) if req.command == "HEAD" else relay(req, req.download(resp))

    key, pieces = f"{name}/{asked and f'{start}-{end}'}", req.server.pieces
    resp = got = None
    with req.server.first_in(key):
        # In this order, as a piece is cached before it's removed from here
        piece = pieces.get(key)
        joined = bool(piece and piece.join())
        part = None if joined else cache.get_part(name, start, end)
        cache.count(client, requests=1, hits=int(bool(part)))
        if not joined and not part:
            resp = open_icloud(req, url)
            if span := piece_span(resp, start, bool(asked)):
                piece = pieces[key] = Piece(req.server, key, name, span, resp, client)
            elif resp.status != 200 or not resp.length:
                got = req.download(resp)
                part = keep(req, name, start, got)
    if got and not part:
        return relay(req, got)
    if not part:
        if not piece or (resp and not span):
            return req.relay(None, resp)
        return send_piece(req, piece, relayed(resp.headers) if resp else piece.headers)

    end = min(end, part.end)
    headers = part.headers | {"Accept-Ranges": "bytes"}
    if asked:
        headers["Content-Range"] = f"bytes {start}-{end}/{part.total}"
    status = 206 if asked else 200
    req.send_bytes(
        cache.path(part.url), status, headers, start - part.start, end - start + 1, part.url
    )


def open_icloud(req: Handler, url: str):
    return req.open(url, client_headers(req, url), req.server.no_redirects)


def piece_span(resp, start: int, ranged: bool) -> tuple[int, int, int] | None:
    """Start, stop and total size, if this is what was asked for and can be cached."""
    span = body_span(resp) if resp.status == (206 if ranged else 200) else None
    if not span or not span[2] or span[0] != start or resp.length != span[1] - span[0]:
        return None
    return span


class Piece:
    """A download that several devices can read as it arrives.

    It finishes even if they all leave. It's small, and part of it couldn't be used later.
    """

    def __init__(self, server: Server, key: str, name: str, span: tuple, resp, client: str):
        self.server, self.key, self.name, self.client = server, key, name, client
        self.start, stop, self.total = span
        self.size, self.status = stop - self.start, resp.status
        headers = {k.lower(): v for k, v in resp.headers.items()}
        shared = KEEP_PART_HEADERS | {"content-range"}
        self.headers = {k: v for k, v in headers.items() if k in shared}
        self.arrived, self.done, self.url = 0, False, ""
        self.error: UpstreamError | None = None
        self.users = 2  # the device and the download
        self.changed = threading.Condition()
        self.file = NamedTemporaryFile(dir=server.cache.tmp, delete=False)  # noqa: SIM115
        threading.Thread(target=self.run, args=(resp,), daemon=True).start()

    def join(self) -> bool:
        with self.changed:
            self.users += bool(self.users)
            return bool(self.users)

    def leave(self) -> None:
        with self.changed:
            self.users -= 1
            if not self.users:
                self.file.close()

    def wait(self, at: int) -> int:
        with self.changed:
            self.changed.wait_for(lambda: self.arrived > at or self.done)
            if self.arrived <= at:
                raise self.error or UpstreamError("cut short")
            return self.arrived

    def finished(self) -> None:
        with self.changed:
            self.changed.wait_for(lambda: self.done)

    def run(self, resp) -> None:
        cache, path = self.server.cache, Path(self.file.name)
        try:
            with resp:
                cache.make_room(self.size)
                while self.arrived < self.size:
                    if not (data := resp.read1(min(CHUNK, self.size - self.arrived))):
                        raise UpstreamError(f"got {self.arrived} of {self.size} bytes")
                    self.file.write(data)
                    self.file.flush()
                    with self.changed:
                        self.arrived += len(data)
                        self.changed.notify_all()
            args = (self.name, self.start, self.total, self.headers, path, self.size)
            if part := cache.add_part(*args):
                self.url = part.url
        except (OSError, HTTPException, ValueError, UpstreamError) as e:
            log.warning("iCloud download failed: %s", e)
            self.error = UpstreamError(e)
        except Exception as e:
            log.exception("iCloud download failed")
            self.error = UpstreamError(e)
        finally:
            path.unlink(missing_ok=True)
            if self.server.pieces.get(self.key) is self:
                del self.server.pieces[self.key]
            if self.arrived:
                cache.count(self.client, bytes_fetched=self.arrived)
            with self.changed:
                self.done = True
                self.changed.notify_all()
            self.leave()


def send_piece(req: Handler, piece: Piece, headers: dict[str, str]) -> None:
    sent = 0
    try:
        piece.wait(0)  # an error can still have its own status
        length = {"Accept-Ranges": "bytes", "Content-Length": str(piece.size)}
        req.start(piece.status, headers | length)
        while sent < piece.size:
            try:
                ready = piece.wait(sent)
            except UpstreamError:
                req.close_connection = True  # so the device can tell
                break
            data = os.pread(piece.file.fileno(), min(CHUNK, ready - sent), sent)
            req.connection.sendall(data)
            sent += len(data)
    finally:
        if sent:
            piece.finished()  # it has no URL to count against until then
            req.count_sent(piece.url, sent)
        piece.leave()


def keep(req: Handler, name: str, start: int, got: Download) -> Part | None:
    cache = req.server.cache
    if "Range" not in req.headers:
        whole = got.status == 200
        return (
            cache.add_part(name, 0, got.size, got.headers, got.file, got.fetched) if whole else None
        )
    match = re.fullmatch(
        r"bytes (\d{1,18})-(\d{1,18})/(\d{1,18})", got.headers.get("content-range", ""), re.ASCII
    )
    if got.status != 206 or not match:
        return None
    first, last, total = map(int, match.groups())
    if (first, last) != (start, start + got.size - 1):
        return None
    return cache.add_part(name, start, total, got.headers, got.file, got.fetched)


def relay(req: Handler, got: Download) -> None:
    try:
        req.send_bytes(got.file, got.status, got.headers, 0, got.size)
    finally:
        got.file.unlink()


class Upload:
    def __init__(self, source, size: int, copy):
        self.source, self.left, self.copy = source, size, copy

    def read(self, size: int) -> bytes:
        try:
            data = self.source.read(min(size, self.left))
        except OSError as e:
            raise Interrupted from e
        if self.left and not data:
            raise Interrupted
        self.left -= len(data)
        if self.copy:
            try:
                self.copy.write(data)
            except OSError as e:
                log.warning("Failed to cache upload: %s", e)
                self.copy = None
        return data


def upload(req: Handler, url: str, object_id: str) -> None:
    cache, client = req.server.cache, req.client_address[0]
    length, asked = req.headers.get("Content-Length", ""), req.headers.get("Content-Range")
    if "Transfer-Encoding" in req.headers or not re.fullmatch(r"\d{1,18}", length, re.ASCII):
        return refuse(req, 411, "uploads need a Content-Length")
    size = int(length)
    match = re.fullmatch(
        r"bytes (?:(\d{1,18})-(\d{1,18})|\*)/(\d{1,18})", asked or f"bytes */{size}", re.ASCII
    )
    if not match:
        return refuse(req, 400, "bad Content-Range")
    total = int(match[3])
    start, end = int(match[1] or 0), int(match[2] or total - 1)
    if not size or end - start + 1 != size or end >= total:
        return refuse(req, 400, "Content-Range doesn't match the body")

    name = object_name(object_id, url, ranged=bool(asked))
    parts = cache.parts(name)
    if parts and parts[0]["total"] != total:
        return refuse(req, 400, "the cached object is a different size")
    if size > cache.limit:
        return refuse(req, 503, "too big to cache")
    for part in parts:
        if part["start"] <= end and start <= part["end"]:
            headers = {
                "X-Apple-Conflict-Offset": str(max(start, part["start"])),
                "X-Apple-Cached-Ranges": f"{req.server.guid} bytes={ranges(parts)}",
            }
            return refuse(req, 409, "some of that is already cached", headers)

    copy = None
    try:
        copy = NamedTemporaryFile(dir=cache.tmp, delete=False)  # noqa: SIM115
    except OSError as e:
        log.warning("Failed to cache upload: %s", e)
    body = Upload(req.rfile, size, copy)
    req.connection.settimeout(req.server.upstream_timeout)
    try:
        status, headers = forward(req, url, body)
        while body.left:
            body.read(CHUNK)  # drain, or the client may miss the reply
        if status < 300 and body.copy:
            keep_upload(req, name, start, total, headers, body.copy)
    except Interrupted:
        log.info("iCloud upload from %s interrupted", client)
        req.close_connection = True
        return
    finally:
        req.connection.settimeout(None)
        if copy:
            copy.close()
            Path(copy.name).unlink(missing_ok=True)

    log.info("%s iCloud %s for %s: %s", req.command, name[:12], client, status)
    dropped = HOP_BY_HOP | {"content-length", "content-range", "date", "server"}
    headers = {k: v for k, v in headers.items() if k.lower() not in dropped}
    req.start(status, headers if status == 204 else headers | {"Content-Length": "0"})


def refuse(req: Handler, status: int, why: str, headers: dict[str, str] | None = None) -> None:
    log.info("refused an iCloud upload from %s: %s", req.client_address[0], why)
    req.skip_body()
    req.reply(status, f"{why}\n", headers)


def ranges(parts: list[sqlite3.Row]) -> str:
    joined: list[list[int]] = []
    for part in parts:
        if joined and part["start"] <= joined[-1][1] + 1:
            joined[-1][1] = max(joined[-1][1], part["end"])
        else:
            joined.append([part["start"], part["end"]])
    return ";".join(f"{start}-{end}" for start, end in joined)


def forward(req: Handler, url: str, body: Upload) -> tuple[int, dict[str, str]]:
    parts = urlsplit(url)
    connect = HTTPSConnection if parts.scheme == "https" else HTTPConnection
    target = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
    headers = client_headers(req, url)
    headers |= {"Content-Length": str(body.left), "Connection": "close"}
    timeout = req.server.upstream_timeout
    with closing(connect(parts.hostname, parts.port, timeout=timeout, blocksize=CHUNK)) as conn:
        try:
            failure = None
            try:
                conn.request(req.command, target, body, headers)
            except ConnectionError as e:
                if not conn.sock:
                    raise
                failure = e  # there may still be a response
            resp = conn.getresponse()
            if failure and resp.status < 300:
                raise failure
            return resp.status, dict(resp.headers.items())
        except (OSError, HTTPException, ValueError) as e:
            log.warning("iCloud upload failed: %s", e)
            return (504 if isinstance(e, TimeoutError) else 502), {}


def keep_upload(req: Handler, name: str, start: int, total: int, answer: dict, copy) -> None:
    headers = {k: v for k in ("Content-Type", "Content-Encoding") if (v := req.headers.get(k))}
    answer = {k.lower(): v for k, v in answer.items()}
    headers["Last-Modified"] = (
        answer.get("last-modified") or req.headers.get("Last-Modified") or req.date_time_string()
    )
    try:
        copy.close()
        req.server.cache.add_part(name, start, total, headers, Path(copy.name))
    except (OSError, sqlite3.Error) as e:
        log.warning("Failed to cache upload: %s", e)
