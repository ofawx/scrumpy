"""Files being downloaded. Devices read what has arrived and share what is on its way.

Each device reads through its range. Where nothing has arrived yet it waits for a download that's
about to get there, or starts one that stops at the next piece we already have.
"""

from __future__ import annotations

import logging
import os
import re
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from errno import ENOSPC
from http.client import HTTPException, HTTPResponse

from .cache import Cache, add_span
from .neighbours import Neighbour

log = logging.getLogger("scrumpy")

CHUNK = 256 * 1024
NEAR = 8 * 1024**2  # wait for a download this close instead of starting another
RECORD_EVERY = 64 * 1024**2

Source = tuple[Neighbour | None, HTTPResponse]  # None is Apple


class UpstreamError(Exception):
    pass


class Changed(UpstreamError):
    pass


class Busy(Exception):
    pass


def body_span(resp) -> tuple[int, int, int] | None:
    """Start, stop and total size of the file a response carries, if it says."""
    if resp.status == 206:
        pattern = r"bytes (\d{1,18})-(\d{1,18})/(\d{1,18})"
        match = re.fullmatch(pattern, resp.headers.get("Content-Range", ""), re.ASCII)
        if match:
            start, last, total = map(int, match.groups())
            if start <= last < total:
                return start, last + 1, total
    elif resp.status == 200 and resp.length is not None:
        return 0, resp.length, resp.length
    return None


def can_stitch(headers) -> bool:
    # Pieces of different versions must never be mixed
    etag = headers.get("ETag", "")
    return bool(etag and not etag.startswith("W/")) or "Last-Modified" in headers


@dataclass(eq=False)
class Reader:
    at: int
    stop: int
    client: str
    sources: Callable[[str], Iterator[Source]]  # takes a Range header
    may_loop: bool = False


@dataclass(eq=False)
class Fetch:
    at: int
    stop: int
    owner: Reader
    from_apple: bool = False
    error: UpstreamError | None = None

    def __post_init__(self):
        self.began = self.at

    @property
    def progressed(self) -> bool:
        return self.at > self.began


class Asset:
    def __init__(self, assets: Assets, url: str, headers: dict, total: int, spans: list, file):
        self.assets, self.url, self.headers, self.total = assets, url, headers, total
        self.spans, self.file = spans, file
        self.ranged = True  # until upstream ignores a Range
        self.users = 0
        self.outdated = False  # Apple has a different version
        self.lost = False  # no longer in the cache, only used by those already reading it
        self.readers: list[Reader] = []
        self.fetches: list[Fetch] = []
        self.changed = threading.Condition()
        self.recording = threading.Lock()

    def held_to(self, at: int) -> int:
        return next((stop for start, stop in self.spans if start <= at < stop), at)

    def holds(self, start: int, stop: int) -> bool:
        with self.changed:
            return self.held_to(start) >= stop

    @contextmanager
    def reading(self, reader: Reader) -> Iterator[None]:
        with self.changed:
            if reader not in self.readers:
                self.readers.append(reader)
        try:
            yield
        finally:
            with self.changed:
                self.readers.remove(reader)

    def wait(self, reader: Reader) -> int:
        """Returns how far the reader can read, once it can."""
        fetch = None
        with self.changed:
            while (stop := self.held_to(reader.at)) == reader.at < reader.stop:
                if self.outdated:
                    raise Changed("the file changed")
                if fetch and fetch.error and not fetch.progressed:
                    raise fetch.error
                fetch = self.coming(reader.at) or self.start(reader)
                # A neighbour could be waiting for us, so only wait for Apple
                if reader.may_loop and fetch.owner is not reader and not fetch.from_apple:
                    raise Busy
                self.changed.wait()
        return min(stop, reader.stop)

    def coming(self, at: int) -> Fetch | None:
        for fetch in self.fetches:
            if fetch.at <= at < fetch.stop and (at - fetch.at <= NEAR or not self.ranged):
                return fetch
        return None

    def start(self, reader: Reader, first: Source | None = None) -> Fetch:
        with self.changed:
            if first:
                at, stop, _ = body_span(first[1])
                reader.at, reader.stop = at, stop  # until we know what to send
                self.readers.append(reader)
            else:
                at = reader.at
                later = [start for start, _ in self.spans] + [f.at for f in self.fetches]
                stop = min([reader.stop, *(n for n in later if n > at)])
                for fetch in self.fetches:
                    if fetch.at <= at < fetch.stop:
                        fetch.stop = at  # too far behind, so it ends where this one starts
            fetch = Fetch(at, stop, reader)
            self.fetches.append(fetch)
            self.assets.use(self)
        threading.Thread(target=self.run, args=(fetch, first), daemon=True).start()
        return fetch

    def run(self, fetch: Fetch, first: Source | None) -> None:
        error = UpstreamError("no response")
        try:
            self.assets.cache.make_room(fetch.stop - fetch.at, keep=self.url)
            whole = (fetch.at, fetch.stop) == (0, self.total)
            wanted = "" if whole else f"bytes={fetch.at}-{fetch.stop - 1}"
            for neighbour, resp in [first] if first else fetch.owner.sources(wanted):
                try:
                    with resp:
                        self.check(fetch, neighbour, resp)
                        self.copy(fetch, neighbour, resp)
                    error = None
                except UpstreamError as e:
                    error = e
                    if neighbour:
                        log.warning("%s failed: %s", neighbour, e)
                # After some progress, whoever needs the rest starts again from there
                if not error or fetch.progressed:
                    break
        except UpstreamError as e:
            error = e
        except Exception as e:
            log.exception("Download failed")
            error = UpstreamError(e)
        finally:
            with self.changed:
                fetch.error = error
                self.fetches.remove(fetch)
                self.changed.notify_all()
            self.assets.leave(self)

    def check(self, fetch: Fetch, neighbour: Neighbour | None, resp) -> None:
        if resp.status not in (200, 206, 416):
            raise UpstreamError(f"got {resp.status} for part of the file")
        span = body_span(resp)
        same = all(
            resp.headers.get(name) == self.headers[name]
            for name in ("etag", "last-modified")
            if name in self.headers
        )
        if not span or span[2] != self.total or not same:
            if not neighbour:
                self.assets.forget(self)
            raise Changed("the file changed")
        with self.changed:
            fetch.from_apple = not neighbour
            if resp.status == 200 and fetch.at:
                self.ranged, fetch.at = False, 0
            elif span[0] != fetch.at:
                raise UpstreamError("got a different range")
            fetch.stop = min(fetch.stop, span[1])

    def copy(self, fetch: Fetch, neighbour: Neighbour | None, resp) -> None:
        unrecorded = 0
        try:
            while size := self.wanted(fetch):
                try:
                    data = resp.read1(size)
                except (OSError, HTTPException, ValueError) as e:
                    self.blame(neighbour)
                    raise UpstreamError(e) from e
                if not data:
                    self.blame(neighbour)
                    raise UpstreamError(f"stopped {fetch.stop - fetch.at} bytes early")
                self.write(data, fetch.at)
                unrecorded += len(data)
                with self.changed:
                    self.spans = add_span(self.spans, fetch.at, fetch.at + len(data))
                    fetch.at += len(data)
                    self.changed.notify_all()
                if unrecorded >= RECORD_EVERY:
                    self.record(fetch, unrecorded)
                    unrecorded = 0
            if neighbour:
                neighbour.failures = 0
                log.info("fetched %s from %s", self.url, neighbour)
        finally:
            if unrecorded:
                self.record(fetch, unrecorded)

    def wanted(self, fetch: Fetch) -> int:
        with self.changed:
            if any(r.at < fetch.stop and r.stop > fetch.at for r in self.readers):
                return max(0, min(CHUNK, fetch.stop - fetch.at))
        return 0

    @staticmethod
    def blame(neighbour: Neighbour | None) -> None:
        if neighbour:
            neighbour.failed()

    def write(self, data: bytes, at: int) -> None:
        view = memoryview(data)
        try:
            while view:
                done = os.pwrite(self.file.fileno(), view, at)
                view, at = view[done:], at + done
        except OSError as e:
            if e.errno == ENOSPC:
                log.warning("Disk is full")
            raise UpstreamError(e) from e

    def record(self, fetch: Fetch, size: int) -> None:
        fetched = size if fetch.from_apple else 0
        cache = self.assets.cache
        if fetched:
            cache.count(fetch.owner.client, bytes_fetched=fetched)
        with self.recording:
            with self.changed:
                spans = self.spans
            os.fsync(self.file.fileno())  # or a crash could leave holes marked as downloaded
            with cache.lock:
                if not self.lost:
                    cache.record(self.url, spans, self.total, fetched)

    def read(self, at: int, size: int) -> bytes:
        return os.pread(self.file.fileno(), size, at)


class Assets:
    """The files in use, so that everyone asking for one shares its downloads."""

    def __init__(self, cache: Cache):
        self.cache = cache
        self.lock = threading.Lock()
        self.live: dict[str, Asset] = {}

    def join(self, url: str) -> Asset | None:
        with self.lock:
            if not (asset := self.current(url)):
                if not (held := self.cache.held(url)):
                    return None
                asset = self.add(url, *held)
            asset.users += 1
            return asset

    def create(self, url: str, headers: dict[str, str], total: int) -> tuple[Asset, bool]:
        with self.lock:
            asset = self.current(url)
            if new := not asset:
                asset = self.add(url, self.cache.begin(url, headers, total), total, [])
            asset.users += 1
            return asset, new

    def current(self, url: str) -> Asset | None:
        asset = self.live.get(url)
        if asset and not self.cache.held(url):  # removed since, so start a new one
            with self.cache.lock:
                asset.lost = True
            del self.live[url]
            return None
        return asset

    def add(self, url: str, headers: dict[str, str], total: int, spans: list) -> Asset:
        file = self.cache.path(url).open("r+b", buffering=0)
        asset = self.live[url] = Asset(self, url, headers, total, spans, file)
        return asset

    def use(self, asset: Asset) -> None:
        with self.lock:
            asset.users += 1

    def leave(self, asset: Asset) -> None:
        with self.lock:
            asset.users -= 1
            if asset.users:
                return
            asset.file.close()
            if self.live.get(asset.url) is asset:
                del self.live[asset.url]
                if not asset.spans:
                    self.cache.remove(asset.url)

    def forget(self, asset: Asset) -> None:
        log.info("%s changed, starting again", asset.url)
        asset.outdated = True
        with self.lock:
            if self.live.get(asset.url) is asset:
                del self.live[asset.url]
                with self.cache.lock:
                    asset.lost = True
                    self.cache.remove(asset.url)
