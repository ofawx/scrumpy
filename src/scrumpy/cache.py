from __future__ import annotations

import json
import logging
import os
import shutil
import sqlite3
import threading
import time
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path

log = logging.getLogger("scrumpy")

KEEP_HEADERS = {
    "content-type",
    "content-encoding",
    "content-language",
    "content-disposition",
    "cache-control",
    "expires",
    "etag",
    "last-modified",
    "x-apple-cache-immutable-range",
}
KEEP_PART_HEADERS = {"content-type", "content-encoding", "etag", "last-modified"}
NO_STORE = ("no-store", "no-cache", "private")
HOUR = 3600

SCHEMA = """
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
CREATE TABLE IF NOT EXISTS files (
    url TEXT PRIMARY KEY,
    headers TEXT NOT NULL,
    size INTEGER NOT NULL,
    fetched_at REAL NOT NULL,
    last_access REAL NOT NULL,
    hits INTEGER NOT NULL DEFAULT 0,
    saved INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS parts (
    url TEXT PRIMARY KEY,
    object TEXT NOT NULL,
    start INTEGER NOT NULL,
    total INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS parts_of ON parts (object);
CREATE TABLE IF NOT EXISTS partial (
    url TEXT PRIMARY KEY,
    total INTEGER NOT NULL,
    spans TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS traffic (
    hour INTEGER NOT NULL,
    client TEXT NOT NULL,
    requests INTEGER NOT NULL DEFAULT 0,
    hits INTEGER NOT NULL DEFAULT 0,
    bytes_served INTEGER NOT NULL DEFAULT 0,
    bytes_fetched INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (hour, client)
);
"""
SUMS = ", ".join(
    f"coalesce(sum({name}), 0) AS {name}"
    for name in ("requests", "hits", "bytes_served", "bytes_fetched")
)


def relayed(headers) -> dict[str, str]:
    names = KEEP_HEADERS | {"content-range"}
    return {k.lower(): v for k, v in headers.items() if k.lower() in names}


def cache_key(url: str) -> str:
    return sha256(url.encode()).hexdigest()


def add_span(spans: list[tuple[int, int]], start: int, stop: int) -> list[tuple[int, int]]:
    """Adds start up to, but not including, stop. Joins any it touches."""
    apart = [s for s in spans if s[1] < start or stop < s[0]]
    joined = [s for s in spans if s not in apart]
    start, stop = min([start, *(s[0] for s in joined)]), max([stop, *(s[1] for s in joined)])
    return sorted([*apart, (start, stop)])


def connect(path: Path) -> sqlite3.Connection:
    db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
    db.row_factory = sqlite3.Row
    try:
        db.executescript(SCHEMA)
        if "saved" not in {row["name"] for row in db.execute("PRAGMA table_info(files)")}:
            db.execute("ALTER TABLE files ADD COLUMN saved INTEGER NOT NULL DEFAULT 0")
    except sqlite3.DatabaseError as e:
        db.close()
        if isinstance(e, sqlite3.OperationalError):
            raise  # locked or read-only, not corrupt
        for suffix in ("", "-wal", "-shm"):
            Path(f"{path}{suffix}").unlink(missing_ok=True)
        return connect(path)
    return db


@dataclass
class Entry:
    url: str
    headers: dict[str, str]
    size: int
    fetched_at: float
    last_access: float
    hits: int = 0
    saved: int = 0  # bytes sent minus bytes downloaded from Apple


@dataclass
class Part:
    url: str
    headers: dict[str, str]
    start: int
    end: int
    total: int


class Cache:
    def __init__(self, data_dir: str | Path, limit: int = 10 * 1024**3, reserve: int = 0):
        self.data_dir = Path(data_dir)
        self.dir = Path(data_dir) / "files"
        self.tmp = Path(data_dir) / "downloads"
        self.limit = limit
        self.reserve = reserve
        self.lock = threading.RLock()
        self.dir.mkdir(parents=True, exist_ok=True)
        self.tmp.mkdir(parents=True, exist_ok=True)
        self.db = connect(Path(data_dir) / "scrumpy.db")
        self._tidy()

    def _tidy(self) -> None:
        known = set()
        # Files that are still partial have holes, so they're already full size
        sql = "SELECT url, size, coalesce(total, size) FROM files LEFT JOIN partial USING (url)"
        for url, size, length in self.query(sql):
            path = self.path(url)
            started = size or not length
            if started and path.is_file() and path.stat().st_size == length:
                known.add(path)
            else:
                self.remove(url)
        for path in set(self.dir.iterdir()) - known:
            path.unlink()
        self._evict()

    def query(self, sql: str, *args) -> list[sqlite3.Row]:
        with self.lock:
            return self.db.execute(sql, args).fetchall()

    def path(self, url: str) -> Path:
        return self.dir / cache_key(url)

    @property
    def used(self) -> int:
        return self.query("SELECT coalesce(sum(size), 0) FROM files")[0][0]

    @property
    def personal(self) -> int:
        return self.query("SELECT coalesce(sum(size), 0) FROM files JOIN parts USING (url)")[0][0]

    def get(self, url: str) -> Entry | None:
        with self.lock:
            if self.query("SELECT 1 FROM partial WHERE url = ?", url) or not self._use(url):
                return None
            rows = self.query("SELECT * FROM files WHERE url = ?", url)
        return Entry(**{**rows[0], "headers": json.loads(rows[0]["headers"])}) if rows else None

    def add(
        self, url: str, status: int, headers: dict[str, str], file: Path, fetched: int = 0
    ) -> Entry | None:
        headers = {k.lower(): v for k, v in headers.items()}
        if status != 200 or not self.keeps(headers):
            return None
        kept = {k: v for k, v in headers.items() if k in KEEP_HEADERS}
        return self._store(url, kept, file, fetched)

    def keeps(self, headers, size: int = 0) -> bool:
        control = (headers.get("cache-control") or "").lower()
        return 0 < self.limit >= size and not any(word in control for word in NO_STORE)

    def begin(self, url: str, headers: dict[str, str], total: int) -> dict[str, str]:
        """Makes an empty file to download pieces into. Returns the headers it keeps."""
        kept = {k.lower(): v for k, v in headers.items() if k.lower() in KEEP_HEADERS}
        now = time.time()
        with self.lock:
            self.remove(url)
            with self.path(url).open("wb") as f:
                f.truncate(total)
            self.query(
                "INSERT INTO files VALUES (?, ?, 0, ?, ?, 0, 0)", url, json.dumps(kept), now, now
            )
            self.query("INSERT INTO partial VALUES (?, ?, '[]')", url, total)
        return kept

    def held(self, url: str) -> tuple[dict[str, str], int, list[tuple[int, int]]] | None:
        """Headers, full size and the pieces we have."""
        sql = """SELECT headers, size, total, spans
            FROM files LEFT JOIN partial USING (url) WHERE url = ?"""
        with self.lock:
            rows = self.query(sql, url)
            if not rows or not self.path(url).is_file():
                return None
        headers, size, total, spans = rows[0]
        if spans is None:
            return json.loads(headers), size, [(0, size)]
        return json.loads(headers), total, [(start, stop) for start, stop in json.loads(spans)]

    def record(self, url: str, spans: list[tuple[int, int]], total: int, fetched: int) -> None:
        size = sum(stop - start for start, stop in spans)
        with self.lock:
            self.query(
                "UPDATE files SET size = ?, saved = saved - ?, last_access = ? WHERE url = ?",
                size,
                fetched,
                time.time(),
                url,
            )
            if size == total:
                self.query("DELETE FROM partial WHERE url = ?", url)
            else:
                self.query("UPDATE partial SET spans = ? WHERE url = ?", json.dumps(spans), url)
            self._evict(keep=url)

    def _store(self, url: str, kept: dict[str, str], file: Path, fetched: int) -> Entry | None:
        size, now = file.stat().st_size, time.time()
        if not self.limit or size > self.limit:
            return None
        with self.lock:
            os.replace(file, self.path(url))
            self.query("DELETE FROM partial WHERE url = ?", url)
            self.query(
                "REPLACE INTO files VALUES (?, ?, ?, ?, ?, 0, ?)",
                url,
                json.dumps(kept),
                size,
                now,
                now,
                -fetched,
            )
            self._evict(keep=url)
        return Entry(url, kept, size, fetched_at=now, last_access=now, saved=-fetched)

    def get_part(self, name: str, start: int, end: int) -> Part | None:
        sql = """SELECT url, headers, start, start + size - 1 AS end, total
            FROM parts JOIN files USING (url)
            WHERE object = ? AND start <= ? AND max(?, min(?, total - 1)) < start + size"""
        with self.lock:
            for row in self.query(sql, name, start, start, end):
                if self._use(row["url"]):
                    return Part(**{**row, "headers": json.loads(row["headers"])})
        return None

    def add_part(
        self,
        name: str,
        start: int,
        total: int,
        headers: dict[str, str],
        file: Path,
        fetched: int = 0,
    ) -> Part | None:
        kept = {k.lower(): v for k, v in headers.items() if k.lower() in KEEP_PART_HEADERS}
        end = start + file.stat().st_size - 1
        if not start <= end < total:
            return None
        url = f"icloud:{name}/{start}-{end}"
        with self.lock:
            if not self._store(url, kept, file, fetched):
                return None
            for part in self.parts(name):
                if start <= part["start"] and part["end"] <= end and part["url"] != url:
                    self.remove(part["url"])
            self.query("REPLACE INTO parts VALUES (?, ?, ?, ?)", url, name, start, total)
        return Part(url, kept, start, end, total)

    def parts(self, name: str) -> list[sqlite3.Row]:
        return self.query(
            """SELECT url, start, start + size - 1 AS end, total
            FROM parts JOIN files USING (url) WHERE object = ? ORDER BY start""",
            name,
        )

    def flush(self, personal: bool = True, shared: bool = True) -> None:
        with self.lock:
            parts = {url for (url,) in self.query("SELECT url FROM parts")}
            for (url,) in self.query("SELECT url FROM files"):
                if personal if url in parts else shared:
                    self.remove(url)

    def _use(self, url: str) -> bool:
        if not self.path(url).is_file():
            self.remove(url)
            return False
        self.query(
            "UPDATE files SET hits = hits + 1, last_access = ? WHERE url = ?", time.time(), url
        )
        return True

    def remove(self, url: str) -> None:
        self.query("DELETE FROM files WHERE url = ?", url)
        self.query("DELETE FROM parts WHERE url = ?", url)
        self.query("DELETE FROM partial WHERE url = ?", url)
        self.path(url).unlink(missing_ok=True)

    def make_room(self, size: int, keep: str = "") -> None:
        with self.lock:
            self._evict(keep, incoming=min(size, self.limit))

    def _evict(self, keep: str = "", incoming: int = 0) -> None:
        low = self.reserve and self.reserve + incoming - shutil.disk_usage(self.dir).free
        over = max(self.used - self.limit, low)
        if low > 0:
            log.warning("Disk is low, removing %.1f MB from the cache", low / 1e6)
        oldest = "SELECT url, size FROM files WHERE url != ? ORDER BY last_access"
        for url, size in self.query(oldest, keep) if over > 0 else ():
            if over <= 0:
                break
            over -= size
            self.remove(url)

    def count(self, client: str, **counts: int) -> None:
        names = list(counts)
        self.query(
            f"INSERT INTO traffic (hour, client, {', '.join(names)})"
            f" VALUES (?, ?{', ?' * len(names)}) ON CONFLICT DO UPDATE SET "
            + ", ".join(f"{name} = {name} + excluded.{name}" for name in names),
            int(time.time() // HOUR * HOUR),
            client,
            *counts.values(),
        )

    def hit(self, url: str) -> None:
        self.query("UPDATE files SET hits = hits + 1 WHERE url = ?", url)

    def sent(self, url: str, size: int) -> None:
        self.query("UPDATE files SET saved = saved + ? WHERE url = ?", size, url)

    def files(self) -> list[dict]:
        sql = """SELECT url, size, hits, max(0, saved) AS saved, fetched_at, last_access
            FROM files ORDER BY last_access DESC"""
        return [dict(row) for row in self.query(sql)]

    def totals(self) -> dict[str, int]:
        return dict(self.query(f"SELECT {SUMS} FROM traffic")[0])

    def hourly(self, since: float) -> list[dict]:
        sql = f"SELECT hour, {SUMS} FROM traffic WHERE hour >= ? GROUP BY hour ORDER BY hour"
        return [dict(row) for row in self.query(sql, since)]

    def clients(self, since: float) -> list[dict]:
        sql = f"SELECT client, {SUMS} FROM traffic WHERE hour >= ? GROUP BY client"
        rows = self.query(f"{sql} ORDER BY sum(traffic.bytes_served) DESC", since)
        return [dict(row) for row in rows]
