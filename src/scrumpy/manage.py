from __future__ import annotations

import json
import time
from collections.abc import Callable
from datetime import datetime, timezone
from functools import wraps
from pathlib import Path
from typing import TYPE_CHECKING
from urllib.parse import parse_qsl, urlsplit

from . import __version__
from .auth import admin
from .registration import capabilities

if TYPE_CHECKING:
    from .server import Handler

DASHBOARD = Path(__file__).with_name("dashboard.html")
ROUTES: dict[str, Callable[[Handler], None]] = {}


def route(path: str):
    def register(fn):
        ROUTES[path] = fn
        return fn

    return register


def post_only(fn: Callable[[Handler], None]) -> Callable[[Handler], None]:
    # Prevents CSRF through <img src=".../flush">
    @wraps(fn)
    def checked(req: Handler) -> None:
        if req.command == "POST":
            fn(req)
        else:
            req.reply(405, "use POST\n", {"Allow": "POST"})

    return checked


@route("/")
def probe(req: Handler) -> None:
    # Health check used by Apple devices
    req.reply(200, headers={"Accept-Ranges": "bytes"})


@route("/capabilities")
def show_capabilities(req: Handler) -> None:
    req.reply_plist({"capabilities": capabilities(req.server.personal), "version": __version__})


@route("/status")
@admin
def status(req: Handler) -> None:
    req.reply_plist(details(req))


@route("/trace")
@admin
def trace(req: Handler) -> None:
    req.reply(200, json.dumps(details(req), indent=2, sort_keys=True) + "\n")


def iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).isoformat().replace("+00:00", "Z")


def details(req: Handler) -> dict:
    cache = req.server.cache
    used, totals = cache.used, cache.totals()
    registration = req.server.registration
    return {
        "Version": __version__,
        "ServerGUID": req.server.guid,
        "Port": req.server.server_port,
        "Active": True,
        "CacheLimit": cache.limit,
        "CacheUsed": used,
        "CacheFree": max(0, cache.limit - used),
        "PersonalCacheUsed": cache.personal,
        "CacheDetails": [
            f | {"fetched_at": iso(f["fetched_at"]), "last_access": iso(f["last_access"])}
            for f in cache.files()
        ],
        "Requests": totals["requests"],
        "CacheHits": totals["hits"],
        "CacheMisses": totals["requests"] - totals["hits"],
        "BytesServed": totals["bytes_served"],
        "BytesFetched": totals["bytes_fetched"],
        "Peers": [str(peer) for peer in req.server.neighbours.peers],
        "Parents": [str(parent) for parent in req.server.neighbours.parents],
        **(registration.status if registration else {"Registered": False}),
    }


@route("/receipts")
@admin
def receipts(req: Handler) -> None:
    metrics = req.server.cache.totals()
    req.reply_plist({"receipts": [], "reasonCodes": [], "metrics": metrics})


@route("/aiqaReceipts")
@admin
def aiqa_receipts(req: Handler) -> None:
    req.reply_plist({"receipts": []})


@route("/affinity")
def affinity(req: Handler) -> None:
    req.reply(404, "affinity not found\n")


@route("/flush")
@route("/flushPersonal")
@route("/flushShared")
@admin
@post_only
def flush(req: Handler) -> None:
    path = req.path.partition("?")[0]
    req.server.cache.flush(personal=path != "/flushShared", shared=path != "/flushPersonal")
    req.reply(200)


@route("/reregister")
@route("/pushTest")
@admin
@post_only
def reregister(req: Handler) -> None:
    if not req.server.registration:
        return req.reply(409, "registration is disabled\n")
    req.server.registration.renew()
    req.reply(200)


@route("/dashboard")
@admin
def dashboard(req: Handler) -> None:
    headers = {
        "Content-Type": "text/html; charset=utf-8",
        "Content-Security-Policy": "default-src 'none'; script-src 'unsafe-inline';"
        " style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'",
    }
    req.reply(200, DASHBOARD.read_text("utf-8"), headers)


@route("/dashboard/data")
@admin
def dashboard_data(req: Handler) -> None:
    query = dict(parse_qsl(urlsplit(req.path).query))
    try:
        since = float(query["since"])
    except (KeyError, ValueError):
        since = time.time() - 7 * 86400
    cache, registration = req.server.cache, req.server.registration
    public, personal = [], []
    for f in cache.files():
        (personal if f["url"].startswith("icloud:") else public).append(f)
    public.sort(key=lambda f: f["saved"], reverse=True)
    data = {
        "version": __version__,
        "registration": registration and registration.status,
        "used": cache.used,
        "limit": cache.limit,
        "hourly": cache.hourly(since),
        "clients": cache.clients(since),
        "file_count": len(public),
        "files": public[:100],
        "personal": {
            "count": len(personal),
            "reused": sum(f["hits"] > 0 for f in personal),
            "last_access": max((f["last_access"] for f in personal), default=None),
            **{name: sum(f[name] for f in personal) for name in ("size", "saved", "hits")},
        },
    }
    req.reply(200, json.dumps(data), {"Content-Type": "application/json"})
