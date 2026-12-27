from __future__ import annotations

import hmac
from base64 import b64decode
from collections.abc import Callable
from functools import wraps
from ipaddress import ip_address
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .server import Handler


def admin(fn: Callable[[Handler], None]) -> Callable[[Handler], None]:

    @wraps(fn)
    def guarded(req: Handler) -> None:
        password = req.server.password
        origin = req.headers.get("Origin")
        if origin and origin.partition("://")[2] != req.headers.get("Host"):
            req.reply(403, "cross-origin request\n")
        elif password and not has_password(req, password):
            req.reply(401, "password required\n", {"WWW-Authenticate": 'Basic realm="scrumpy"'})
        elif not password and not is_local(req):
            req.reply(403, "set admin_password to allow remote access\n")
        else:
            fn(req)

    return guarded


def has_password(req: Handler, password: str) -> bool:
    scheme, _, encoded = req.headers.get("Authorization", "").partition(" ")
    try:
        given = b64decode(encoded).partition(b":")[2]
    except ValueError:
        return False
    return scheme.lower() == "basic" and hmac.compare_digest(given, password.encode())


def is_local(req: Handler) -> bool:
    # Check Host too, to block DNS rebinding
    host = req.headers.get("Host", "").partition(":")[0]
    return ip_address(req.client_address[0]).is_loopback and host in ("localhost", "127.0.0.1")
