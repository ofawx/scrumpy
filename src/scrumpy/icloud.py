"""Verify iCloud request tokens.

ECDSA P-256 in pure Python, as the stdlib has none. Verification only, so timing doesn't matter.
"""

from __future__ import annotations

import json
import time
from base64 import b64decode, b64encode
from hashlib import sha1, sha256
from urllib.parse import unquote, urlsplit

P = 2**256 - 2**224 + 2**192 + 2**96 - 1
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
G = (
    0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
    0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
)
P256 = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d03010703420004")  # DER header


class TokenError(Exception):
    pass


def load_key(der: bytes) -> tuple[str, tuple[int, int]]:
    point = int.from_bytes(der[-64:-32], "big"), int.from_bytes(der[-32:], "big")
    return b64encode(sha1(der).digest()).decode(), point


def check_token(token: str, url: str, keys: dict, now: float | None = None) -> str:
    try:
        data = json.loads(token)
        object_id, expiry = data["objectId"], data["urlExpiry"]
        if not isinstance(object_id, str) or not isinstance(expiry, str) or not object_id:
            raise ValueError
        key = keys.get(data["1"]["fingerprint"])
        r, s = read_signature(b64decode(data["1"]["signature"], validate=True))
        expires = float(expiry) / 1000
        message = signed_message(url, object_id, expiry)
    except (ValueError, KeyError, TypeError, IndexError, RecursionError):
        raise TokenError("malformed token") from None
    if not key:
        raise TokenError("unknown key")
    if not verify(key, r, s, message):
        raise TokenError("wrong signature")
    if not expires > (time.time() if now is None else now):
        raise TokenError("expired")
    return object_id


def signed_message(url: str, object_id: str, expiry: str) -> bytes:
    parts = urlsplit(url)
    port = parts.port or {"http": 80, "https": 443}[parts.scheme]
    signed = f"{parts.scheme}://{parts.hostname}:{port}{unquote(parts.path)}"
    if parts.query:
        signed += f"?{parts.query}"
    return f"{signed}\n{object_id}\n{expiry}\0".encode()


def read_signature(der: bytes) -> tuple[int, int]:
    # DER SEQUENCE of two INTEGERs
    r = der[4 : 4 + der[3]]
    s = der[6 + len(r) :]
    if der != bytes([0x30, len(der) - 2, 2, len(r), *r, 2, len(s), *s]):
        raise ValueError("bad signature")
    return int.from_bytes(r, "big"), int.from_bytes(s, "big")


def add(a: tuple[int, int] | None, b: tuple[int, int] | None) -> tuple[int, int] | None:
    if not a or not b:
        return a or b
    (x1, y1), (x2, y2) = a, b
    if x1 == x2 and (y1 + y2) % P == 0:
        return None
    rise, run = (3 * (x1 * x1 - 1), 2 * y1) if a == b else (y2 - y1, x2 - x1)
    slope = rise * pow(run, -1, P)
    x = (slope * slope - x1 - x2) % P
    return x, (slope * (x1 - x) - y1) % P


def verify(key: tuple[int, int], r: int, s: int, message: bytes) -> bool:
    if not (0 < r < N and 0 < s < N):
        return False
    inverse = pow(s, -1, N)
    u = int.from_bytes(sha256(message).digest(), "big") * inverse % N
    v = r * inverse % N
    choices = (None, G, key, add(G, key))
    point = None
    for bit in reversed(range(256)):
        point = add(add(point, point), choices[(u >> bit & 1) + 2 * (v >> bit & 1)])
    return point is not None and point[0] % N == r
