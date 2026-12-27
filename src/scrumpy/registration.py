from __future__ import annotations

import json
import logging
import platform
import re
import threading
import time
import uuid
from base64 import b64decode, b64encode
from collections.abc import Callable, Sequence
from contextlib import suppress
from http.client import HTTPException
from ipaddress import IPv4Interface, IPv4Network
from pathlib import Path
from secrets import token_bytes
from typing import Protocol
from urllib.error import HTTPError
from urllib.request import ProxyHandler, Request, build_opener

from .network import Range

log = logging.getLogger("scrumpy")

LCDN = "https://lcdn-registration.apple.com/lcdn"
HEADERS = {
    "Accept": "*/*",
    "Accept-Language": "en-us",
    "Content-Type": "text/plain",
    "User-Agent": "AssetCache/265 CFNetwork/3896.255.71 Darwin/27.3.0",
    "X-Protocol-Version": "3",
}
APPLE_VERSION = "265.40.2"
FIRST_RETRY, LAST_RETRY = 30, 600
HOUR = 3600
MIN_RENEWAL = 60


class RegistrationError(Exception):
    pass


class Signer(Protocol):
    def start(self) -> bytes: ...

    def finish(self, reply: bytes) -> None: ...

    def sign(self, payload: bytes) -> bytes: ...


def capabilities(personal: bool) -> dict[str, bool]:
    return {
        "im": personal,
        "ns": True,
        "pc": personal,
        "query-parameters": True,
        "sc": True,
        "ur": True,
    }


def server_guid(data_dir: str | Path) -> str:
    path = Path(data_dir) / "server-guid"
    with suppress(OSError, ValueError):
        return str(uuid.UUID(path.read_text().strip())).upper()
    guid = str(uuid.uuid4()).upper()
    path.write_text(guid + "\n")
    return guid


def describe(
    addresses: list[IPv4Interface],
    networks: list[IPv4Network],
    port: int,
    limit: int,
    personal: bool,
    fallback: bool = False,
    public: Sequence[Range] = (),
) -> dict:
    networks = [a.network for a in addresses] + networks
    public_ranges = [{"first": str(first), "last": str(last)} for first, last in public]
    return {
        # Required, but any 32 bytes work
        "push-token": b64encode(token_bytes(32)).decode(),
        "ranked-peers": True,
        "details": {
            "capabilities": capabilities(personal),
            "cache-size": limit,
            "ac-power": True,
            "is-portable": True,
            "local-network": [{"speed": 1000, "wired": False}],
        },
        "local-ranges-only": not fallback,
        "local-ranges": [{"first": str(n[0]), "last": str(n[-1])} for n in dict.fromkeys(networks)],
        **({"public-ranges": public_ranges} if public_ranges else {}),
        "local-addresses": [
            {"address": str(a.ip), "netmask": str(a.netmask), "port": str(port)} for a in addresses
        ],
        "cache-software": [
            {"type": "cache", "name": "Caching Server", "version": APPLE_VERSION},
            {
                "type": "system",
                "name": platform.system(),
                "version": platform.release(),
                "build": platform.version(),
            },
        ],
    }


class Session:
    def __init__(self, signer: Signer, guid: str, url: str = LCDN):
        self.signer, self.guid, self.url = signer, guid, url
        # Apple uses the source IP, so bypass proxies
        self.opener = build_opener(ProxyHandler({}))
        self.token = ""
        reply = self.send("session", signer.start())
        try:
            signer.finish(b64decode(reply, validate=True))
        except (TypeError, ValueError) as e:
            raise RegistrationError(f"session: unexpected reply: {e}") from e

    def register(self, details: dict) -> dict:
        return self.send_signed("register", details)

    def deregister(self) -> None:
        self.send_signed("deregister", {})

    def send_signed(self, action: str, details: dict) -> dict:
        payload = details | {"guid": self.guid, "session-token": self.token}
        compact = json.dumps(payload, separators=(",", ":")).encode()
        reply = self.send(action, self.signer.sign(compact))
        if not isinstance(reply, dict):
            raise RegistrationError(f"{action}: expected an object, got {reply!r}")
        return reply

    def send(self, action: str, body: bytes):
        headers = HEADERS | ({"Cookie": f"LCDN-Session={self.token}"} if self.token else {})
        request = Request(f"{self.url}/{action}", b64encode(body), headers)
        try:
            with self.opener.open(request, timeout=30) as resp:
                reply = json.load(resp)
        except HTTPError as e:
            reason = e.read(500).decode(errors="replace").strip()
            raise RegistrationError(f"{action}: HTTP {e.code} {reason}") from e
        except (OSError, HTTPException, ValueError) as e:
            raise RegistrationError(f"{action}: {e}") from e
        for cookie in resp.headers.get_all("Set-Cookie", []):
            if match := re.search(r"LCDN-Session=([^;,\s]+)", cookie):
                self.token = match[1]
        if not self.token:
            raise RegistrationError(f"{action}: no session token")
        return reply


class Registration:
    def __init__(self, connect: Callable[[], Session], details: Callable[[], dict], on_peers=None):
        self.connect, self.details, self.on_peers = connect, details, on_peers
        self.last_attempt = 0.0
        self.timer: threading.Timer | None = None
        self.session: Session | None = None
        self.region = self.public_address = self.error = ""
        self.stopping = False
        self.wake = threading.Event()
        self.thread = threading.Thread(target=self.run, daemon=True)

    def start(self) -> None:
        self.thread.start()

    def renew(self) -> None:
        self.wake.set()

    def notified(self) -> None:
        if self.error or not self.session:
            return  # already retrying
        delay = self.last_attempt + MIN_RENEWAL - time.monotonic()
        if delay <= 0:
            self.renew()
        elif not (self.timer and self.timer.is_alive()):
            self.timer = threading.Timer(delay, self.renew)
            self.timer.daemon = True
            self.timer.start()

    def stop(self) -> None:
        self.stopping = True
        self.wake.set()
        self.thread.join(15)

    def run(self) -> None:
        retry = FIRST_RETRY
        while not self.stopping:
            try:
                wait, retry = self.register(), FIRST_RETRY
            except Exception as e:  # keep the thread alive
                self.error = str(e)
                log.error("Registration failed: %s, retrying in %ss", e, retry)
                wait, retry = retry, min(retry * 2, LAST_RETRY)
            self.wake.wait(wait)
            self.wake.clear()
        self.deregister()

    def register(self) -> float:
        self.last_attempt = time.monotonic()
        session = self.connect()
        reply = session.register(self.details())
        self.session, self.error = session, ""
        self.region = str(reply.get("region", ""))
        self.public_address = str(reply.get("public-ip-address", ""))
        if self.on_peers:
            self.on_peers(reply.get("peer-servers"))
        heartbeat = reply.get("heartbeat-interval-seconds")
        if type(heartbeat) not in (int, float):
            heartbeat = HOUR
        log.info(
            "Registered, public IP %s, renewing in %ss", self.public_address or "unknown", heartbeat
        )
        return max(60, heartbeat)

    def deregister(self) -> None:
        if not self.session:
            return
        try:
            self.session.deregister()
            log.info("Deregistered")
        except Exception as e:
            log.error("Deregistration failed: %s", e)
        self.session = None

    @property
    def status(self) -> dict:
        return {
            "Registered": bool(self.session),
            "Region": self.region,
            "PublicAddress": self.public_address,
            "RegistrationError": self.error,
        }
