"""Other caches on the network: peers, found through Apple, and configured parents."""

from __future__ import annotations

import logging
import random
import re
import threading
import time
from base64 import b64encode
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor, as_completed
from concurrent.futures import TimeoutError as NoAnswer  # not the builtin until 3.11
from contextlib import suppress
from dataclasses import dataclass
from hashlib import sha256
from http.client import HTTPConnection, HTTPException, HTTPResponse
from ipaddress import IPv4Address, IPv4Interface, IPv4Network, ip_address
from secrets import token_bytes
from urllib.parse import quote, unquote_plus, urlsplit

log = logging.getLogger("scrumpy")

QUERY, REPLY = "X-Apple-Cache-Query", "X-Apple-Cache-Reply"
NOTIFY, ROUTE = "X-Apple-Cache-Notify", "X-Apple-Cache-Route"
SERVER = "Apple Caching Server"
POLICIES = ("round-robin", "first-available", "random", "sticky-available", "url-path-hash")
CONNECT_TIMEOUT = 5
PEER_TIMEOUT, PARENT_TIMEOUT = 30, 600  # parents may download the file first
PEER_FAILURES, PARENT_FAILURES = 3, 5
RETRY_AFTER = 900
MAX_DEPTH = 8


def shareable(url: str) -> bool:
    # Neighbours would read these as a different URL
    parts = urlsplit(url)
    reserved = any(unquote_plus(p).startswith("source") for p in parts.query.split("&"))
    plain = url.isascii() and url.isprintable() and " " not in url
    return plain and not reserved and not parts.path.startswith("//")


def neighbour_target(url: str) -> str:
    parts = urlsplit(url)
    query = f"source={quote(parts.netloc, safe=':[]')}"
    if parts.scheme != "http":
        query += f"&sourceScheme={parts.scheme}"
    return f"{parts.path or '/'}?{parts.query}{'&' * bool(parts.query)}{query}"


def fields(header: str) -> dict[str, str]:
    pairs = (word.partition("=") for word in re.split(r"[\s;]+", header) if word)
    return {name: value for name, _, value in pairs}


def has_whole_file(reply: str) -> bool:
    values = fields(reply)
    have, _, total = values.get("bytes", "").partition("/")
    return values.get("v") == "1" and have == total and have.isdecimal() and int(have) > 0


@dataclass
class Neighbour:
    address: str
    port: int
    max_failures: int = PARENT_FAILURES
    version: str = ""
    failures: int = 0
    retry_at: float = 0

    def __str__(self) -> str:
        return f"{self.address}:{self.port}"

    @property
    def available(self) -> bool:
        return time.monotonic() >= self.retry_at

    def failed(self) -> None:
        self.failures += 1
        if self.failures >= self.max_failures:
            self.avoid()

    def avoid(self) -> None:
        self.failures, self.retry_at = 0, time.monotonic() + RETRY_AFTER

    def ask(
        self, target: str, headers: dict[str, str], method: str = "GET", timeout: float = 5
    ) -> HTTPResponse:
        conn = HTTPConnection(self.address, self.port, timeout=CONNECT_TIMEOUT)
        try:
            conn.connect()
            conn.sock.settimeout(timeout)
            conn.request(method, target, headers=headers | {"Connection": "close"})
            resp = conn.getresponse()
        except (OSError, HTTPException):
            conn.close()
            self.failed()
            raise
        return resp


class Neighbours:
    def __init__(
        self,
        guid: str = "",
        networks: list[IPv4Network] | None = None,
        addresses: list[str] | None = None,
        parents: list[tuple[str, int]] | None = None,
        policy: str = POLICIES[0],
    ):
        self.guid, self.policy = guid, policy
        self.networks, self.addresses = networks or [], addresses or []
        self.parents = [Neighbour(address, port) for address, port in parents or []]
        self.peers: list[Neighbour] = []
        self.last_parent = -1 if policy == "round-robin" else 0

    def locate(self, addresses: list[IPv4Interface], others: list[IPv4Network]) -> None:
        self.networks = [a.network for a in addresses] + others
        self.addresses = [str(a.ip) for a in addresses]

    def includes(self, address: str) -> bool:
        ip = ip_address(address)
        return ip.is_loopback or any(ip in network for network in self.networks)

    def update(self, servers) -> None:
        """Takes peer-servers from Apple's reply."""
        ranked, known = [], {str(peer): peer for peer in self.peers}
        for server in servers if isinstance(servers, list) else ():
            try:
                address, port = str(IPv4Address(server["address"])), int(server["port"])
                rank = float(server.get("rank") or 0)
                guid, version = str(server["guid"]), str(server["version"])
            except (AttributeError, KeyError, TypeError, ValueError):
                log.debug("Ignoring peer %s", server)
                continue
            mine = guid.upper() == self.guid or address in self.addresses
            if mine or not self.includes(address) or address in [p.address for p in self.parents]:
                continue
            peer = Neighbour(address, port, PEER_FAILURES, version)
            ranked.append((rank, known.get(str(peer), peer)))
        best = min((rank for rank, _ in ranked), default=0)
        self.peers = [peer for rank, peer in ranked if rank == best]
        if new := [peer for peer in self.peers if str(peer) not in known]:
            log.info("Peers: %s", ", ".join(map(str, self.peers)))
            # Only new ones, or two caches would notify each other forever
            threading.Thread(target=self.notify, args=(new,), daemon=True).start()

    def notify(self, peers: list[Neighbour] | None = None) -> None:
        def tell(peer: Neighbour) -> None:
            with suppress(OSError, HTTPException):
                peer.ask("/", {NOTIFY: "v=1"}).close()

        if peers := [p for p in (self.peers if peers is None else peers) if p.available]:
            with ThreadPoolExecutor(len(peers)) as pool:
                list(pool.map(tell, peers))

    def is_loop(self, headers) -> bool:
        return bool(self.guid) and self.guid in headers.get("Via", "") + headers.get(ROUTE, "")

    def sources(
        self, url: str, incoming, wanted: str = ""
    ) -> Iterator[tuple[Neighbour, HTTPResponse]]:
        if not shareable(url):
            return
        via, route = incoming.get("Via", ""), incoming.get(ROUTE, "")
        hops = [hop for hop in route.split(";") if hop.strip()]
        target = neighbour_target(url)
        headers = {
            "User-Agent": "scrumpy",
            "Accept-Encoding": "identity",
            "Via": f"{via}, " * bool(via) + f"1.1 {self.guid} ({SERVER} 265.40.2)",
            "X-Apple-Cache-Session": b64encode(token_bytes(9)).decode(),
        }
        if wanted:
            headers["Range"] = wanted
        from_peer = SERVER in via and not hops
        if not from_peer and (peer := self.find(target, headers)):
            with suppress(OSError, HTTPException):
                resp = peer.ask(target, headers, timeout=PEER_TIMEOUT)
                if usable(resp):
                    yield peer, resp
        if len(hops) >= MAX_DEPTH:
            return
        headers[ROUTE] = ";".join([*hops, self.guid])
        for parent in self.parents_for(url):
            try:
                resp = parent.ask(target, headers, timeout=PARENT_TIMEOUT)
            except (OSError, HTTPException) as e:
                log.warning("Parent %s failed: %s", parent, e)
                continue
            if usable(resp):
                yield parent, resp
            return

    def find(self, target: str, headers: dict[str, str]) -> Neighbour | None:
        if not (peers := [peer for peer in self.peers if peer.available]):
            return None
        headers = headers | {QUERY: f"v=1; guid={self.guid}"}
        headers.pop("Range", None)  # it's asking about the whole file

        def has_it(peer: Neighbour) -> bool:
            with peer.ask(target, headers, "HEAD") as resp:
                if resp.status == 403:
                    peer.avoid()
                return resp.status == 200 and has_whole_file(resp.headers.get(REPLY, ""))

        pool = ThreadPoolExecutor(len(peers))
        try:
            asked = {pool.submit(has_it, peer): peer for peer in peers}
            for answer in as_completed(asked, CONNECT_TIMEOUT):
                if not answer.exception() and answer.result():
                    return asked[answer]
        except NoAnswer:
            pass
        finally:
            pool.shutdown(wait=False, cancel_futures=True)
        return None

    def parents_for(self, url: str) -> Iterator[Neighbour]:
        if not (count := len(self.parents)):
            return
        if self.policy == "random":
            first = random.randrange(count)
        elif self.policy == "url-path-hash":
            first = int(sha256(urlsplit(url).path.encode()).hexdigest(), 16) % count
        elif self.policy == "first-available":
            first = 0
        else:
            first = self.last_parent + (self.policy == "round-robin")
        for i in range(first, first + count):
            if (parent := self.parents[i % count]).available:
                self.last_parent = i % count
                yield parent


def usable(resp: HTTPResponse) -> bool:
    # Without a length, a dropped connection looks like the end of the file
    if resp.status in (200, 206) and (resp.length is not None or resp.chunked):
        return True
    resp.close()
    return False
