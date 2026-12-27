from __future__ import annotations

import argparse
import logging
import os
import signal
import sys
import uuid
from contextlib import suppress
from ipaddress import IPv4Interface
from pathlib import Path

from . import __version__
from .apple import AppleConfig
from .cache import Cache
from .config import Config, load_config
from .nac import Nac, NacError
from .nac_export import export
from .nac_setup import setup
from .neighbours import Neighbours
from .network import dns_records, local_address
from .registration import Registration, RegistrationError, Session, describe
from .server import Server

log = logging.getLogger("scrumpy")


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="scrumpy", description="Apple content cache. Runs the server by default."
    )
    parser.add_argument("-c", "--config", default=os.environ.get("SCRUMPY_CONFIG"))
    parser.add_argument("-v", "--verbose", action="store_true")
    parser.add_argument("--version", action="version", version=__version__)
    commands = parser.add_subparsers(dest="command", metavar="command")
    commands.add_parser("check", help="test registration with Apple")
    commands.add_parser("dns", help="print DNS records for public_ranges")
    command = commands.add_parser("nac-export", help="export this Intel Mac's identity")
    command.add_argument("file", nargs="?", default="hardware.plist")
    command = commands.add_parser("nac-setup", help="install the files needed to register")
    command.add_argument("file", nargs="?", help="hardware.plist, or - for stdin")
    args = parser.parse_args()

    level = logging.DEBUG if args.verbose else logging.INFO
    logging.basicConfig(level=level, format="%(asctime)s %(levelname)s %(message)s")
    if args.command == "nac-export":
        return export(args.file)
    try:
        config = load_config(args.config)
    except (OSError, ValueError) as e:
        sys.exit(f"Invalid config {args.config}: {e}")
    if args.command == "nac-setup":
        setup(config.nac_dir, args.file)
    elif args.command == "dns":
        if not config.public:
            sys.exit("Set public_ranges first")
        try:
            print("\n".join(dns_records(config.public)))
        except ValueError as e:
            sys.exit(str(e))
    elif args.command == "check":
        check(config)
    else:
        serve(config)


def serve(config: Config) -> None:
    cache = Cache(config.data_dir, config.cache_limit_bytes, config.reserved_disk_bytes)
    apple = AppleConfig(Path(config.data_dir) / "apple-config.plist")
    with Server(
        (config.listen_host, config.listen_port),
        cache,
        config.allow_list(apple),
        config.upstream_timeout,
        config.admin_password,
        config.allow_personal_caching,
        config.refuse_other_networks,
    ) as server:
        server.neighbours = Neighbours(
            server.guid, parents=config.parent_servers, policy=config.parent_policy
        )

        server.neighbours.locate(config.interfaces, config.other_networks)

        def current() -> dict:
            addresses = config.interfaces or [local_address()]
            server.neighbours.locate(addresses, config.other_networks)
            return details(config, server.server_port, addresses)

        signal.signal(signal.SIGTERM, signal.default_int_handler)
        log.info("scrumpy %s on http://%s:%s", __version__, config.listen_host, server.server_port)
        log.info("Cache: %s, limit %.1f GB", config.data_dir, cache.limit / 1e9)
        apple.start()
        if config.register:
            warn_in_docker(config)
            server.registration = Registration(
                lambda: Session(Nac(config.nac_dir), server.guid),
                current,
                server.neighbours.update,
            )
            server.registration.start()
        with suppress(KeyboardInterrupt):
            server.serve_forever()
        if server.registration:
            server.registration.stop()
            server.neighbours.notify()


def warn_in_docker(config: Config) -> None:
    if not config.addresses and Path("/.dockerenv").exists():
        log.warning("Registering the container's address. Set addresses if it's not reachable")


def details(config: Config, port: int, addresses: list[IPv4Interface]) -> dict:
    return describe(
        addresses,
        config.other_networks,
        port,
        config.cache_limit_bytes,
        config.allow_personal_caching,
        config.fallback,
        config.public,
    )


def check(config: Config) -> None:
    warn_in_docker(config)
    try:
        session = Session(Nac(config.nac_dir), str(uuid.uuid4()).upper())
        addresses = config.interfaces or [local_address()]
        reply = session.register(details(config, config.listen_port, addresses))
        session.deregister()
    except (NacError, RegistrationError, OSError) as e:
        sys.exit(f"Registration failed: {e}")
    print(f"Registration OK, public IP {reply.get('public-ip-address')}")
