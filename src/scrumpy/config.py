from __future__ import annotations

import json
import logging
import os
import sys
from dataclasses import dataclass, field, fields
from ipaddress import IPv4Address, IPv4Interface, IPv4Network
from pathlib import Path

from .allow import AllowList
from .apple import AppleConfig
from .neighbours import POLICIES
from .network import Range, parse_range

log = logging.getLogger("scrumpy")


def default_data_dir() -> str:
    if path := os.environ.get("SCRUMPY_DATA_DIR"):
        return path
    if sys.platform == "darwin":
        base = Path.home() / "Library" / "Application Support"
    elif os.name == "nt":
        base = Path(os.environ.get("LOCALAPPDATA") or Path.home() / "AppData" / "Local")
    else:
        base = Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache")
    return str(base / "scrumpy")


def default_nac_dir() -> str:
    if path := os.environ.get("SCRUMPY_NAC_DIR"):
        return path
    base = Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local" / "share")
    return str(base / "scrumpy" / "nac")


@dataclass
class Config:
    listen_host: str = "0.0.0.0"
    listen_port: int = 49558
    data_dir: str = field(default_factory=default_data_dir)
    cache_limit_bytes: int = 10 * 1024**3
    reserved_disk_bytes: int = 2 * 10**9
    upstream_timeout: float = 30.0
    admin_password: str = ""
    register: bool = False
    addresses: tuple[str, ...] = ()
    networks: tuple[str, ...] = ()
    fallback: bool = False
    refuse_other_networks: bool = False
    public_ranges: tuple[str, ...] = ()
    parents: tuple[str, ...] = ()
    parent_policy: str = POLICIES[0]
    nac_dir: str = field(default_factory=default_nac_dir)
    allow_personal_caching: bool = True
    allow_all_hosts: bool = False
    allow_listed_hosts: tuple[str, ...] = ()
    allow_listed_domains: tuple[str, ...] = ()
    deny_listed_hosts: tuple[str, ...] = ()
    deny_listed_domains: tuple[str, ...] = ()

    def allow_list(self, apple: AppleConfig) -> AllowList:
        return AllowList(
            self.allow_listed_hosts,
            self.allow_listed_domains,
            self.deny_listed_hosts,
            self.deny_listed_domains,
            self.allow_all_hosts,
            apple,
        )

    @property
    def interfaces(self) -> list[IPv4Interface]:
        return [IPv4Interface(address) for address in self.addresses]

    @property
    def other_networks(self) -> list[IPv4Network]:
        return [IPv4Network(network) for network in self.networks]

    @property
    def public(self) -> list[Range]:
        return [parse_range(text) for text in self.public_ranges]

    @property
    def parent_servers(self) -> list[tuple[str, int]]:
        servers = [parent.partition(":") for parent in self.parents]
        return [(str(IPv4Address(address)), int(port)) for address, _, port in servers]


def load_config(path: str | None) -> Config:
    config = Config()
    settings = json.loads(Path(path).read_text()) if path else {}
    if not isinstance(settings, dict):
        raise ValueError("expected a JSON object")
    known = {f.name for f in fields(Config)}
    for name, value in settings.items():
        if name in known:
            setattr(config, name, convert(name, value, type(getattr(config, name))))
        else:
            log.warning("Unknown setting %s in %s", name, path)
    config.admin_password = config.admin_password or os.environ.get("SCRUMPY_PASSWORD", "")
    if any(i.network.prefixlen == 32 for i in config.interfaces):
        raise ValueError("addresses need a prefix length, e.g. 192.168.1.5/24")
    if any(n.prefixlen == 32 for n in config.other_networks):
        raise ValueError("networks need a prefix length, e.g. 192.168.2.0/24")
    if config.refuse_other_networks and not config.addresses:
        raise ValueError("refuse_other_networks needs addresses")
    if config.parent_policy not in POLICIES:
        raise ValueError(f"parent_policy should be one of {', '.join(POLICIES)}")
    try:
        ports = [port for _, port in config.parent_servers]
    except ValueError as e:
        raise ValueError(f"parents need an address and port, e.g. 192.168.1.6:49558: {e}") from e
    if not all(0 < port < 65536 for port in ports):
        raise ValueError("parents have an invalid port")
    config.public  # noqa: B018, raises if invalid
    return config


def convert(name: str, value, kind: type):
    if kind is tuple and isinstance(value, list) and all(isinstance(v, str) for v in value):
        return tuple(value)
    if kind is float and type(value) is int:
        return float(value)
    if type(value) is kind:  # isinstance(True, int) is True
        return value
    names = {tuple: "a list of strings", str: "a string", bool: "true or false"}
    raise ValueError(f"{name} should be {names.get(kind, 'a number')}")
