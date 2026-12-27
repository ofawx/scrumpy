from __future__ import annotations

import socket
import sys
from contextlib import suppress
from ipaddress import IPv4Address, IPv4Interface, IPv4Network

Range = tuple[IPv4Address, IPv4Address]
DNS_NAME, DNS_RECORDS, DNS_STRING = "_aaplcache", 25, 255


def local_address() -> IPv4Interface:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.connect(("192.0.2.1", 9))  # UDP, sends nothing
        address = s.getsockname()[0]
    return IPv4Interface(f"{address}/{netmask(address)}")


def parse_range(text: str) -> Range:
    if "/" in text:
        network = IPv4Network(text)
        return network[0], network[-1]
    first, _, last = text.partition("-")
    start, end = IPv4Address(first.strip()), IPv4Address((last or first).strip())
    if start > end:
        raise ValueError(f"{text} is backwards")
    return start, end


def dns_records(ranges: list[Range]) -> list[str]:
    values = [""]
    for first, last in ranges:
        item = f"{first}" if first == last else f"{first}-{last}"
        if values[-1] and len(f"prs={values[-1]},{item},more") > DNS_STRING:
            values.append("")
        values[-1] += f",{item}" if values[-1] else item
    if len(values) > DNS_RECORDS:
        raise ValueError("too many public_ranges for DNS")
    return [
        f'{DNS_NAME}{i or ""}._tcp 10800 IN TXT "prs={value}{",more" * (i < len(values) - 1)}"'
        for i, value in enumerate(values)
    ]


def netmask(address: str) -> str:
    with suppress(ImportError), socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        from fcntl import ioctl

        mac = sys.platform == "darwin"
        get_address, get_netmask = (0xC0206921, 0xC0206925) if mac else (0x8915, 0x891B)
        for _, name in socket.if_nameindex():
            request = name.encode().ljust(40, b"\0")
            with suppress(OSError):
                if socket.inet_ntoa(ioctl(s, get_address, request)[20:24]) == address:
                    return socket.inet_ntoa(ioctl(s, get_netmask, request)[20:24])
    return "255.255.255.0"
