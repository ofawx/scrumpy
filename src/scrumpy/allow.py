from __future__ import annotations

from dataclasses import dataclass, field
from urllib.parse import urlsplit

from .apple import AppleConfig


def split_rule(rule: str) -> tuple[str, int | None]:
    rule = rule.strip().lower()
    host, _, port = rule.rpartition(":")
    if host and port.isdigit() and (host.startswith("[") or ":" not in host):
        return host.strip("[]"), int(port)
    return rule.strip("[]"), None


def matches(host: str, port: int, rule: str, subdomains: bool = False) -> bool:
    rule_host, rule_port = split_rule(rule)
    if port not in ((80, 443) if rule_port is None else (rule_port,)):
        return False
    if rule_host in ("*", "all"):
        return True
    if rule_host.startswith("*."):
        return host.endswith(rule_host[1:])
    if rule_host.startswith("."):
        rule_host, subdomains = rule_host[1:], True
    if not rule_host:
        return False
    return host == rule_host or (subdomains and host.endswith("." + rule_host))


def host_and_port(url: str) -> tuple[str, int]:
    parts = urlsplit(url)
    port = parts.port or {"http": 80, "https": 443}[parts.scheme]
    # Trailing dot would bypass deny rules
    return (parts.hostname or "").rstrip("."), port


@dataclass
class AllowList:
    hosts: tuple[str, ...] = ()
    domains: tuple[str, ...] = ()
    deny_hosts: tuple[str, ...] = ()
    deny_domains: tuple[str, ...] = ()
    everything: bool = False
    apple: AppleConfig = field(default_factory=AppleConfig)

    def allows(self, url: str) -> bool:
        if self.denies(url):
            return False
        host, port = host_and_port(url)
        if self.everything:
            return port in (80, 443)
        hosts, domains = self.hosts or self.apple.hosts, self.domains or self.apple.domains
        return self._listed(host, port, hosts, domains)

    def denies(self, url: str) -> bool:
        try:
            host, port = host_and_port(url)
        except (ValueError, KeyError):
            return True
        return not host or self._listed(host, port, self.deny_hosts, self.deny_domains)

    def _listed(self, host: str, port: int, hosts: tuple, domains: tuple) -> bool:
        return any(matches(host, port, rule) for rule in hosts) or any(
            matches(host, port, rule, subdomains=True) for rule in domains
        )
