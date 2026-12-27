from __future__ import annotations

import logging
import plistlib
import threading
import time
from base64 import b64decode
from pathlib import Path
from urllib.request import urlopen

from .icloud import P256, load_key

log = logging.getLogger("scrumpy")

CONFIG_URL = "https://suconfig.apple.com/resource/registration/v1/config.plist"
DAY, RETRY = 86400, 300


class AppleConfig:
    """Allowed hosts and iCloud keys, as published by Apple."""

    def __init__(self, path: Path | None = None):
        self.path = path
        self.hosts: tuple[str, ...] = ()
        self.domains: tuple[str, ...] = ()
        self.keys: dict[str, tuple[int, int]] = {}
        if path and path.exists():
            try:
                self.read(path.read_bytes())
            except Exception as e:
                log.warning("Ignoring %s: %s", path, e)

    def read(self, data: bytes) -> None:
        # Base64 CMS. The signature isn't checked, HTTPS covers that.
        cms = b64decode(data)
        plist = plistlib.loads(cms[cms.index(b"<?xml") : cms.index(b"</plist>") + 8])
        hosts, domains = (tuple(plist[f"allowListed{k}"]) for k in ("Hosts", "Domains"))
        if not hosts or not all(isinstance(rule, str) for rule in hosts + domains):
            raise ValueError("invalid host list")
        keys = [key for group in plist["icloudSignatureKeys"] for key in group["publicKeys"]]
        self.keys = dict(load_key(key) for key in keys if key.startswith(P256))
        self.hosts, self.domains = hosts, domains

    def refresh(self) -> bool:
        try:
            with urlopen(CONFIG_URL, timeout=15) as r:
                data = r.read()
            self.read(data)
            if self.path:
                new = self.path.with_suffix(".new")
                new.write_bytes(data)
                new.replace(self.path)
        except Exception as e:
            log.warning("Failed to fetch Apple's config: %s", e)
            return False
        log.info("Apple's config: %d hosts, %d domains", len(self.hosts), len(self.domains))
        return True

    def run(self) -> None:
        while True:
            time.sleep(DAY if self.refresh() else RETRY)

    def start(self) -> None:
        threading.Thread(target=self.run, daemon=True).start()
