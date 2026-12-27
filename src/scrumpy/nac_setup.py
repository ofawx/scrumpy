from __future__ import annotations

import bz2
import os
import plistlib
import sys
from hashlib import sha256
from pathlib import Path
from urllib.request import Request, urlopen

from .nac import BINARY_SHA256
from .nac_export import problems, write_private

# OS X 10.8 Security Update 2015-006
UPDATE_URL = (
    "https://swcdn.apple.com/content/downloads/03/37/041-88224-A_BSI1I2P9N4/"
    "qs3we42jtngrf7s281hen8seuv40u3g2qp/SecUpd2015-006MtLion.pkg"
)
# The bzip2 blocks containing IMDAppleServices, which start 2 bits into the first byte
BLOCKS, BLOCKS_SIZE, BLOCKS_SHIFT = 112735446, 3452842, 2
BINARY, BINARY_SIZE = 665345, 6222784
CERTIFICATE_URL = "https://lcdn-registration.apple.com/resource/cert.cer"
# Publicly available
SHARED_IDENTITY_SHA256 = "8c1244579320c73160fc353b327ccc9c9798b189beb3afb621c20b9496e0ba14"


def setup(folder: str | Path, new_identity: str | None = None) -> None:
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=True, mode=0o700)
    identity, binary = folder / "hardware.plist", folder / "IMDAppleServices"
    certificate = folder / "cert.cer"
    try:
        if new_identity:
            stdin = str(new_identity) == "-"
            data = sys.stdin.buffer.read() if stdin else Path(new_identity).read_bytes()
            check_identity(new_identity, data)
            replace(identity, data)
        if not identity.is_file():
            raise ValueError(
                "there's no identity yet. Run scrumpy nac-export on an Intel Mac,"
                " then scrumpy nac-setup hardware.plist here."
            )
        check_identity(identity, identity.read_bytes())
        if not binary.is_file() or not known(binary.read_bytes()):
            replace(binary, fetch_binary())
        if not certificate.is_file():
            replace(certificate, fetch(CERTIFICATE_URL))
    except (OSError, ValueError) as e:
        sys.exit(str(e))
    print(f"Installed to {folder}")


def known(binary: bytes) -> bool:
    return sha256(binary).hexdigest() in BINARY_SHA256


def fetch_binary() -> bytes:
    data = fetch(UPDATE_URL, BLOCKS, BLOCKS_SIZE)
    aligned = (int.from_bytes(data, "big") << BLOCKS_SHIFT).to_bytes(len(data) + 1, "big")[1:]
    binary = bz2.BZ2Decompressor().decompress(b"BZh9" + aligned)[BINARY : BINARY + BINARY_SIZE]
    if not known(binary):
        raise ValueError("IMDAppleServices hash mismatch")
    return binary


def check_identity(path: str | Path, data: bytes) -> None:
    if sha256(data).hexdigest() == SHARED_IDENTITY_SHA256:
        raise ValueError(f"{path} is a shared identity, export your own")
    try:
        wrong = problems(plistlib.loads(data))
    except (plistlib.InvalidFileException, ValueError):
        wrong = ["it isn't a property list"]
    if wrong:
        raise ValueError(f"Invalid identity {path}: " + ", ".join(wrong))


def fetch(url: str, start: int = 0, size: int | None = None) -> bytes:
    print(f"Downloading {url}")
    headers = {"User-Agent": "scrumpy"}
    if size:
        headers["Range"] = f"bytes={start}-{start + size - 1}"
    with urlopen(Request(url, headers=headers), timeout=30) as resp:
        if size and resp.status != 206:
            raise ValueError(f"{url} doesn't support ranges")
        return resp.read()


def replace(path: Path, data: bytes) -> None:
    temp = path.with_name(path.name + ".tmp")
    temp.unlink(missing_ok=True)
    write_private(temp, data)
    os.replace(temp, path)
