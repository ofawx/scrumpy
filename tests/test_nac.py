import bz2
import os
import plistlib
import struct
import sys
from hashlib import sha256
from pathlib import Path
from random import Random

import pytest

from scrumpy import nac, nac_export, nac_setup
from scrumpy.nac import Nac, NacError

SECRET = "SERIALSECRET"
SHARED = Path(os.environ.get("SCRUMPY_NAC_DIR", "/nowhere"))


@pytest.fixture
def identity():
    kinds = {name: kind for name, (_, kind) in nac_export.WANTED.items()} | {"IOMACAddress": bytes}
    iokit = {name: SECRET if kind is str else b"\1" * 6 for name, kind in kinds.items()}
    return {"iokit": iokit, "root_disk_uuid": "X" * 36}


@pytest.fixture
def exported(tmp_path, identity):
    path = tmp_path / "exported.plist"
    path.write_bytes(plistlib.dumps(identity))
    return path


@pytest.fixture
def downloads(monkeypatch):
    blocks = bz2.compress(b"other files" + b"binary")[4:]
    shifted = (int.from_bytes(blocks, "big") << 6).to_bytes(len(blocks) + 1, "big")
    files = {nac_setup.UPDATE_URL: shifted, nac_setup.CERTIFICATE_URL: b"certificate"}
    monkeypatch.setattr(nac_setup, "BINARY", 11)
    monkeypatch.setattr(nac_setup, "BINARY_SIZE", 6)
    monkeypatch.setattr(nac_setup, "BINARY_SHA256", (sha256(b"binary").hexdigest(),))
    monkeypatch.setattr(nac_setup, "fetch", lambda url, *part: files.pop(url))
    return files


def test_slice():
    header = struct.pack(">II", 0xCAFEBABE, 2)
    header += struct.pack(">5I", 7, 3, 0x100, 4, 0) + struct.pack(">5I", nac.X86_64, 3, 0x104, 5, 0)
    assert nac.x86_64_slice(header.ljust(0x100, b"\0") + b"i386amd64") == b"amd64"
    with pytest.raises(NacError):
        nac.x86_64_slice(bytes(8))


def test_missing_and_damaged_files(tmp_path, exported):
    with pytest.raises(NacError, match="nac-setup"):
        Nac(tmp_path)
    (tmp_path / "IMDAppleServices").write_bytes(b"something else")
    (tmp_path / "cert.cer").write_bytes(b"")
    exported.rename(tmp_path / "hardware.plist")
    with pytest.raises(NacError, match="Wrong IMDAppleServices"):
        Nac(tmp_path)
    (tmp_path / "hardware.plist").write_bytes(b"junk")
    with pytest.raises(NacError, match="invalid"):
        Nac(tmp_path)


@pytest.mark.skipif(not (SHARED / "IMDAppleServices").is_file(), reason="set SCRUMPY_NAC_DIR")
def test_apples_code(tmp_path, exported):
    pytest.importorskip("unicorn")
    for name in ("IMDAppleServices", "cert.cer"):
        (tmp_path / name).symlink_to(SHARED / name)
    exported.rename(tmp_path / "hardware.plist")
    signer = Nac(tmp_path, Random(1))
    request = signer.start()
    assert len(request) == 338
    assert request.startswith(bytes.fromhex("01084b2c91481d9b7da0"))
    assert Nac(tmp_path, Random(1)).start() == request
    with pytest.raises(NacError, match="-42884"):
        signer.sign(b"{}")
    with pytest.raises(NacError, match="returned"):
        signer.finish(bytes(698))


def test_problems(identity):
    assert nac_export.problems(identity) == []
    del identity["iokit"]["board-id"]
    identity["iokit"]["IOMACAddress"] = "02:03"
    identity["root_disk_uuid"] = ""
    found = nac_export.problems(identity)
    assert [p.split()[0] for p in found] == ["board-id", "IOMACAddress", "root_disk_uuid"]
    assert SECRET not in str(found)
    for junk in (None, [], {}, {"iokit": 1}):
        assert nac_export.problems(junk)


def test_export(tmp_path, identity, monkeypatch, capsys):
    monkeypatch.setattr(nac_export, "read_identity", lambda: identity)
    path = tmp_path / "hardware.plist"
    nac_export.export(path)
    assert plistlib.loads(path.read_bytes()) == identity
    assert path.stat().st_mode & 0o777 == 0o600
    assert SECRET not in capsys.readouterr().out
    with pytest.raises(SystemExit, match="already exists"):
        nac_export.export(path)


@pytest.mark.parametrize(
    "system, machine, reason", [("linux", "x86_64", "Not a Mac"), ("darwin", "arm64", "Intel")]
)
def test_export_needs_an_intel_mac(tmp_path, monkeypatch, system, machine, reason):
    monkeypatch.setattr(sys, "platform", system)
    monkeypatch.setattr("platform.machine", lambda: machine)
    with pytest.raises(SystemExit, match=reason):
        nac_export.export(tmp_path / "hardware.plist")
    assert not list(tmp_path.iterdir())


def test_setup(tmp_path, exported, downloads):
    folder = tmp_path / "nac"
    with pytest.raises(SystemExit, match="nac-export"):
        nac_setup.setup(folder)
    assert downloads
    nac_setup.setup(folder, exported)
    assert not downloads
    nac_setup.setup(folder)
    assert (folder / "IMDAppleServices").read_bytes() == b"binary"
    assert (folder / "hardware.plist").read_bytes() == exported.read_bytes()
    assert {f.stat().st_mode & 0o777 for f in folder.iterdir()} == {0o600}


def test_setup_from_stdin(tmp_path, exported, downloads, monkeypatch):
    with exported.open() as stdin:
        monkeypatch.setattr(sys, "stdin", stdin)
        nac_setup.setup(tmp_path / "nac", "-")
    assert (tmp_path / "nac" / "hardware.plist").read_bytes() == exported.read_bytes()


def test_setup_keeps_a_good_identity(tmp_path, exported, downloads, monkeypatch):
    folder = tmp_path / "nac"
    nac_setup.setup(folder, exported)
    bad = tmp_path / "bad.plist"
    bad.write_bytes(b"junk")
    with pytest.raises(SystemExit, match="property list"):
        nac_setup.setup(folder, bad)
    bad.write_bytes(b"shared")
    monkeypatch.setattr(nac_setup, "SHARED_IDENTITY_SHA256", sha256(b"shared").hexdigest())
    with pytest.raises(SystemExit, match="shared identity"):
        nac_setup.setup(folder, bad)
    assert (folder / "hardware.plist").read_bytes() == exported.read_bytes()


def test_setup_replaces_a_damaged_binary(tmp_path, exported, downloads):
    (tmp_path / "IMDAppleServices").write_bytes(b"damaged")
    nac_setup.setup(tmp_path, exported)
    assert (tmp_path / "IMDAppleServices").read_bytes() == b"binary"


def test_setup_checks_the_download(tmp_path, exported, downloads, monkeypatch):
    monkeypatch.setattr(nac_setup, "BINARY_SHA256", ())
    with pytest.raises(SystemExit, match="hash mismatch"):
        nac_setup.setup(tmp_path / "nac", exported)
    assert not (tmp_path / "nac" / "IMDAppleServices").exists()
