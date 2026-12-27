import plistlib
from base64 import b64decode, b64encode
from io import BytesIO

import pytest

from scrumpy import apple
from scrumpy.apple import AppleConfig
from scrumpy.icloud import P256


def config(**changes):
    plist = {
        "allowListedHosts": ["a.test:80"],
        "allowListedDomains": ["b.test:443"],
        "icloudSignatureKeys": [{"version": "1", "publicKeys": [P256 + bytes(64), b"other"]}],
    }
    return b64encode(b"0\x80cms" + plistlib.dumps(plist | changes) + b"signature")


@pytest.fixture
def publish(monkeypatch):
    def publish(data):
        monkeypatch.setattr(apple, "urlopen", lambda url, timeout: BytesIO(data))

    return publish


def test_refresh(tmp_path, publish):
    publish(config())
    a = AppleConfig(tmp_path / "apple.plist")
    assert a.hosts == ()
    assert a.refresh()
    assert (a.hosts, a.domains) == (("a.test:80",), ("b.test:443",))
    assert list(a.keys.values()) == [(0, 0)]


def test_saved_for_next_time(tmp_path, publish):
    publish(config())
    AppleConfig(tmp_path / "apple.plist").refresh()
    assert AppleConfig(tmp_path / "apple.plist").hosts == ("a.test:80",)


@pytest.mark.parametrize(
    "bad",
    [
        b"",
        b"<html>",
        b64encode(b"<?xml</plist>"),
        config(allowListedHosts=[]),
        config(allowListedHosts=[1]),
        config(icloudSignatureKeys=1),
        b64encode(b64decode(config())[:200]),
    ],
)
def test_bad_config_keeps_the_last_one(tmp_path, publish, bad):
    path = tmp_path / "apple.plist"
    publish(config())
    a = AppleConfig(path)
    a.refresh()
    publish(bad)
    assert not a.refresh()
    assert a.hosts == ("a.test:80",) and a.keys
    assert path.read_bytes() == config()


def test_damaged_file_is_ignored(tmp_path):
    (tmp_path / "apple.plist").write_text("junk")
    assert AppleConfig(tmp_path / "apple.plist").hosts == ()
