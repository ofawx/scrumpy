import json

import pytest

from scrumpy import cli
from scrumpy.registration import RegistrationError


@pytest.fixture
def scrumpy(tmp_path, monkeypatch):
    config = tmp_path / "config.json"
    config.write_text(json.dumps({"nac_dir": str(tmp_path / "nac"), "addresses": ["10.0.0.5/8"]}))

    def scrumpy(*args):
        monkeypatch.setattr("sys.argv", ["scrumpy", "-c", str(config), *args])
        cli.main()

    return scrumpy


class FakeSession:
    def __init__(self, signer, guid):
        pass

    def register(self, details):
        assert details["local-addresses"][0]["address"] == "10.0.0.5"
        return {"public-ip-address": "192.0.2.10"}

    def deregister(self):
        print("deregistered")


def test_check(scrumpy, monkeypatch, capsys):
    monkeypatch.setattr(cli, "Nac", lambda folder: None)
    monkeypatch.setattr(cli, "Session", FakeSession)
    scrumpy("check")
    assert capsys.readouterr().out.split("\n")[0] == "deregistered"

    def refuse(self, details):
        raise RegistrationError("register: Apple said 400")

    monkeypatch.setattr(FakeSession, "register", refuse)
    with pytest.raises(SystemExit, match="Apple said 400"):
        scrumpy("check")


def test_check_before_setup(scrumpy):
    with pytest.raises(SystemExit, match="nac-setup"):
        scrumpy("check")


def test_setup(scrumpy, tmp_path):
    with pytest.raises(SystemExit, match="No such file"):
        scrumpy("nac-setup", str(tmp_path / "missing.plist"))
