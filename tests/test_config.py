import json
import os
import signal
import subprocess
import sys
from urllib.request import urlopen

import pytest

from scrumpy.apple import AppleConfig
from scrumpy.config import Config, load_config


@pytest.fixture
def load(tmp_path):
    def load(text):
        path = tmp_path / "config.json"
        path.write_text(text if isinstance(text, str) else json.dumps(text))
        return load_config(str(path))

    return load


def test_defaults(load):
    assert load_config(None) == load({}) == Config()


def test_settings(load):
    config = load({"listen_port": 80, "upstream_timeout": 5, "allow_listed_hosts": ["a.test"]})
    assert (config.listen_port, config.upstream_timeout) == (80, 5.0)
    allow = config.allow_list(AppleConfig())
    assert allow.allows("http://a.test/")
    assert not allow.allows("http://b.test/")


@pytest.mark.parametrize(
    "settings",
    [
        "{not json",
        [],
        {"listen_port": "80"},
        {"listen_port": True},
        {"allow_all_hosts": "false"},
        {"deny_listed_hosts": "a.test"},
        {"deny_listed_hosts": [1]},
        {"addresses": ["my-server/24"]},
        {"addresses": ["192.168.1.5"]},
        {"networks": ["192.168.2.5/24"]},
        {"networks": ["192.168.2.0"]},
        {"public_ranges": ["192.0.2.9-192.0.2.1"]},
        {"public_ranges": ["example.com"]},
        {"parents": ["192.168.1.6"]},
        {"parents": ["mac.local:49558"]},
        {"parents": ["192.168.1.6:99999"]},
        {"parent_policy": "nearest"},
        {"refuse_other_networks": True},
    ],
)
def test_mistakes(load, settings):
    with pytest.raises(ValueError):
        load(settings)


def test_password_from_the_environment(load, monkeypatch):
    monkeypatch.setenv("SCRUMPY_PASSWORD", "cider")
    assert load({"admin_password": ""}).admin_password == "cider"
    assert load({"admin_password": "perry"}).admin_password == "perry"


def test_unknown_settings_are_mentioned(load, caplog):
    load({"listen_prot": 80})
    assert "listen_prot" in caplog.text


@pytest.mark.skipif(os.name == "nt", reason="no SIGTERM")
def test_runs_until_told_to_stop(tmp_path):
    config = tmp_path / "config.json"
    settings = {"listen_host": "127.0.0.1", "listen_port": 0, "data_dir": str(tmp_path / "data")}
    config.write_text(json.dumps(settings))
    command = [sys.executable, "-m", "scrumpy", "-c", str(config)]
    env = os.environ | {"PYTHONPATH": "src", "https_proxy": "http://127.0.0.1:1"}
    with subprocess.Popen(command, stderr=subprocess.PIPE, text=True, env=env) as scrumpy:
        url = scrumpy.stderr.readline().split()[-1]
        assert urlopen(url, timeout=5).status == 200
        scrumpy.send_signal(signal.SIGTERM)
        assert scrumpy.wait(5) == 0
