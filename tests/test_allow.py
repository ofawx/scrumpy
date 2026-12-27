import pytest

from scrumpy.allow import AllowList
from scrumpy.apple import AppleConfig


@pytest.mark.parametrize(
    "url, allowed",
    [
        ("http://swcdn.apple.com/a", True),
        ("https://SWCDN.apple.com/a", True),
        ("https://swcdn.apple.com:8443/a", False),
        ("http://x.swcdn.apple.com/a", False),
        ("http://a1.phobos.apple.com/a", True),
        ("https://a1.phobos.apple.com/a", False),
        ("http://notphobos.apple.com/a", False),
        ("ftp://swcdn.apple.com/a", False),
        ("http://swcdn.apple.com:port/a", False),
        ("http://swcdn.apple.com@evil.example/a", False),
        ("http:///a", False),
        ("/a", False),
    ],
)
def test_apples_hosts(url, allowed):
    apple = AppleConfig()
    apple.hosts = ("swcdn.apple.com:80", "swcdn.apple.com:443")
    apple.domains = ("phobos.apple.com:80",)
    assert AllowList(apple=apple).allows(url) is allowed


def test_own_hosts_replace_apples():
    apple = AppleConfig()
    apple.hosts = ("swcdn.apple.com:80",)
    allow = AllowList(hosts=("a.test",), apple=apple)
    assert allow.allows("http://a.test/")
    assert not allow.allows("http://swcdn.apple.com/")


@pytest.mark.parametrize(
    "rule, url, allowed",
    [
        ("a.test", "https://a.test/", True),
        ("a.test", "http://a.test:8080/", False),
        ("a.test:8080", "http://a.test:8080/", True),
        ("*.a.test", "http://x.a.test/", True),
        ("*.a.test", "http://a.test/", False),
        (".a.test", "http://x.a.test/", True),
        (".a.test", "http://a.test/", True),
        ("*:8080", "http://a.test:8080/", True),
        ("[::1]:8080", "http://[::1]:8080/", True),
        ("::1", "http://[::1]/", True),
        ("", "http://a.test/", False),
    ],
)
def test_rules(rule, url, allowed):
    assert AllowList(hosts=(rule,)).allows(url) is allowed


def test_deny_wins():
    allow = AllowList(everything=True, deny_hosts=("a.test",), deny_domains=("b.test",))
    assert allow.allows("http://c.test/")
    assert not allow.allows("http://c.test:8080/")
    assert not allow.allows("http://a.test/")
    assert not allow.allows("http://a.test./")
    assert not allow.allows("http://x.b.test/")
