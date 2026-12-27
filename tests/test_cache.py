import sqlite3
from types import SimpleNamespace

import pytest

from scrumpy.cache import Cache

URL = "http://swcdn.apple.com/a.pkg"


@pytest.fixture
def cache(tmp_path):
    return Cache(tmp_path, limit=1000)


def add(cache, url=URL, body=b"0123456789", status=200, **headers):
    file = cache.tmp / "download"
    file.write_bytes(body)
    return cache.add(url, status, {k.replace("_", "-"): v for k, v in headers.items()}, file)


def test_hit_and_miss(cache):
    add(cache)
    assert cache.get(URL).hits == 1
    assert cache.get("http://swcdn.apple.com/other") is None


def test_keeps_only_useful_headers(cache):
    add(cache, ETag='"abc"', Set_Cookie="secret", Connection="close")
    assert cache.get(URL).headers == {"etag": '"abc"'}


def test_survives_restart(cache, tmp_path):
    add(cache, ETag='"abc"')
    cache.get(URL)
    again = Cache(tmp_path, limit=1000)
    entry = again.get(URL)
    assert (entry.hits, entry.headers) == (2, {"etag": '"abc"'})
    assert again.path(URL).read_bytes() == b"0123456789"


@pytest.mark.parametrize("control", ["no-store", "Private, max-age=0", "no-cache"])
def test_respects_cache_control(cache, control):
    assert add(cache, Cache_Control=control) is None
    assert not cache.files()
    assert (cache.tmp / "download").exists()


@pytest.mark.parametrize("status", [206, 404])
def test_only_caches_200(cache, status):
    assert add(cache, status=status) is None


def test_too_big(cache):
    add(cache)
    assert add(cache, "http://x.test/big", b"x" * 1001) is None
    assert cache.get(URL)


def test_zero_limit_disables_cache(cache, tmp_path):
    add(cache)
    off = Cache(tmp_path, limit=0)
    assert not off.files()
    assert add(off) is None


def test_evicts_least_recently_used(cache):
    cache.limit = 120
    a, b, c = (f"http://x.test/{name}" for name in "abc")
    add(cache, a, b"a" * 60)
    add(cache, b, b"b" * 40)
    cache.get(a)
    add(cache, c, b"c" * 50)
    assert cache.used == 110
    assert cache.get(a)
    assert not cache.get(b)
    assert not cache.path(b).exists()


def test_evicts_when_the_disk_is_low(cache, monkeypatch):
    a, b, c = (f"http://x.test/{name}" for name in "abc")
    add(cache, a, b"a" * 60)
    add(cache, b, b"b" * 40)
    monkeypatch.setattr("shutil.disk_usage", lambda path: SimpleNamespace(free=100))
    cache.make_room(500)
    assert cache.used == 100  # reserve is off
    cache.reserve = 80
    cache.make_room(20)
    assert cache.used == 100
    cache.make_room(21)
    assert not cache.get(a)
    assert cache.get(b)
    cache.reserve = 1000
    add(cache, c, b"c" * 10)
    assert cache.used == 10
    assert cache.get(c)


def test_replacing_a_file(cache):
    add(cache)
    add(cache, body=b"new")
    assert cache.used == 3
    assert cache.path(URL).read_bytes() == b"new"


def test_missing_file_is_a_miss(cache):
    add(cache)
    cache.path(URL).unlink()
    assert cache.get(URL) is None
    assert not cache.files()


def test_flush(cache):
    add(cache)
    cache.flush()
    assert not cache.files()
    assert not list(cache.dir.iterdir())


def test_tidies_up_on_start(cache, tmp_path):
    add(cache)
    cache.path(URL).write_bytes(b"cut sh")
    (cache.dir / "stray").touch()
    again = Cache(tmp_path, limit=1000)
    assert not again.files()
    assert not list(again.dir.iterdir())


def test_damaged_database_starts_again(cache, tmp_path):
    add(cache)
    cache.db.close()
    (tmp_path / "scrumpy.db").write_bytes(b"not a database" * 100)
    again = Cache(tmp_path, limit=1000)
    assert not again.files()
    assert add(again)


def test_other_database_errors_keep_the_file(cache, tmp_path, monkeypatch):
    add(cache)
    monkeypatch.setattr("scrumpy.cache.SCHEMA", "SELECT * FROM nonsense")
    with pytest.raises(sqlite3.OperationalError):
        Cache(tmp_path)
    assert (tmp_path / "scrumpy.db").exists()


def test_traffic_adds_up(cache):
    cache.count("10.0.0.1", requests=1)
    cache.count("10.0.0.1", requests=1, hits=1)
    cache.count("10.0.0.2", bytes_served=500)
    assert cache.totals() == {
        "requests": 2,
        "hits": 1,
        "bytes_served": 500,
        "bytes_fetched": 0,
    }


def add_part(cache, start, body, total=100, name="object"):
    file = cache.tmp / "download"
    file.write_bytes(body)
    headers = {"ETag": '"abc"', "Content-Disposition": 'filename="secret.pdf"'}
    return cache.add_part(name, start, total, headers, file)


def test_parts(cache, tmp_path):
    assert add_part(cache, 10, b"x" * 20).headers == {"etag": '"abc"'}
    for c in (cache, Cache(tmp_path, limit=1000)):
        part = c.get_part("object", 15, 29)
        assert (part.start, part.end, part.total) == (10, 29, 100)
        assert c.path(part.url).read_bytes() == b"x" * 20
        for start, end in ((9, 20), (10, 30), (30, 40), (200, 300)):
            assert not c.get_part("object", start, end)
        assert not c.get_part("other", 10, 29)


def test_part_at_the_end(cache):
    add_part(cache, 50, b"x" * 50)
    assert cache.get_part("object", 60, 10**18)
    assert not cache.get_part("object", 100, 10**18)


def test_bigger_part_replaces_smaller(cache):
    add_part(cache, 10, b"x" * 20)
    add_part(cache, 10, b"w" * 20)
    assert cache.path(cache.get_part("object", 10, 29).url).read_bytes() == b"w" * 20
    add_part(cache, 0, b"y" * 40)
    add_part(cache, 30, b"z" * 20)
    assert [(p["start"], p["end"]) for p in cache.parts("object")] == [(0, 39), (30, 49)]
    assert cache.used == cache.personal == 60


@pytest.mark.parametrize("start, body, total", [(0, b"", 100), (90, b"x" * 11, 100), (0, b"x", 0)])
def test_parts_that_dont_fit(cache, start, body, total):
    assert not add_part(cache, start, body, total)
    assert not cache.files()


def test_flush_one_kind(cache):
    add(cache)
    add_part(cache, 0, b"x")
    cache.flush(personal=False)
    assert not cache.get(URL)
    assert cache.get_part("object", 0, 0)
    add(cache)
    cache.flush(shared=False)
    assert cache.get(URL)
    assert not cache.parts("object")


def test_evicting_a_part(cache):
    add_part(cache, 0, b"x" * 100)
    add(cache, body=b"y" * 950)
    assert not cache.parts("object")
    assert not cache.query("SELECT * FROM parts")


def test_adds_saved_to_an_old_database(cache, tmp_path):
    add(cache)
    cache.query("ALTER TABLE files DROP COLUMN saved")
    again = Cache(tmp_path, limit=1000)
    again.sent(URL, 10)
    assert again.files()[0]["saved"] == 10
