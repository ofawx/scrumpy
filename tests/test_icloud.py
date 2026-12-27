import json
from base64 import b64decode

import pytest

from scrumpy import icloud
from scrumpy.icloud import P256, TokenError, check_token, load_key

# Generated with openssl
KEY = b64decode(
    "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAECNhM/ssKmTBWhEea+SV9pn7i5ge7Iltchxrf"
    "ZFL6pVHwL6RSBPOXmc2ZRSBevLXFzR6J+/6CpjOkrGGJ1aGsGg=="
)
SIGNATURE = (
    "MEUCIQDnXM0WMuKB1C/cF5UdqiInbbBC03yhNa1vK5MzN102qQIgfR5v+H2qoBlggmkHda1T"
    "+1Qwtu3I67hAv2v8IDWjhmk="
)
URL = "https://Edge.icloud-content.com/a%20b?x=%2C1&content-byte-range=0-9"
FINGERPRINT, POINT = load_key(KEY)
KEYS = {FINGERPRINT: POINT}


def token(signature=SIGNATURE, fingerprint=FINGERPRINT, **changes):
    part = {"fingerprint": fingerprint, "signature": signature}
    return json.dumps({"1": part, "objectId": "object-1", "urlExpiry": "1800000000000"} | changes)


def test_good_token():
    assert check_token(token(), URL, KEYS, now=1) == "object-1"


@pytest.mark.parametrize(
    "token, url, now, reason",
    [
        (token(), URL + "0", 1, "wrong signature"),
        (token(), URL.replace("https", "http"), 1, "wrong signature"),
        (token(objectId="object-2"), URL, 1, "wrong signature"),
        (token(urlExpiry="1900000000000"), URL, 1, "wrong signature"),
        (token(), URL, 1800000000, "expired"),
        (token(fingerprint="other"), URL, 1, "unknown key"),
    ],
)
def test_bad_tokens(token, url, now, reason):
    with pytest.raises(TokenError, match=reason):
        check_token(token, url, KEYS, now)


@pytest.mark.parametrize(
    "token",
    [
        "",
        "nope",
        "[]",
        "{}",
        "[" * 100_000,
        token(**{"1": []}),
        token(objectId=""),
        token(objectId=5),
        token(objectId="\ud800"),
        token(urlExpiry="soon"),
        token(urlExpiry=1800000000000),
        token(fingerprint=[]),
        *(token(signature=s) for s in ("!", "", "MAA=", "MAYCAQACAQA=", "MAICBQ==", "AAAA", None)),
    ],
)
def test_malformed_tokens(token):
    with pytest.raises(TokenError):
        check_token(token, URL, KEYS, now=1)


def test_key_is_on_the_curve():
    b = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
    x, y = POINT
    assert KEY.startswith(P256)
    assert (y * y - x**3 + 3 * x - b) % icloud.P == 0
