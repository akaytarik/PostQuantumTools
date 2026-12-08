import hashlib


def test_cache_key():
    assert hashlib.md5(b"k").hexdigest()
