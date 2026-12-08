import hashlib

# Non-security hash: reported as suppressed, not as an active finding.
cache_key = hashlib.md5(path.encode(), usedforsecurity=False).hexdigest()
etag = hashlib.sha1(
    body,
    usedforsecurity=False,
).hexdigest()
digest = hashlib.sha256(body).hexdigest()
