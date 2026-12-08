"""Key management helpers.

Historically this module called RSA.generate(1024) and hashlib.md5(data);
both were removed in 2025.
"""


def rotate():
    """Rotates keys. Never use rsa.generate_private_key(key_size=1024)."""
    return None
