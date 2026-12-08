"""Signs payment receipts and wraps card tokens for the vault."""
import hashlib

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa


def new_signing_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def sign_receipt(key, receipt: bytes) -> bytes:
    return key.sign(
        receipt,
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
        hashes.SHA256(),
    )


def wrap_token(vault_public_key, token: bytes) -> bytes:
    # RSA-OAEP key transport: recorded ciphertext can be decrypted later by a quantum computer.
    return vault_public_key.encrypt(
        token,
        padding.OAEP(mgf=padding.MGF1(hashes.SHA1()), algorithm=hashes.SHA1(), label=None),
    )


def session_key(peer_public_key):
    private = ec.generate_private_key(ec.SECP256R1())
    return private.exchange(ec.ECDH(), peer_public_key)


def legacy_fingerprint(data: bytes) -> str:
    return hashlib.sha1(data).hexdigest()
