from cryptography.hazmat.primitives.asymmetric import rsa, ec, padding, dh, dsa
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from Crypto.PublicKey import RSA as CryptoRSA
import hashlib, ssl, jwt, paramiko, oqs

key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
ct = key.public_key().encrypt(b"x", padding.OAEP(mgf=None, algorithm=None, label=None))
sig = key.sign(b"x", padding.PSS(mgf=None, salt_length=0), None)
eck = ec.generate_private_key(ec.SECP256R1())
eck.sign(b"x", ec.ECDSA(None))
shared = eck.exchange(ec.ECDH(), eck.public_key())
xk = X25519PrivateKey.generate()
h = hashlib.md5(b"x")  # weak
h2 = hashlib.new("sha1")
ctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1)
ctx.set_ecdh_curve("prime256v1")
token = jwt.encode({}, "k", algorithm="RS256")
kem = oqs.KeyEncapsulation("ML-KEM-768")
legacy = rsa.generate_private_key(public_exponent=65537, key_size=1024)  # pqtools:ignore
