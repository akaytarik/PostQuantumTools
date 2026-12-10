# One positive example per Python rule (see tests/rule_fixtures.rs).
from cryptography.hazmat.primitives.asymmetric import dh, dsa
from cryptography.hazmat.primitives.asymmetric.x448 import X448PrivateKey
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.ed448 import Ed448PrivateKey
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import algorithms
from Crypto.PublicKey import RSA, ECC, DSA
from Crypto.Signature import pkcs1_15, DSS
from Crypto.Cipher import PKCS1_OAEP, DES3, ARC2
from Crypto.Hash import MD5
import rsa, ecdsa, nacl.public, nacl.signing, paramiko, oqs
from pqcrypto.kem.ml_kem_768 import generate_keypair

x4 = X448PrivateKey.generate()
ed = Ed25519PrivateKey.generate()
ed4 = Ed448PrivateKey.generate()
params = dh.generate_parameters(generator=2, key_size=2048)
dk = dsa.generate_private_key(key_size=1024)
digest = hashes.Hash(hashes.SHA1())
cipher = algorithms.TripleDES(b"k" * 24)
mk = MLKEM768PrivateKey.generate()
md = MLDSA65PrivateKey.generate()
rk = RSA.generate(2048)
oaep = PKCS1_OAEP.new(rk)
signer = pkcs1_15.new(rk)
ek = ECC.generate(curve="P-256")
dss = DSS.new(ek, "fips-186-3")
dsak = DSA.generate(2048)
des = DES3.new(b"k" * 24, DES3.MODE_CBC)
rc2 = ARC2.new(b"k" * 16, ARC2.MODE_CBC)
weak = MD5.new(b"x")
(pub, priv) = rsa.newkeys(2048)
sk = ecdsa.SigningKey.generate(curve=ecdsa.NIST384p)
box = nacl.public.PrivateKey.generate()
signing = nacl.signing.SigningKey.generate()
pk = paramiko.RSAKey.generate(2048)
sig = oqs.Signature("ML-DSA-65")
sig = priv.sign(b"x", padding.PKCS1v15(), hashes.SHA256())
mac = hmac.new(key, msg, hashlib.sha1).hexdigest()
