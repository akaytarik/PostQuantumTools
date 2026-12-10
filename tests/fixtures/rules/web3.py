import coincurve
from eth_account import Account
from py_ecc.optimized_bn128 import pairing

key = coincurve.PrivateKey()
signed = Account.sign_message(message, private_key=key.secret)
ok = pairing(G2, G1)
