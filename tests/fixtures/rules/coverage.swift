// One positive example per Swift rule (see tests/rule_fixtures.rs).
import CryptoKit
import Security
import CommonCrypto

let suite = HPKE.Ciphersuite.P256_SHA256_AES_GCM_256
let key: SecKey = makeKey()
let ok = SecKeyIsAlgorithmSupported(key, .encrypt, .rsaEncryptionOAEPSHA256)
CC_MD5(data, len, &digest)
config.tlsMinimumSupportedProtocolVersion = .TLSv11
