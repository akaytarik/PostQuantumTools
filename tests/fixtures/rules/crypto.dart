import 'dart:convert';
import 'dart:typed_data';

import 'package:basic_utils/basic_utils.dart';
import 'package:crypto/crypto.dart';
import 'package:cryptography/cryptography.dart';
import 'package:dart_jsonwebtoken/dart_jsonwebtoken.dart';
import 'package:encrypt/encrypt.dart';
import 'package:pointycastle/export.dart';

AsymmetricKeyPair rsaKeys(SecureRandom random) {
  final gen = RSAKeyGenerator()
    ..init(ParametersWithRandom(
        RSAKeyGeneratorParameters(BigInt.parse('65537'), 2048, 64), random));
  return gen.generateKeyPair();
}

void pointyCastle() {
  final signer = RSASigner(SHA256Digest(), '0609608648016503040201');
  final registry = Signer('SHA-1/RSA');
  final domain = ECDomainParameters('secp256r1');
  final curve = ECCurve_secp384r1();
  final tdes = DESedeEngine();
  final ecb = ECBBlockCipher(AESEngine());
  final md5Digest = MD5Digest();
}

Future<void> packages(RSAPublicKey publicKey, Key key, String secret) async {
  final digest = sha1.convert(utf8.encode('payload'));
  final mac = Hmac(md5, utf8.encode('key'));
  final ed = Ed25519();
  final ecdsa = Ecdsa.p256(Sha256());
  final pss = RsaPss(Sha256());
  final rsa = RSA(publicKey: publicKey, encoding: RSAEncoding.PKCS1);
  final aes = Encrypter(AES(key, mode: AESMode.ecb));
  final pair = CryptoUtils.generateRSAKeyPair(keySize: 2048);
  final jwt = JWT({'sub': '1'}).sign(SecretKey(secret), algorithm: JWTAlgorithm.RS256);
}

Encrypter oaep(RSAPublicKey publicKey) => Encrypter(RSA(
      publicKey: publicKey,
      encoding: RSAEncoding.OAEP,
    ));
