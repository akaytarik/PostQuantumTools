using System.Security.Cryptography;
class S {
  void F() {
    var rsa = RSA.Create(2048);
    var sig = rsa.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
    var ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    var dh = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP384);
    var md5 = MD5.Create();
    var des = TripleDES.Create();
    ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls11;
    var alg = SecurityAlgorithms.RsaSha256;
    using var kem = MLKem.GenerateKey(MLKemAlgorithm.MLKem768);
  }
}
