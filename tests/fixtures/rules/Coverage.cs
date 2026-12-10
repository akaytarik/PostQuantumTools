// One positive example per C# rule (see tests/rule_fixtures.rs).
using System.Security.Cryptography;
using System.Security.Authentication;

class Coverage
{
    void All(RSA rsa, byte[] data)
    {
        var ct = rsa.Encrypt(data, RSAEncryptionPadding.OaepSHA256);
        var dsa = DSA.Create();
        var legacy = SslProtocols.Tls11;
        var tls10 = SecurityProtocolType.Tls;
        var gen = new ECKeyPairGenerator();
        using var mac = new HMACSHA1(key);
    }
}
