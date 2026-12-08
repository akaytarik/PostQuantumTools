// One positive example per Java rule (see tests/rule_fixtures.rs).
import java.security.KeyFactory;
import javax.crypto.Cipher;
import javax.crypto.Mac;

class Coverage {
    void all() throws Exception {
        KeyFactory kf = KeyFactory.getInstance("EC");
        Mac mac = Mac.getInstance("HmacSHA1");
        params.setNamedGroups(new String[] {"x25519", "secp256r1"});
        RSAKeyPairGenerator rsaGen = new RSAKeyPairGenerator();
        ECDSASigner ecSigner = new ECDSASigner();
        Ed25519Signer edSigner = new Ed25519Signer();
        X25519Agreement agreement = new X25519Agreement();
        MLKEMKeyPairGenerator mlkem = new MLKEMKeyPairGenerator();
        Object kemParams = MLKEMParameters.ml_kem_768;
        MLDSASigner mldsa = new MLDSASigner();
        SLHDSASigner slh = new SLHDSASigner();
        KyberKeyPairGenerator kyber = new KyberKeyPairGenerator();
        DilithiumSigner dilithium = new DilithiumSigner();
        String jwt = Jwts.builder().signWith(key, SignatureAlgorithm.ES256).compact();
        Cipher ecb = Cipher.getInstance("AES/ECB/PKCS5Padding");
        Cipher legacyRsa = Cipher.getInstance("RSA/ECB/PKCS1Padding");
        Cipher gcm = Cipher.getInstance("AES/GCM/NoPadding");
        JWEHeader header = new JWEHeader(JWEAlgorithm.RSA_OAEP_256, EncryptionMethod.A256GCM);
    }
}
