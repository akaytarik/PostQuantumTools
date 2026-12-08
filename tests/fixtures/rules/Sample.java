import java.security.*;
import javax.crypto.*;
import java.security.spec.ECGenParameterSpec;

class Sample {
  void run() throws Exception {
    KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
    kpg.initialize(2048);
    KeyPairGenerator ec = KeyPairGenerator.getInstance("EC");
    ec.initialize(new ECGenParameterSpec("secp256r1"));
    Signature s = Signature.getInstance("SHA1withRSA");
    Cipher c = Cipher.getInstance("RSA/ECB/PKCS1Padding");
    Cipher d = Cipher.getInstance("DESede/CBC/PKCS5Padding");
    KeyAgreement ka = KeyAgreement.getInstance("ECDH");
    MessageDigest md = MessageDigest.getInstance("MD5");
    SSLContext ctx = SSLContext.getInstance("TLSv1.1");
    System.setProperty("jdk.tls.namedGroups", "secp256r1,x25519");
    KeyPairGenerator ml = KeyPairGenerator.getInstance("ML-KEM-768");
    KEM kem = KEM.getInstance("ML-KEM");
  }
}
