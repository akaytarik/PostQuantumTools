import javax.crypto.Cipher;
import java.security.MessageDigest;

class Strong {
    void run() throws Exception {
        Cipher gcm = Cipher.getInstance("AES/GCM/NoPadding");
        Cipher chacha = Cipher.getInstance("ChaCha20-Poly1305");
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("ML-KEM-768");
    }
}
