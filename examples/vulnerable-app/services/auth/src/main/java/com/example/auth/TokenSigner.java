package com.example.auth;

import java.security.KeyPairGenerator;
import java.security.KeyPair;
import java.security.Signature;
import javax.net.ssl.SSLContext;

public class TokenSigner {
    private final KeyPair keyPair;

    public TokenSigner() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        kpg.initialize(256);
        this.keyPair = kpg.generateKeyPair();
    }

    public byte[] sign(byte[] payload) throws Exception {
        Signature sig = Signature.getInstance("SHA256withECDSA");
        sig.initSign(keyPair.getPrivate());
        sig.update(payload);
        return sig.sign();
    }

    public static SSLContext legacyContext() throws Exception {
        return SSLContext.getInstance("TLSv1.1");
    }
}
