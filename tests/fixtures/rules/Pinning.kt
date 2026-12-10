package com.example.net

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.security.KeyPairGenerator
import java.security.spec.ECGenParameterSpec
import java.security.spec.RSAKeyGenParameterSpec
import okhttp3.CertificatePinner
import okhttp3.OkHttpClient

object Net {
    val pinner = CertificatePinner.Builder()
        .add("api.example.com", "sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
        .build()

    val client = OkHttpClient.Builder().certificatePinner(pinner).build()

    fun deviceKey() {
        val ec = KeyGenParameterSpec.Builder("device", KeyProperties.PURPOSE_SIGN)
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
            .build()
        val rsa = KeyGenParameterSpec.Builder("wrap", KeyProperties.PURPOSE_DECRYPT)
            .setAlgorithmParameterSpec(RSAKeyGenParameterSpec(2048, RSAKeyGenParameterSpec.F4))
            .build()
        val legacy = KeyGenParameterSpec.Builder("legacy", KeyProperties.PURPOSE_SIGN).setKeySize(3072).build()
        KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_RSA, "AndroidKeyStore")
    }
}
