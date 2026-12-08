<?php
$k = openssl_pkey_new(["private_key_bits" => 2048]);
openssl_public_encrypt($data, $enc, $pub);
openssl_sign($data, $sig, $k, OPENSSL_ALGO_SHA1);
$h = md5($pw);
$x = sodium_crypto_box_keypair();
$t = JWT::encode($payload, $key, 'RS256');
