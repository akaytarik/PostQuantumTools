<?php
// One positive example per PHP rule (see tests/rule_fixtures.rs).
use phpseclib3\Crypt\RSA;

$key = openssl_pkey_new(["private_key_type" => OPENSSL_KEYTYPE_EC, "curve_name" => "prime256v1"]);
$ct = openssl_encrypt($data, "des-ede3-cbc", $k, 0, $iv);
$private = RSA::createKey(2048);
$pair = sodium_crypto_sign_keypair();
$mac = hash_hmac('sha1', $body, $secret);
