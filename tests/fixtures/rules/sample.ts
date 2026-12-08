import { generateKeyPairSync, createECDH, createHash, createCipheriv, publicEncrypt, createSign } from "crypto";
import * as forge from "node-forge";
import nacl from "tweetnacl";
import { secp256k1 } from "@noble/curves/secp256k1";
import { ml_kem768 } from "@noble/post-quantum/ml-kem";

const { publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
generateKeyPairSync("ec", { namedCurve: "prime256v1" });
createECDH("secp384r1");
publicEncrypt(publicKey, Buffer.from("x"));
createSign("RSA-SHA1");
createHash("sha1");
createCipheriv("des-ede3-cbc", key, iv);
const opts = { ecdhCurve: "X25519:P-256", minVersion: "TLSv1" };
crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-384" }, true, ["sign"]);
forge.pki.rsa.generateKeyPair({ bits: 2048 });
nacl.box.keyPair();
jwt.sign(payload, key, { algorithm: "ES256" });
