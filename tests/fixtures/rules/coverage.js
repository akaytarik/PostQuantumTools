// One positive example per JavaScript rule (see tests/rule_fixtures.rs).
import { p256 } from '@noble/curves/nist.js';
import { ml_kem768_x25519 } from '@noble/post-quantum/hybrid.js';
const crypto = require('crypto');
const elliptic = require('elliptic');
const forge = require('node-forge');
const nacl = require('tweetnacl');

const dh = crypto.createDiffieHellman(2048);
const server = https.createServer({ secureProtocol: 'TLSv1_method' });
const digest = await crypto.subtle.digest('SHA-1', data);
const md = forge.md.md5.create();
const ec = new elliptic.ec('secp256k1');
const pair = nacl.sign.keyPair();
const jwe = await new CompactEncrypt(payload).setProtectedHeader({ alg: 'RSA-OAEP-256', enc: 'A256GCM' });
const signer = crypto.createSign('sha256');
const pss = { name: 'RSA-PSS', saltLength: 32 };
const sig = await crypto.subtle.sign(pss, privateKey, data);
const verifier = crypto.createVerify('ecdsa-with-SHA256');
const mac = crypto.createHmac('sha1', secret).update(body).digest('hex');
