use k256::ecdsa::{Signature, SigningKey};

pub struct Envelope {
    pub signature: [u8; 64],
    pub pubkey: [u8; 33],
}

pub fn bls_key(ikm: &[u8]) -> blst::min_pk::SecretKey {
    blst::min_pk::SecretKey::key_gen(ikm, &[]).unwrap()
}

pub fn sign(key: &SigningKey, msg: &[u8]) -> Signature {
    key.sign(msg)
}
