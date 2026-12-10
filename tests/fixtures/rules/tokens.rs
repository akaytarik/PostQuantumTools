use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
use rcgen::{generate_simple_self_signed, KeyPair, PKCS_ECDSA_P384_SHA384, PKCS_RSA_SHA256};

fn token(key: &EncodingKey) -> String {
    encode(&Header::new(Algorithm::RS256), &(), key).unwrap()
}

fn certificates() {
    let simple = generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let p384 = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
    let default_key = KeyPair::generate().unwrap();
    let rsa = &PKCS_RSA_SHA256;
}
