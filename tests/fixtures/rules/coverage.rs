// One positive example per Rust rule (see tests/rule_fixtures.rs).
use openssl::{ec::EcGroup, nid::Nid, rsa::Rsa, symm::Cipher};
use ring::agreement;

fn all() {
    let signing = rsa::pkcs1v15::SigningKey::<Sha256>::new(key);
    let secret = p256::ecdh::EphemeralSecret::random(&mut rng);
    let sk = ed25519_dalek::SigningKey::generate(&mut rng);
    let alg = &agreement::ECDH_P256;
    let cipher = Cipher::des_ede3_cbc();
    let rsa = Rsa::generate(2048).unwrap();
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
    let provider = CryptoProvider {
        kx_groups: vec![X25519, SECP256R1],
        ..default_provider()
    };
}
