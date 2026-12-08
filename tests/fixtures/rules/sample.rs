use rsa::RsaPrivateKey;
use x25519_dalek::EphemeralSecret;
use ring::signature;

fn main() {
    let k = RsaPrivateKey::new(&mut rng, 2048);
    let s = p256::ecdsa::SigningKey::random(&mut rng);
    let e = x25519_dalek::EphemeralSecret::random_from_rng(rng);
    let alg = &signature::RSA_PKCS1_2048_8192_SHA256;
    let kx = &rustls::crypto::ring::kx_group::X25519MLKEM768;
    let h = md5::Md5::new();
    let ml = ml_kem::MlKem768::generate(&mut rng);
}
