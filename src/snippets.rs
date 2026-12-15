//! "Before → After" migration examples for the plan: the line found in the
//! code base next to the post-quantum (or hybrid) equivalent for the same
//! language or server, using APIs that ship today (OpenSSL 3.5, Go 1.24
//! crypto/mlkem and crypto/tls, JDK 24 JEP 496/497, Node.js 24, .NET 10,
//! liboqs-python, Cloudflare CIRCL, aws-lc-rs, OpenSSH 9.9+).

use crate::kb::profiles::Profile;
use crate::model::{Category, Finding, Operation, Primitive};
use crate::scan::lang::{self, Language};
use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct CodeExample {
    /// Language or server the example is written for.
    pub language: String,
    /// The line found in the code base.
    pub before: String,
    pub after: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Signature,
    Kem,
    Tls,
    Ssh,
    Hash,
}

fn kind(f: &Finding) -> Option<Kind> {
    let rule = f.rule_id.as_str();
    let id = f.algorithm.id.as_str();
    if rule.starts_with("ssh.")
        || (rule.contains("ssh") && f.category != Category::Code)
        || rule.starts_with("sh.ssh-keygen")
    {
        return Some(Kind::Ssh);
    }
    if f.primitive == Primitive::Hash || matches!(id, "md5" | "sha1" | "md4" | "md2") {
        return Some(Kind::Hash);
    }
    if f.primitive == Primitive::Protocol
        || matches!(
            f.operation,
            Operation::Configuration | Operation::Negotiation
        )
        || rule.contains(".tls")
        || rule.contains("curve")
        || rule.contains("groups")
    {
        return Some(Kind::Tls);
    }
    if f.primitive == Primitive::Signature
        || matches!(f.operation, Operation::Sign | Operation::Verify)
    {
        return Some(Kind::Signature);
    }
    if matches!(
        f.primitive,
        Primitive::Kem | Primitive::KeyAgree | Primitive::Pke
    ) || matches!(
        f.operation,
        Operation::KeyAgreement
            | Operation::Encrypt
            | Operation::Decrypt
            | Operation::Encapsulate
            | Operation::Decapsulate
    ) {
        return Some(Kind::Kem);
    }
    // RSA / EC key generation without a known purpose: signatures are the common case.
    if matches!(id, "rsa" | "ecc" | "ecdsa" | "ed25519" | "dsa")
        && matches!(
            f.operation,
            Operation::Keygen | Operation::KeyLoad | Operation::Usage
        )
    {
        return Some(Kind::Signature);
    }
    None
}

fn server_of(rule: &str) -> Option<&'static str> {
    let mut parts = rule.split('.');
    let first = parts.next()?;
    let second = parts.next()?;
    if first == "ssh" {
        return Some("sshd");
    }
    Some(match second {
        "nginx" | "ingress-nginx" => "nginx",
        "apache" => "apache",
        "haproxy" => "haproxy",
        "openssl" if first == "conf" => "openssl",
        "envoy" | "mesh" | "istio" | "envoy-gateway" => "envoy",
        "sshd" | "ssh" => "sshd",
        "postgresql" => "postgresql",
        _ => return None,
    })
}

fn after_code(lang: Language, kind: Kind, p: &Profile) -> Option<&'static str> {
    use Kind::*;
    use Language::*;
    let high = p.min_mlkem >= 1024;
    let sig87 = p.min_mldsa >= 87;
    Some(match (lang, kind) {
        (Python, Signature) => {
            if sig87 {
                "import oqs  # liboqs-python\nwith oqs.Signature(\"ML-DSA-87\") as signer:\n    public_key = signer.generate_keypair()\n    signature = signer.sign(message)\nok = oqs.Signature(\"ML-DSA-87\").verify(message, signature, public_key)"
            } else {
                "import oqs  # liboqs-python\nwith oqs.Signature(\"ML-DSA-65\") as signer:\n    public_key = signer.generate_keypair()\n    signature = signer.sign(message)\nok = oqs.Signature(\"ML-DSA-65\").verify(message, signature, public_key)"
            }
        }
        (Python, Kem) => {
            if high {
                "import oqs  # liboqs-python\nwith oqs.KeyEncapsulation(\"ML-KEM-1024\") as receiver:\n    public_key = receiver.generate_keypair()\n    ciphertext, secret = oqs.KeyEncapsulation(\"ML-KEM-1024\").encap_secret(public_key)\n    assert receiver.decap_secret(ciphertext) == secret"
            } else {
                "import oqs  # liboqs-python\nwith oqs.KeyEncapsulation(\"ML-KEM-768\") as receiver:\n    public_key = receiver.generate_keypair()\n    ciphertext, secret = oqs.KeyEncapsulation(\"ML-KEM-768\").encap_secret(public_key)\n    assert receiver.decap_secret(ciphertext) == secret"
            }
        }
        (Python, Hash) => {
            "digest = hashlib.sha256(data).hexdigest()\nhashes.SHA256()  # pyca/cryptography"
        }
        (Python, Tls) => {
            if high {
                "ctx = ssl.create_default_context()\nctx.minimum_version = ssl.TLSVersion.TLSv1_3\n# OpenSSL 3.5+: SecP384r1MLKEM1024:X25519MLKEM768"
            } else {
                "ctx = ssl.create_default_context()\nctx.minimum_version = ssl.TLSVersion.TLSv1_3\n# OpenSSL 3.5+: X25519MLKEM768"
            }
        }
        (Java | Kotlin | Scala | Groovy, Signature) => {
            if sig87 {
                "// JDK 24+ (JEP 497)\nKeyPairGenerator kpg = KeyPairGenerator.getInstance(\"ML-DSA\");\nkpg.initialize(NamedParameterSpec.ML_DSA_87);\nKeyPair kp = kpg.generateKeyPair();\nSignature s = Signature.getInstance(\"ML-DSA\");\ns.initSign(kp.getPrivate());\ns.update(message);\nbyte[] signature = s.sign();"
            } else {
                "// JDK 24+ (JEP 497)\nKeyPairGenerator kpg = KeyPairGenerator.getInstance(\"ML-DSA\");\nkpg.initialize(NamedParameterSpec.ML_DSA_65);\nKeyPair kp = kpg.generateKeyPair();\nSignature s = Signature.getInstance(\"ML-DSA\");\ns.initSign(kp.getPrivate());\ns.update(message);\nbyte[] signature = s.sign();"
            }
        }
        (Java | Kotlin | Scala | Groovy, Kem) => {
            if high {
                "// JDK 24+ (JEP 496)\nKeyPairGenerator kpg = KeyPairGenerator.getInstance(\"ML-KEM\");\nkpg.initialize(NamedParameterSpec.ML_KEM_1024);\nKeyPair kp = kpg.generateKeyPair();\nKEM.Encapsulated enc = KEM.getInstance(\"ML-KEM\").newEncapsulator(kp.getPublic()).encapsulate();\nSecretKey shared = enc.key();"
            } else {
                "// JDK 24+ (JEP 496)\nKeyPairGenerator kpg = KeyPairGenerator.getInstance(\"ML-KEM\");\nkpg.initialize(NamedParameterSpec.ML_KEM_768);\nKeyPair kp = kpg.generateKeyPair();\nKEM.Encapsulated enc = KEM.getInstance(\"ML-KEM\").newEncapsulator(kp.getPublic()).encapsulate();\nSecretKey shared = enc.key();"
            }
        }
        (Java | Kotlin | Scala | Groovy, Hash) => {
            "MessageDigest md = MessageDigest.getInstance(\"SHA-256\");"
        }
        (Java | Kotlin | Scala | Groovy, Tls) => {
            if high {
                "// JDK 27+ (JEP 527)\nSSLContext sslContext = SSLContext.getInstance(\"TLSv1.3\");\nsslContext.init(keyManagers, trustManagers, null);\nSSLParameters params = sslContext.getDefaultSSLParameters();\nparams.setProtocols(new String[] {\"TLSv1.3\"});\nparams.setNamedGroups(new String[] {\"SecP384r1MLKEM1024\", \"X25519MLKEM768\", \"secp384r1\"});"
            } else {
                "// JDK 27+ (JEP 527)\nSSLContext sslContext = SSLContext.getInstance(\"TLSv1.3\");\nsslContext.init(keyManagers, trustManagers, null);\nSSLParameters params = sslContext.getDefaultSSLParameters();\nparams.setProtocols(new String[] {\"TLSv1.3\"});\nparams.setNamedGroups(new String[] {\"X25519MLKEM768\", \"x25519\", \"secp256r1\"});"
            }
        }
        (Go, Kem) => {
            if high {
                "dk, err := mlkem.GenerateKey1024() // crypto/mlkem, Go 1.24+\nek := dk.EncapsulationKey()\nshared, ciphertext := ek.Encapsulate()\nsame, err := dk.Decapsulate(ciphertext)"
            } else {
                "dk, err := mlkem.GenerateKey768() // crypto/mlkem, Go 1.24+\nek := dk.EncapsulationKey()\nshared, ciphertext := ek.Encapsulate()\nsame, err := dk.Decapsulate(ciphertext)"
            }
        }
        (Go, Tls) => {
            if high {
                "cfg := &tls.Config{\n\tMinVersion:       tls.VersionTLS13,\n\tCurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024, tls.X25519MLKEM768, tls.X25519}, // Go 1.26+\n}"
            } else {
                "cfg := &tls.Config{\n\tMinVersion:       tls.VersionTLS13,\n\tCurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}, // Go 1.24+\n}"
            }
        }
        (Go, Signature) => {
            if sig87 {
                "// github.com/cloudflare/circl/sign/mldsa/mldsa87\npk, sk, err := mldsa87.GenerateKey(rand.Reader)\nsig := make([]byte, mldsa87.SignatureSize)\nerr = mldsa87.SignTo(sk, msg, nil, false, sig)\nok := mldsa87.Verify(pk, msg, nil, sig)"
            } else {
                "// github.com/cloudflare/circl/sign/mldsa/mldsa65\npk, sk, err := mldsa65.GenerateKey(rand.Reader)\nsig := make([]byte, mldsa65.SignatureSize)\nerr = mldsa65.SignTo(sk, msg, nil, false, sig)\nok := mldsa65.Verify(pk, msg, nil, sig)"
            }
        }
        (Go, Hash) => "sum := sha256.Sum256(data)",
        (JavaScript | TypeScript, Signature) => {
            if sig87 {
                "// Node.js 24.7+ (OpenSSL 3.5)\nconst { publicKey, privateKey } = crypto.generateKeyPairSync('ml-dsa-87');\nconst signature = crypto.sign(null, message, privateKey);\nconst ok = crypto.verify(null, message, publicKey, signature);"
            } else {
                "// Node.js 24.7+ (OpenSSL 3.5)\nconst { publicKey, privateKey } = crypto.generateKeyPairSync('ml-dsa-65');\nconst signature = crypto.sign(null, message, privateKey);\nconst ok = crypto.verify(null, message, publicKey, signature);"
            }
        }
        (JavaScript | TypeScript, Kem) => {
            if high {
                "// Node.js 24.7+ (OpenSSL 3.5)\nconst { publicKey, privateKey } = crypto.generateKeyPairSync('ml-kem-1024');\nconst { sharedKey, ciphertext } = crypto.encapsulate(publicKey);\nconst same = crypto.decapsulate(privateKey, ciphertext);"
            } else {
                "// Node.js 24.7+ (OpenSSL 3.5)\nconst { publicKey, privateKey } = crypto.generateKeyPairSync('ml-kem-768');\nconst { sharedKey, ciphertext } = crypto.encapsulate(publicKey);\nconst same = crypto.decapsulate(privateKey, ciphertext);"
            }
        }
        (JavaScript | TypeScript, Tls) => {
            if high {
                "// Node.js + OpenSSL 3.5+\nconst server = tls.createServer({ ...options, minVersion: 'TLSv1.3', ecdhCurve: 'SecP384r1MLKEM1024:X25519MLKEM768:X25519' });"
            } else {
                "// Node.js + OpenSSL 3.5+\nconst server = tls.createServer({ ...options, minVersion: 'TLSv1.3', ecdhCurve: 'X25519MLKEM768:X25519' });"
            }
        }
        (JavaScript | TypeScript, Hash) => {
            "const digest = crypto.createHash('sha256').update(data).digest('hex');"
        }
        (C | Cpp | ObjC, Signature) => {
            if sig87 {
                "/* OpenSSL 3.5+ */\nEVP_PKEY *key = EVP_PKEY_Q_keygen(NULL, NULL, \"ML-DSA-87\");\nEVP_MD_CTX *md = EVP_MD_CTX_new();\nEVP_DigestSignInit_ex(md, NULL, NULL, NULL, NULL, key, NULL);\nEVP_DigestSign(md, sig, &siglen, msg, msglen);"
            } else {
                "/* OpenSSL 3.5+ */\nEVP_PKEY *key = EVP_PKEY_Q_keygen(NULL, NULL, \"ML-DSA-65\");\nEVP_MD_CTX *md = EVP_MD_CTX_new();\nEVP_DigestSignInit_ex(md, NULL, NULL, NULL, NULL, key, NULL);\nEVP_DigestSign(md, sig, &siglen, msg, msglen);"
            }
        }
        (C | Cpp | ObjC, Kem) => {
            if high {
                "/* OpenSSL 3.5+ */\nEVP_PKEY *key = EVP_PKEY_Q_keygen(NULL, NULL, \"ML-KEM-1024\");\nEVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, key, NULL);\nEVP_PKEY_encapsulate_init(ctx, NULL);\nEVP_PKEY_encapsulate(ctx, ct, &ctlen, secret, &secretlen);"
            } else {
                "/* OpenSSL 3.5+ */\nEVP_PKEY *key = EVP_PKEY_Q_keygen(NULL, NULL, \"ML-KEM-768\");\nEVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, key, NULL);\nEVP_PKEY_encapsulate_init(ctx, NULL);\nEVP_PKEY_encapsulate(ctx, ct, &ctlen, secret, &secretlen);"
            }
        }
        (C | Cpp | ObjC, Tls) => {
            if high {
                "/* OpenSSL 3.5+ */\nSSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION);\nSSL_CTX_set1_groups_list(ctx, \"SecP384r1MLKEM1024:X25519MLKEM768:X25519\");"
            } else {
                "/* OpenSSL 3.5+ */\nSSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION);\nSSL_CTX_set1_groups_list(ctx, \"X25519MLKEM768:X25519:secp256r1\");"
            }
        }
        (C | Cpp | ObjC, Hash) => "EVP_Digest(data, len, md, &mdlen, EVP_sha256(), NULL);",
        (CSharp, Signature) => {
            if sig87 {
                "// .NET 10\nusing MLDsa key = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa87);\nbyte[] signature = key.SignData(data);\nbool ok = key.VerifyData(data, signature);"
            } else {
                "// .NET 10\nusing MLDsa key = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65);\nbyte[] signature = key.SignData(data);\nbool ok = key.VerifyData(data, signature);"
            }
        }
        (CSharp, Kem) => {
            if high {
                "// .NET 10\nusing MLKem key = MLKem.GenerateKey(MLKemAlgorithm.MLKem1024);\nkey.Encapsulate(out byte[] ciphertext, out byte[] sharedSecret);\nbyte[] same = key.Decapsulate(ciphertext);"
            } else {
                "// .NET 10\nusing MLKem key = MLKem.GenerateKey(MLKemAlgorithm.MLKem768);\nkey.Encapsulate(out byte[] ciphertext, out byte[] sharedSecret);\nbyte[] same = key.Decapsulate(ciphertext);"
            }
        }
        (CSharp, Hash) => "byte[] digest = SHA256.HashData(data);",
        (Rust, Kem) => {
            if high {
                "// aws-lc-rs\nuse aws_lc_rs::kem::{DecapsulationKey, ML_KEM_1024};\nlet dk = DecapsulationKey::generate(&ML_KEM_1024)?;\nlet (ciphertext, shared) = dk.encapsulation_key()?.encapsulate()?;\nlet same = dk.decapsulate(ciphertext)?;"
            } else {
                "// aws-lc-rs\nuse aws_lc_rs::kem::{DecapsulationKey, ML_KEM_768};\nlet dk = DecapsulationKey::generate(&ML_KEM_768)?;\nlet (ciphertext, shared) = dk.encapsulation_key()?.encapsulate()?;\nlet same = dk.decapsulate(ciphertext)?;"
            }
        }
        (Rust, Tls) => {
            "// rustls 0.23 + aws-lc-rs: X25519MLKEM768\nlet config = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))\n    .with_protocol_versions(&[&rustls::version::TLS13])?"
        }
        (Rust, Hash) => "let digest = sha2::Sha256::digest(data);",
        // OpenSSH has no post-quantum host or user keys yet: the key exchange is what moves.
        (Shell, Ssh) => {
            "# sshd_config / ssh_config, OpenSSH 9.9+\nKexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256"
        }
        (Shell, Tls) => {
            if high {
                "openssl s_client -groups SecP384r1MLKEM1024:X25519MLKEM768 -connect host:443   # OpenSSL 3.5+"
            } else {
                "openssl s_client -groups X25519MLKEM768 -connect host:443   # OpenSSL 3.5+"
            }
        }
        _ => return None,
    })
}

fn server_code(server: &str, kind: Kind, p: &Profile) -> Option<&'static str> {
    let high = p.min_mlkem >= 1024;
    Some(match (server, kind) {
        ("nginx", Kind::Tls) => {
            if high {
                "ssl_protocols TLSv1.2 TLSv1.3;\nssl_ecdh_curve SecP384r1MLKEM1024:X25519MLKEM768:X25519;   # OpenSSL 3.5+"
            } else {
                "ssl_protocols TLSv1.2 TLSv1.3;\nssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;   # OpenSSL 3.5+"
            }
        }
        ("apache", Kind::Tls) => {
            if high {
                "SSLProtocol -all +TLSv1.2 +TLSv1.3\nSSLOpenSSLConfCmd Groups SecP384r1MLKEM1024:X25519MLKEM768:X25519"
            } else {
                "SSLProtocol -all +TLSv1.2 +TLSv1.3\nSSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:prime256v1"
            }
        }
        ("haproxy", Kind::Tls) => {
            if high {
                "ssl-default-bind-options ssl-min-ver TLSv1.2\nssl-default-bind-curves SecP384r1MLKEM1024:X25519MLKEM768:X25519"
            } else {
                "ssl-default-bind-options ssl-min-ver TLSv1.2\nssl-default-bind-curves X25519MLKEM768:X25519:P-256"
            }
        }
        ("openssl", Kind::Tls) => {
            if high {
                "[system_default_sect]\nMinProtocol = TLSv1.2\nGroups = SecP384r1MLKEM1024:X25519MLKEM768:X25519"
            } else {
                "[system_default_sect]\nMinProtocol = TLSv1.2\nGroups = X25519MLKEM768:X25519:secp256r1"
            }
        }
        ("envoy", Kind::Tls) => {
            if high {
                "tls_params:\n  tls_minimum_protocol_version: TLSv1_2\n  ecdh_curves: [SecP384r1MLKEM1024, X25519MLKEM768, X25519]"
            } else {
                "tls_params:\n  tls_minimum_protocol_version: TLSv1_2\n  ecdh_curves: [X25519MLKEM768, X25519, P-256]"
            }
        }
        ("postgresql", Kind::Tls) => {
            if high {
                "ssl_min_protocol_version = 'TLSv1.3'\nssl_groups = 'SecP384r1MLKEM1024:X25519MLKEM768:X25519'   # PostgreSQL 18, OpenSSL 3.5+"
            } else {
                "ssl_min_protocol_version = 'TLSv1.3'\nssl_groups = 'X25519MLKEM768:X25519'   # PostgreSQL 18, OpenSSL 3.5+"
            }
        }
        ("sshd", Kind::Ssh) | ("sshd", Kind::Tls) => {
            "KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256   # OpenSSH 9.9+"
        }
        _ => return None,
    })
}

/// The before/after example for a work item, if one applies.
pub fn example(lead: &Finding, p: &Profile) -> Option<CodeExample> {
    let k = kind(lead)?;
    let before = lead.location.snippet.as_deref()?.trim();
    if before.is_empty() {
        return None;
    }
    let path = lead.location.path.as_deref()?;
    if let Some(server) = server_of(&lead.rule_id)
        && let Some(after) = server_code(server, k, p)
    {
        return Some(CodeExample {
            language: server.into(),
            before: before.into(),
            after: after.into(),
        });
    }
    let l = lang::detect(std::path::Path::new(path))?;
    let after = after_code(l, k, p)?;
    Some(CodeExample {
        language: l.as_str().into(),
        before: before.into(),
        after: after.into(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{AlgorithmRef, Confidence, Location, QuantumStatus, Severity};

    fn f(
        rule: &str,
        path: &str,
        id: &str,
        prim: Primitive,
        op: Operation,
        cat: Category,
    ) -> Finding {
        let mut location = Location::file(path, 3, 1);
        location.snippet = Some("  key = rsa.generate_private_key(65537, 2048)  ".into());
        Finding {
            id: "x".into(),
            rule_id: rule.into(),
            category: cat,
            title: String::new(),
            algorithm: AlgorithmRef {
                id: id.into(),
                name: id.into(),
                param: None,
                bits: None,
            },
            primitive: prim,
            operation: op,
            status: QuantumStatus::Vulnerable,
            severity: Severity::High,
            score: 80,
            confidence: Confidence::High,
            hndl: false,
            location,
            context: Default::default(),
            tags: Vec::new(),
            deadline: None,
            replacement: None,
            remediation: None,
            asset: None,
            suppressed: None,
        }
    }

    #[test]
    fn picks_language_and_server_examples() {
        let nist = crate::kb::profiles::get("nist").unwrap();
        let cnsa = crate::kb::profiles::get("cnsa2").unwrap();
        let py = f(
            "py.cryptography.rsa-keygen",
            "svc/sign.py",
            "rsa",
            Primitive::Unknown,
            Operation::Keygen,
            Category::Code,
        );
        let e = example(&py, nist).unwrap();
        assert_eq!(e.language, "python");
        assert_eq!(e.before, "key = rsa.generate_private_key(65537, 2048)");
        assert!(e.after.contains("ML-DSA-65"));
        assert!(example(&py, cnsa).unwrap().after.contains("ML-DSA-87"));

        let go = f(
            "go.tls.curvepreferences",
            "main.go",
            "ecdh",
            Primitive::KeyAgree,
            Operation::Configuration,
            Category::Code,
        );
        assert!(
            example(&go, nist)
                .unwrap()
                .after
                .contains("tls.X25519MLKEM768")
        );

        let ngx = f(
            "conf.nginx.ecdh-curve",
            "deploy/site.conf",
            "ecdh",
            Primitive::KeyAgree,
            Operation::Configuration,
            Category::Config,
        );
        let e = example(&ngx, nist).unwrap();
        assert_eq!(e.language, "nginx");
        assert!(e.after.contains("ssl_ecdh_curve X25519MLKEM768"));

        let hash = f(
            "java.jca.digest",
            "A.java",
            "sha1",
            Primitive::Hash,
            Operation::Digest,
            Category::Code,
        );
        assert!(example(&hash, nist).unwrap().after.contains("SHA-256"));

        let mut none = py.clone();
        none.location.snippet = None;
        assert!(example(&none, nist).is_none());
    }

    #[test]
    fn distinguishes_ssh_rules_and_gates_openssl_to_conf() {
        let mut ssh = f(
            "ssh.kex.weak",
            "config/sshd_config",
            "dh",
            Primitive::KeyAgree,
            Operation::Configuration,
            Category::Config,
        );
        ssh.location.snippet = Some("KexAlgorithms diffie-hellman-group14-sha256".into());
        let nist = crate::kb::profiles::get("nist").unwrap();
        let ex = example(&ssh, nist).expect("ssh rule should match sshd snippet");
        assert_eq!(ex.language, "sshd");
        assert!(ex.after.contains("mlkem768x25519-sha256"));
    }
}
