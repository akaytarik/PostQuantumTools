//! Every fixture under tests/fixtures/rules must resolve all algorithm captures,
//! and the expected rules must fire.

use pqtools::i18n::Lang;
use pqtools::scan::{lang, rules::RuleSet, source};
use std::collections::BTreeSet;
use std::path::Path;

fn scan_fixtures() -> (
    Vec<pqtools::model::Finding>,
    Vec<pqtools::model::UnresolvedToken>,
) {
    let rules = RuleSet::load(&[] as &[&str]).unwrap();
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/rules");
    let mut findings = Vec::new();
    let mut unresolved = Vec::new();
    let mut entries: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .collect();
    entries.sort();
    for p in entries {
        let Some(l) = lang::detect(&p) else { continue };
        let text = std::fs::read_to_string(&p).unwrap();
        let name = p.file_name().unwrap().to_string_lossy().to_string();
        let r = source::scan_text(&rules, l, &name, &text, Lang::En);
        findings.extend(r.findings);
        unresolved.extend(r.unresolved);
    }
    (findings, unresolved)
}

#[test]
fn fixtures_resolve_and_fire() {
    let (findings, unresolved) = scan_fixtures();
    if std::env::var("PQTOOLS_DUMP").is_ok() {
        for f in &findings {
            eprintln!(
                "{:<40} {:<24} {:<10} {:<12} {}:{} {}{}",
                f.rule_id,
                f.algorithm.name,
                f.status.as_str(),
                f.primitive.as_str(),
                f.location.path.as_deref().unwrap_or(""),
                f.location.line.unwrap_or(0),
                f.title,
                if f.suppressed.is_some() {
                    " [suppressed]"
                } else {
                    ""
                }
            );
        }
    }
    assert!(
        unresolved.is_empty(),
        "unresolved algorithm tokens: {unresolved:?}"
    );
    let fired: BTreeSet<&str> = findings.iter().map(|f| f.rule_id.as_str()).collect();
    let expected = [
        "py.cryptography.rsa-keygen",
        "py.hashlib.weak",
        "java.jca.keypairgenerator",
        "go.tls.curvepreferences",
        "go.mlkem",
        "js.node.generatekeypair",
        "c.openssl.groups",
        "c.liboqs",
        "cs.rsa.create",
        "rs.rustls.kx",
        "php.openssl.pkey-new",
        "rb.openssl.rsa",
        "swift.cryptokit.signing",
        "ex.crypto.generate-key",
        "sh.ssh-keygen",
        "tf.tls.private-key",
        "tf.aws.lb-ssl-policy",
        "k8s.cert-manager.private-key",
        "generic.ssh-public-key",
    ];
    let missing: Vec<_> = expected.iter().filter(|e| !fired.contains(**e)).collect();
    assert!(missing.is_empty(), "rules did not fire: {missing:?}");
}

#[test]
fn inline_ignore_and_hash_split() {
    let (findings, _) = scan_fixtures();
    let ignored = findings
        .iter()
        .find(|f| f.rule_id == "py.cryptography.rsa-keygen" && f.algorithm.bits == Some(1024))
        .expect("RSA-1024 finding");
    assert!(ignored.suppressed.is_some());
    assert!(
        findings
            .iter()
            .any(|f| f.rule_id.ends_with("#hash") && f.algorithm.id == "sha1")
    );
    // PQ-positive findings are not flagged for action
    let pq = findings.iter().find(|f| f.rule_id == "go.mlkem").unwrap();
    assert!(!pq.status.needs_action(), "{pq:?}");
    // a PQ-enabled ELB policy is not reported
    assert!(
        !findings
            .iter()
            .any(|f| f.rule_id == "tf.aws.lb-ssl-policy" && f.location.line == Some(11))
    );
}

#[test]
fn key_and_certificate_fixtures() {
    use pqtools::scan::{ScanOptions, run};
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/keys");
    let opts = ScanOptions {
        targets: vec![dir],
        ..Default::default()
    };
    let r = run(&opts).unwrap();
    let has = |rule: &str, alg: &str| {
        r.findings
            .iter()
            .any(|f| f.rule_id == rule && f.algorithm.name == alg)
    };
    assert!(has("key.parameters", "DH-1024"));
    assert!(has("keystore.pkcs12.legacy-pbe", "RC2"));
    assert!(has("cert.signature#hash", "SHA-1"));
    assert!(has("key.public", "RSA-3072"), "OpenPGP RSA key");
    assert!(has("key.public", "RSA-2048"), "authorized_keys / PKCS#1");
    assert!(has("key.private", "EC P-256"));
    assert!(has("key.private", "Ed25519"), "OpenSSH private key");
    assert!(has("cert.request", "EC P-256"));
    assert!(
        r.certificates
            .iter()
            .any(|c| c.format == "jks" && c.signature_hash.as_deref() == Some("sha1"))
    );
    assert!(r.certificates.iter().any(|c| c.format == "der"));
    assert!(r.issues.is_empty(), "{:?}", r.issues);
}

#[test]
fn config_fixtures() {
    use pqtools::scan::{ScanOptions, run};
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/config");
    let r = run(&ScanOptions {
        targets: vec![dir],
        ..Default::default()
    })
    .unwrap();
    let at = |rule: &str, path: &str, line: usize| {
        r.findings.iter().any(|f| {
            f.rule_id == rule
                && f.location.path.as_deref() == Some(path)
                && f.location.line == Some(line)
        })
    };
    assert!(at("conf.nginx.ecdh-curve", "nginx.conf", 4));
    assert!(at("conf.nginx.protocols-legacy", "nginx.conf", 3));
    assert!(
        !at("conf.nginx.protocols-legacy", "nginx.conf", 10),
        "TLSv1.3 is not TLSv1"
    );
    assert!(at("conf.pq-group-enabled", "nginx.conf", 11));
    assert!(at("conf.ciphers.static-rsa", "nginx.conf", 5));
    assert!(at("ssh.kex.no-pq", "sshd_config", 4));
    assert!(at("ssh.kex.pq", "sshd_config.d/10-pq.conf", 1));
    assert!(at("wireguard.peer-no-psk", "wg0.conf", 5));
    assert!(at("wireguard.peer-psk", "wg0.conf", 9));
    assert!(at("ipsec.ke.weak-group", "swanctl.conf", 3));
    assert!(at("ipsec.ke.pq", "swanctl.conf", 6));
    assert!(at("conf.openssl.default-bits", "openssl.cnf", 2));
    assert!(at("conf.openvpn.tls-groups", "client.ovpn", 4));
    assert!(at("conf.spring.ssl-protocols", "application.properties", 1));
    // Databases, brokers, search and mail servers.
    assert!(at("conf.postgresql.min-protocol", "postgresql.conf", 3));
    assert!(at("conf.postgresql.groups", "postgresql.conf", 4));
    assert!(at("conf.postgresql.password-md5", "postgresql.conf", 6));
    assert!(
        !r.findings.iter().any(|f| f.rule_id == "conf.ciphers.legacy"
            && f.location.path.as_deref() == Some("postgresql.conf")),
        "+3DES only re-orders the list; it does not enable 3DES"
    );
    assert!(at("conf.postgresql.hba-md5", "pg_hba.conf", 4));
    assert!(!at("conf.postgresql.hba-md5", "pg_hba.conf", 3));
    assert!(at("conf.mysql.tls-version", "my.cnf", 2));
    assert!(at("conf.mysql.native-password", "my.cnf", 3));
    assert!(at("conf.ciphers.legacy", "my.cnf", 4));
    assert!(at("conf.kafka.ssl-protocols", "server.properties", 2));
    assert!(at(
        "conf.elasticsearch.ssl-protocols",
        "elasticsearch.yml",
        2
    ));
    assert!(at("conf.dovecot.min-protocol", "dovecot.conf", 2));
    assert!(at("conf.dovecot.curves", "dovecot.conf", 3));
    assert!(at("conf.ciphers.legacy", "dovecot.conf", 4));
}

#[test]
fn dependency_fixtures() {
    use pqtools::scan::{ScanOptions, run};
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/deps");
    let r = run(&ScanOptions {
        targets: vec![dir],
        ..Default::default()
    })
    .unwrap();
    let at = |rule: &str, path: &str, line: usize| {
        r.findings.iter().any(|f| {
            f.rule_id == rule
                && f.location.path.as_deref() == Some(path)
                && f.location.line == Some(line)
        })
    };
    assert!(at("dep.runtime-outdated", "go.mod", 3));
    assert!(at("dep.runtime-outdated", "package.json", 3));
    assert!(at("dep.runtime-outdated", "svc/pom.xml", 3));
    assert!(at("dep.runtime-pq", "Dockerfile", 1));
    assert!(at("dep.runtime-outdated", "Dockerfile", 3), "OpenSSL 3.0");
    assert!(at("dep.library-upgrade", "svc/pom.xml", 9));
    assert!(at("dep.library", "package.json", 6));
    assert!(at("dep.library-pq", "go.mod", 7));
    assert!(
        r.libraries
            .iter()
            .any(|l| l.purl.as_deref() == Some("pkg:npm/node-forge@1.3.1"))
    );
}

#[test]
fn lockfile_fixtures() {
    use pqtools::scan::{ScanOptions, run};
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/lockfiles");
    let r = run(&ScanOptions {
        targets: vec![dir],
        ..Default::default()
    })
    .unwrap();
    let find = |rule: &str, path: &str| {
        r.findings
            .iter()
            .filter(|f| f.rule_id == rule && f.location.path.as_deref() == Some(path))
            .collect::<Vec<_>>()
    };
    // Manifest + lockfile: one finding, from the lockfile, with its resolved version.
    let forge = find("dep.library", "package-lock.json");
    assert_eq!(forge.len(), 1, "{:?}", r.findings);
    assert_eq!(forge[0].context["version"], "1.3.1");
    assert_eq!(forge[0].context["declared_in"], "package.json:4");
    assert!(
        r.findings
            .iter()
            .all(|f| f.location.path.as_deref() != Some("package.json"))
    );
    assert_eq!(
        r.libraries
            .iter()
            .filter(|l| l.id == "npm:node-forge")
            .count(),
        1
    );
    // Round 3 Kyber is weak, not post-quantum ready.
    let kyber = find("dep.library-prestandard", "package-lock.json");
    assert_eq!(kyber.len(), 1);
    assert_eq!(kyber[0].status, pqtools::model::QuantumStatus::Weak);
    // Cargo.lock: rustls below 0.23.22 needs an upgrade; aws-lc-rs 1.13 is ready.
    assert_eq!(find("dep.library-upgrade", "Cargo.lock").len(), 1);
    assert_eq!(find("dep.library-pq", "Cargo.lock").len(), 1);
    // C/C++: OpenSSL 3.0 (upgrade), libsodium (classical), wolfSSL 5.7.4 (ready).
    assert_eq!(
        find("dep.library-upgrade", "native/CMakeLists.txt").len(),
        1
    );
    assert_eq!(find("dep.library", "native/CMakeLists.txt").len(), 1);
    assert_eq!(find("dep.library-pq", "native/conanfile.txt").len(), 1);
    // Dockerfile: system OpenSSL of each base image.
    let outdated = find("dep.runtime-outdated", "Dockerfile");
    assert_eq!(outdated.len(), 1);
    assert_eq!(outdated[0].location.line, Some(1));
    assert!(outdated[0].title.contains("python:3.12-slim-bookworm"));
    assert_eq!(
        find("dep.runtime-pq", "Dockerfile")[0].location.line,
        Some(3)
    );
    assert_eq!(
        find("dep.base-image-unpinned", "Dockerfile")[0]
            .location
            .line,
        Some(2)
    );
}

#[test]
fn keystore_and_archive_fixtures() {
    use pqtools::scan::{ScanOptions, Secret, run};
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let scan = |password: Option<&str>| {
        run(&ScanOptions {
            targets: vec![root.join("keystores"), root.join("archives")],
            keystore_password: password.map(|p| Secret(p.into())),
            ..Default::default()
        })
        .unwrap()
    };
    let r = scan(None);
    let has = |r: &pqtools::model::ScanReport, rule: &str, file: &str, alg: &str| {
        r.findings.iter().any(|f| {
            f.rule_id == rule
                && f.location
                    .path
                    .as_deref()
                    .is_some_and(|p| p.ends_with(file))
                && f.algorithm.name == alg
        })
    };
    // X.509 details: DSA/DH sizes from SPKI parameters, RSASSA-PSS hash, expiry.
    assert!(has(&r, "key.public", "dsa-2048.pub.pem", "DSA-2048"));
    assert!(has(&r, "key.public", "dh-2048.pub.pem", "DH-2048"));
    let pss = r
        .certificates
        .iter()
        .find(|c| c.subject == "CN=pss.example.com" && c.format == "pem")
        .unwrap();
    assert_eq!(pss.signature_hash.as_deref(), Some("sha256"));
    assert!(!pss.expired);
    assert!(has(&r, "cert.expired", "expired.crt", "EC P-256"));
    let expired = r
        .findings
        .iter()
        .find(|f| f.rule_id == "cert.expired")
        .unwrap();
    assert_eq!(expired.severity, pqtools::model::Severity::Info);
    // PKCS#7 chains, DER and PEM.
    assert!(has(&r, "cert.public-key", "chain.p7b", "RSA-2048"));
    assert!(has(&r, "cert.public-key", "chain.p7b", "EC P-256"));
    assert!(has(&r, "cert.public-key", "chain-pem.p7c", "RSA-2048"));
    // Binary OpenPGP.
    assert!(has(&r, "key.public", "pgp-rsa.gpg", "RSA-3072"));
    // JSON Web Key Set: real RSA size, curves, PQ and secret keys; no duplicate text-rule hits.
    for (rule, alg) in [
        ("key.public", "RSA-2048"),
        ("key.public", "ECDSA P-256"),
        ("key.public", "Ed25519"),
        ("key.public", "ML-DSA-65"),
        ("key.secret", "HMAC-SHA-256"),
    ] {
        assert!(has(&r, rule, "jwks.json", alg), "{rule} {alg}");
    }
    assert!(
        r.findings
            .iter()
            .all(|f| !f.rule_id.starts_with("generic.jo") && !f.rule_id.starts_with("generic.jwk"))
    );
    let jwk = r
        .findings
        .iter()
        .find(|f| {
            f.algorithm.name == "RSA-2048" && f.context.get("format").is_some_and(|v| v == "jwk")
        })
        .unwrap();
    assert_eq!(jwk.context["kid"], "rsa-2048");
    assert_eq!(jwk.location.line, Some(4));
    // Signed archives: JAR signature block (PKCS#7) and APK v2 signing block.
    assert!(has(&r, "cert.public-key", "signed.jar", "RSA-2048"));
    assert!(has(&r, "cms.signer", "signed.jar", "RSA"));
    let apk = r
        .findings
        .iter()
        .find(|f| {
            f.location
                .path
                .as_deref()
                .is_some_and(|p| p.ends_with("app.apk"))
        })
        .unwrap();
    assert_eq!(
        apk.location.snippet.as_deref(),
        Some("APK Signing Block (apk-v2)")
    );
    // PKCS#12 without a password: unencrypted bags are read, encrypted ones are not.
    assert!(has(&r, "cert.public-key", "plain-certs.p12", "RSA-2048"));
    assert!(!has(&r, "cert.public-key", "modern-aes.p12", "RSA-2048"));
    assert!(has(
        &r,
        "keystore.pkcs12.legacy-pbe",
        "legacy-rc2.p12",
        "RC2"
    ));
    let locked = r
        .keys
        .iter()
        .filter(|k| {
            k.kind == "keystore"
                && k.comment
                    .as_deref()
                    .is_some_and(|c| c.contains("--keystore-password"))
        })
        .count();
    assert_eq!(locked, 2);
    // With the password: PBES2/AES-256 and legacy RC2-40 + 3DES contents.
    let r = scan(Some("changeit"));
    assert!(has(&r, "cert.public-key", "modern-aes.p12", "RSA-2048"));
    assert!(has(&r, "key.private", "modern-aes.p12", "RSA-2048"));
    assert!(has(&r, "cert.public-key", "legacy-rc2.p12", "EC P-256"));
    assert!(has(&r, "key.private", "legacy-rc2.p12", "EC P-256"));
    assert!(r.issues.is_empty(), "{:?}", r.issues);
    // A wrong password is reported, not guessed around.
    let r = scan(Some("wrong"));
    assert!(!has(&r, "key.private", "modern-aes.p12", "RSA-2048"));
    assert_eq!(r.issues.len(), 2, "{:?}", r.issues);
}

/// Representative texts for the open parts of a capture group (`\w+`, `\d*`).
const FILLS: &[&str] = &[
    "256",
    "768",
    "1024",
    "65",
    "3",
    "2048",
    "256r1",
    "l1",
    "348864",
    "640_aes",
    "sha2_128f_simple",
    "SHA256",
    "MD5",
    "SHA",
    "RC4-MD5",
    "AES_128_GCM_SHA256",
    "3DES_EDE_CBC_SHA",
    "P256_SHA256",
    "ML_DSA_65",
    "OAEP_2048_SHA256",
    "OAEPSHA256",
    "MessageX962SHA256",
    "CofactorX963SHA256AESGCM",
    "A256KW",
];

/// Every literal an `{alg}` (or `hash`) group can capture must resolve; for open
/// groups at least one representative filling must match the group and resolve.
#[test]
fn every_rule_capture_resolves() {
    use pqtools::kb::kb;
    use pqtools::scan::samples::group_samples;
    let rules = RuleSet::load(&[] as &[&str]).unwrap();
    let mut bad = Vec::new();
    let mut checked = 0usize;
    for r in &rules.rules {
        if r.algorithm != "{alg}" {
            assert!(
                kb().get(&r.algorithm).is_some(),
                "{}: unknown algorithm '{}'",
                r.id,
                r.algorithm
            );
        }
        for prefix in ["alg", "hash"] {
            if prefix == "alg" && r.algorithm != "{alg}" {
                continue;
            }
            let resolves = |t: &str| {
                if prefix == "alg" {
                    source::resolve_capture(t).is_some()
                } else {
                    kb().resolve(t).is_some()
                }
            };
            let groups = group_samples(r.regex.as_str(), prefix).unwrap();
            if prefix == "alg" {
                assert!(!groups.is_empty(), "{}: no alg capture group", r.id);
            }
            for g in groups {
                let re = regex::RegexBuilder::new(&format!("^(?:{})$", g.regex))
                    .case_insensitive(true)
                    .build()
                    .unwrap();
                assert!(!g.samples.is_empty(), "{} [{}]: no samples", r.id, g.name);
                for s in &g.samples {
                    checked += 1;
                    if s.exact {
                        if !resolves(&s.text) {
                            bad.push(format!("{} [{}] {}", r.id, g.name, s.text));
                        }
                    } else if !FILLS
                        .iter()
                        .map(|f| s.fill(f))
                        .any(|c| re.is_match(&c) && resolves(&c))
                    {
                        bad.push(format!(
                            "{} [{}] {} (no filling resolves)",
                            r.id,
                            g.name,
                            s.fill("…")
                        ));
                    }
                }
            }
        }
    }
    assert!(checked > 500, "only {checked} samples checked");
    assert!(
        bad.is_empty(),
        "captures that do not resolve:\n{}",
        bad.join("\n")
    );
}

#[test]
fn tls_suite_tokens_decompose() {
    let r = source::resolve_capture("TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA").unwrap();
    assert_eq!(r.id, "ecdh");
    assert_eq!(r.extras.len(), 1);
    assert_eq!(r.extras[0].id, "3des");
    let r = source::resolve_capture("TLS_RSA_WITH_RC4_128_MD5").unwrap();
    assert_eq!(r.id, "rsa");
    let ids: Vec<_> = r.extras.iter().map(|e| e.id).collect();
    assert_eq!(ids, vec!["rc4", "md5"]);
    let r = source::resolve_capture("TLS_DH_anon_WITH_AES_128_CBC_SHA").unwrap();
    assert_eq!(r.status, Some(pqtools::model::QuantumStatus::Broken));
    assert!(
        source::resolve_capture("TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384")
            .unwrap()
            .extras
            .is_empty()
    );
    assert!(source::resolve_capture("definitely_not_crypto").is_none());
}

/// Every rule of every built-in pack fires on at least one positive fixture.
#[test]
fn every_rule_has_a_positive_fixture() {
    use pqtools::scan::{ScanOptions, run};
    let rules = RuleSet::load(&[] as &[&str]).unwrap();
    let (mut findings, unresolved) = scan_fixtures();
    assert!(unresolved.is_empty(), "{unresolved:?}");
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/config");
    let r = run(&ScanOptions {
        targets: vec![dir],
        ..Default::default()
    })
    .unwrap();
    assert!(r.unresolved.is_empty(), "{:?}", r.unresolved);
    findings.extend(r.findings);
    let fired: BTreeSet<&str> = findings
        .iter()
        .map(|f| f.rule_id.split('#').next().unwrap_or(""))
        .collect();
    let packs: BTreeSet<&str> = rules.rules.iter().map(|r| r.pack.as_str()).collect();
    assert_eq!(packs.len(), 17, "{packs:?}");
    let missing: Vec<String> = rules
        .rules
        .iter()
        .filter(|r| !fired.contains(r.id.as_str()))
        .map(|r| format!("{} ({})", r.id, r.pack))
        .collect();
    assert!(
        missing.is_empty(),
        "{} of {} rules have no positive fixture:\n{}",
        missing.len(),
        rules.rules.len(),
        missing.join("\n")
    );
}

#[test]
fn decomposed_and_split_rules_report_the_right_algorithm() {
    let (findings, _) = scan_fixtures();
    let has = |rule: &str, alg: &str| {
        findings
            .iter()
            .any(|f| f.rule_id == rule && f.algorithm.id == alg)
    };
    assert!(has("generic.tls-suite", "ecdh"), "suite key exchange");
    assert!(has("generic.tls-suite#cipher", "3des"), "suite bulk cipher");
    assert!(has("ex.crypto.generate-key", "x448"), ":eddh with :x448");
    assert!(has("ex.public-key.generate-ec", "ecc"));
    assert!(has("rb.rbnacl", "x25519"));
    assert!(has("rb.rbnacl.signing", "ed25519"));
    assert!(has("go.circl.hybrid", "x25519mlkem768"));
    assert!(has("js.noble.curves-nist", "ecc"));
    assert!(has("js.noble.pq-hybrid", "x25519mlkem768"));
    assert!(has("sh.gpg", "composite-ml-kem"));
    assert!(has("sh.gpg", "elgamal"));
    assert!(has("tf.gcp.kms-algorithm", "x-wing"));
    assert!(has("ps.new-selfsignedcertificate", "ecdsa"));
    let suite = findings
        .iter()
        .find(|f| f.rule_id == "generic.tls-suite")
        .unwrap();
    assert_eq!(
        suite.context.get("suite").map(String::as_str),
        Some("TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA")
    );
    assert!(
        suite.hndl,
        "ECDHE key exchange is harvest-now-decrypt-later"
    );
}

/// Negative fixtures: lines that look like crypto findings but must not be
/// reported as active, actionable findings (false-positive regressions).
#[test]
fn negative_fixtures_raise_no_active_findings() {
    use pqtools::scan::{ScanOptions, run};
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/negative");
    let r = run(&ScanOptions {
        targets: vec![dir],
        ..Default::default()
    })
    .unwrap();
    let active: Vec<String> = r
        .findings
        .iter()
        .filter(|f| !f.is_suppressed() && f.status.needs_action())
        .map(|f| {
            format!(
                "{} {} {}:{}",
                f.rule_id,
                f.algorithm.name,
                f.location.path.as_deref().unwrap_or(""),
                f.location.line.unwrap_or(0)
            )
        })
        .collect();
    assert!(active.is_empty(), "false positives:\n{}", active.join("\n"));
    assert!(
        !r.findings
            .iter()
            .any(|f| f.rule_id == "conf.openssl.groups"),
        "Groups = wheel is not an OpenSSL group list"
    );
    let suppressed: Vec<_> = r
        .findings
        .iter()
        .filter(|f| f.rule_id == "py.hashlib.weak")
        .collect();
    assert_eq!(suppressed.len(), 2, "{suppressed:?}");
    assert!(
        suppressed
            .iter()
            .all(|f| f.suppressed.as_deref() == Some("usedforsecurity=False"))
    );
}

#[test]
fn rule_logic_fixes() {
    let (findings, _) = scan_fixtures();
    let find = |rule: &'static str| findings.iter().filter(move |f| f.rule_id == rule);
    // ECB is broken; the generic cipher rule stays quiet on that line.
    let ecb = find("java.jca.cipher-ecb").next().expect("ECB finding");
    assert_eq!(ecb.status, pqtools::model::QuantumStatus::Broken);
    let line = ecb.location.line;
    assert!(
        !find("java.jca.cipher")
            .any(|f| f.location.line == line && f.location.path == ecb.location.path)
    );
    let pkcs1 = find("java.jca.rsa-pkcs1").next().expect("PKCS#1 finding");
    assert!(pkcs1.remediation.as_deref().unwrap_or("").contains("OAEP"));
    // Dilithium classes are signatures, not Kyber.
    let dil = find("java.bc.dilithium").next().unwrap();
    assert_eq!(dil.algorithm.id, "dilithium");
    assert_eq!(dil.operation, pqtools::model::Operation::Sign);
    assert!(!find("java.bc.kyber").any(|f| f.location.line == dil.location.line));
    // PKCS1v15 is ambiguous: no harvest-now-decrypt-later flag.
    let p15 = find("py.cryptography.rsa-pkcs1v15").next().unwrap();
    assert_eq!(p15.operation, pqtools::model::Operation::Usage);
    assert!(!p15.hndl);
    // Node createSign: the captured algorithm, or a low-confidence ambiguous finding.
    assert!(find("js.node.sign").any(|f| f.algorithm.id == "ecdsa"));
    let amb = find("js.node.sign-ambiguous").next().unwrap();
    assert_eq!(amb.confidence, pqtools::model::Confidence::Low);
    // HMAC with MD5/SHA-1 is weak (phase out), not broken like the bare hash.
    for rule in [
        "java.jca.mac-weak",
        "py.hmac.weak",
        "js.node.weak-hmac",
        "cs.weak-hmac",
        "php.weak-hmac",
        "ex.crypto.weak-hmac",
    ] {
        let f = find(rule)
            .next()
            .unwrap_or_else(|| panic!("{rule} did not fire"));
        assert_eq!(f.status, pqtools::model::QuantumStatus::Weak, "{rule}");
        assert_eq!(f.primitive, pqtools::model::Primitive::Mac, "{rule}");
        assert!(!f.hndl, "{rule}");
    }
    assert!(find("js.node.weak-hash").all(|f| f.status == pqtools::model::QuantumStatus::Broken));
    // One WebCrypto finding per line.
    let mut lines = BTreeSet::new();
    for f in findings
        .iter()
        .filter(|f| f.rule_id.starts_with("js.webcrypto."))
    {
        assert!(
            lines.insert((
                f.location.path.clone(),
                f.location.line,
                f.algorithm.id.clone()
            )),
            "duplicate WebCrypto finding {f:?}"
        );
    }
}

#[test]
fn encrypted_pkcs8_protection_is_inspected() {
    use pqtools::scan::{ScanOptions, run};
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/keys");
    let r = run(&ScanOptions {
        targets: vec![dir],
        ..Default::default()
    })
    .unwrap();
    let at = |rule: &str, file: &str, alg: &str| {
        r.findings.iter().any(|f| {
            f.rule_id == rule && f.location.path.as_deref() == Some(file) && f.algorithm.id == alg
        })
    };
    assert!(at("key.pkcs8.weak-pbe", "legacy-3des.p8.pem", "3des"));
    assert!(at("key.pkcs8.weak-pbe#hash", "legacy-3des.p8.pem", "sha1"));
    assert!(at("key.pkcs8.weak-pbe", "pbes2-des3-sha1.p8.pem", "3des"));
    assert!(at(
        "key.pkcs8.weak-pbe#hash",
        "pbes2-des3-sha1.p8.pem",
        "sha1"
    ));
    assert!(
        !r.findings
            .iter()
            .any(|f| f.location.path.as_deref() == Some("pbes2-aes256.p8.pem")),
        "PBES2 with AES-256 and HMAC-SHA256 is fine"
    );
    let aes = r
        .keys
        .iter()
        .find(|k| k.locations[0].path.as_deref() == Some("pbes2-aes256.p8.pem"))
        .unwrap();
    assert!(aes.encrypted);
    assert_eq!(
        aes.protection.as_ref().map(|a| a.name.as_str()),
        Some("AES-256")
    );
}

#[test]
fn inline_ignore_in_keys_config_and_deps() {
    use pqtools::scan::{ScanOptions, run};
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/suppress");
    let r = run(&ScanOptions {
        targets: vec![dir],
        ..Default::default()
    })
    .unwrap();
    let get = |rule: &str, file: &str| {
        r.findings
            .iter()
            .find(|f| f.rule_id == rule && f.location.path.as_deref() == Some(file))
            .unwrap_or_else(|| panic!("{rule} in {file}: {:#?}", r.findings))
    };
    assert_eq!(
        get("ssh.kex.no-pq", "sshd_config").suppressed.as_deref(),
        Some("inline")
    );
    assert_eq!(
        get("key.public", "ignored.pem").suppressed.as_deref(),
        Some("inline")
    );
    assert_eq!(
        get("dep.library", "requirements.txt").suppressed.as_deref(),
        Some("inline")
    );
    // A PEM block with escaped newlines keeps the line of the source string.
    let embedded = get("key.public", "embedded_key.py");
    assert_eq!(embedded.location.line, Some(5));
    assert!(embedded.suppressed.is_none());
    assert!(
        embedded
            .location
            .snippet
            .as_deref()
            .unwrap_or("")
            .starts_with("VERIFY_KEY = ")
    );
}

/// Windows checkouts get CRLF line ends: every fixture must give the same
/// findings, at the same lines and columns, with `\r\n` as with `\n`.
#[test]
fn crlf_files_give_the_same_findings() {
    let rules = RuleSet::load(&[] as &[&str]).unwrap();
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/rules");
    let key = |f: &pqtools::model::Finding| {
        (
            f.rule_id.clone(),
            f.algorithm.name.clone(),
            f.location.line,
            f.location.column,
            f.location.snippet.clone(),
        )
    };
    let mut differ = Vec::new();
    for e in std::fs::read_dir(&dir).unwrap().flatten() {
        let p = e.path();
        let Some(l) = lang::detect(&p) else { continue };
        let lf = std::fs::read_to_string(&p).unwrap().replace("\r\n", "\n");
        let crlf = lf.replace('\n', "\r\n");
        let name = p.file_name().unwrap().to_string_lossy().to_string();
        let a: BTreeSet<_> = source::scan_text(&rules, l, &name, &lf, Lang::En)
            .findings
            .iter()
            .map(key)
            .collect();
        let b: BTreeSet<_> = source::scan_text(&rules, l, &name, &crlf, Lang::En)
            .findings
            .iter()
            .map(key)
            .collect();
        if a != b {
            differ.push((
                name,
                a.difference(&b).cloned().collect::<Vec<_>>(),
                b.difference(&a).cloned().collect::<Vec<_>>(),
            ));
        }
    }
    assert!(differ.is_empty(), "LF vs CRLF differ: {differ:#?}");
}
