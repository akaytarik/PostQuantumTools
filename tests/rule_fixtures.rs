//! Every fixture under tests/fixtures/rules must resolve all algorithm captures,
//! and the expected rules must fire.

use pqtools::i18n::Lang;
use pqtools::scan::{lang, rules::RuleSet, source};
use std::collections::BTreeSet;
use std::path::Path;

fn scan_fixtures() -> (Vec<pqtools::model::Finding>, Vec<(String, String)>) {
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
