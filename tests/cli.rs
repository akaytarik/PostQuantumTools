//! End-to-end tests of the `pqtools` binary against examples/vulnerable-app.

use std::path::{Path, PathBuf};
use std::process::Command;

fn bin() -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_pqtools"));
    c.env("PQTOOLS_TODAY", "2026-12-08")
        .env_remove("PQTOOLS_LANG")
        .env("LANG", "C")
        .env("NO_COLOR", "1")
        .current_dir(env!("CARGO_MANIFEST_DIR"));
    c
}

fn example() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/vulnerable-app")
}

fn json(p: &Path) -> serde_json::Value {
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}

#[test]
fn scan_example_app_all_formats() {
    let dir = tempfile::tempdir().unwrap();
    let out = |n: &str| dir.path().join(n);
    let st = bin()
        .arg("scan")
        .arg(example())
        .args(["-q", "-o"])
        .arg(out("r.json"))
        .arg("-o")
        .arg(out("r.html"))
        .arg("-o")
        .arg(out("r.cdx.json"))
        .arg("-o")
        .arg(out("r.sarif"))
        .arg("-o")
        .arg(out("r.md"))
        .arg("-o")
        .arg(out("r.csv"))
        .status()
        .unwrap();
    // examples/vulnerable-app/.pqtools.toml sets fail_on = "high".
    assert_eq!(st.code(), Some(1));
    let r = json(&out("r.json"));
    let rules: Vec<&str> = r["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["rule_id"].as_str().unwrap())
        .collect();
    for want in [
        "py.cryptography.ecdh",
        "py.cryptography.rsa-keygen",
        "java.jca.signature",
        "js.node.ecdh",
        "conf.nginx.ecdh-curve",
        "conf.ciphers.static-rsa",
        "tf.tls.private-key",
        "cert.public-key",
        "dep.runtime-outdated",
        "dep.library-upgrade",
    ] {
        assert!(rules.contains(&want), "missing {want}");
    }
    // Policy ignore from the example config.
    assert!(r["findings"].as_array().unwrap().iter().any(|f| {
        f["suppressed"]
            .as_str()
            .is_some_and(|s| s.starts_with("policy"))
    }));
    assert_eq!(json(&out("r.cdx.json"))["specVersion"], "1.6");
    assert_eq!(json(&out("r.sarif"))["version"], "2.1.0");
    let html = std::fs::read_to_string(out("r.html")).unwrap();
    assert!(html.contains("Migration plan") && html.ends_with("</html>\n"));
    assert!(
        std::fs::read_to_string(out("r.csv"))
            .unwrap()
            .starts_with("id,")
    );
}

#[test]
fn plan_diff_and_baseline() {
    let dir = tempfile::tempdir().unwrap();
    let report = dir.path().join("r.json");
    bin()
        .arg("scan")
        .arg(example())
        .args(["-q", "--fail-on", "never", "-o"])
        .arg(&report)
        .status()
        .unwrap();

    let plan = bin()
        .args(["--lang", "tr", "plan", "-f", "json"])
        .arg(&report)
        .output()
        .unwrap();
    assert!(plan.status.success());
    let p: serde_json::Value = serde_json::from_slice(&plan.stdout).unwrap();
    assert_eq!(p["waves"][0]["id"], "broken");
    assert!(p["waves"][0]["title"].as_str().unwrap().contains("Kırık"));

    let diff = bin()
        .args(["diff", "--fail-on", "low"])
        .arg(&report)
        .arg(&report)
        .output()
        .unwrap();
    assert!(diff.status.success());
    assert!(String::from_utf8_lossy(&diff.stdout).contains("New: 0"));

    let base = bin()
        .arg("scan")
        .arg(example())
        .args(["-q", "--fail-on", "low", "--baseline"])
        .arg(&report)
        .output()
        .unwrap();
    assert_eq!(
        base.status.code(),
        Some(0),
        "baseline should suppress everything"
    );
}

#[test]
fn turkish_console_and_errors() {
    let o = bin()
        .args(["--lang", "tr", "scan", "--no-config", "--fail-on", "never"])
        .arg(example())
        .output()
        .unwrap();
    assert!(o.status.success());
    let s = String::from_utf8_lossy(&o.stdout);
    assert!(s.contains("Post-Kuantum Hazırlık Raporu"), "{s}");
    let bad = bin()
        .args(["scan", "--format", "pdf", "."])
        .output()
        .unwrap();
    assert_eq!(bad.status.code(), Some(2));
}

#[test]
fn debug_unresolved_reports_dropped_captures() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("rules.toml"),
        r#"
[[rule]]
id = "custom.cipher"
languages = ["python"]
pattern = '''use_cipher\("(?P<alg>\w+)"\)'''
algorithm = "{alg}"
operation = "encrypt"
"#,
    )
    .unwrap();
    let src = dir.path().join("src");
    std::fs::create_dir(&src).unwrap();
    std::fs::write(
        src.join("app.py"),
        "use_cipher(\"AES256\")\nuse_cipher(\"Frobnicate9\")\n",
    )
    .unwrap();
    let run = |flag: Option<&str>| {
        let mut c = bin();
        c.arg("scan")
            .arg(&src)
            .args(["--no-config", "-q", "--fail-on", "never", "--rules"])
            .arg(dir.path().join("rules.toml"));
        if let Some(f) = flag {
            c.arg(f);
        }
        c.output().unwrap()
    };
    let quiet = run(None);
    assert!(!String::from_utf8_lossy(&quiet.stderr).contains("Frobnicate9"));
    for flag in ["--debug-unresolved", "-v"] {
        let o = run(Some(flag));
        let err = String::from_utf8_lossy(&o.stderr);
        assert!(
            err.contains("app.py:2: rule custom.cipher captured 'Frobnicate9'"),
            "{err}"
        );
        assert!(err.contains("1 unresolved algorithm capture(s)"), "{err}");
    }
}
