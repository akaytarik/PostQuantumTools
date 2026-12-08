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

fn categories(plan: &serde_json::Value) -> std::collections::BTreeSet<String> {
    plan["waves"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|w| w["items"].as_array().unwrap().iter())
        .map(|i| i["category"].as_str().unwrap().to_string())
        .collect()
}

#[test]
fn report_keeps_scores_unless_reassessed() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = dir.path().join("pq.toml");
    std::fs::write(
        &cfg,
        "[risk]\ncrqc_year = 2030\nmigration_years = 4\n\n[[policy.ignore]]\nrule = \"py.hashlib\"\nreason = \"cache keys\"\n",
    )
    .unwrap();
    let report = dir.path().join("r.json");
    let st = bin()
        .arg("scan")
        .arg(example())
        .args(["-q", "--fail-on", "never", "--config"])
        .arg(&cfg)
        .arg("-o")
        .arg(&report)
        .status()
        .unwrap();
    assert!(st.success());
    let original = json(&report);
    assert_eq!(original["scan"]["risk"]["crqc_year"], 2030);
    let policy = |r: &serde_json::Value| {
        r["findings"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|f| {
                f["suppressed"]
                    .as_str()
                    .is_some_and(|s| s.starts_with("policy:"))
            })
            .count()
    };
    assert!(policy(&original) > 0);

    // Plain re-rendering keeps findings, scores and suppressions untouched.
    let out = dir.path().join("same.json");
    bin()
        .arg("report")
        .arg(&report)
        .args(["-q", "-o"])
        .arg(&out)
        .status()
        .unwrap();
    let same = json(&out);
    assert_eq!(same["findings"], original["findings"]);
    assert_eq!(same["summary"], original["summary"]);

    // --profile re-assesses but keeps the recorded risk settings and policy.
    let out = dir.path().join("cnsa2.json");
    bin()
        .arg("report")
        .arg(&report)
        .args(["-q", "--profile", "cnsa2", "-o"])
        .arg(&out)
        .status()
        .unwrap();
    let re = json(&out);
    assert_eq!(re["scan"]["profile"], "cnsa2");
    assert_eq!(re["scan"]["risk"]["crqc_year"], 2030);
    assert_eq!(re["scan"]["risk"]["migration_years"], 4);
    assert_eq!(policy(&re), policy(&original));

    // --config re-assesses with that file's settings and policy.
    let other = dir.path().join("other.toml");
    std::fs::write(&other, "[risk]\ncrqc_year = 2035\n").unwrap();
    let out = dir.path().join("other.json");
    bin()
        .arg("report")
        .arg(&report)
        .args(["-q", "--config"])
        .arg(&other)
        .arg("-o")
        .arg(&out)
        .status()
        .unwrap();
    let re = json(&out);
    assert_eq!(re["scan"]["risk"]["crqc_year"], 2035);
    assert_eq!(policy(&re), 0);
}

#[test]
fn probe_loads_configuration() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = dir.path().join("pq.toml");
    std::fs::write(&cfg, "[risk]\ncrqc_year = 2031\nprofile = \"cnsa2\"\n").unwrap();
    let run = |extra: &[&str]| {
        bin()
            .args([
                "probe",
                "tls",
                "127.0.0.1:1",
                "--timeout",
                "1",
                "-f",
                "json",
            ])
            .args(extra)
            .current_dir(dir.path())
            .output()
            .unwrap()
    };
    let o = run(&["--config", cfg.to_str().unwrap()]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(String::from_utf8_lossy(&o.stderr).contains("authorised to test"));
    let r: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(r["scan"]["risk"]["crqc_year"], 2031);
    assert_eq!(r["scan"]["profile"], "cnsa2");

    // Discovered from the working directory, and ignored with --no-config.
    std::fs::copy(&cfg, dir.path().join(".pqtools.toml")).unwrap();
    let r: serde_json::Value = serde_json::from_slice(&run(&[]).stdout).unwrap();
    assert_eq!(r["scan"]["risk"]["crqc_year"], 2031);
    let r: serde_json::Value = serde_json::from_slice(&run(&["--no-config"]).stdout).unwrap();
    assert_eq!(r["scan"]["profile"], "nist");

    let both = run(&["--no-config", "--config", cfg.to_str().unwrap()]);
    assert_eq!(both.status.code(), Some(2));
}

#[test]
fn plan_accepts_scan_options() {
    let plan = |extra: &[&str]| -> serde_json::Value {
        let o = bin()
            .args(["plan", "-f", "json"])
            .arg(example())
            .args(extra)
            .output()
            .unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        serde_json::from_slice(&o.stdout).unwrap()
    };
    let all = plan(&[]);
    assert!(categories(&all).len() > 1);
    let deps = plan(&["--scanners", "deps"]);
    assert_eq!(
        categories(&deps).into_iter().collect::<Vec<_>>(),
        vec!["dependency".to_string()]
    );
    let no_py = plan(&["--exclude", "**/*.py", "--no-config"]);
    let locs: Vec<String> = no_py["waves"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|w| w["items"].as_array().unwrap().iter())
        .flat_map(|i| i["locations"].as_array().unwrap().iter())
        .map(|l| l.as_str().unwrap().to_string())
        .collect();
    assert!(!locs.is_empty());
    assert!(locs.iter().all(|l| !l.contains(".py:")), "{locs:?}");
    let cnsa = plan(&["--profile", "cnsa2"]);
    assert_eq!(cnsa["profile"], "cnsa2");

    // A baseline equal to the current state leaves nothing to plan.
    let dir = tempfile::tempdir().unwrap();
    let report = dir.path().join("r.json");
    bin()
        .arg("scan")
        .arg(example())
        .args(["-q", "--fail-on", "never", "-o"])
        .arg(&report)
        .status()
        .unwrap();
    let base = plan(&["--baseline", report.to_str().unwrap()]);
    let actionable: usize = base["waves"]
        .as_array()
        .unwrap()
        .iter()
        .map(|w| w["items"].as_array().unwrap().len())
        .sum();
    let before: usize = all["waves"]
        .as_array()
        .unwrap()
        .iter()
        .map(|w| w["items"].as_array().unwrap().len())
        .sum();
    assert!(actionable < before, "{actionable} vs {before}");
}

/// A one-shot SSH server on localhost: banner and KEXINIT, then it hangs up.
fn tiny_ssh_server(kex: &str) -> u16 {
    use std::io::{Read, Write};
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let mut payload = vec![20u8];
    payload.extend([1u8; 16]);
    for list in [
        kex,
        "ssh-ed25519",
        "aes256-gcm@openssh.com",
        "aes256-gcm@openssh.com",
        "hmac-sha2-256",
        "hmac-sha2-256",
        "none",
        "none",
        "",
        "",
    ] {
        payload.extend((list.len() as u32).to_be_bytes());
        payload.extend(list.as_bytes());
    }
    payload.extend([0u8; 5]);
    let pad = 8 - (payload.len() + 5) % 8 + 8;
    let mut packet = ((payload.len() + pad + 1) as u32).to_be_bytes().to_vec();
    packet.push(pad as u8);
    packet.extend(&payload);
    packet.extend(vec![0u8; pad]);
    std::thread::spawn(move || {
        for s in l.incoming().take(4).flatten() {
            let mut s = s;
            let _ = s.write_all(b"SSH-2.0-OpenSSH_9.9\r\n");
            let _ = s.write_all(&packet);
            let mut sink = [0u8; 4096];
            let _ = s.read(&mut sink);
        }
    });
    port
}

fn rule_ids(r: &serde_json::Value) -> Vec<String> {
    r["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["rule_id"].as_str().unwrap().to_string())
        .collect()
}

#[test]
fn scan_with_probes_from_cli_and_config() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("app.py"),
        "from Crypto.PublicKey import RSA\nk = RSA.generate(2048)\n",
    )
    .unwrap();
    let port = tiny_ssh_server("mlkem768x25519-sha256,curve25519-sha256");
    let out = dir.path().join("r.json");
    let o = bin()
        .arg("scan")
        .arg(dir.path())
        .args([
            "--no-config",
            "--probe-ssh",
            &format!("127.0.0.1:{port}"),
            "-o",
        ])
        .arg(&out)
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(String::from_utf8_lossy(&o.stderr).contains("authorised to test"));
    let r = json(&out);
    let ids = rule_ids(&r);
    assert!(ids.iter().any(|i| i == "ssh.pq-kex"), "{ids:?}");
    assert!(ids.iter().any(|i| i.starts_with("py.")), "{ids:?}");
    assert_eq!(r["endpoints"][0]["protocol"], "ssh");
    assert!(r["endpoints"][0]["pq_ready"].as_bool().unwrap());
    let scanners = r["scan"]["scanners"].as_array().unwrap();
    assert!(scanners.iter().any(|s| s == "probe-ssh"), "{scanners:?}");
    assert_eq!(
        r["summary"]["total_findings"].as_u64().unwrap() as usize,
        ids.len()
    );

    // The same endpoint from .pqtools.toml [probe]; an unreachable TLS target
    // becomes an issue, not an error.
    let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let closed_port = closed.local_addr().unwrap().port();
    drop(closed);
    let port = tiny_ssh_server("sntrup761x25519-sha512@openssh.com,curve25519-sha256");
    std::fs::write(
        dir.path().join(".pqtools.toml"),
        format!(
            "[probe]\nssh = [\"127.0.0.1:{port}\"]\ntls = [\"127.0.0.1:{closed_port}\"]\ntimeout = 2\n"
        ),
    )
    .unwrap();
    let o = bin()
        .arg("--lang")
        .arg("tr")
        .arg("scan")
        .arg(dir.path())
        .args(["-q", "-o"])
        .arg(&out)
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let r = json(&out);
    let ids = rule_ids(&r);
    assert!(ids.iter().any(|i| i == "ssh.pq-kex-sntrup-only"), "{ids:?}");
    let eps = r["endpoints"].as_array().unwrap();
    assert_eq!(eps.len(), 2);
    let issues = r["issues"].as_array().unwrap();
    assert!(
        issues.iter().any(|i| i["message"]
            .as_str()
            .unwrap()
            .starts_with("bağlantı kurulamadı")),
        "{issues:?}"
    );
}

#[test]
fn merge_deduplicates_and_rescores() {
    let dir = tempfile::tempdir().unwrap();
    let p = |n: &str| dir.path().join(n);
    // The same app scanned twice, the second time under another profile.
    let scan = |target: PathBuf, out: &Path, extra: &[&str]| {
        let st = bin()
            .arg("scan")
            .arg(target)
            .args(["-q", "--fail-on", "never", "-o"])
            .arg(out)
            .args(extra)
            .status()
            .unwrap();
        assert!(st.success());
    };
    scan(example(), &p("all.json"), &[]);
    scan(example(), &p("again.json"), &["--profile", "cnsa2"]);
    let all = json(&p("all.json"));
    let n = all["findings"].as_array().unwrap().len();

    let o = bin()
        .arg("merge")
        .arg(p("all.json"))
        .arg(p("again.json"))
        .arg("-o")
        .arg(p("m.json"))
        .arg("-o")
        .arg(p("m.html"))
        .arg("-o")
        .arg(p("m.cdx.json"))
        .args(["--fail-on", "never"])
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(String::from_utf8_lossy(&o.stderr).contains("merged 2 reports"));
    let m = json(&p("m.json"));
    // Identical findings collapse; the first report's profile is kept.
    assert_eq!(m["findings"].as_array().unwrap().len(), n);
    assert_eq!(m["summary"]["total_findings"].as_u64().unwrap() as usize, n);
    assert_eq!(m["scan"]["profile"], "nist");
    assert_eq!(
        m["certificates"].as_array().unwrap().len(),
        all["certificates"].as_array().unwrap().len()
    );
    assert_eq!(
        m["libraries"].as_array().unwrap().len(),
        all["libraries"].as_array().unwrap().len()
    );
    assert_eq!(
        m["summary"]["readiness_score"],
        all["summary"]["readiness_score"]
    );
    let cdx = json(&p("m.cdx.json"));
    assert_eq!(cdx["bomFormat"], "CycloneDX");
    assert!(
        std::fs::read_to_string(p("m.html"))
            .unwrap()
            .contains("<html")
    );

    // A probe report adds its endpoint; --profile re-scores everything.
    let port = tiny_ssh_server("curve25519-sha256");
    let st = bin()
        .args([
            "probe",
            "ssh",
            &format!("127.0.0.1:{port}"),
            "-q",
            "--no-config",
            "-o",
        ])
        .arg(p("ssh.json"))
        .status()
        .unwrap();
    assert!(st.success());
    let o = bin()
        .arg("--lang")
        .arg("tr")
        .arg("merge")
        .arg(p("all.json"))
        .arg(p("ssh.json"))
        .args(["--profile", "cnsa2", "--fail-on", "never", "-o"])
        .arg(p("m2.json"))
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(String::from_utf8_lossy(&o.stderr).contains("rapor birleştirildi"));
    let m = json(&p("m2.json"));
    assert_eq!(m["scan"]["profile"], "cnsa2");
    assert_eq!(m["endpoints"].as_array().unwrap().len(), 1);
    assert!(rule_ids(&m).iter().any(|i| i == "ssh.no-pq-kex"));
    assert_eq!(
        m["findings"].as_array().unwrap().len(),
        n + json(&p("ssh.json"))["findings"].as_array().unwrap().len()
    );

    // A single report is refused.
    let o = bin().arg("merge").arg(p("all.json")).output().unwrap();
    assert_eq!(o.status.code(), Some(2));
}
