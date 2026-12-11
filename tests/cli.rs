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
    // A configuration file (it may belong to the scanned repository) never
    // makes a plain scan open connections: --probe-config opts in.
    let o = bin()
        .arg("scan")
        .arg(dir.path())
        .args(["--fail-on", "never", "-o"])
        .arg(&out)
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(
        err.contains("2 probe target(s)") && err.contains("--probe-config"),
        "{err}"
    );
    let r = json(&out);
    assert!(r["endpoints"].as_array().unwrap().is_empty());
    assert!(
        !r["scan"]["scanners"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s.as_str().unwrap().starts_with("probe"))
    );
    let o = bin()
        .arg("--lang")
        .arg("tr")
        .arg("scan")
        .arg(dir.path())
        .args(["-q", "--probe-config", "-o"])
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

#[test]
fn merge_keeps_identical_paths_of_different_projects_apart() {
    let dir = tempfile::tempdir().unwrap();
    // Two repositories with the same file at the same relative path (common
    // across microservices generated from one template).
    for repo in ["alpha", "beta"] {
        let src = dir.path().join(repo).join("src");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(
            src.join("app.py"),
            "from Crypto.PublicKey import RSA\nk = RSA.generate(2048)\n",
        )
        .unwrap();
        let st = bin()
            .arg("scan")
            .arg(".")
            .args(["--no-config", "-q", "--fail-on", "never", "-o"])
            .arg(dir.path().join(format!("{repo}.json")))
            .current_dir(dir.path().join(repo))
            .status()
            .unwrap();
        assert!(st.success());
        assert_eq!(
            json(&dir.path().join(format!("{repo}.json")))["scan"]["project"],
            repo
        );
    }
    let merged = dir.path().join("all.json");
    let o = bin()
        .arg("merge")
        .arg(dir.path().join("alpha.json"))
        .arg(dir.path().join("beta.json"))
        .args(["--fail-on", "never", "-o"])
        .arg(&merged)
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let m = json(&merged);
    let findings = m["findings"].as_array().unwrap();
    let paths: std::collections::BTreeSet<&str> = findings
        .iter()
        .map(|f| f["location"]["path"].as_str().unwrap())
        .collect();
    assert_eq!(
        paths.into_iter().collect::<Vec<_>>(),
        vec!["alpha/src/app.py", "beta/src/app.py"]
    );
    let ids: std::collections::BTreeSet<&str> =
        findings.iter().map(|f| f["id"].as_str().unwrap()).collect();
    assert_eq!(ids.len(), findings.len(), "fingerprints stay unique");
    assert!(m["scan"]["project"].is_null());

    // --project overrides the directory name.
    let st = bin()
        .arg("scan")
        .arg(".")
        .args([
            "--no-config",
            "-q",
            "--fail-on",
            "never",
            "--project",
            "payments-api",
            "-o",
        ])
        .arg(dir.path().join("named.json"))
        .current_dir(dir.path().join("alpha"))
        .status()
        .unwrap();
    assert!(st.success());
    assert_eq!(
        json(&dir.path().join("named.json"))["scan"]["project"],
        "payments-api"
    );
}

/// `pqtools fix`: the patch applies with git, `--apply` writes the same
/// change (keeping backups), and a rescan no longer reports what was fixed.
#[test]
fn fix_patches_configuration_and_the_rescan_is_clean() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    std::fs::create_dir_all(root.join("nginx")).unwrap();
    std::fs::create_dir_all(root.join("ssh")).unwrap();
    std::fs::create_dir_all(root.join("wg")).unwrap();
    std::fs::write(
        root.join("nginx/site.conf"),
        "server {\n    listen 443 ssl;\n    ssl_protocols TLSv1 TLSv1.2;\n    ssl_ecdh_curve X25519:prime256v1;\n}\n",
    )
    .unwrap();
    std::fs::write(
        root.join("ssh/sshd_config"),
        "Port 22\r\nKexAlgorithms curve25519-sha256,diffie-hellman-group14-sha1\r\nHostKeyAlgorithms +ssh-rsa\r\n",
    )
    .unwrap();
    std::fs::write(
        root.join("wg/wg0.conf"),
        "[Interface]\nPrivateKey = aGVsbG8=\n[Peer]\nPublicKey = d29ybGQ=\n",
    )
    .unwrap();
    let before_nginx = std::fs::read_to_string(root.join("nginx/site.conf")).unwrap();

    // Dry run: prints the patch, changes nothing, --check fails.
    let out = bin()
        .current_dir(root)
        .args(["fix", ".", "--format", "diff"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let patch = String::from_utf8(out.stdout).unwrap();
    assert!(patch.contains("+    ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;\n"));
    assert!(patch.contains("+    ssl_protocols TLSv1.2 TLSv1.3;\n"));
    assert!(patch.contains(
        "+KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256\r\n"
    ));
    assert!(patch.contains("+# HostKeyAlgorithms +ssh-rsa\r\n"));
    assert_eq!(
        std::fs::read_to_string(root.join("nginx/site.conf")).unwrap(),
        before_nginx
    );
    let check = bin()
        .current_dir(root)
        .args(["fix", ".", "--check"])
        .output()
        .unwrap();
    assert_eq!(check.status.code(), Some(1));

    // The patch is valid for git (when git is installed).
    let patch_file = root.join("pq.patch");
    std::fs::write(&patch_file, &patch).unwrap();
    if let Ok(st) = Command::new("git")
        .args(["apply", "--check", "--unsafe-paths"])
        .arg(&patch_file)
        .current_dir(root)
        .env("GIT_CEILING_DIRECTORIES", root.parent().unwrap())
        .status()
    {
        assert!(
            st.success(),
            "git apply --check rejected the patch:\n{patch}"
        );
    }

    // JSON lists the manual WireGuard item.
    let out = bin()
        .current_dir(root)
        .args(["fix", ".", "--format", "json"])
        .output()
        .unwrap();
    let j: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(j["group"], "X25519MLKEM768");
    assert_eq!(j["manual"][0]["rule"], "wireguard.peer-no-psk");

    // Apply, with backups.
    let st = bin()
        .current_dir(root)
        .args(["fix", ".", "--apply"])
        .output()
        .unwrap();
    assert_eq!(
        st.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&st.stderr)
    );
    assert_eq!(
        std::fs::read_to_string(root.join("nginx/site.conf.pqtools.bak")).unwrap(),
        before_nginx
    );
    let sshd = std::fs::read_to_string(root.join("ssh/sshd_config")).unwrap();
    assert_eq!(
        sshd,
        "Port 22\r\nKexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256\r\n# HostKeyAlgorithms +ssh-rsa\r\n"
    );

    // Rescan: nothing left to fix; only the WireGuard peer needs a person.
    let check = bin()
        .current_dir(root)
        .args(["fix", ".", "--check"])
        .output()
        .unwrap();
    assert_eq!(check.status.code(), Some(0));
    let out = bin()
        .current_dir(root)
        .args([
            "scan",
            ".",
            "--format",
            "json",
            "--scanners",
            "config,source",
        ])
        .output()
        .unwrap();
    let r: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let open: Vec<&str> = r["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| matches!(f["status"].as_str(), Some("broken" | "vulnerable" | "weak")))
        .map(|f| f["rule_id"].as_str().unwrap())
        .collect();
    assert_eq!(open, ["wireguard.peer-no-psk"], "{open:?}");

    // An old OpenSSL turns group changes into manual work instead of a
    // configuration the server would refuse to load.
    std::fs::write(
        root.join("nginx/old.conf"),
        "server {\n    ssl_ecdh_curve prime256v1;\n}\n",
    )
    .unwrap();
    let out = bin()
        .current_dir(root)
        .args([
            "fix",
            "nginx/old.conf",
            "--openssl",
            "3.0.13",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    let j: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(j["files"].as_array().unwrap().is_empty());
    assert!(
        j["manual"][0]["reason"]
            .as_str()
            .unwrap()
            .contains("OpenSSL 3.0")
    );
}

/// `pqtools explain` shows the real `pqtools fix` rewrite and finds findings
/// of a report by id prefix; `--all` documents every rule.
#[test]
fn explain_rules_findings_and_reference() {
    let dir = tempfile::tempdir().unwrap();
    let out = bin()
        .args(["explain", "conf.nginx.ecdh-curve", "--format", "json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let e: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(e["kind"], "rule");
    assert!(
        e["fix"]["after"]
            .as_str()
            .unwrap()
            .contains("X25519MLKEM768:X25519:prime256v1")
    );

    let report = dir.path().join("r.json");
    bin()
        .arg("scan")
        .arg(example())
        .args(["-q", "--no-config", "-o"])
        .arg(&report)
        .status()
        .unwrap();
    let r = json(&report);
    let f = r["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["rule_id"] == "conf.nginx.ecdh-curve")
        .unwrap();
    let prefix = &f["id"].as_str().unwrap()[..10];
    let out = bin()
        .args(["explain", prefix, "--report"])
        .arg(&report)
        .output()
        .unwrap();
    let text = String::from_utf8(out.stdout).unwrap();
    assert_eq!(out.status.code(), Some(0), "{text}");
    assert!(text.contains("pqtools fix"), "{text}");

    let unknown = bin().args(["explain", "no-such-rule"]).output().unwrap();
    assert_eq!(unknown.status.code(), Some(2));

    let md = dir.path().join("rules.md");
    let st = bin()
        .args(["explain", "--all", "-o"])
        .arg(&md)
        .status()
        .unwrap();
    assert_eq!(st.code(), Some(0));
    let md = std::fs::read_to_string(&md).unwrap();
    assert!(md.contains("### `conf.nginx.ecdh-curve`"));
    assert!(md.contains("### `tls.pq-first-flight-failed`"));
}

/// `pqtools … | head`: a reader that closes the pipe early is not an error,
/// and it must not change the exit code a CI gate relies on.
#[cfg(unix)]
#[test]
fn closed_stdout_is_quiet_and_keeps_the_exit_code() {
    use std::process::Stdio;
    for (args, code) in [
        (vec!["rules"], 0),
        (vec!["explain", "--all", "--format", "markdown"], 0),
        (vec!["news"], 0),
        (
            vec!["scan", "examples/vulnerable-app", "--fail-on", "high"],
            1,
        ),
        (vec!["fix", "examples/vulnerable-app", "--check"], 1),
    ] {
        let mut child = bin()
            .args(&args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // The reader goes away before the first line is written.
        drop(child.stdout.take());
        let out = child.wait_with_output().unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(!err.contains("panicked"), "{args:?}: {err}");
        assert!(!err.contains("error:"), "{args:?}: {err}");
        assert_eq!(out.status.code(), Some(code), "{args:?}: {err}");
    }
}

/// `docs/rules.md` is generated. After changing a rule pack or a guide, run
/// `cargo run --release -- explain --all --format markdown -o docs/rules.md`.
#[test]
fn rule_reference_is_up_to_date() {
    let out = bin()
        .args(["explain", "--all", "--format", "markdown"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let fresh = String::from_utf8(out.stdout).unwrap();
    let doc = std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("docs/rules.md"))
        .unwrap()
        .replace("\r\n", "\n");
    assert!(
        fresh == doc,
        "docs/rules.md is out of date: run \
         `cargo run --release -- explain --all --format markdown -o docs/rules.md`"
    );
}

/// Findings of one rule at one endpoint.
fn net_findings<'a>(
    r: &'a serde_json::Value,
    rule: &str,
    endpoint: &str,
) -> Vec<&'a serde_json::Value> {
    r["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| {
            f["rule_id"] == rule
                && f["location"]["endpoint"]
                    .as_str()
                    .is_some_and(|e| e.starts_with(endpoint))
        })
        .collect()
}

/// tests/fixtures/sniff/lab.pcapng.gz is a real loopback capture (see the
/// README next to it): OpenSSL 3.5 (Node.js 22), OpenSSL 3.0 (curl), Go 1.24
/// crypto/tls, quic-go and OpenSSH 9.6 in every combination of post-quantum
/// and classical client and server.
#[test]
fn sniff_classifies_a_real_capture() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("t.json");
    let html = dir.path().join("t.html");
    let st = bin()
        .args([
            "sniff",
            "tests/fixtures/sniff/lab.pcapng.gz",
            "--no-config",
            "-q",
            "-o",
        ])
        .arg(&out)
        .arg("-o")
        .arg(&html)
        .status()
        .unwrap();
    assert_eq!(st.code(), Some(0));
    let r = json(&out);
    let t = &r["traffic"];
    assert_eq!(t["sessions"], 21);
    assert_eq!(t["pq_sessions"], 10, "{t}");
    assert_eq!(t["server_declined"], 6);
    assert_eq!(t["client_no_pq"], 5);
    assert_eq!(t["legacy_tls"], 2);
    assert_eq!(t["static_rsa"], 1);
    assert_eq!(t["unknown_sessions"], 0);
    assert_eq!(t["by_protocol"]["tls"]["sessions"], 14);
    assert_eq!(t["by_protocol"]["quic"]["sessions"], 4);
    assert_eq!(t["by_protocol"]["quic"]["pq_sessions"], 2);
    assert_eq!(t["by_protocol"]["ssh"]["sessions"], 3);
    assert_eq!(t["key_exchange"]["X25519MLKEM768"], 9);
    assert_eq!(t["key_exchange"]["sntrup761x25519-sha512@openssh.com"], 1);
    assert!(t["harvestable_bytes"].as_u64().unwrap() > 0);
    // Node.js / Go clients that offered X25519MLKEM768 to an X25519-only server.
    let declined = net_findings(&r, "net.server-declined-pq", "127.0.0.1:18444");
    assert_eq!(declined.len(), 1);
    assert_eq!(declined[0]["context"]["sessions"], "3");
    // curl with OpenSSL 3.0 offered no post-quantum group to a server that has one.
    let client = net_findings(&r, "net.classical-kex", "127.0.0.1:18443");
    assert_eq!(client[0]["context"]["sessions"], "2", "{client:?}");
    assert_eq!(
        net_findings(&r, "net.pq-kex", "127.0.0.1:18443")[0]["context"]["sessions"],
        "4"
    );
    // SMTP STARTTLS, QUIC and SSH in both directions.
    assert_eq!(net_findings(&r, "net.pq-kex", "127.0.0.1:18425").len(), 1);
    assert_eq!(
        net_findings(&r, "net.server-declined-pq", "127.0.0.1:18448").len(),
        1
    );
    assert_eq!(
        net_findings(&r, "net.classical-kex", "127.0.0.1:18447").len(),
        1
    );
    assert_eq!(
        net_findings(&r, "net.ssh-pq-kex", "127.0.0.1:18022").len(),
        1
    );
    assert_eq!(
        net_findings(&r, "net.ssh-classical-kex", "127.0.0.1:18022").len(),
        1
    );
    let ssh = net_findings(&r, "net.ssh-server-declined-pq", "127.0.0.1:18023");
    assert_eq!(ssh.len(), 1);
    // SSH and RSA key transport point at their own fixes, not at the TLS group.
    assert!(
        ssh[0]["replacement"]
            .as_str()
            .unwrap()
            .starts_with("mlkem768x25519-sha256"),
        "{ssh:?}"
    );
    let rsa = net_findings(&r, "net.static-rsa", "127.0.0.1:18445");
    assert_eq!(rsa.len(), 1);
    assert_eq!(rsa[0]["replacement"], "TLS 1.3 · X25519MLKEM768");
    assert_eq!(
        net_findings(&r, "net.legacy-tls", "127.0.0.1:18445").len(),
        1
    );
    let ep = r["endpoints"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["port"] == 18446)
        .unwrap();
    assert_eq!(ep["traffic"]["server_names"][0], "go.test");
    assert_eq!(ep["pq_ready"], true);
    let page = std::fs::read_to_string(&html).unwrap();
    assert!(page.contains("id=\"traffic\""));
    // The same report in Turkish, on the console.
    let o = bin()
        .args([
            "--lang",
            "tr",
            "sniff",
            "tests/fixtures/sniff/lab.pcapng.gz",
            "--no-config",
        ])
        .output()
        .unwrap();
    let text = String::from_utf8(o.stdout).unwrap();
    assert!(text.contains("Yakalanan trafik"), "{text}");
    assert!(text.contains("%48 → %76"), "{text}");
}

#[test]
fn sniff_reads_zeek_logs() {
    let o = bin()
        .args([
            "sniff",
            "tests/fixtures/sniff/zeek",
            "--no-config",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        o.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    let r: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    let t = &r["traffic"];
    assert_eq!(t["sessions"], 10);
    assert_eq!(t["pq_sessions"], 4);
    assert_eq!(t["draft_sessions"], 1);
    assert_eq!(t["server_declined"], 3);
    assert_eq!(t["client_no_pq"], 2);
    // conn.log joined by uid: bytes, and udp → QUIC.
    assert_eq!(t["by_protocol"]["quic"]["sessions"], 1);
    assert_eq!(t["by_protocol"]["quic"]["bytes"], 22_030_000);
    assert_eq!(t["bytes"].as_u64().unwrap(), 477_641_800);
    let api = net_findings(&r, "net.server-declined-pq", "10.20.0.15:443");
    assert_eq!(api[0]["context"]["sessions"], "2");
    assert!(api[0]["title"].as_str().unwrap().contains("57.2 MB"));
    let java = net_findings(&r, "net.classical-kex", "10.20.0.15:443");
    assert!(java[0]["title"].as_str().unwrap().contains("10.30.2.8"));
    // OpenSSH 8.2 server, 10.0 client: the server is to blame.
    assert_eq!(
        net_findings(&r, "net.ssh-server-declined-pq", "10.50.0.3:22").len(),
        1
    );
    assert_eq!(
        net_findings(&r, "net.pq-kex-draft", "10.20.0.16:443").len(),
        1
    );
    // Without conn.log the titles do not claim byte counts.
    let dir = tempfile::tempdir().unwrap();
    std::fs::copy(
        "tests/fixtures/sniff/zeek/ssl.log",
        dir.path().join("ssl.log"),
    )
    .unwrap();
    let o = bin()
        .arg("sniff")
        .arg(dir.path())
        .args(["--no-config", "--format", "json"])
        .output()
        .unwrap();
    let r: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    let api = net_findings(&r, "net.server-declined-pq", "10.20.0.15:443");
    let title = api[0]["title"].as_str().unwrap();
    assert!(
        title.ends_with("fix the server") && !title.contains(" B "),
        "{title}"
    );
    assert_eq!(r["traffic"]["bytes"], 0);
}

#[test]
fn sniff_rejects_inputs_it_cannot_read() {
    let dir = tempfile::tempdir().unwrap();
    let junk = dir.path().join("notes.log");
    std::fs::write(&junk, "hello\n").unwrap();
    let o = bin()
        .arg("sniff")
        .arg(&junk)
        .arg("--no-config")
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(err.contains("not a packet capture"), "{err}");
    let o = bin()
        .arg("sniff")
        .arg(dir.path().join("missing.pcap"))
        .output()
        .unwrap();
    assert_eq!(
        o.status.code(),
        Some(2),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
}

/// A ustar archive of regular files.
fn tar(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    for (name, data) in entries {
        let mut h = [0u8; 512];
        h[..name.len()].copy_from_slice(name.as_bytes());
        h[100..107].copy_from_slice(b"0000644");
        h[108..115].copy_from_slice(b"0000000");
        h[116..123].copy_from_slice(b"0000000");
        h[124..135].copy_from_slice(format!("{:011o}", data.len()).as_bytes());
        h[136..147].copy_from_slice(b"00000000000");
        h[156] = b'0';
        h[257..263].copy_from_slice(b"ustar\0");
        h[263..265].copy_from_slice(b"00");
        h[148..156].copy_from_slice(b"        ");
        let sum: u32 = h.iter().map(|&b| u32::from(b)).sum();
        h[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        out.extend_from_slice(&h);
        out.extend_from_slice(data);
        out.resize(out.len().div_ceil(512) * 512, 0);
    }
    out.resize(out.len() + 1024, 0);
    out
}

/// An ELF file carrying Go build information (`debug/buildinfo` layout).
fn go_program(version: &str, godebug: &str) -> Vec<u8> {
    let mut b = b"\x7fELF\x02\x01\x01\0".to_vec();
    b.resize(4096, 0);
    let mut info = b"\xff Go buildinf:".to_vec();
    info.extend_from_slice(&[8, 2]);
    info.resize(32, 0);
    let modinfo = format!(
        "0123456789abcdefpath\texample.com/payments\nmod\texample.com/payments\t(devel)\t\n\
         build\tDefaultGODEBUG={godebug}\n\n0123456789abcdef"
    );
    for s in [format!("go{version}").into_bytes(), modinfo.into_bytes()] {
        assert!(s.len() < 128 * 128);
        if s.len() < 128 {
            info.push(s.len() as u8);
        } else {
            info.push((s.len() & 0x7f) as u8 | 0x80);
            info.push((s.len() >> 7) as u8);
        }
        info.extend_from_slice(&s);
    }
    b.extend_from_slice(&info);
    b.resize(b.len() + 512, 0);
    b
}

#[test]
fn scan_reads_a_container_image() {
    use md5::Digest;
    let md5 = |d: &[u8]| hex::encode(md5::Md5::digest(d));
    let cnf = b"[req]\ndefault_bits = 2048\n";
    let sshd_shipped = b"Include /etc/ssh/sshd_config.d/*.conf\n";
    let status = format!(
        "Package: libssl3\nStatus: install ok installed\nSource: openssl\nVersion: 3.0.13-1~deb12u1\n\n\
         Package: openssl\nStatus: install ok installed\nVersion: 3.0.13-1~deb12u1\nConffiles:\n \
         /etc/ssl/openssl.cnf {}\n\n\
         Package: openssh-server\nStatus: install ok installed\nSource: openssh\nVersion: 1:9.2p1-2+deb12u3\n\
         Conffiles:\n /etc/ssh/sshd_config {}\n",
        md5(cnf),
        md5(sshd_shipped)
    );
    let mut libcrypto = b"\x7fELF\x02\x01\x01\0".to_vec();
    libcrypto.resize(2048, 0);
    libcrypto.extend_from_slice(b"OpenSSL 3.0.13 30 Jan 2024\0");
    let rsa = std::fs::read("tests/fixtures/keys/rsa-pkcs1.pub").unwrap();
    let base = tar(&[
        ("var/lib/dpkg/status", status.as_bytes()),
        ("etc/ssl/openssl.cnf", cnf),
        ("etc/ssh/sshd_config", sshd_shipped),
        ("usr/lib/x86_64-linux-gnu/libcrypto.so.3", &libcrypto),
        ("app/old.pem", &rsa),
    ]);
    let app = tar(&[
        ("app/.wh.old.pem", b""),
        ("app/server", &go_program("1.24.7", "tls3des=1,tlsmlkem=0")),
        (
            "etc/ssh/sshd_config",
            b"KexAlgorithms curve25519-sha256,diffie-hellman-group14-sha1\n",
        ),
    ]);
    let config = br#"{"architecture":"amd64","os":"linux","config":{"Env":["PATH=/usr/bin","GODEBUG=tlsmlkem=0"]}}"#;
    let manifest = br#"[{"Config":"config.json","RepoTags":["acme/payments:1.4"],"Layers":["l1/layer.tar","l2/layer.tar"]}]"#;
    let image = tar(&[
        ("manifest.json", manifest),
        ("config.json", config),
        ("l1/layer.tar", &base),
        ("l2/layer.tar", &app),
    ]);
    let dir = tempfile::tempdir().unwrap();
    let img = dir.path().join("payments.tar");
    std::fs::write(&img, image).unwrap();
    let out = dir.path().join("r.json");
    let st = bin()
        .arg("scan")
        .arg(&img)
        .args(["--no-config", "-q", "-o"])
        .arg(&out)
        .status()
        .unwrap();
    assert_eq!(st.code(), Some(0));
    let r = json(&out);
    assert!(
        r["scan"]["targets"][0]
            .as_str()
            .unwrap()
            .ends_with("payments.tar (acme/payments:1.4)"),
        "{}",
        r["scan"]["targets"]
    );
    let findings = r["findings"].as_array().unwrap();
    let ctx = |f: &serde_json::Value, k: &str| f["context"][k].as_str().unwrap_or("").to_string();
    let path = |f: &serde_json::Value| f["location"]["path"].as_str().unwrap_or("").to_string();
    let shown: Vec<String> = findings
        .iter()
        .map(|f| format!("{} {} {:?}", f["rule_id"], path(f), f["suppressed"]))
        .collect();

    // One OpenSSL finding, from the package database, naming the library file.
    let ssl: Vec<_> = findings
        .iter()
        .filter(|f| ctx(f, "component") == "openssl")
        .collect();
    assert_eq!(ssl.len(), 1, "{shown:#?}");
    assert_eq!(ssl[0]["rule_id"], "dep.runtime-outdated");
    assert!(path(ssl[0]).ends_with("payments.tar!/var/lib/dpkg/status"));
    assert_eq!(ctx(ssl[0], "packages"), "libssl3, openssl");
    assert_eq!(
        ctx(ssl[0], "files"),
        "usr/lib/x86_64-linux-gnu/libcrypto.so.3"
    );

    // The Go program and the image environment switch ML-KEM off.
    let pq_off: Vec<_> = findings
        .iter()
        .filter(|f| f["rule_id"] == "bin.go-godebug-disable-pq")
        .collect();
    assert_eq!(pq_off.len(), 2, "{shown:#?}");
    assert!(
        pq_off
            .iter()
            .any(|f| path(f).ends_with("payments.tar!/app/server") && ctx(f, "go") == "1.24.7")
    );
    assert!(
        pq_off
            .iter()
            .any(|f| path(f).ends_with("payments.tar!/config.json")
                && f["title"].as_str().unwrap().contains("GODEBUG=tlsmlkem=0"))
    );
    assert!(
        findings
            .iter()
            .any(|f| f["rule_id"] == "bin.go-godebug-weak" && ctx(f, "setting") == "tls3des=1"),
        "{shown:#?}"
    );

    // The distribution's untouched openssl.cnf is the vendor's; the edited
    // sshd_config is the image builder's.
    let cnf = findings
        .iter()
        .find(|f| f["rule_id"] == "conf.openssl.default-bits")
        .expect("openssl.cnf finding");
    assert!(
        cnf["suppressed"]
            .as_str()
            .unwrap()
            .starts_with("vendor default"),
        "{cnf}"
    );
    assert_eq!(ctx(cnf, "installed_by"), "openssl");
    assert!(
        findings
            .iter()
            .any(|f| path(f).ends_with("payments.tar!/etc/ssh/sshd_config")
                && f["suppressed"].is_null()),
        "{shown:#?}"
    );

    // The key deleted by the second layer is gone.
    assert!(
        !findings.iter().any(|f| path(f).contains("old.pem")),
        "{shown:#?}"
    );
    assert!(
        r["issues"].as_array().unwrap().is_empty(),
        "{}",
        r["issues"]
    );
}

#[test]
fn scan_fails_when_nothing_can_be_read() {
    let dir = tempfile::tempdir().unwrap();
    // A mistyped path must not pass a CI gate as a clean scan.
    let o = bin()
        .args(["scan", "no/such/dir", "--no-config", "--fail-on", "high"])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(2));
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(err.contains("nothing could be scanned"), "{err}");
    assert!(err.contains("no/such/dir: path does not exist"), "{err}");
    // A truncated image is unreadable too.
    let bad = dir.path().join("broken.tar");
    let mut t = tar(&[("manifest.json", b"[]")]);
    t.truncate(700);
    std::fs::write(&bad, t).unwrap();
    let o = bin()
        .arg("scan")
        .arg(&bad)
        .arg("--no-config")
        .output()
        .unwrap();
    assert_eq!(
        o.status.code(),
        Some(2),
        "{}",
        String::from_utf8_lossy(&o.stdout)
    );
    // One readable target is enough; the other is listed as an issue.
    let out = dir.path().join("r.json");
    let st = bin()
        .args([
            "scan",
            "no/such/dir",
            "examples/vulnerable-app/deploy",
            "--no-config",
            "-q",
            "-o",
        ])
        .arg(&out)
        .status()
        .unwrap();
    assert_eq!(st.code(), Some(0));
    let r = json(&out);
    assert_eq!(r["issues"][0]["message"], "path does not exist");
}

#[test]
fn codeowners_route_findings_to_teams() {
    let dir = tempfile::tempdir().unwrap();
    let out = |n: &str| dir.path().join(n);
    let st = bin()
        .arg("scan")
        .arg(example())
        .args(["--no-config", "-q", "-o"])
        .arg(out("r.json"))
        .status()
        .unwrap();
    assert_eq!(st.code(), Some(0));
    let r = json(&out("r.json"));
    // examples/vulnerable-app/.github/CODEOWNERS: the last matching line wins.
    for f in r["findings"].as_array().unwrap() {
        let path = f["location"]["path"].as_str().unwrap_or("");
        let owners = f["context"]["owners"].as_str();
        let want = if path.starts_with("services/payments/") {
            Some("@example-shop/payments")
        } else if path.starts_with("services/auth/") {
            Some("@example-shop/identity")
        } else if path.starts_with("certs/") {
            Some("@example-shop/sre @example-shop/security")
        } else if path.starts_with("deploy/") {
            Some("@example-shop/sre")
        } else if path.starts_with("tests/") {
            None
        } else {
            continue;
        };
        assert_eq!(owners, want, "{path}");
    }
    let by_owner = r["summary"]["by_owner"].as_array().unwrap();
    let names: Vec<&str> = by_owner
        .iter()
        .map(|l| l["owner"].as_str().unwrap())
        .collect();
    assert!(names.contains(&"@example-shop/payments"), "{names:?}");
    // Files nobody owns are listed last.
    assert_eq!(names.last(), Some(&""));
    let total: u64 = by_owner
        .iter()
        .filter(|l| l["owner"] == "@example-shop/payments")
        .map(|l| l["findings"].as_u64().unwrap())
        .sum();

    // One team's view of the report: only its findings, summary recomputed.
    let st = bin()
        .args(["report"])
        .arg(out("r.json"))
        .args(["--owner", "example-shop/PAYMENTS", "-q", "-o"])
        .arg(out("pay.json"))
        .status()
        .unwrap();
    assert_eq!(st.code(), Some(0));
    let pay = json(&out("pay.json"));
    let fs = pay["findings"].as_array().unwrap();
    assert!(!fs.is_empty());
    assert!(
        fs.iter()
            .all(|f| f["context"]["owners"] == "@example-shop/payments")
    );
    let active = fs.iter().filter(|f| f.get("suppressed").is_none()).count() as u64;
    assert_eq!(
        pay["summary"]["total_findings"].as_u64().unwrap(),
        fs.len() as u64
    );
    assert!(active >= total);

    // A team gates its own pipeline: only its findings count for --fail-on.
    let o = bin()
        .arg("scan")
        .arg(example())
        .args(["--no-config", "-q", "--owner", "none", "--fail-on", "high"])
        .output()
        .unwrap();
    assert_eq!(
        o.status.code(),
        Some(0),
        "the unowned test file is not high"
    );
    let o = bin()
        .arg("scan")
        .arg(example())
        .args([
            "--no-config",
            "-q",
            "--owner",
            "@example-shop/sre",
            "--fail-on",
            "high",
        ])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(1));

    // The plan names the owners of each work item.
    let o = bin()
        .args(["plan"])
        .arg(out("r.json"))
        .args(["-f", "json"])
        .output()
        .unwrap();
    assert!(o.status.success());
    let plan: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    let items: Vec<&serde_json::Value> = plan["waves"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|w| w["items"].as_array().unwrap())
        .collect();
    assert!(items.iter().any(|i| i["owners"][0] == "@example-shop/sre"));

    // `fix --owner` only touches the team's files.
    let o = bin()
        .arg("fix")
        .arg(example())
        .args([
            "--no-config",
            "--owner",
            "@example-shop/frontend",
            "-f",
            "diff",
        ])
        .output()
        .unwrap();
    let patch = String::from_utf8_lossy(&o.stdout);
    let files: Vec<&str> = patch
        .lines()
        .filter_map(|l| l.strip_prefix("+++ b/"))
        .collect();
    assert!(!files.is_empty(), "{patch}");
    assert!(
        files
            .iter()
            .all(|f| f.starts_with("examples/vulnerable-app/services/web/")),
        "{files:?}"
    );
}

#[test]
fn exposure_models_the_crqc_timeline() {
    let run = |extra: &[&str]| -> serde_json::Value {
        let o = bin()
            .arg("exposure")
            .arg(example())
            .args(["--no-config", "-f", "json"])
            .args(extra)
            .output()
            .unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        serde_json::from_slice(&o.stdout).unwrap()
    };
    let e = run(&[]);
    // The survey's own answers: a CRQC by the end of 2035 (10 years after
    // the 2025 report) 28-49 %, by the end of 2040 51-70 %.
    let by = |y: u64| -> serde_json::Value {
        e["crqc_by_year"]
            .as_array()
            .unwrap()
            .iter()
            .find(|x| x["year"] == y)
            .unwrap()["probability"]
            .clone()
    };
    let p = |v: &serde_json::Value, k: &str| v[k].as_f64().unwrap();
    let b35 = by(2035);
    assert!((p(&b35, "low") - 0.28).abs() < 0.01, "{b35}");
    assert!((p(&b35, "high") - 0.49).abs() < 0.01, "{b35}");
    let b40 = by(2040);
    assert!((p(&b40, "low") - 0.51).abs() < 0.01 && (p(&b40, "high") - 0.70).abs() < 0.01);
    let median = e["median_year"].as_f64().unwrap();
    assert!((2036.0..2041.0).contains(&median), "{median}");

    // Delay only ever makes it worse, and every harvest finding is modelled.
    let row = &e["delay"][0];
    let mids: Vec<f64> = row["by_migration"]
        .as_array()
        .unwrap()
        .iter()
        .map(|b| p(b, "mid"))
        .collect();
    assert!(mids.windows(2).all(|w| w[0] < w[1]), "{mids:?}");
    let findings = e["findings"].as_array().unwrap();
    assert_eq!(
        findings.iter().filter(|f| f["kind"] == "harvest").count() as u64,
        e["harvest_findings"].as_u64().unwrap()
    );
    let probs: Vec<f64> = findings
        .iter()
        .map(|f| p(&f["probability"], "mid"))
        .collect();
    assert!(probs.windows(2).all(|w| w[0] >= w[1]));
    assert!(e["broken_findings"].as_u64().unwrap() > 0);

    // Longer secrets and a pessimistic survey raise the exposure; a slow
    // migration too.
    let today = |v: &serde_json::Value| p(&v["today_data"], "mid");
    assert!(today(&run(&["--shelf-life", "20"])) > today(&e));
    assert!(today(&run(&["--crqc-10y", "60-80", "--crqc-15y", "75-90"])) > today(&e));
    let first = |v: &serde_json::Value| p(&v["findings"][0]["probability"], "mid");
    assert!(first(&run(&["--migration-years", "10"])) > first(&e));

    // Ranges that do not grow with the horizon are refused.
    let o = bin()
        .arg("exposure")
        .arg(example())
        .args(["--no-config", "--crqc-10y", "60-70", "--crqc-15y", "20-30"])
        .output()
        .unwrap();
    assert!(!o.status.success());

    // The scan report carries the headline; markdown renders the tables.
    let o = bin()
        .arg("scan")
        .arg(example())
        .arg("--no-config")
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&o.stdout);
    assert!(
        text.contains("Quantum exposure: Data encrypted today:"),
        "{text}"
    );
    let o = bin()
        .arg("exposure")
        .arg(example())
        .args(["--no-config", "-f", "markdown"])
        .env("PQTOOLS_LANG", "tr")
        .output()
        .unwrap();
    let md = String::from_utf8_lossy(&o.stdout);
    assert!(md.starts_with("# Kuantum maruziyeti"), "{md}");
    assert!(md.contains("| 2035 sonuna kadar | %"), "{md}");
}

/// `[risk.custom_profile]` drives deadlines and minimums, travels with the
/// report, and hybrid-mandatory profiles (ANSSI, BSI) mark stand-alone ML-KEM.
#[test]
fn custom_and_hybrid_mandatory_profiles() {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("src");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::write(
        src.join("kem.go"),
        "package kem\n\nimport \"crypto/mlkem\"\n\nfunc New() { k, _ := mlkem.GenerateKey768(); _ = k }\n",
    )
    .unwrap();
    std::fs::write(
        src.join("rsa.py"),
        "from cryptography.hazmat.primitives.asymmetric import ec, rsa\nk = rsa.generate_private_key(public_exponent=65537, key_size=3072)\nshared = e.exchange(ec.ECDH(), peer)\n",
    )
    .unwrap();
    let cfg = dir.path().join("custom.toml");
    std::fs::write(
        &cfg,
        "[risk]\nprofile = \"custom\"\n\n[risk.custom_profile]\nbase = \"eu\"\nname = \"Acme Bank PQC policy\"\nkex_deadline = \"2029-06-30\"\nsignature_deadline = \"2030-06-30\"\nfinal_deadline = \"2032-12-31\"\nmin_mlkem = 1024\n",
    )
    .unwrap();
    let report = dir.path().join("r.json");
    let st = bin()
        .args(["scan", "-q", "--config"])
        .arg(&cfg)
        .arg(&src)
        .arg("-o")
        .arg(&report)
        .status()
        .unwrap();
    assert_eq!(st.code(), Some(0));
    let r = json(&report);
    assert_eq!(r["scan"]["profile"], "custom");
    assert_eq!(
        r["scan"]["risk"]["custom_profile"]["name"],
        "Acme Bank PQC policy"
    );
    let find = |r: &serde_json::Value, rule: &str| {
        r["findings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["rule_id"].as_str().unwrap().starts_with(rule))
            .cloned()
            .unwrap_or_else(|| panic!("{rule} not found"))
    };
    let kem = find(&r, "go.mlkem");
    assert_eq!(kem["status"], "weak", "ML-KEM-768 below min_mlkem 1024");
    let rsa = find(&r, "py.cryptography.rsa-keygen");
    assert_eq!(rsa["deadline"], "2032-12-31", "final deadline");
    let ecdh = find(&r, "py.cryptography.ecdh");
    assert_eq!(ecdh["deadline"], "2029-06-30", "key-exchange deadline");

    // The definition travels with the report: re-rendering needs no config.
    let md = dir.path().join("r.md");
    let st = bin()
        .args(["report", "-q"])
        .arg(&report)
        .arg("-o")
        .arg(&md)
        .status()
        .unwrap();
    assert_eq!(st.code(), Some(0));
    assert!(
        std::fs::read_to_string(&md)
            .unwrap()
            .contains("Acme Bank PQC policy")
    );

    // ANSSI: hybridisation is mandatory, so stand-alone ML-KEM-768 falls short.
    let anssi = dir.path().join("anssi.json");
    bin()
        .args(["scan", "-q", "--no-config", "--profile", "anssi"])
        .arg(&src)
        .arg("-o")
        .arg(&anssi)
        .status()
        .unwrap();
    let kem = find(&json(&anssi), "go.mlkem");
    assert_eq!(kem["status"], "weak");
    // NIST accepts it.
    let nist = dir.path().join("nist.json");
    bin()
        .args(["scan", "-q", "--no-config", "--profile", "nist"])
        .arg(&src)
        .arg("-o")
        .arg(&nist)
        .status()
        .unwrap();
    assert_eq!(find(&json(&nist), "go.mlkem")["status"], "safe");

    // profile = "custom" without a definition is an error.
    let bad = dir.path().join("bad.toml");
    std::fs::write(&bad, "[risk]\nprofile = \"custom\"\n").unwrap();
    let out = bin()
        .args(["scan", "-q", "--config"])
        .arg(&bad)
        .arg(&src)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("[risk.custom_profile]"));
}

#[test]
fn changed_since_scans_only_the_files_a_change_touches() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let git = |args: &[&str]| {
        let ok = Command::new("git")
            .arg("-C")
            .arg(root)
            .args(["-c", "user.name=t", "-c", "user.email=t@example.invalid"])
            .args(args)
            .output()
            .unwrap()
            .status
            .success();
        assert!(ok, "git {args:?}");
    };
    git(&["init", "-q"]);
    std::fs::write(
        root.join("legacy.py"),
        "import hashlib\nh = hashlib.md5(b'x')\n",
    )
    .unwrap();
    std::fs::write(
        root.join("tls.go"),
        "var c = tls.Config{MinVersion: tls.VersionTLS10}\n",
    )
    .unwrap();
    git(&["add", "."]);
    git(&["commit", "-q", "-m", "base"]);
    std::fs::write(
        root.join("tls.go"),
        "var c = tls.Config{MinVersion: tls.VersionTLS11}\n",
    )
    .unwrap();
    std::fs::write(
        root.join("sign.py"),
        "import hashlib\nh = hashlib.sha1(b'x')\n",
    )
    .unwrap();
    let report = root.join("r.json");
    let st = bin()
        .arg("scan")
        .arg(root)
        .args(["-q", "--changed-since", "HEAD", "--fail-on", "never", "-o"])
        .arg(&report)
        .status()
        .unwrap();
    assert!(st.success());
    let r = json(&report);
    let mut paths: Vec<String> = r["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["location"]["path"].as_str().unwrap().to_string())
        .collect();
    paths.sort();
    paths.dedup();
    assert_eq!(paths, ["sign.py", "tls.go"]);
    assert_eq!(r["scan"]["changed_since"], "HEAD");
    assert_eq!(r["scan"]["files_scanned"], 2);

    // Option-like and unknown references are refused (exit 2).
    for bad in ["--output=x", "no-such-branch"] {
        let o = bin()
            .arg("scan")
            .arg(root)
            .args(["-q", &format!("--changed-since={bad}")])
            .output()
            .unwrap();
        assert_eq!(o.status.code(), Some(2), "{bad}");
    }
}

#[test]
fn validate_rules_runs_inline_samples_and_completions_generate() {
    let pack = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/custom-rules");
    let o = bin().arg("validate-rules").arg(&pack).output().unwrap();
    let text = String::from_utf8_lossy(&o.stdout);
    assert_eq!(o.status.code(), Some(0), "{text}");
    assert!(text.contains("acme.crypto.legacy-digest"), "{text}");
    assert!(text.contains("0 failed"), "{text}");

    // A broken sample and a built-in id fail (exit 1), in Turkish too.
    let dir = tempfile::tempdir().unwrap();
    let src = std::fs::read_to_string(pack.join("acme.toml"))
        .unwrap()
        .replace(
            "# ok: h = acme_crypto.digest(\"sha256\", body)",
            "# ok: h = acme_crypto.digest(\"sha1\", body)",
        )
        .replace("\"acme.crypto.rsa-keygen\"", "\"py.hashlib.weak\"");
    let bad = dir.path().join("bad.toml");
    std::fs::write(&bad, src).unwrap();
    let o = bin()
        .args(["--lang", "tr", "validate-rules"])
        .arg(&bad)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&o.stdout);
    assert_eq!(o.status.code(), Some(1), "{text}");
    assert!(text.contains("satır 17: # ok eşleşti"), "{text}");
    assert!(text.contains("yerleşik"), "{text}");
    let o = bin()
        .args(["validate-rules", "-f", "json"])
        .arg(&bad)
        .output()
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["summary"]["failed"], 2);
    assert_eq!(
        v["packs"][0]["rules"][1]["errors"][0]["args"]["id"],
        "py.hashlib.weak"
    );

    // The validated pack also loads into a scan.
    let src_dir = tempfile::tempdir().unwrap();
    std::fs::write(
        src_dir.path().join("app.py"),
        "import acme_crypto\nh = acme_crypto.digest(\"md5\", body)\n",
    )
    .unwrap();
    let out = src_dir.path().join("r.json");
    let st = bin()
        .arg("scan")
        .arg(src_dir.path())
        .args(["-q", "--fail-on", "never", "--rules"])
        .arg(&pack)
        .arg("-o")
        .arg(&out)
        .status()
        .unwrap();
    assert!(st.success());
    assert!(rule_ids(&json(&out)).contains(&"acme.crypto.legacy-digest".to_string()));

    for shell in ["bash", "zsh", "fish", "powershell"] {
        let o = bin().args(["completions", shell]).output().unwrap();
        assert!(o.status.success(), "{shell}");
        let s = String::from_utf8_lossy(&o.stdout);
        assert!(
            s.contains("validate-rules") && s.contains("changed-since"),
            "{shell}"
        );
    }
    assert_eq!(
        bin()
            .args(["completions", "tcsh"])
            .output()
            .unwrap()
            .status
            .code(),
        Some(2)
    );
}

#[test]
fn html_dashboard_separates_safe_signals_and_keeps_data_inert() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    std::fs::write(
        root.join("site.conf"),
        "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768:X25519;\n}\n",
    )
    .unwrap();
    // A file name with markup in it. `<` and `>` are not allowed in Windows
    // file names; `&` and `'` must be escaped just the same.
    let name = if cfg!(windows) { "a&b'.py" } else { "a<b>.py" };
    std::fs::write(
        root.join(name),
        "import hashlib\nh = hashlib.md5(b\"x\")  # pqtools:ignore\n\n\nk = hashlib.sha1(b\"y\")\n",
    )
    .unwrap();
    std::fs::write(
        root.join("kex.py"),
        "from cryptography.hazmat.primitives.asymmetric import ec\nshared = private.exchange(ec.ECDH(), peer)\n",
    )
    .unwrap();
    let html = root.join("r.html");
    let st = bin()
        .args(["--lang", "tr", "scan"])
        .arg(root)
        .args(["-q", "--fail-on", "never", "-o"])
        .arg(&html)
        .status()
        .unwrap();
    assert!(st.success());
    let page = std::fs::read_to_string(&html).unwrap();
    // Hero: what needs action is apart from what is already quantum-safe.
    assert!(page.contains("Aksiyon gereken"));
    let safe = &page[page.find("id=\"safe-signals\"").unwrap()..];
    assert!(
        safe[..400].contains("X25519MLKEM768 ×1"),
        "{}",
        &safe[..400]
    );
    // Tabs: the inline-suppressed finding is in the second tab, hidden at first.
    assert!(page.contains("Aktif (3)"), "active tab");
    assert!(page.contains("Bastırılan / temel çizgi (1)"));
    assert!(page.contains("data-state=\"suppressed\""));
    // Filters, what-if, downloads, theme toggle, expandable detail rows.
    for id in [
        "id=\"fstatus\"",
        "id=\"fhndl\"",
        "id=\"fmosca\"",
        "id=\"crqc\"",
        "id=\"dl-csv\"",
        "id=\"dl-json\"",
        "id=\"theme\"",
        "class=\"exp\"",
        "class=\"d\" id=\"d0\" hidden",
    ] {
        assert!(page.contains(id), "{id}");
    }
    assert!(page.contains("min=\"2028\" max=\"2040\""));
    assert!(page.contains("Mosca marjı"));
    // The embedded data cannot close its script element.
    let start = page.find("id=\"pq-data\">").unwrap() + "id=\"pq-data\">".len();
    let end = start + page[start..].find("</script>").unwrap();
    let data: serde_json::Value = serde_json::from_str(&page[start..end]).unwrap();
    assert!(!page[start..end].contains('<'));
    assert_eq!(data.as_array().unwrap().len(), 4);
    assert!(
        data.as_array()
            .unwrap()
            .iter()
            .any(|f| f["location"].as_str().unwrap().starts_with(name))
    );
    // Outside the inert data the name only ever appears escaped.
    assert!(!page[..start].contains(name) && !page[end..].contains(name));
}
