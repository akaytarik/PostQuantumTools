//! `scan --changed-since <ref>`: the files of a git work tree that differ
//! from a commit (added, copied, modified, renamed or type-changed, staged or
//! not) plus untracked files that are not ignored.
//!
//! git runs with its file-system monitor, external diff drivers and text
//! conversion turned off, so a repository's own configuration cannot make
//! the scan run programs.

use anyhow::{Context, Result, bail};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Rejects references git could read as options or that cannot be a ref.
pub fn check_ref(reference: &str) -> Result<()> {
    if reference.is_empty()
        || reference.starts_with('-')
        || reference
            .chars()
            .any(|c| c.is_control() || c.is_whitespace())
    {
        bail!("--changed-since: '{reference}' is not a git reference");
    }
    Ok(())
}

fn git(dir: &Path, args: &[&str]) -> Result<Vec<u8>> {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args([
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.untrackedCache=false",
            "-c",
            "diff.external=",
        ])
        .args(args)
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env_remove("GIT_EXTERNAL_DIFF")
        .output()
        .context("--changed-since needs git on the PATH")?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        bail!("git {}: {}", args.join(" "), err.trim());
    }
    Ok(out.stdout)
}

fn split_z(bytes: &[u8]) -> impl Iterator<Item = &str> {
    bytes
        .split(|&b| b == 0)
        .filter(|p| !p.is_empty())
        .filter_map(|p| std::str::from_utf8(p).ok())
}

/// The work tree of `target` (a file or directory inside a git repository)
/// and its files changed since `reference`, as absolute canonical paths.
pub fn changed_files(target: &Path, reference: &str) -> Result<(PathBuf, HashSet<PathBuf>)> {
    check_ref(reference)?;
    let dir = if target.is_dir() {
        target.to_path_buf()
    } else {
        match target.parent() {
            Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
            _ => PathBuf::from("."),
        }
    };
    let top = git(&dir, &["rev-parse", "--show-toplevel"]).with_context(|| {
        format!(
            "--changed-since: {} is not in a git work tree",
            dir.display()
        )
    })?;
    let top = String::from_utf8_lossy(&top).trim().to_string();
    let top = std::fs::canonicalize(&top).with_context(|| top.clone())?;
    let spec = format!("{reference}^{{commit}}");
    let commit = git(
        &top,
        &[
            "rev-parse",
            "--verify",
            "--quiet",
            "--end-of-options",
            &spec,
        ],
    )
    .with_context(|| format!("--changed-since: unknown commit '{reference}'"))?;
    let commit = String::from_utf8_lossy(&commit).trim().to_string();
    let mut files = HashSet::new();
    let diff = git(
        &top,
        &[
            "diff",
            "--name-only",
            "-z",
            "--no-ext-diff",
            "--no-textconv",
            "--diff-filter=ACMRT",
            &commit,
            "--",
        ],
    )?;
    files.extend(split_z(&diff).map(|p| top.join(p)));
    let untracked = git(&top, &["ls-files", "--others", "--exclude-standard", "-z"])?;
    files.extend(split_z(&untracked).map(|p| top.join(p)));
    Ok((top, files))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_option_like_references() {
        assert!(check_ref("--output=/tmp/x").is_err());
        assert!(check_ref("").is_err());
        assert!(check_ref("main branch").is_err());
        assert!(check_ref("origin/main").is_ok());
        assert!(check_ref("HEAD~3").is_ok());
    }

    #[test]
    fn lists_changed_and_untracked_files() {
        let dir = tempfile::tempdir().unwrap();
        let run = |args: &[&str]| {
            let ok = Command::new("git")
                .arg("-C")
                .arg(dir.path())
                .args(["-c", "user.name=t", "-c", "user.email=t@example.invalid"])
                .args(args)
                .output()
                .unwrap()
                .status
                .success();
            assert!(ok, "git {args:?}");
        };
        run(&["init", "-q"]);
        std::fs::write(dir.path().join("old.py"), "x = 1\n").unwrap();
        std::fs::write(dir.path().join("kept.py"), "y = 1\n").unwrap();
        std::fs::write(dir.path().join(".gitignore"), "ignored.py\n").unwrap();
        run(&["add", "."]);
        run(&["commit", "-q", "-m", "base"]);
        std::fs::write(dir.path().join("old.py"), "x = 2\n").unwrap();
        std::fs::write(dir.path().join("new.py"), "z = 1\n").unwrap();
        std::fs::write(dir.path().join("ignored.py"), "z = 1\n").unwrap();
        let (top, files) = changed_files(dir.path(), "HEAD").unwrap();
        let mut names: Vec<String> = files
            .iter()
            .map(|p| p.strip_prefix(&top).unwrap().to_string_lossy().into_owned())
            .collect();
        names.sort();
        assert_eq!(names, ["new.py", "old.py"]);
        assert!(changed_files(dir.path(), "no-such-ref").is_err());
    }
}
