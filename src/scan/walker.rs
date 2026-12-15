//! File discovery: respects .gitignore, skips vendored/build directories, binaries and huge files.

use globset::{Glob, GlobSet, GlobSetBuilder};
use ignore::WalkBuilder;
use std::collections::HashSet;
use std::path::{Path, PathBuf};

/// Directories skipped unless `include_vendored` is set.
pub const DEFAULT_EXCLUDES: &[&str] = &[
    "**/.git/**",
    "**/node_modules/**",
    "**/bower_components/**",
    "**/vendor/**",
    "**/third_party/**",
    "**/target/**",
    "**/dist/**",
    "**/build/**",
    "**/out/**",
    "**/.next/**",
    "**/__pycache__/**",
    "**/.venv/**",
    "**/venv/**",
    "**/.tox/**",
    "**/.terraform/**",
    "**/.gradle/**",
    "**/.idea/**",
    "**/Pods/**",
    "**/*.min.js",
    "**/*.map",
    // Lockfiles the dependency scanner understands are still read by it
    // (see `Entry::deps_only`); other lock files are skipped.
    "**/*.lock",
];

#[derive(Debug, Clone)]
pub struct WalkOptions {
    pub max_file_size: u64,
    /// Largest program or library read (streamed) by the binary scanner;
    /// other files above `max_file_size` are skipped.
    pub max_binary_size: u64,
    pub include_vendored: bool,
    pub hidden: bool,
    pub follow_links: bool,
    pub exclude: Vec<String>,
    /// Trees read only for what is installed there (programs, libraries,
    /// package databases), not as source code or configuration: the system
    /// directories of a container image.
    pub system: Vec<String>,
    /// Only files that differ from this git commit (plus untracked files):
    /// `scan --changed-since`. Not applied inside container images.
    pub changed_since: Option<String>,
}

impl Default for WalkOptions {
    fn default() -> Self {
        WalkOptions {
            max_file_size: 5 * 1024 * 1024,
            max_binary_size: super::binary::MAX_BINARY,
            include_vendored: false,
            hidden: true,
            follow_links: false,
            exclude: Vec::new(),
            system: Vec::new(),
            changed_since: None,
        }
    }
}

fn build_globs(patterns: impl IntoIterator<Item = String>) -> anyhow::Result<GlobSet> {
    let mut b = GlobSetBuilder::new();
    for p in patterns {
        b.add(Glob::new(&p)?);
        // `dir/` style patterns also match everything below.
        if !p.contains('*') {
            b.add(Glob::new(&format!("**/{}/**", p.trim_matches('/')))?);
            b.add(Glob::new(&format!("**/{}", p.trim_matches('/')))?);
        }
    }
    Ok(b.build()?)
}

/// Discovered file.
#[derive(Debug, Clone)]
pub struct Entry {
    pub path: PathBuf,
    /// Path relative to the scan root, `/`-separated.
    pub rel: String,
    pub size: u64,
    /// Lockfiles: excluded from the source, key and config scanners but read
    /// by the dependency scanner for resolved versions.
    pub deps_only: bool,
    /// Inside a system tree (see [`WalkOptions::system`]).
    pub system: bool,
}

/// Lists candidate files below `root` (or `root` itself if it is a file).
pub fn walk(root: &Path, opts: &WalkOptions) -> anyhow::Result<Vec<Entry>> {
    walk_only(root, opts, None)
}

/// [`walk`], keeping only the files in `only` (absolute canonical paths).
pub fn walk_only(
    root: &Path,
    opts: &WalkOptions,
    only: Option<&HashSet<PathBuf>>,
) -> anyhow::Result<Vec<Entry>> {
    let canonical_root = match only {
        Some(_) => Some(std::fs::canonicalize(root)?),
        None => None,
    };
    let selected = |path: &Path| match (only, &canonical_root) {
        (Some(set), Some(croot)) => {
            let rel = path.strip_prefix(root).unwrap_or(path);
            if rel.as_os_str().is_empty() {
                set.contains(croot)
            } else {
                set.contains(&croot.join(rel))
            }
        }
        _ => true,
    };
    let mut excludes: Vec<String> = opts.exclude.clone();
    if !opts.include_vendored {
        excludes.extend(DEFAULT_EXCLUDES.iter().map(|s| s.to_string()));
    } else {
        excludes.push("**/.git/**".into());
    }
    let globs = build_globs(excludes)?;
    let user = build_globs(opts.exclude.clone())?;
    let system = build_globs(opts.system.clone())?;
    let mut out = Vec::new();
    if root.is_file() {
        if !selected(root) {
            return Ok(out);
        }
        let size = root.metadata()?.len();
        let rel = root
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let deps_only = super::deps::is_lockfile(&rel);
        out.push(Entry {
            path: root.to_path_buf(),
            rel,
            size,
            deps_only,
            system: false,
        });
        return Ok(out);
    }
    let include_vendored = opts.include_vendored;
    let walker = WalkBuilder::new(root)
        .hidden(!opts.hidden)
        .follow_links(opts.follow_links)
        .git_ignore(true)
        .git_exclude(true)
        .require_git(false)
        .add_custom_ignore_filename(".pqtoolsignore")
        .filter_entry(move |e| {
            if e.depth() == 0 {
                return true;
            }
            if !e.file_type().is_some_and(|t| t.is_dir()) {
                return true;
            }
            let name = e.file_name().to_str();
            if name == Some(".git") {
                return false;
            }
            if !include_vendored
                && let Some(n) = name
                && matches!(
                    n,
                    "node_modules"
                        | "bower_components"
                        | "vendor"
                        | "third_party"
                        | "target"
                        | "dist"
                        | "build"
                        | "out"
                        | ".next"
                        | "__pycache__"
                        | ".venv"
                        | "venv"
                        | ".tox"
                        | ".terraform"
                        | ".gradle"
                        | ".idea"
                        | "Pods"
                )
            {
                return false;
            }
            true
        })
        .build();
    let has_user_excludes = !opts.exclude.is_empty();
    for e in walker.flatten() {
        if !e.file_type().is_some_and(|t| t.is_file()) {
            continue;
        }
        let path = e.path();
        if !selected(path) {
            continue;
        }
        let rel = path
            .strip_prefix(root)
            .unwrap_or(path)
            .to_string_lossy()
            .replace('\\', "/");
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let excluded =
            |g: &GlobSet| g.is_match(&rel) || (has_user_excludes && g.is_match(format!("/{rel}")));
        let deps_only = super::deps::is_lockfile(&name);
        if deps_only {
            // Lockfiles skip the generic `*.lock` exclusion but not vendored
            // directories or the user's own excludes.
            let vendored = !opts.include_vendored && build_dir_match(&rel);
            if excluded(&user) || vendored {
                continue;
            }
        } else if excluded(&globs) {
            continue;
        }
        let Ok(md) = e.metadata() else { continue };
        // Archives are not read whole (only their signature entries) and
        // programs are streamed, so the size limit does not apply to them.
        let archive = super::keys::archive::is_archive(&name);
        let large = md.len() > opts.max_file_size;
        if md.len() == 0
            || (large
                && !archive
                && !(md.len() <= opts.max_binary_size && super::binary::file_is_executable(path)))
        {
            continue;
        }
        let system = !opts.system.is_empty()
            && (system.is_match(&rel) || system.is_match(format!("/{rel}")));
        out.push(Entry {
            path: path.to_path_buf(),
            rel,
            size: md.len(),
            deps_only,
            system,
        });
    }
    out.sort_by(|a, b| a.rel.cmp(&b.rel));
    Ok(out)
}

/// Is `rel` inside a vendored or build directory of [`DEFAULT_EXCLUDES`]?
fn build_dir_match(rel: &str) -> bool {
    static DIRS: std::sync::LazyLock<GlobSet> = std::sync::LazyLock::new(|| {
        build_globs(
            DEFAULT_EXCLUDES
                .iter()
                .filter(|p| p.ends_with("/**"))
                .map(|s| s.to_string()),
        )
        .expect("built-in globs are valid")
    });
    DIRS.is_match(rel)
}

/// Heuristic binary detection: NUL byte in the first 8 KiB.
pub fn looks_binary(bytes: &[u8]) -> bool {
    bytes.iter().take(8192).any(|&b| b == 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn walks_and_excludes() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path();
        std::fs::create_dir_all(p.join("src")).unwrap();
        std::fs::create_dir_all(p.join("node_modules/x")).unwrap();
        std::fs::write(p.join("src/a.py"), "import rsa").unwrap();
        std::fs::write(p.join("node_modules/x/b.js"), "x").unwrap();
        let files = walk(p, &WalkOptions::default()).unwrap();
        let rels: Vec<_> = files.iter().map(|e| e.rel.as_str()).collect();
        assert_eq!(rels, vec!["src/a.py"]);
        // Lockfiles are listed for the dependency scanner only; other *.lock files are not.
        std::fs::write(p.join("Cargo.lock"), "[[package]]").unwrap();
        std::fs::write(p.join("flake.lock"), "{}").unwrap();
        std::fs::write(p.join("node_modules/x/package-lock.json"), "{}").unwrap();
        let files = walk(p, &WalkOptions::default()).unwrap();
        let lock: Vec<_> = files
            .iter()
            .map(|e| (e.rel.as_str(), e.deps_only))
            .collect();
        assert_eq!(lock, vec![("Cargo.lock", true), ("src/a.py", false)]);
        std::fs::remove_file(p.join("Cargo.lock")).unwrap();
        std::fs::remove_file(p.join("flake.lock")).unwrap();
        std::fs::remove_file(p.join("node_modules/x/package-lock.json")).unwrap();
        let all = walk(
            p,
            &WalkOptions {
                include_vendored: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(all.len(), 2);
    }
}
