//! File discovery: respects .gitignore, skips vendored/build directories, binaries and huge files.

use globset::{Glob, GlobSet, GlobSetBuilder};
use ignore::WalkBuilder;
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
    "**/*.lock",
    "**/package-lock.json",
    "**/pnpm-lock.yaml",
];

#[derive(Debug, Clone)]
pub struct WalkOptions {
    pub max_file_size: u64,
    pub include_vendored: bool,
    pub hidden: bool,
    pub follow_links: bool,
    pub exclude: Vec<String>,
}

impl Default for WalkOptions {
    fn default() -> Self {
        WalkOptions {
            max_file_size: 5 * 1024 * 1024,
            include_vendored: false,
            hidden: true,
            follow_links: false,
            exclude: Vec::new(),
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
}

/// Lists candidate files below `root` (or `root` itself if it is a file).
pub fn walk(root: &Path, opts: &WalkOptions) -> anyhow::Result<Vec<Entry>> {
    let mut excludes: Vec<String> = opts.exclude.clone();
    if !opts.include_vendored {
        excludes.extend(DEFAULT_EXCLUDES.iter().map(|s| s.to_string()));
    } else {
        excludes.push("**/.git/**".into());
    }
    let globs = build_globs(excludes)?;
    let mut out = Vec::new();
    if root.is_file() {
        let size = root.metadata()?.len();
        let rel = root
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        out.push(Entry {
            path: root.to_path_buf(),
            rel,
            size,
        });
        return Ok(out);
    }
    let walker = WalkBuilder::new(root)
        .hidden(!opts.hidden)
        .follow_links(opts.follow_links)
        .git_ignore(true)
        .git_exclude(true)
        .require_git(false)
        .add_custom_ignore_filename(".pqtoolsignore")
        .build();
    for e in walker.flatten() {
        if !e.file_type().is_some_and(|t| t.is_file()) {
            continue;
        }
        let path = e.path();
        let rel = path
            .strip_prefix(root)
            .unwrap_or(path)
            .to_string_lossy()
            .replace('\\', "/");
        if globs.is_match(&rel) || globs.is_match(format!("/{rel}")) {
            continue;
        }
        let Ok(md) = e.metadata() else { continue };
        if md.len() == 0 || md.len() > opts.max_file_size {
            continue;
        }
        out.push(Entry {
            path: path.to_path_buf(),
            rel,
            size: md.len(),
        });
    }
    out.sort_by(|a, b| a.rel.cmp(&b.rel));
    Ok(out)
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
