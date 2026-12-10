//! Language / file-type detection.

use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Language {
    Python,
    Java,
    Kotlin,
    Scala,
    Groovy,
    Go,
    JavaScript,
    TypeScript,
    C,
    Cpp,
    ObjC,
    CSharp,
    Rust,
    Php,
    Ruby,
    Swift,
    Dart,
    Elixir,
    Solidity,
    Shell,
    PowerShell,
    Dockerfile,
    Terraform,
    Bicep,
    Yaml,
    Json,
    Toml,
    Xml,
    Properties,
    Ini,
    Conf,
}

impl Language {
    pub fn as_str(self) -> &'static str {
        match self {
            Language::Python => "python",
            Language::Java => "java",
            Language::Kotlin => "kotlin",
            Language::Scala => "scala",
            Language::Groovy => "groovy",
            Language::Go => "go",
            Language::JavaScript => "javascript",
            Language::TypeScript => "typescript",
            Language::C => "c",
            Language::Cpp => "cpp",
            Language::ObjC => "objc",
            Language::CSharp => "csharp",
            Language::Rust => "rust",
            Language::Php => "php",
            Language::Ruby => "ruby",
            Language::Swift => "swift",
            Language::Dart => "dart",
            Language::Elixir => "elixir",
            Language::Solidity => "solidity",
            Language::Shell => "shell",
            Language::PowerShell => "powershell",
            Language::Dockerfile => "dockerfile",
            Language::Terraform => "terraform",
            Language::Bicep => "bicep",
            Language::Yaml => "yaml",
            Language::Json => "json",
            Language::Toml => "toml",
            Language::Xml => "xml",
            Language::Properties => "properties",
            Language::Ini => "ini",
            Language::Conf => "conf",
        }
    }

    pub fn from_name(name: &str) -> Option<Language> {
        ALL.iter().copied().find(|l| l.as_str() == name)
    }

    /// Programming languages (as opposed to configuration formats).
    pub fn is_code(self) -> bool {
        !matches!(
            self,
            Language::Shell
                | Language::PowerShell
                | Language::Dockerfile
                | Language::Terraform
                | Language::Bicep
                | Language::Yaml
                | Language::Json
                | Language::Toml
                | Language::Xml
                | Language::Properties
                | Language::Ini
                | Language::Conf
        )
    }

    /// Infrastructure-as-code / configuration languages.
    pub fn is_infra(self) -> bool {
        matches!(
            self,
            Language::Terraform
                | Language::Bicep
                | Language::Yaml
                | Language::Json
                | Language::Dockerfile
        )
    }
}

pub const ALL: &[Language] = &[
    Language::Python,
    Language::Java,
    Language::Kotlin,
    Language::Scala,
    Language::Groovy,
    Language::Go,
    Language::JavaScript,
    Language::TypeScript,
    Language::C,
    Language::Cpp,
    Language::ObjC,
    Language::CSharp,
    Language::Rust,
    Language::Php,
    Language::Ruby,
    Language::Swift,
    Language::Dart,
    Language::Elixir,
    Language::Solidity,
    Language::Shell,
    Language::PowerShell,
    Language::Dockerfile,
    Language::Terraform,
    Language::Bicep,
    Language::Yaml,
    Language::Json,
    Language::Toml,
    Language::Xml,
    Language::Properties,
    Language::Ini,
    Language::Conf,
];

/// Detects the language of a file from its name.
pub fn detect(path: &Path) -> Option<Language> {
    let name = path.file_name()?.to_str()?.to_ascii_lowercase();
    if name == "dockerfile" || name.starts_with("dockerfile.") || name.ends_with(".dockerfile") {
        return Some(Language::Dockerfile);
    }
    if name == "makefile" || name == "jenkinsfile" {
        return Some(Language::Shell);
    }
    if name == ".env" || name.starts_with(".env.") {
        return Some(Language::Properties);
    }
    if matches!(
        name.as_str(),
        "caddyfile"
            | "sshd_config"
            | "ssh_config"
            | ".htaccess"
            | "httpd.conf"
            | "main.cf"
            | "master.cf"
    ) || name.starts_with("caddyfile.")
    {
        return Some(Language::Conf);
    }
    let ext = name.rsplit_once('.').map(|(_, e)| e)?;
    Some(match ext {
        "py" | "pyw" | "pyi" => Language::Python,
        "java" => Language::Java,
        "kt" | "kts" => Language::Kotlin,
        "scala" | "sc" => Language::Scala,
        "groovy" | "gradle" => Language::Groovy,
        "go" => Language::Go,
        "js" | "mjs" | "cjs" | "jsx" => Language::JavaScript,
        "ts" | "tsx" | "mts" | "cts" => Language::TypeScript,
        "c" | "h" => Language::C,
        "cc" | "cpp" | "cxx" | "hpp" | "hh" | "hxx" | "ino" => Language::Cpp,
        "m" | "mm" => Language::ObjC,
        "cs" => Language::CSharp,
        "rs" => Language::Rust,
        "php" | "phtml" => Language::Php,
        "rb" | "rake" | "gemspec" => Language::Ruby,
        "swift" => Language::Swift,
        "dart" => Language::Dart,
        "ex" | "exs" => Language::Elixir,
        "sol" => Language::Solidity,
        "sh" | "bash" | "zsh" | "ksh" | "mk" => Language::Shell,
        "ps1" | "psm1" => Language::PowerShell,
        "tf" | "hcl" | "tfvars" => Language::Terraform,
        "bicep" | "bicepparam" => Language::Bicep,
        "yml" | "yaml" => Language::Yaml,
        "json" => Language::Json,
        "toml" => Language::Toml,
        "xml" | "csproj" | "config" => Language::Xml,
        "properties" | "env" => Language::Properties,
        "ini" | "cfg" | "cnf" => Language::Ini,
        "conf" | "ovpn" | "vhost" | "site" | "nginx" => Language::Conf,
        _ => return None,
    })
}

/// Paths that look like test code or fixtures.
pub fn is_test_path(path: &str) -> bool {
    let p = path.replace('\\', "/").to_ascii_lowercase();
    let segs: Vec<&str> = p.split('/').collect();
    let file = segs.last().copied().unwrap_or("");
    segs.iter().any(|s| {
        matches!(
            *s,
            "test" | "tests" | "__tests__" | "spec" | "specs" | "testdata" | "fixtures" | "testing"
        )
    }) || file.starts_with("test_")
        || file.ends_with("_test.go")
        || file.ends_with("_test.py")
        || file.contains(".test.")
        || file.contains(".spec.")
        || file.ends_with("test.java")
        || file.ends_with("tests.cs")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detection() {
        assert_eq!(detect(Path::new("a/b/main.go")), Some(Language::Go));
        assert_eq!(detect(Path::new("Dockerfile")), Some(Language::Dockerfile));
        assert_eq!(detect(Path::new("x/app.TSX")), Some(Language::TypeScript));
        assert_eq!(detect(Path::new("main.tf")), Some(Language::Terraform));
        assert_eq!(detect(Path::new("README")), None);
    }

    #[test]
    fn test_paths() {
        assert!(is_test_path("src/test/java/FooTest.java"));
        assert!(is_test_path("pkg/crypto_test.go"));
        assert!(is_test_path("web/app.spec.ts"));
        assert!(!is_test_path("src/main/java/Foo.java"));
        assert!(!is_test_path("src/attestation.rs"));
    }
}
