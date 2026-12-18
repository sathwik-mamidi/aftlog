use anyhow::Result;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use crate::snapshot::{FileChange, FileChangeKind};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretFinding {
    pub path: String,
    pub rule: String,
    pub evidence: String,
    pub confidence: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackageChange {
    pub path: String,
    pub ecosystem: String,
    pub kind: String,
}

pub fn package_changes(changes: &[FileChange]) -> Vec<PackageChange> {
    changes
        .iter()
        .filter_map(|change| {
            dependency_ecosystem(&change.path).map(|ecosystem| PackageChange {
                path: change.path.clone(),
                ecosystem: ecosystem.to_string(),
                kind: match change.kind {
                    FileChangeKind::Created => "created",
                    FileChangeKind::Modified => "modified",
                    FileChangeKind::Deleted => "deleted",
                }
                .to_string(),
            })
        })
        .collect()
}

pub fn scan_changed_files(root: &Path, changes: &[FileChange]) -> Vec<SecretFinding> {
    let mut findings = Vec::new();
    let mut seen = BTreeSet::new();

    for change in changes {
        if looks_sensitive_path(&change.path) {
            push_unique(
                &mut findings,
                &mut seen,
                SecretFinding {
                    path: change.path.clone(),
                    rule: "sensitive_path_touched".to_string(),
                    evidence: "sensitive-looking path changed".to_string(),
                    confidence: "medium".to_string(),
                },
            );
        }

        if matches!(change.kind, FileChangeKind::Deleted) {
            continue;
        }

        let path = root.join(&change.path);
        if let Ok(metadata) = fs::metadata(&path) {
            if metadata.len() > 1024 * 1024 || !metadata.is_file() {
                continue;
            }
        } else {
            continue;
        }

        if let Ok(text) = fs::read_to_string(&path) {
            for finding in scan_text(&change.path, &text) {
                push_unique(&mut findings, &mut seen, finding);
            }
        }
    }

    findings
}

pub fn scan_transcript(path: Option<&str>) -> Vec<SecretFinding> {
    let Some(path) = path else {
        return Vec::new();
    };
    let path_obj = Path::new(path);
    let Ok(metadata) = fs::metadata(path_obj) else {
        return Vec::new();
    };
    if metadata.len() > 4 * 1024 * 1024 {
        return vec![SecretFinding {
            path: path.to_string(),
            rule: "transcript_too_large_to_scan".to_string(),
            evidence: "transcript exceeded v0 scan limit".to_string(),
            confidence: "low".to_string(),
        }];
    }
    let Ok(text) = fs::read_to_string(path_obj) else {
        return Vec::new();
    };
    scan_text(path, &text)
}

pub fn scan_text(path: &str, text: &str) -> Vec<SecretFinding> {
    let mut findings = Vec::new();
    let rules = regex_rules().unwrap_or_default();

    for (name, regex) in rules {
        for mat in regex.find_iter(text).take(20) {
            findings.push(SecretFinding {
                path: path.to_string(),
                rule: name.to_string(),
                evidence: redact(mat.as_str()),
                confidence: "high".to_string(),
            });
        }
    }

    for token in
        text.split(|ch: char| ch.is_whitespace() || matches!(ch, '"' | '\'' | '`' | ',' | ';'))
    {
        let trimmed = token.trim_matches(|ch: char| {
            matches!(
                ch,
                ':' | '=' | '[' | ']' | '{' | '}' | '(' | ')' | '<' | '>' | '/'
            )
        });
        if trimmed.len() >= 32 && shannon_entropy(trimmed) >= 4.5 && has_mixed_classes(trimmed) {
            findings.push(SecretFinding {
                path: path.to_string(),
                rule: "high_entropy_token".to_string(),
                evidence: redact(trimmed),
                confidence: "medium".to_string(),
            });
        }
    }

    findings
}

/// Heuristic risk tag for the live feed — a triage hint, never a verdict,
/// and never used to block anything: aftlog is observe-only.
pub fn classify_command(command: &str) -> Option<&'static str> {
    let lower = command.to_ascii_lowercase();
    const DESTRUCTIVE: &[&str] = &[
        "rm -rf",
        "rm -fr",
        "rm -r ",
        "git reset --hard",
        "git clean",
        "git checkout -- ",
        "git push --force",
        "drop table",
        "drop database",
        "mkfs",
        "shred ",
        "truncate -s 0",
    ];
    if DESTRUCTIVE.iter().any(|pattern| lower.contains(pattern)) {
        return Some("destructive");
    }
    const SENSITIVE: &[&str] = &[
        ".env",
        ".ssh",
        "id_rsa",
        ".aws",
        ".zshrc",
        ".bashrc",
        "keychain",
        "credential",
        "secret",
        "token",
        "password",
    ];
    if SENSITIVE.iter().any(|pattern| lower.contains(pattern)) {
        return Some("sensitive");
    }
    const INSTALL: &[&str] = &[
        "npm install",
        "npm i ",
        "yarn add",
        "pnpm add",
        "pip install",
        "pip3 install",
        "uv add",
        "cargo install",
        "brew install",
        "rustup ",
        "gem install",
        "go install",
        "pyenv install",
        "apt install",
        "apt-get install",
    ];
    if INSTALL.iter().any(|pattern| lower.contains(pattern)) {
        return Some("install");
    }
    const NETWORK: &[&str] = &["curl ", "wget ", "nc ", "ssh ", "scp ", "rsync "];
    if NETWORK.iter().any(|pattern| lower.contains(pattern)) {
        return Some("network");
    }
    None
}

pub fn redact_inline(text: &str) -> String {
    let mut redacted = text.to_string();
    for (_name, regex) in regex_rules().unwrap_or_default() {
        redacted = regex
            .replace_all(&redacted, |caps: &regex::Captures| {
                caps.get(0)
                    .map(|value| redact(value.as_str()))
                    .unwrap_or_else(|| "[redacted]".to_string())
            })
            .into_owned();
    }
    redacted
}

fn regex_rules() -> Result<Vec<(&'static str, Regex)>> {
    Ok(vec![
        ("openai_key", Regex::new(r"\bsk-[A-Za-z0-9_-]{20,}\b")?),
        (
            "anthropic_key",
            Regex::new(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b")?,
        ),
        ("aws_access_key", Regex::new(r"\bAKIA[0-9A-Z]{16}\b")?),
        (
            "github_token",
            Regex::new(r"\b(?:github_pat_[A-Za-z0-9_]{22,}|gh[pousr]_[A-Za-z0-9]{30,})\b")?,
        ),
        (
            "slack_token",
            Regex::new(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")?,
        ),
        (
            "private_key_block",
            // Match through the END line (or to the end of the text) so the
            // key body is redacted, not just the header.
            Regex::new(
                r"(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|\z)",
            )?,
        ),
        (
            "bearer_token",
            Regex::new(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{20,}")?,
        ),
    ])
}

fn dependency_ecosystem(path: &str) -> Option<&'static str> {
    match path.rsplit('/').next().unwrap_or(path) {
        "package.json" | "package-lock.json" | "pnpm-lock.yaml" | "yarn.lock" | "bun.lockb"
        | "bun.lock" => Some("javascript"),
        "Cargo.toml" | "Cargo.lock" => Some("rust"),
        "pyproject.toml"
        | "requirements.txt"
        | "requirements-dev.txt"
        | "uv.lock"
        | "Pipfile.lock"
        | "poetry.lock" => Some("python"),
        "go.mod" | "go.sum" => Some("go"),
        "Gemfile" | "Gemfile.lock" => Some("ruby"),
        "Package.swift" | "Package.resolved" => Some("swift"),
        _ => None,
    }
}

pub fn looks_sensitive_path(path: &str) -> bool {
    let lowercase = path.to_ascii_lowercase();
    lowercase.ends_with(".env")
        || lowercase.contains("/.env")
        || lowercase.contains("secret")
        || lowercase.contains("credential")
        || lowercase.contains("private_key")
        || lowercase.contains("id_rsa")
}

fn redact(value: &str) -> String {
    let chars = value.chars().collect::<Vec<_>>();
    if chars.len() <= 10 {
        return "[redacted]".to_string();
    }
    let start = chars.iter().take(4).collect::<String>();
    let end = chars
        .iter()
        .rev()
        .take(4)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect::<String>();
    format!("{start}...[redacted]...{end}")
}

fn shannon_entropy(value: &str) -> f64 {
    let mut counts = std::collections::BTreeMap::new();
    let len = value.chars().count() as f64;
    if len == 0.0 {
        return 0.0;
    }
    for ch in value.chars() {
        *counts.entry(ch).or_insert(0_u32) += 1;
    }
    counts
        .values()
        .map(|count| {
            let p = *count as f64 / len;
            -p * p.log2()
        })
        .sum()
}

fn has_mixed_classes(value: &str) -> bool {
    let has_lower = value.chars().any(|ch| ch.is_ascii_lowercase());
    let has_upper = value.chars().any(|ch| ch.is_ascii_uppercase());
    let has_digit = value.chars().any(|ch| ch.is_ascii_digit());
    let has_symbol = value.chars().any(|ch| !ch.is_ascii_alphanumeric());
    [has_lower, has_upper, has_digit, has_symbol]
        .into_iter()
        .filter(|present| *present)
        .count()
        >= 3
}

fn push_unique(
    findings: &mut Vec<SecretFinding>,
    seen: &mut BTreeSet<(String, String, String)>,
    finding: SecretFinding,
) {
    let key = (
        finding.path.clone(),
        finding.rule.clone(),
        finding.evidence.clone(),
    );
    if seen.insert(key) {
        findings.push(finding);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_scan_redacts_key() {
        let secret = format!("{}{}", "sk-", "abcdefghijklmnopqrstuvwxyz123456");
        let findings = scan_text("x", &format!("OPENAI_API_KEY={secret}"));
        assert!(findings.iter().any(|finding| finding.rule == "openai_key"));
        assert!(!findings[0].evidence.contains("abcdefghijklmnopqrstuvwxyz"));
    }

    #[test]
    fn classify_command_tags_risk_tiers() {
        assert_eq!(classify_command("rm -rf dist"), Some("destructive"));
        assert_eq!(classify_command("cat ~/.zshrc"), Some("sensitive"));
        assert_eq!(classify_command("cargo install eza"), Some("install"));
        assert_eq!(classify_command("curl https://x.dev"), Some("network"));
        assert_eq!(classify_command("cargo test"), None);
        // destructive outranks sensitive when both match
        assert_eq!(classify_command("rm -rf .env"), Some("destructive"));
    }

    #[test]
    fn inline_redaction_removes_known_secret_values() {
        let secret = format!("{}{}", "sk-", "test1234567890abcdefghijklmnop");
        let text = format!("printf OPENAI_API_KEY={secret} > .env");
        let redacted = redact_inline(&text);

        assert!(redacted.contains("OPENAI_API_KEY="));
        assert!(!redacted.contains(&secret));
        assert!(redacted.contains("[redacted]"));
    }

    #[test]
    fn redact_inline_covers_key_bodies_and_common_tokens() {
        let body = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7";
        let key = format!(
            "cat > key.pem <<EOF\n-----BEGIN RSA PRIVATE KEY-----\n{body}\n-----END RSA PRIVATE KEY-----\nEOF"
        );
        assert!(!redact_inline(&key).contains(body));

        // Built at runtime so the test source itself holds no token-shaped text.
        let token = format!("{}{}", "ghp_", "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8");
        let clone = format!("git clone https://{token}@github.com/acme/repo");
        assert!(!redact_inline(&clone).contains(&token));

        let bearer = "abcdefghijklmnopqrstuvwxyz0123456789";
        let curl = format!("curl -H \"Authorization: Bearer {bearer}\" https://x.dev");
        assert!(!redact_inline(&curl).contains(bearer));
    }
}
