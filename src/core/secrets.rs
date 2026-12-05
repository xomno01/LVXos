use regex::Regex;
use std::fs;
use std::path::Path;
use walkdir::WalkDir;

#[derive(Clone, Debug)]
pub struct SecretHit {
    pub file_path: String,
    pub line_num: usize,
    pub rule_name: String,
    pub severity: &'static str,
    pub masked_preview: String,
}

#[derive(Clone, Debug)]
pub struct SecretScanReport {
    pub files_scanned: usize,
    pub files_skipped: usize,
    pub hits: Vec<SecretHit>,
}

struct SecretRule {
    name: &'static str,
    severity: &'static str,
    regex: Regex,
}

fn build_rules() -> Vec<SecretRule> {
    vec![
        SecretRule {
            name: "AWS Access Key ID",
            severity: "CRITICAL",
            regex: Regex::new(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b").unwrap(),
        },
        SecretRule {
            name: "Private Key PEM Block",
            severity: "CRITICAL",
            regex: Regex::new(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----").unwrap(),
        },
        SecretRule {
            name: "GitHub Token",
            severity: "CRITICAL",
            regex: Regex::new(r"\bgh[pousr]_[A-Za-z0-9_]{24,}\b").unwrap(),
        },
        SecretRule {
            name: "Slack Bot/User Token",
            severity: "HIGH",
            regex: Regex::new(r"\bxox[baprs]-[0-9A-Za-z-]{18,}\b").unwrap(),
        },
        SecretRule {
            name: "Stripe Live Secret Key",
            severity: "CRITICAL",
            regex: Regex::new(r"\bsk_live_[0-9a-zA-Z]{16,}\b").unwrap(),
        },
        SecretRule {
            name: "Google API Key",
            severity: "HIGH",
            regex: Regex::new(r"\bAIza[0-9A-Za-z\-_]{35}\b").unwrap(),
        },
        SecretRule {
            name: "Database URI with Credentials",
            severity: "CRITICAL",
            regex: Regex::new(r"(?i)\b(postgres|postgresql|mysql|mongodb|redis)://[^:\s]+:[^@\s]{4,}@").unwrap(),
        },
        SecretRule {
            name: "JWT Token Literal",
            severity: "MEDIUM",
            regex: Regex::new(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b").unwrap(),
        },
        SecretRule {
            name: "Hardcoded Secret Assignment",
            severity: "HIGH",
            regex: Regex::new(r#"(?i)(?:api_secret|client_secret|secret_key|private_key|db_password|passwd|auth_token)\s*[:=]\s*["'][^"'\s]{10,}["']"#).unwrap(),
        },
        SecretRule {
            name: "Telegram Bot Token",
            severity: "HIGH",
            regex: Regex::new(r"\b\d{8,10}:[A-Za-z0-9_-]{35}\b").unwrap(),
        },
    ]
}

fn mask_secret(snippet: &str) -> String {
    let trimmed = snippet.trim();
    let chars: Vec<char> = trimmed.chars().collect();
    if chars.len() <= 10 {
        return "***MASKED***".into();
    }
    let head: String = chars.iter().take(6).collect();
    let tail: String = chars.iter().skip(chars.len() - 4).collect();
    format!("{}****{}", head, tail)
}

pub fn scan_directory_for_secrets(root: &Path) -> Result<SecretScanReport, String> {
    if !root.exists() {
        return Err(format!("Đường dẫn không tồn tại: {}", root.display()));
    }

    let rules = build_rules();
    let mut files_scanned = 0usize;
    let mut files_skipped = 0usize;
    let mut hits = Vec::new();

    let walker = WalkDir::new(root).into_iter().filter_entry(|entry| {
        let name = entry.file_name().to_string_lossy();
        if entry.file_type().is_dir() {
            return !matches!(
                name.as_ref(),
                ".git" | "target" | "node_modules" | "dist" | "build" | ".venv" | "__pycache__"
            );
        }
        true
    });

    for entry in walker.flatten() {
        if !entry.file_type().is_file() {
            continue;
        }
        let path = entry.path();
        let meta = match fs::metadata(path) {
            Ok(m) => m,
            Err(_) => {
                files_skipped += 1;
                continue;
            }
        };
        if meta.len() > 2 * 1024 * 1024 {
            files_skipped += 1;
            continue;
        }
        let bytes = match fs::read(path) {
            Ok(b) => b,
            Err(_) => {
                files_skipped += 1;
                continue;
            }
        };
        if bytes.iter().take(4096).any(|&b| b == 0) {
            files_skipped += 1;
            continue;
        }

        let text = String::from_utf8_lossy(&bytes);
        files_scanned += 1;

        for (idx, line) in text.lines().enumerate() {
            for rule in &rules {
                if let Some(m) = rule.regex.find(line) {
                    hits.push(SecretHit {
                        file_path: path.display().to_string(),
                        line_num: idx + 1,
                        rule_name: rule.name.to_string(),
                        severity: rule.severity,
                        masked_preview: mask_secret(m.as_str()),
                    });
                    if hits.len() >= 1000 {
                        return Ok(SecretScanReport {
                            files_scanned,
                            files_skipped,
                            hits,
                        });
                    }
                }
            }
        }
    }

    Ok(SecretScanReport {
        files_scanned,
        files_skipped,
        hits,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_rules_detect_and_mask() {
        let temp_dir = std::env::temp_dir().join("lvxos_secret_unit_test");
        let _ = fs::remove_dir_all(&temp_dir);
        fs::create_dir_all(&temp_dir).unwrap();
        let sample = temp_dir.join("leak.env");
        fs::write(&sample, "AWS_KEY=AKIAIOSFODNN7EXAMPLE\nDB_URL=postgres://admin:supersecret@db.internal:5432/app\n").unwrap();

        let report = scan_directory_for_secrets(&temp_dir).unwrap();
        let _ = fs::remove_dir_all(&temp_dir);
        assert!(report.files_scanned >= 1);
        assert!(report.hits.iter().any(|h| h.rule_name == "AWS Access Key ID" && h.masked_preview.contains("****")));
        assert!(report.hits.iter().any(|h| h.rule_name == "Database URI with Credentials"));
    }
}
