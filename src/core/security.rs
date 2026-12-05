use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use rand::rngs::OsRng;
use rand::RngCore;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use url::Url;

// ============================================
// SSRF IP & HOST VALIDATION
// ============================================

pub fn is_private_or_reserved_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    let n = u32::from_be_bytes(o);
    let in_cidr = |base: u32, prefix: u32| -> bool {
        let mask = if prefix == 0 { 0 } else { !0u32 << (32 - prefix) };
        (n & mask) == (base & mask)
    };

    in_cidr(0x0000_0000, 8)      // 0.0.0.0/8
        || in_cidr(0x0a00_0000, 8)  // 10.0.0.0/8
        || in_cidr(0x6440_0000, 10) // 100.64.0.0/10 (CGNAT)
        || in_cidr(0x7f00_0000, 8)  // 127.0.0.0/8 (Loopback)
        || in_cidr(0xa9fe_0000, 16) // 169.254.0.0/16 (Link-local / Cloud Metadata)
        || in_cidr(0xac10_0000, 12) // 172.16.0.0/12
        || in_cidr(0xc000_0000, 24) // 192.0.0.0/24
        || in_cidr(0xc000_0200, 24) // 192.0.2.0/24
        || in_cidr(0xc0a8_0000, 16) // 192.168.0.0/16
        || in_cidr(0xc612_0000, 15) // 198.18.0.0/15
        || in_cidr(0xc633_6400, 24) // 198.51.100.0/24
        || in_cidr(0xcb00_7100, 24) // 203.0.113.0/24
        || in_cidr(0xe000_0000, 4)  // 224.0.0.0/4 (Multicast)
        || in_cidr(0xf000_0000, 4)  // 240.0.0.0/4 (Reserved / Broadcast)
}

pub fn is_private_or_reserved_ipv6(ip: Ipv6Addr) -> bool {
    if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() {
        return true;
    }
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_private_or_reserved_ipv4(v4);
    }
    let segs = ip.segments();
    // IPv4-compatible ::w.x.y.z
    if segs[0] == 0 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0 && segs[4] == 0 && segs[5] == 0 {
        let v4 = Ipv4Addr::from(((segs[6] as u32) << 16) | (segs[7] as u32));
        return is_private_or_reserved_ipv4(v4);
    }
    // Unique local fc00::/7
    if (segs[0] & 0xfe00) == 0xfc00 {
        return true;
    }
    // Link-local fe80::/10 & deprecated site-local fec0::/10
    if (segs[0] & 0xffc0) == 0xfe80 || (segs[0] & 0xffc0) == 0xfec0 {
        return true;
    }
    // Discard 100::/64
    if segs[0] == 0x0100 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0 {
        return true;
    }
    // Documentation 2001:db8::/32
    if segs[0] == 0x2001 && segs[1] == 0x0db8 {
        return true;
    }
    false
}

pub fn is_private_or_reserved_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_private_or_reserved_ipv4(v4),
        IpAddr::V6(v6) => is_private_or_reserved_ipv6(v6),
    }
}

pub fn is_blocked_hostname(host: &str) -> bool {
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    h.is_empty()
        || h == "localhost"
        || h.ends_with(".localhost")
        || h.ends_with(".local")
        || h.ends_with(".internal")
        || h.ends_with(".arpa")
        || h == "metadata.google.internal"
}

pub fn validate_external_url(raw: &str, allow_local: bool) -> Result<Url, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 2048 {
        return Err("URL trống hoặc vượt quá giới hạn 2048 ký tự.".into());
    }
    let with_scheme = if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        trimmed.to_string()
    } else if trimmed.contains("://") {
        return Err("Chỉ cho phép giao thức http:// hoặc https://.".into());
    } else {
        format!("https://{}", trimmed)
    };

    let parsed = Url::parse(&with_scheme).map_err(|e| format!("URL không hợp lệ: {}", e))?;
    if parsed.scheme() != "http" && parsed.scheme() != "https" {
        return Err("Chỉ hỗ trợ http:// và https://.".into());
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("Không cho phép nhúng username/password trong URL.".into());
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| "URL thiếu hostname.".to_string())?
        .trim_matches(|c| c == '[' || c == ']');

    if !allow_local {
        if is_blocked_hostname(host) {
            return Err(format!("SSRF Guard đã chặn hostname nội bộ: {}", host));
        }
        if let Ok(ip) = host.parse::<IpAddr>() {
            if is_private_or_reserved_ip(ip) {
                return Err(format!("SSRF Guard đã chặn IP nội bộ/reserved: {}", ip));
            }
        }
    }
    Ok(parsed)
}

pub fn validate_domain_name(raw: &str) -> Result<String, String> {
    let clean = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if clean.is_empty() || clean.len() > 253 {
        return Err("Tên miền không hợp lệ.".into());
    }
    if clean.parse::<IpAddr>().is_ok() {
        return Err("Vui lòng nhập tên miền (không dùng IP literal).".into());
    }
    if is_blocked_hostname(&clean) {
        return Err("Tên miền thuộc vùng nội bộ bị chặn.".into());
    }
    let labels: Vec<&str> = clean.split('.').collect();
    if labels.len() < 2 {
        return Err("Tên miền cần ít nhất 2 nhãn (vd: example.com).".into());
    }
    for label in labels {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        {
            return Err(format!("Nhãn tên miền không hợp lệ: {}", label));
        }
    }
    Ok(clean)
}

// ============================================
// CVSS v3.1 BASE SCORE CALCULATOR (FIRST.org)
// ============================================

#[derive(Clone, Debug)]
pub struct Cvss31Metrics {
    pub av: &'static str,
    pub ac: &'static str,
    pub pr: &'static str,
    pub ui: &'static str,
    pub s: &'static str,
    pub c: &'static str,
    pub i: &'static str,
    pub a: &'static str,
}

impl Default for Cvss31Metrics {
    fn default() -> Self {
        Self {
            av: "N",
            ac: "L",
            pr: "N",
            ui: "N",
            s: "U",
            c: "H",
            i: "H",
            a: "H",
        }
    }
}

#[derive(Clone, Debug)]
pub struct Cvss31Result {
    pub score: f64,
    pub severity: &'static str,
    pub vector: String,
    pub impact_subscore: f64,
    pub exploitability_subscore: f64,
}

pub fn round_up_1(input: f64) -> f64 {
    let int_input = (input * 100_000.0).round() as i64;
    if int_input % 10_000 == 0 {
        (int_input as f64) / 100_000.0
    } else {
        ((int_input / 10_000) + 1) as f64 / 10.0
    }
}

pub fn calculate_cvss31(m: &Cvss31Metrics) -> Result<Cvss31Result, String> {
    let w_av = match m.av {
        "N" => 0.85,
        "A" => 0.62,
        "L" => 0.55,
        "P" => 0.20,
        _ => return Err("Invalid AV metric".into()),
    };
    let w_ac = match m.ac {
        "L" => 0.77,
        "H" => 0.44,
        _ => return Err("Invalid AC metric".into()),
    };
    let scope_changed = match m.s {
        "U" => false,
        "C" => true,
        _ => return Err("Invalid S metric".into()),
    };
    let w_pr = match (scope_changed, m.pr) {
        (_, "N") => 0.85,
        (false, "L") => 0.62,
        (false, "H") => 0.27,
        (true, "L") => 0.68,
        (true, "H") => 0.50,
        _ => return Err("Invalid PR metric".into()),
    };
    let w_ui = match m.ui {
        "N" => 0.85,
        "R" => 0.62,
        _ => return Err("Invalid UI metric".into()),
    };
    let cia_weight = |v: &str| -> Result<f64, String> {
        match v {
            "N" => Ok(0.0),
            "L" => Ok(0.22),
            "H" => Ok(0.56),
            _ => Err(format!("Invalid CIA metric: {}", v)),
        }
    };
    let w_c = cia_weight(m.c)?;
    let w_i = cia_weight(m.i)?;
    let w_a = cia_weight(m.a)?;

    let iss = 1.0 - ((1.0 - w_c) * (1.0 - w_i) * (1.0 - w_a));
    let impact = if scope_changed {
        7.52 * (iss - 0.029) - 3.25 * (iss - 0.02).powi(15)
    } else {
        6.42 * iss
    };
    let exploitability = 8.22 * w_av * w_ac * w_pr * w_ui;

    let score = if impact <= 0.0 {
        0.0
    } else if scope_changed {
        round_up_1((1.08 * (impact + exploitability)).min(10.0))
    } else {
        round_up_1((impact + exploitability).min(10.0))
    };

    let severity = if score >= 9.0 {
        "Critical"
    } else if score >= 7.0 {
        "High"
    } else if score >= 4.0 {
        "Medium"
    } else if score >= 0.1 {
        "Low"
    } else {
        "None"
    };

    let vector = format!(
        "CVSS:3.1/AV:{}/AC:{}/PR:{}/UI:{}/S:{}/C:{}/I:{}/A:{}",
        m.av, m.ac, m.pr, m.ui, m.s, m.c, m.i, m.a
    );

    Ok(Cvss31Result {
        score,
        severity,
        vector,
        impact_subscore: (impact.max(0.0) * 10.0).round() / 10.0,
        exploitability_subscore: (exploitability * 10.0).round() / 10.0,
    })
}

// ============================================
// IPv4 CIDR SUBNET CALCULATOR
// ============================================

#[derive(Clone, Debug)]
pub struct CidrInfo {
    pub cidr: String,
    pub input_ip: String,
    pub prefix: u8,
    pub network: String,
    pub broadcast: String,
    pub mask: String,
    pub wildcard: String,
    pub first_host: String,
    pub last_host: String,
    pub total_addresses: u64,
    pub usable_hosts: u64,
    pub ip_class: &'static str,
    pub is_private: bool,
    pub binary_mask: String,
}

pub fn calculate_cidr(input: &str) -> Result<CidrInfo, String> {
    let (ip_part, prefix_part) = input
        .trim()
        .split_once('/')
        .ok_or_else(|| "Định dạng CIDR không hợp lệ (ví dụ: 192.168.10.0/24)".to_string())?;
    let ipv4: Ipv4Addr = ip_part
        .trim()
        .parse()
        .map_err(|_| "Địa chỉ IPv4 không hợp lệ".to_string())?;
    let prefix: u8 = prefix_part
        .trim()
        .parse()
        .map_err(|_| "Prefix phải là số nguyên 0..32".to_string())?;
    if prefix > 32 {
        return Err("Prefix CIDR phải nằm trong 0..32".into());
    }

    let ip_int = u32::from(ipv4);
    let mask_int = if prefix == 0 { 0u32 } else { !0u32 << (32 - prefix) };
    let wildcard_int = !mask_int;
    let network_int = ip_int & mask_int;
    let broadcast_int = network_int | wildcard_int;

    let total_addresses = 1u64 << (32 - prefix);
    let (usable_hosts, first_host_int, last_host_int) = if prefix <= 30 {
        (total_addresses - 2, network_int.wrapping_add(1), broadcast_int.wrapping_sub(1))
    } else if prefix == 31 {
        (2, network_int, broadcast_int)
    } else {
        (1, network_int, broadcast_int)
    };

    let oct0 = (network_int >> 24) as u8;
    let ip_class = match oct0 {
        0..=127 => "A",
        128..=191 => "B",
        192..=223 => "C",
        224..=239 => "D (Multicast)",
        _ => "E (Reserved)",
    };

    let net_addr = Ipv4Addr::from(network_int);
    let mask_bytes = mask_int.to_be_bytes();
    let binary_mask = format!(
        "{:08b}.{:08b}.{:08b}.{:08b}",
        mask_bytes[0], mask_bytes[1], mask_bytes[2], mask_bytes[3]
    );

    Ok(CidrInfo {
        cidr: format!("{}/{}", net_addr, prefix),
        input_ip: ipv4.to_string(),
        prefix,
        network: net_addr.to_string(),
        broadcast: Ipv4Addr::from(broadcast_int).to_string(),
        mask: Ipv4Addr::from(mask_int).to_string(),
        wildcard: Ipv4Addr::from(wildcard_int).to_string(),
        first_host: Ipv4Addr::from(first_host_int).to_string(),
        last_host: Ipv4Addr::from(last_host_int).to_string(),
        total_addresses,
        usable_hosts,
        ip_class,
        is_private: is_private_or_reserved_ipv4(net_addr),
        binary_mask,
    })
}

// ============================================
// JWT ANALYZER & LINTER
// ============================================

#[allow(dead_code)]
#[derive(Clone, Debug)]
pub struct JwtFinding {
    pub severity: &'static str,
    pub code: &'static str,
    pub message: String,
}

#[allow(dead_code)]
#[derive(Clone, Debug)]
pub struct JwtAnalysis {
    pub header_json: String,
    pub payload_json: String,
    pub alg: String,
    pub signing_input: String,
    pub signature_b64url: String,
    pub findings: Vec<JwtFinding>,
}

const SENSITIVE_JWT_KEYS: &[&str] = &[
    "password", "passwd", "pass", "secret", "api_key", "apikey",
    "private_key", "ssn", "credit_card", "card_number", "cvv", "pin",
];

fn scan_sensitive_json_keys(val: &serde_json::Value, prefix: &str, out: &mut Vec<String>) {
    if let Some(map) = val.as_object() {
        for (k, v) in map {
            let path = if prefix.is_empty() {
                k.clone()
            } else {
                format!("{}.{}", prefix, k)
            };
            if SENSITIVE_JWT_KEYS.contains(&k.to_ascii_lowercase().as_str()) {
                out.push(path.clone());
            }
            if v.is_object() {
                scan_sensitive_json_keys(v, &path, out);
            }
        }
    }
}

pub fn analyze_jwt(raw_token: &str) -> Result<JwtAnalysis, String> {
    let parts: Vec<&str> = raw_token.trim().split('.').collect();
    if parts.len() != 3 || parts[0].is_empty() || parts[1].is_empty() {
        return Err("JWT phải có đúng 3 phần: header.payload.signature".into());
    }

    let hdr_bytes = URL_SAFE_NO_PAD
        .decode(parts[0])
        .map_err(|e| format!("Header Base64URL lỗi: {}", e))?;
    let pay_bytes = URL_SAFE_NO_PAD
        .decode(parts[1])
        .map_err(|e| format!("Payload Base64URL lỗi: {}", e))?;

    let header: serde_json::Value = serde_json::from_slice(&hdr_bytes)
        .map_err(|e| format!("Header JSON lỗi: {}", e))?;
    let payload: serde_json::Value = serde_json::from_slice(&pay_bytes)
        .map_err(|e| format!("Payload JSON lỗi: {}", e))?;

    let mut findings = Vec::new();
    let alg = header
        .get("alg")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();

    if alg.is_empty() || alg.eq_ignore_ascii_case("none") {
        findings.push(JwtFinding {
            severity: "CRITICAL",
            code: "JWT_ALG_NONE",
            message: "Thuật toán alg=none cho phép giả mạo token mà không cần chữ ký!".into(),
        });
    } else if alg.starts_with("HS") {
        findings.push(JwtFinding {
            severity: "INFO",
            code: "JWT_SYMMETRIC_ALG",
            message: format!("Token dùng HMAC đối xứng ({}) — kiểm tra secret >= 256-bit và chặn alg confusion.", alg),
        });
    }

    if header.get("jwk").is_some() || header.get("jku").is_some() || header.get("x5u").is_some() {
        findings.push(JwtFinding {
            severity: "WARN",
            code: "JWT_EMBEDDED_KEY_HEADER",
            message: "Header chứa jwk/jku/x5u — cần whitelist key URL phía server để chặn SSRF/key injection.".into(),
        });
    }

    let now_sec = chrono::Utc::now().timestamp();
    match payload.get("exp").and_then(|v| v.as_i64()) {
        None => findings.push(JwtFinding {
            severity: "MEDIUM",
            code: "JWT_NO_EXP",
            message: "Payload thiếu exp (expiration) — token có nguy cơ hợp lệ vô thời hạn.".into(),
        }),
        Some(exp) if exp < now_sec => findings.push(JwtFinding {
            severity: "HIGH",
            code: "JWT_EXPIRED",
            message: format!("Token đã hết hạn (exp={}).", exp),
        }),
        _ => {}
    }

    if let Some(nbf) = payload.get("nbf").and_then(|v| v.as_i64()) {
        if nbf > now_sec {
            findings.push(JwtFinding {
                severity: "INFO",
                code: "JWT_NOT_YET_VALID",
                message: format!("Token chưa có hiệu lực tới nbf={}.", nbf),
            });
        }
    }

    let mut leaked = Vec::new();
    scan_sensitive_json_keys(&payload, "", &mut leaked);
    if !leaked.is_empty() {
        findings.push(JwtFinding {
            severity: "HIGH",
            code: "JWT_SENSITIVE_CLAIMS",
            message: format!("Payload không mã hóa chứa dữ liệu nhạy cảm: {}", leaked.join(", ")),
        });
    }

    Ok(JwtAnalysis {
        header_json: serde_json::to_string_pretty(&header).unwrap_or_default(),
        payload_json: serde_json::to_string_pretty(&payload).unwrap_or_default(),
        alg,
        signing_input: format!("{}.{}", parts[0], parts[1]),
        signature_b64url: parts[2].to_string(),
        findings,
    })
}

// ============================================
// SECURITY HEADER & COOKIE AUDIT ENGINE
// ============================================

#[derive(Clone, Debug)]
pub struct HeaderCheck {
    pub id: &'static str,
    pub header: &'static str,
    pub status: &'static str,
    pub weight: u32,
    pub earned: u32,
    pub value: Option<String>,
    pub summary: String,
}

#[derive(Clone, Debug)]
pub struct CookieAudit {
    pub name: String,
    pub http_only: bool,
    pub secure: bool,
    pub same_site: Option<String>,
    pub issues: Vec<String>,
    pub passed: bool,
}

#[derive(Clone, Debug)]
pub struct DisclosureItem {
    pub header: String,
    pub value: String,
    pub severity: &'static str,
    pub note: String,
}

#[derive(Clone, Debug)]
pub struct RemediationSet {
    pub nginx: String,
    pub express: String,
    pub cloudflare: String,
}

#[derive(Clone, Debug)]
pub struct HeaderAuditResult {
    pub score: u32,
    pub grade: String,
    pub checks: Vec<HeaderCheck>,
    pub cookies: Vec<CookieAudit>,
    pub disclosures: Vec<DisclosureItem>,
    pub remediations: RemediationSet,
}

pub fn evaluate_security_headers(headers: &[(String, String)], is_https: bool) -> HeaderAuditResult {
    let mut map: HashMap<String, Vec<String>> = HashMap::new();
    for (k, v) in headers {
        map.entry(k.to_ascii_lowercase()).or_default().push(v.clone());
    }
    let get_one = |k: &str| -> Option<String> {
        map.get(k).map(|vals| vals.join(", "))
    };

    let mut checks = Vec::new();
    let mut raw_score: u32 = 0;

    // 1. Strict-Transport-Security (20)
    let hsts = get_one("strict-transport-security");
    if !is_https {
        checks.push(HeaderCheck {
            id: "hsts",
            header: "Strict-Transport-Security",
            status: "FAIL",
            weight: 20,
            earned: 0,
            value: hsts,
            summary: "Đích dùng HTTP thuần — thiếu HSTS chống downgrade MITM.".into(),
        });
    } else if let Some(val) = hsts {
        let lower = val.to_ascii_lowercase();
        let max_age = lower
            .split("max-age=")
            .nth(1)
            .and_then(|s| s.split(';').next())
            .and_then(|n| n.trim().parse::<u64>().ok())
            .unwrap_or(0);
        let has_sub = lower.contains("includesubdomains");
        if max_age >= 15_768_000 {
            let earned = if has_sub { 20 } else { 16 };
            raw_score += earned;
            checks.push(HeaderCheck {
                id: "hsts",
                header: "Strict-Transport-Security",
                status: if has_sub { "PASS" } else { "WARN" },
                weight: 20,
                earned,
                value: Some(val),
                summary: if has_sub {
                    format!("HSTS đạt chuẩn (max-age={}, includeSubDomains).", max_age)
                } else {
                    format!("HSTS max-age={}, khuyến nghị thêm includeSubDomains.", max_age)
                },
            });
        } else {
            raw_score += 8;
            checks.push(HeaderCheck {
                id: "hsts",
                header: "Strict-Transport-Security",
                status: "WARN",
                weight: 20,
                earned: 8,
                value: Some(val),
                summary: format!("max-age={} thấp hơn mức khuyến nghị >= 15768000.", max_age),
            });
        }
    } else {
        checks.push(HeaderCheck {
            id: "hsts",
            header: "Strict-Transport-Security",
            status: "FAIL",
            weight: 20,
            earned: 0,
            value: None,
            summary: "Thiếu HSTS header — dễ bị ép downgrade về HTTP.".into(),
        });
    }

    // 2. Content-Security-Policy (20)
    let csp = get_one("content-security-policy");
    let has_frame_ancestors = csp
        .as_ref()
        .map(|s| s.to_ascii_lowercase().contains("frame-ancestors"))
        .unwrap_or(false);
    if let Some(val) = csp {
        let lower = val.to_ascii_lowercase();
        let mut issues = Vec::new();
        if lower.contains("'unsafe-inline'") {
            issues.push("'unsafe-inline'");
        }
        if lower.contains("'unsafe-eval'") {
            issues.push("'unsafe-eval'");
        }
        if !lower.contains("default-src") && !lower.contains("script-src") {
            issues.push("thiếu default-src/script-src");
        }
        if issues.is_empty() {
            raw_score += 20;
            checks.push(HeaderCheck {
                id: "csp",
                header: "Content-Security-Policy",
                status: "PASS",
                weight: 20,
                earned: 20,
                value: Some(val),
                summary: "CSP chặt chẽ, không dùng unsafe-inline/unsafe-eval.".into(),
            });
        } else {
            raw_score += 10;
            checks.push(HeaderCheck {
                id: "csp",
                header: "Content-Security-Policy",
                status: "WARN",
                weight: 20,
                earned: 10,
                value: Some(val),
                summary: format!("Đã bật CSP nhưng còn yếu: {}.", issues.join(", ")),
            });
        }
    } else {
        checks.push(HeaderCheck {
            id: "csp",
            header: "Content-Security-Policy",
            status: "FAIL",
            weight: 20,
            earned: 0,
            value: None,
            summary: "Thiếu Content-Security-Policy chống XSS & script injection.".into(),
        });
    }

    // 3. X-Frame-Options (10)
    let xfo = get_one("x-frame-options");
    let xfo_ok = xfo
        .as_ref()
        .map(|s| matches!(s.trim().to_ascii_uppercase().as_str(), "DENY" | "SAMEORIGIN"))
        .unwrap_or(false);
    if xfo_ok {
        raw_score += 10;
        checks.push(HeaderCheck {
            id: "xfo",
            header: "X-Frame-Options",
            status: "PASS",
            weight: 10,
            earned: 10,
            value: xfo,
            summary: "Chống Clickjacking hợp lệ (DENY/SAMEORIGIN).".into(),
        });
    } else if has_frame_ancestors {
        raw_score += 8;
        checks.push(HeaderCheck {
            id: "xfo",
            header: "X-Frame-Options",
            status: "WARN",
            weight: 10,
            earned: 8,
            value: xfo,
            summary: "Đã có CSP frame-ancestors, nên bổ sung X-Frame-Options cho trình duyệt cũ.".into(),
        });
    } else {
        checks.push(HeaderCheck {
            id: "xfo",
            header: "X-Frame-Options",
            status: "FAIL",
            weight: 10,
            earned: 0,
            value: xfo,
            summary: "Thiếu X-Frame-Options và CSP frame-ancestors (nguy cơ Clickjacking).".into(),
        });
    }

    // 4. X-Content-Type-Options (10)
    let xcto = get_one("x-content-type-options");
    if xcto.as_deref().map(|s| s.trim().eq_ignore_ascii_case("nosniff")).unwrap_or(false) {
        raw_score += 10;
        checks.push(HeaderCheck {
            id: "xcto",
            header: "X-Content-Type-Options",
            status: "PASS",
            weight: 10,
            earned: 10,
            value: xcto,
            summary: "Đã bật nosniff ngăn chặn MIME sniffing.".into(),
        });
    } else {
        checks.push(HeaderCheck {
            id: "xcto",
            header: "X-Content-Type-Options",
            status: "FAIL",
            weight: 10,
            earned: 0,
            value: xcto,
            summary: "Thiếu X-Content-Type-Options: nosniff.".into(),
        });
    }

    // 5. Referrer-Policy (10)
    let rp = get_one("referrer-policy");
    let rp_strong = rp
        .as_ref()
        .map(|s| {
            let l = s.to_ascii_lowercase();
            ["no-referrer", "same-origin", "strict-origin", "strict-origin-when-cross-origin"]
                .iter()
                .any(|p| l.contains(p))
        })
        .unwrap_or(false);
    if rp_strong {
        raw_score += 10;
        checks.push(HeaderCheck {
            id: "rp",
            header: "Referrer-Policy",
            status: "PASS",
            weight: 10,
            earned: 10,
            value: rp,
            summary: "Kiểm soát rò rỉ Referer tốt.".into(),
        });
    } else if rp.is_some() {
        raw_score += 4;
        checks.push(HeaderCheck {
            id: "rp",
            header: "Referrer-Policy",
            status: "WARN",
            weight: 10,
            earned: 4,
            value: rp,
            summary: "Referrer-Policy yếu; khuyến nghị strict-origin-when-cross-origin.".into(),
        });
    } else {
        checks.push(HeaderCheck {
            id: "rp",
            header: "Referrer-Policy",
            status: "FAIL",
            weight: 10,
            earned: 0,
            value: None,
            summary: "Thiếu Referrer-Policy.".into(),
        });
    }

    // 6. Permissions-Policy (10)
    let pp = get_one("permissions-policy").or_else(|| get_one("feature-policy"));
    if pp.as_ref().map(|s| !s.trim().is_empty()).unwrap_or(false) {
        raw_score += 10;
        checks.push(HeaderCheck {
            id: "pp",
            header: "Permissions-Policy",
            status: "PASS",
            weight: 10,
            earned: 10,
            value: pp,
            summary: "Đã giới hạn quyền Browser API phần cứng.".into(),
        });
    } else {
        checks.push(HeaderCheck {
            id: "pp",
            header: "Permissions-Policy",
            status: "FAIL",
            weight: 10,
            earned: 0,
            value: None,
            summary: "Thiếu Permissions-Policy.".into(),
        });
    }

    // 7. COOP (10)
    let coop = get_one("cross-origin-opener-policy");
    if coop
        .as_deref()
        .map(|s| matches!(s.trim().to_ascii_lowercase().as_str(), "same-origin" | "same-origin-allow-popups"))
        .unwrap_or(false)
    {
        raw_score += 10;
        checks.push(HeaderCheck {
            id: "coop",
            header: "Cross-Origin-Opener-Policy",
            status: "PASS",
            weight: 10,
            earned: 10,
            value: coop,
            summary: "Đã cô lập Browsing Context chống XS-Leaks.".into(),
        });
    } else {
        checks.push(HeaderCheck {
            id: "coop",
            header: "Cross-Origin-Opener-Policy",
            status: "WARN",
            weight: 10,
            earned: 0,
            value: coop,
            summary: "Nên bật Cross-Origin-Opener-Policy: same-origin.".into(),
        });
    }

    // 8. CORP (10)
    let corp = get_one("cross-origin-resource-policy");
    if corp
        .as_deref()
        .map(|s| matches!(s.trim().to_ascii_lowercase().as_str(), "same-origin" | "same-site" | "cross-origin"))
        .unwrap_or(false)
    {
        raw_score += 10;
        checks.push(HeaderCheck {
            id: "corp",
            header: "Cross-Origin-Resource-Policy",
            status: "PASS",
            weight: 10,
            earned: 10,
            value: corp,
            summary: "Đã cấu hình Cross-Origin-Resource-Policy.".into(),
        });
    } else {
        raw_score += 3;
        checks.push(HeaderCheck {
            id: "corp",
            header: "Cross-Origin-Resource-Policy",
            status: "WARN",
            weight: 10,
            earned: 3,
            value: corp,
            summary: "Nên thêm Cross-Origin-Resource-Policy: same-origin.".into(),
        });
    }

    // Disclosures
    let mut disclosures = Vec::new();
    let mut penalty: u32 = 0;
    for bh in ["server", "x-powered-by", "x-aspnet-version", "x-generator"] {
        if let Some(val) = get_one(bh) {
            let has_ver = val.chars().any(|c| c.is_ascii_digit()) || bh != "server";
            if has_ver {
                penalty += 4;
            }
            disclosures.push(DisclosureItem {
                header: bh.to_string(),
                value: val,
                severity: if has_ver { "WARN" } else { "INFO" },
                note: if has_ver {
                    "Tiết lộ công nghệ/version giúp kẻ tấn công dò CVE.".into()
                } else {
                    "Có banner server (không lộ version cụ thể).".into()
                },
            });
        }
    }

    // Cookies
    let mut cookies = Vec::new();
    if let Some(raw_cookies) = map.get("set-cookie") {
        for c_str in raw_cookies {
            let parts: Vec<&str> = c_str.split(';').map(|s| s.trim()).collect();
            let name = parts
                .first()
                .and_then(|kv| kv.split('=').next())
                .unwrap_or("(unnamed)")
                .to_string();
            let attrs: Vec<String> = parts.iter().skip(1).map(|a| a.to_ascii_lowercase()).collect();
            let http_only = attrs.iter().any(|a| a == "httponly");
            let secure = attrs.iter().any(|a| a == "secure");
            let same_site = attrs
                .iter()
                .find(|a| a.starts_with("samesite="))
                .map(|a| a.trim_start_matches("samesite=").to_string());

            let mut issues = Vec::new();
            if !http_only {
                issues.push("HttpOnly".to_string());
            }
            if is_https && !secure {
                issues.push("Secure".to_string());
            }
            if same_site.is_none() {
                issues.push("SameSite".to_string());
            }
            if !issues.is_empty() {
                penalty += 3;
            }
            cookies.push(CookieAudit {
                name,
                http_only,
                secure,
                same_site,
                passed: issues.is_empty(),
                issues,
            });
        }
    }

    let score = raw_score.saturating_sub(penalty.min(20)).min(100);
    let grade = match score {
        95..=100 => "A+",
        85..=94 => "A",
        72..=84 => "B",
        55..=71 => "C",
        40..=54 => "D",
        _ => "F",
    }
    .to_string();

    let failed: Vec<&str> = checks
        .iter()
        .filter(|c| c.status != "PASS")
        .map(|c| c.id)
        .collect();
    let remediations = build_remediations(&failed, !disclosures.is_empty());

    HeaderAuditResult {
        score,
        grade,
        checks,
        cookies,
        disclosures,
        remediations,
    }
}

fn build_remediations(failed_ids: &[&str], has_disclosure: bool) -> RemediationSet {
    let mut nginx = Vec::new();
    let mut express = Vec::new();
    let mut cf = Vec::new();

    if has_disclosure {
        nginx.push("server_tokens off;");
        express.push("app.disable('x-powered-by');");
    }
    if failed_ids.contains(&"hsts") {
        nginx.push("add_header Strict-Transport-Security \"max-age=31536000; includeSubDomains; preload\" always;");
        express.push("  hsts: { maxAge: 31536000, includeSubDomains: true, preload: true },");
        cf.push("Strict-Transport-Security: max-age=31536000; includeSubDomains; preload");
    }
    if failed_ids.contains(&"csp") {
        nginx.push("add_header Content-Security-Policy \"default-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self';\" always;");
        express.push("  contentSecurityPolicy: { directives: { defaultSrc: [\"'self'\"], objectSrc: [\"'none'\"], frameAncestors: [\"'none'\"] } },");
        cf.push("Content-Security-Policy: default-src 'self'; object-src 'none'; frame-ancestors 'none'");
    }
    if failed_ids.contains(&"xfo") {
        nginx.push("add_header X-Frame-Options \"DENY\" always;");
        express.push("  frameguard: { action: \"deny\" },");
        cf.push("X-Frame-Options: DENY");
    }
    if failed_ids.contains(&"xcto") {
        nginx.push("add_header X-Content-Type-Options \"nosniff\" always;");
        express.push("  noSniff: true,");
        cf.push("X-Content-Type-Options: nosniff");
    }
    if failed_ids.contains(&"rp") {
        nginx.push("add_header Referrer-Policy \"strict-origin-when-cross-origin\" always;");
        express.push("  referrerPolicy: { policy: \"strict-origin-when-cross-origin\" },");
        cf.push("Referrer-Policy: strict-origin-when-cross-origin");
    }
    if failed_ids.contains(&"pp") {
        nginx.push("add_header Permissions-Policy \"camera=(), microphone=(), geolocation=()\" always;");
        cf.push("Permissions-Policy: camera=(), microphone=(), geolocation=()");
    }
    if failed_ids.contains(&"coop") {
        nginx.push("add_header Cross-Origin-Opener-Policy \"same-origin\" always;");
    }
    if failed_ids.contains(&"corp") {
        nginx.push("add_header Cross-Origin-Resource-Policy \"same-origin\" always;");
    }

    RemediationSet {
        nginx: if nginx.is_empty() {
            "# All audited headers already meet hardened baseline.".into()
        } else {
            nginx.join("\n")
        },
        express: if express.is_empty() {
            "// All audited headers already meet hardened baseline.".into()
        } else {
            format!("const helmet = require('helmet');\napp.use(helmet({{\n{}\n}}));", express.join("\n"))
        },
        cloudflare: if cf.is_empty() {
            "# No missing Cloudflare Transform rules.".into()
        } else {
            cf.join("\n")
        },
    }
}

// ============================================
// CSPRNG PASSWORD GENERATOR & ENTROPY
// ============================================

#[derive(Clone, Debug)]
pub struct PasswordStats {
    pub length: usize,
    pub pool_size: usize,
    pub entropy_bits: f64,
    pub shannon_bits: f64,
    pub strength: &'static str,
    pub warnings: Vec<String>,
}

fn csprng_index(max_exclusive: usize) -> usize {
    if max_exclusive <= 1 {
        return 0;
    }
    let max_u32 = max_exclusive as u32;
    let limit = (u32::MAX / max_u32) * max_u32;
    loop {
        let r = OsRng.next_u32();
        if r < limit {
            return (r % max_u32) as usize;
        }
    }
}

pub fn generate_secure_password(
    length: usize,
    upper: bool,
    lower: bool,
    digits: bool,
    symbols: bool,
) -> String {
    let len = length.clamp(8, 128);
    let mut pools: Vec<&[u8]> = Vec::new();
    if lower {
        pools.push(b"abcdefghijklmnopqrstuvwxyz");
    }
    if upper {
        pools.push(b"ABCDEFGHIJKLMNOPQRSTUVWXYZ");
    }
    if digits {
        pools.push(b"0123456789");
    }
    if symbols {
        pools.push(b"!@#$%^&*()-_=+[]{}|;:,.<>?");
    }
    if pools.is_empty() {
        pools.push(b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789");
    }

    let combined: Vec<u8> = pools.iter().flat_map(|p| p.iter().copied()).collect();
    let mut out = Vec::with_capacity(len);
    for pool in &pools {
        if out.len() < len {
            out.push(pool[csprng_index(pool.len())]);
        }
    }
    while out.len() < len {
        out.push(combined[csprng_index(combined.len())]);
    }
    for i in (1..out.len()).rev() {
        let j = csprng_index(i + 1);
        out.swap(i, j);
    }
    String::from_utf8(out).unwrap_or_default()
}

pub fn analyze_password(pwd: &str) -> PasswordStats {
    if pwd.is_empty() {
        return PasswordStats {
            length: 0,
            pool_size: 0,
            entropy_bits: 0.0,
            shannon_bits: 0.0,
            strength: "Empty",
            warnings: vec![],
        };
    }

    let mut pool_size = 0usize;
    if pwd.chars().any(|c| c.is_ascii_lowercase()) {
        pool_size += 26;
    }
    if pwd.chars().any(|c| c.is_ascii_uppercase()) {
        pool_size += 26;
    }
    if pwd.chars().any(|c| c.is_ascii_digit()) {
        pool_size += 10;
    }
    if pwd.chars().any(|c| !c.is_ascii_alphanumeric()) {
        pool_size += 32;
    }

    let len = pwd.chars().count();
    let entropy_bits = ((len as f64) * (pool_size.max(1) as f64).log2() * 10.0).round() / 10.0;

    let mut freq: HashMap<char, usize> = HashMap::new();
    for ch in pwd.chars() {
        *freq.entry(ch).or_insert(0) += 1;
    }
    let shannon_per_char: f64 = freq
        .values()
        .map(|&c| {
            let p = c as f64 / len as f64;
            -p * p.log2()
        })
        .sum();
    let shannon_bits = ((shannon_per_char * len as f64) * 10.0).round() / 10.0;

    let mut warnings = Vec::new();
    if len < 12 {
        warnings.push("Độ dài dưới 12 ký tự".into());
    }
    let lower = pwd.to_ascii_lowercase();
    for pat in ["1234", "abcd", "qwerty", "password", "admin"] {
        if lower.contains(pat) {
            warnings.push(format!("Chứa mẫu dễ đoán: {}", pat));
            break;
        }
    }

    let strength = if entropy_bits >= 95.0 && warnings.is_empty() {
        "Hardened"
    } else if entropy_bits >= 70.0 && warnings.is_empty() {
        "Strong"
    } else if entropy_bits >= 50.0 {
        "Moderate"
    } else if entropy_bits >= 30.0 {
        "Weak"
    } else {
        "Critical Weak"
    };

    PasswordStats {
        length: len,
        pool_size,
        entropy_bits,
        shannon_bits,
        strength,
        warnings,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssrf_blocks_private_ipv4_and_ipv6() {
        for s in [
            "127.0.0.1",
            "10.0.0.1",
            "172.16.5.10",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "::1",
            "::",
            "fe80::1",
            "fc00::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
        ] {
            let ip: IpAddr = s.parse().unwrap();
            assert!(is_private_or_reserved_ip(ip), "Should block {}", s);
        }
        for s in ["1.1.1.1", "8.8.8.8", "93.184.216.34", "2606:4700:4700::1111"] {
            let ip: IpAddr = s.parse().unwrap();
            assert!(!is_private_or_reserved_ip(ip), "Should allow {}", s);
        }
    }

    #[test]
    fn cvss_vectors_match_first_spec() {
        let r1 = calculate_cvss31(&Cvss31Metrics::default()).unwrap();
        assert_eq!(r1.score, 9.8);
        assert_eq!(r1.severity, "Critical");

        let r2 = calculate_cvss31(&Cvss31Metrics {
            av: "N", ac: "L", pr: "L", ui: "R", s: "C", c: "L", i: "L", a: "N",
        }).unwrap();
        assert_eq!(r2.score, 5.4);
        assert_eq!(r2.severity, "Medium");

        let r3 = calculate_cvss31(&Cvss31Metrics {
            av: "N", ac: "L", pr: "N", ui: "N", s: "U", c: "N", i: "N", a: "N",
        }).unwrap();
        assert_eq!(r3.score, 0.0);
        assert_eq!(r3.severity, "None");
    }

    #[test]
    fn cidr_calculation_correct() {
        let c = calculate_cidr("192.168.10.42/24").unwrap();
        assert_eq!(c.network, "192.168.10.0");
        assert_eq!(c.broadcast, "192.168.10.255");
        assert_eq!(c.mask, "255.255.255.0");
        assert_eq!(c.usable_hosts, 254);
        assert!(c.is_private);
    }

    #[test]
    fn jwt_linter_flags_issues() {
        let hdr = URL_SAFE_NO_PAD.encode(br#"{"alg":"none","typ":"JWT"}"#);
        let pay = URL_SAFE_NO_PAD.encode(br#"{"sub":"1","api_key":"leak","exp":1500000000}"#);
        let tok = format!("{}.{}.", hdr, pay);
        let res = analyze_jwt(&tok).unwrap();
        let codes: Vec<&str> = res.findings.iter().map(|f| f.code).collect();
        assert!(codes.contains(&"JWT_ALG_NONE"));
        assert!(codes.contains(&"JWT_EXPIRED"));
        assert!(codes.contains(&"JWT_SENSITIVE_CLAIMS"));
    }

    #[test]
    fn header_audit_grades() {
        let good = vec![
            ("Strict-Transport-Security".into(), "max-age=31536000; includeSubDomains".into()),
            ("Content-Security-Policy".into(), "default-src 'self'; frame-ancestors 'none'".into()),
            ("X-Frame-Options".into(), "DENY".into()),
            ("X-Content-Type-Options".into(), "nosniff".into()),
            ("Referrer-Policy".into(), "strict-origin-when-cross-origin".into()),
            ("Permissions-Policy".into(), "camera=()".into()),
            ("Cross-Origin-Opener-Policy".into(), "same-origin".into()),
            ("Cross-Origin-Resource-Policy".into(), "same-origin".into()),
        ];
        let res = evaluate_security_headers(&good, true);
        assert_eq!(res.score, 100);
        assert_eq!(res.grade, "A+");
    }
}
