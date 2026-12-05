use crate::core::crypto::compute_hashes;
use crate::core::security::{
    evaluate_security_headers, is_private_or_reserved_ip, validate_domain_name,
    validate_external_url, HeaderAuditResult,
};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use serde::Deserialize;
use std::net::{IpAddr, SocketAddr};
use std::sync::mpsc::Sender;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{lookup_host, TcpStream};
use tokio::sync::Semaphore;
use tokio_rustls::TlsConnector;
use x509_parser::prelude::*;

// ============================================
// PORT SCANNER (PORTHAWK)
// ============================================

#[derive(Clone, Debug)]
pub struct OpenPortHit {
    pub port: u16,
    pub service: &'static str,
    pub latency_ms: u64,
    pub banner: String,
}

#[derive(Clone, Debug)]
pub enum ScanEvent {
    Progress { done: usize, total: usize },
    Found(OpenPortHit),
    Finished { elapsed_ms: u64 },
    Error(String),
}

pub fn common_service_name(port: u16) -> &'static str {
    match port {
        21 => "FTP",
        22 => "SSH",
        23 => "Telnet",
        25 => "SMTP",
        53 => "DNS",
        80 => "HTTP",
        110 => "POP3",
        135 => "MSRPC",
        139 => "NetBIOS",
        143 => "IMAP",
        443 => "HTTPS",
        445 => "SMB",
        1433 => "MSSQL",
        1521 => "Oracle",
        3000 => "DevHTTP",
        3306 => "MySQL",
        3389 => "RDP",
        5432 => "PostgreSQL",
        5900 => "VNC",
        6379 => "Redis",
        8000 => "HTTP-Alt",
        8080 => "HTTP-Proxy",
        8443 => "HTTPS-Alt",
        9000 => "Sonar/App",
        27017 => "MongoDB",
        _ => "Unknown",
    }
}

pub fn parse_port_spec(spec: &str) -> Result<Vec<u16>, String> {
    let clean = spec.trim();
    if clean.is_empty() {
        return Err("Danh sách port không được trống.".into());
    }
    let mut ports = Vec::new();
    for part in clean.split(',') {
        let p = part.trim();
        if p.is_empty() {
            continue;
        }
        if let Some((a, b)) = p.split_once('-') {
            let start: u16 = a.trim().parse().map_err(|_| format!("Port không hợp lệ: {}", a))?;
            let end: u16 = b.trim().parse().map_err(|_| format!("Port không hợp lệ: {}", b))?;
            if start == 0 || start > end {
                return Err(format!("Khoảng port không hợp lệ: {}", p));
            }
            for port in start..=end {
                ports.push(port);
                if ports.len() > 4096 {
                    return Err("Giới hạn tối đa 4096 port mỗi lượt quét.".into());
                }
            }
        } else {
            let port: u16 = p.parse().map_err(|_| format!("Port không hợp lệ: {}", p))?;
            if port == 0 {
                return Err("Port 0 không hợp lệ.".into());
            }
            ports.push(port);
        }
    }
    ports.sort_unstable();
    ports.dedup();
    if ports.is_empty() {
        return Err("Không có port hợp lệ nào được chọn.".into());
    }
    Ok(ports)
}

pub async fn resolve_target_ip(host: &str, port: u16, allow_local: bool) -> Result<IpAddr, String> {
    let clean = host.trim().trim_matches(|c| c == '[' || c == ']');
    if clean.is_empty() {
        return Err("Hostname/IP mục tiêu không được trống.".into());
    }
    if let Ok(ip) = clean.parse::<IpAddr>() {
        if !allow_local && is_private_or_reserved_ip(ip) {
            return Err(format!("SSRF Guard chặn IP nội bộ/loopback: {} (bật Allow Localhost/LAN nếu quét lab nội bộ)", ip));
        }
        return Ok(ip);
    }

    let addrs: Vec<SocketAddr> = lookup_host((clean, port))
        .await
        .map_err(|e| format!("Lỗi phân giải DNS '{}': {}", clean, e))?
        .collect();
    if addrs.is_empty() {
        return Err(format!("Không phân giải được IP cho '{}'", clean));
    }
    if !allow_local {
        for a in &addrs {
            if is_private_or_reserved_ip(a.ip()) {
                return Err(format!("SSRF Guard chặn '{}' (phân giải tới {})", clean, a.ip()));
            }
        }
    }
    Ok(addrs[0].ip())
}

pub async fn scan_ports_async(
    host: String,
    ports: Vec<u16>,
    timeout_ms: u64,
    concurrency: usize,
    allow_local: bool,
    tx: Sender<ScanEvent>,
) {
    let started = Instant::now();
    let target_ip = match resolve_target_ip(&host, ports[0], allow_local).await {
        Ok(ip) => ip,
        Err(e) => {
            let _ = tx.send(ScanEvent::Error(e));
            return;
        }
    };

    let total = ports.len();
    let sem = Arc::new(Semaphore::new(concurrency.clamp(4, 256)));
    let timeout = Duration::from_millis(timeout_ms.clamp(150, 5000));
    let mut handles = Vec::with_capacity(total);

    for port in ports {
        let permit_sem = sem.clone();
        let tx_clone = tx.clone();
        let addr = SocketAddr::new(target_ip, port);

        handles.push(tokio::spawn(async move {
            let _permit = permit_sem.acquire().await.ok();
            let t0 = Instant::now();
            if let Ok(Ok(mut stream)) = tokio::time::timeout(timeout, TcpStream::connect(addr)).await {
                let latency_ms = t0.elapsed().as_millis() as u64;
                let mut buf = [0u8; 256];
                let mut banner = String::new();

                // Read spontaneous banner (SSH, SMTP, FTP, etc.)
                if let Ok(Ok(n)) = tokio::time::timeout(Duration::from_millis(280), stream.read(&mut buf)).await {
                    if n > 0 {
                        banner = sanitize_banner(&buf[..n]);
                    }
                } else if matches!(port, 80 | 8000 | 8080 | 3000 | 8888) {
                    // Safe minimal HEAD probe for silent web servers
                    let _ = stream.write_all(b"HEAD / HTTP/1.0\r\n\r\n").await;
                    if let Ok(Ok(n)) = tokio::time::timeout(Duration::from_millis(350), stream.read(&mut buf)).await {
                        if n > 0 {
                            banner = sanitize_banner(&buf[..n]);
                        }
                    }
                }

                let _ = tx_clone.send(ScanEvent::Found(OpenPortHit {
                    port,
                    service: common_service_name(port),
                    latency_ms,
                    banner,
                }));
            }
        }));
    }

    for (idx, h) in handles.into_iter().enumerate() {
        let _ = h.await;
        if (idx + 1) % 8 == 0 || idx + 1 == total {
            let _ = tx.send(ScanEvent::Progress {
                done: idx + 1,
                total,
            });
        }
    }

    let _ = tx.send(ScanEvent::Finished {
        elapsed_ms: started.elapsed().as_millis() as u64,
    });
}

fn sanitize_banner(bytes: &[u8]) -> String {
    let raw = String::from_utf8_lossy(bytes);
    raw.lines()
        .next()
        .unwrap_or("")
        .chars()
        .filter(|c| !c.is_control())
        .take(96)
        .collect()
}

// ============================================
// TLS / X.509 CERTIFICATE INSPECTOR
// ============================================

#[derive(Clone, Debug)]
pub struct TlsCertReport {
    pub host: String,
    pub port: u16,
    pub protocol: String,
    pub cipher: String,
    pub subject: String,
    pub issuer: String,
    pub valid_from: String,
    pub valid_to: String,
    pub days_remaining: i64,
    pub serial_hex: String,
    pub sha256_fp: String,
    pub sans: Vec<String>,
}

pub async fn inspect_tls_cert(host: &str, port: u16, allow_local: bool) -> Result<TlsCertReport, String> {
    let clean_host = host
        .trim()
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .split('/')
        .next()
        .unwrap_or("")
        .split(':')
        .next()
        .unwrap_or("")
        .to_string();

    let ip = resolve_target_ip(&clean_host, port, allow_local).await?;
    let tcp = tokio::time::timeout(
        Duration::from_secs(6),
        TcpStream::connect(SocketAddr::new(ip, port)),
    )
    .await
    .map_err(|_| "TLS TCP connect timeout".to_string())?
    .map_err(|e| format!("TLS TCP error: {}", e))?;

    let mut root_store = RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("TLS config error: {}", e))?
        .with_root_certificates(root_store)
        .with_no_client_auth();

    let connector = TlsConnector::from(Arc::new(config));
    let server_name = ServerName::try_from(clean_host.clone())
        .map_err(|_| format!("ServerName không hợp lệ cho TLS SNI: {}", clean_host))?;

    let tls_stream = tokio::time::timeout(Duration::from_secs(7), connector.connect(server_name, tcp))
        .await
        .map_err(|_| "TLS handshake timeout".to_string())?
        .map_err(|e| format!("TLS handshake thất bại (hoặc cert không tin cậy): {}", e))?;

    let (_, conn) = tls_stream.get_ref();
    let protocol = conn
        .protocol_version()
        .map(|v| format!("{:?}", v))
        .unwrap_or_else(|| "Unknown".into());
    let cipher = conn
        .negotiated_cipher_suite()
        .map(|c| format!("{:?}", c.suite()))
        .unwrap_or_else(|| "Unknown".into());

    let certs = conn
        .peer_certificates()
        .ok_or_else(|| "Server không trả về chứng chỉ X.509".to_string())?;
    let leaf = certs
        .first()
        .ok_or_else(|| "Chuỗi chứng chỉ trống".to_string())?;

    let sha256_fp = compute_hashes(leaf.as_ref()).sha256;
    let (_, x509) = X509Certificate::from_der(leaf.as_ref())
        .map_err(|e| format!("Không parse được X.509 DER: {}", e))?;

    let valid_from = x509.validity().not_before.to_rfc2822().unwrap_or_default();
    let valid_to = x509.validity().not_after.to_rfc2822().unwrap_or_default();
    let days_remaining =
        (x509.validity().not_after.timestamp() - chrono::Utc::now().timestamp()) / 86_400;

    let mut sans = Vec::new();
    if let Ok(Some(ext)) = x509.subject_alternative_name() {
        for gn in &ext.value.general_names {
            match gn {
                GeneralName::DNSName(d) => sans.push((*d).to_string()),
                GeneralName::IPAddress(b) => sans.push(format!("{:?}", b)),
                _ => {}
            }
        }
    }

    Ok(TlsCertReport {
        host: clean_host,
        port,
        protocol,
        cipher,
        subject: x509.subject().to_string(),
        issuer: x509.issuer().to_string(),
        valid_from,
        valid_to,
        days_remaining,
        serial_hex: x509.raw_serial_as_string(),
        sha256_fp,
        sans,
    })
}

// ============================================
// WEB SECURITY AUDIT + SECURITY.TXT (NETAUDIT)
// ============================================

#[derive(Clone, Debug)]
pub struct WebAuditReport {
    pub final_url: String,
    pub status_code: u16,
    pub timing_ms: u64,
    pub header_audit: HeaderAuditResult,
    pub tls: Option<Result<TlsCertReport, String>>,
    pub security_txt: Option<String>,
}

pub async fn run_web_audit(raw_url: &str, allow_local: bool) -> Result<WebAuditReport, String> {
    let parsed = validate_external_url(raw_url, allow_local)?;
    let host = parsed.host_str().unwrap_or("");
    let port = parsed.port_or_known_default().unwrap_or(443);
    let _ip = resolve_target_ip(host, port, allow_local).await?;

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .user_agent("LVXos-WhiteHat-NetAudit/3.0")
        .redirect(reqwest::redirect::Policy::limited(5))
        .build()
        .map_err(|e| format!("HTTP client error: {}", e))?;

    let t0 = Instant::now();
    let resp = client
        .get(parsed.clone())
        .send()
        .await
        .map_err(|e| format!("Kết nối HTTP thất bại: {}", e))?;
    let timing_ms = t0.elapsed().as_millis() as u64;

    let final_url = resp.url().clone();
    let final_host = final_url.host_str().unwrap_or("").to_string();
    let is_https = final_url.scheme() == "https";
    let status_code = resp.status().as_u16();

    let hdrs: Vec<(String, String)> = resp
        .headers()
        .iter()
        .map(|(k, v)| (k.as_str().to_string(), v.to_str().unwrap_or("").to_string()))
        .collect();
    let header_audit = evaluate_security_headers(&hdrs, is_https);

    // Check RFC 9116 security.txt
    let sec_txt_url = format!("{}://{}/.well-known/security.txt", final_url.scheme(), final_host);
    let security_txt = match client.get(&sec_txt_url).send().await {
        Ok(r) if r.status().is_success() => r.text().await.ok().filter(|t| {
            t.to_ascii_lowercase().contains("contact:")
        }).map(|t| t.chars().take(2048).collect()),
        _ => None,
    };

    let tls = if is_https {
        let final_port = final_url.port_or_known_default().unwrap_or(443);
        Some(inspect_tls_cert(&final_host, final_port, allow_local).await)
    } else {
        None
    };

    Ok(WebAuditReport {
        final_url: final_url.to_string(),
        status_code,
        timing_ms,
        header_audit,
        tls,
        security_txt,
    })
}

// ============================================
// DNS OVER HTTPS (DoH) + SPF/DMARC RECON
// ============================================

#[derive(Deserialize)]
struct DohAnswer {
    data: String,
}

#[derive(Deserialize)]
struct DohResponse {
    #[serde(rename = "Answer")]
    answer: Option<Vec<DohAnswer>>,
}

#[derive(Clone, Debug)]
pub struct EmailSecVerdict {
    pub status: &'static str,
    pub record: Option<String>,
    pub note: String,
}

#[derive(Clone, Debug)]
pub struct DnsReconReport {
    pub domain: String,
    pub resolver: String,
    pub a: Vec<String>,
    pub aaaa: Vec<String>,
    pub mx: Vec<String>,
    pub ns: Vec<String>,
    pub txt: Vec<String>,
    pub caa: Vec<String>,
    pub soa: Vec<String>,
    pub spf: EmailSecVerdict,
    pub dmarc: EmailSecVerdict,
}

async fn query_doh_type(client: &reqwest::Client, name: &str, rtype: &str) -> Vec<String> {
    let cf_url = format!(
        "https://cloudflare-dns.com/dns-query?name={}&type={}",
        url::form_urlencoded::byte_serialize(name.as_bytes()).collect::<String>(),
        rtype
    );
    if let Ok(resp) = client.get(&cf_url).header("Accept", "application/dns-json").send().await {
        if let Ok(parsed) = resp.json::<DohResponse>().await {
            if let Some(ans) = parsed.answer {
                return ans.into_iter().map(|a| a.data).collect();
            }
            return Vec::new();
        }
    }

    let google_url = format!(
        "https://dns.google/resolve?name={}&type={}",
        url::form_urlencoded::byte_serialize(name.as_bytes()).collect::<String>(),
        rtype
    );
    if let Ok(resp) = client.get(&google_url).send().await {
        if let Ok(parsed) = resp.json::<DohResponse>().await {
            return parsed
                .answer
                .unwrap_or_default()
                .into_iter()
                .map(|a| a.data)
                .collect();
        }
    }
    Vec::new()
}

pub async fn run_dns_doh_recon(raw_domain: &str) -> Result<DnsReconReport, String> {
    let domain = validate_domain_name(raw_domain)?;
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(7))
        .user_agent("LVXos-DoH/3.0")
        .build()
        .map_err(|e| format!("HTTP client error: {}", e))?;

    let dmarc_name = format!("_dmarc.{}", domain);
    let (a, aaaa, mx, ns, txt, caa, soa, dmarc_raw) = tokio::join!(
        query_doh_type(&client, &domain, "A"),
        query_doh_type(&client, &domain, "AAAA"),
        query_doh_type(&client, &domain, "MX"),
        query_doh_type(&client, &domain, "NS"),
        query_doh_type(&client, &domain, "TXT"),
        query_doh_type(&client, &domain, "CAA"),
        query_doh_type(&client, &domain, "SOA"),
        query_doh_type(&client, &dmarc_name, "TXT")
    );

    let clean_txt = |v: &str| v.trim_matches('"').to_string();
    let txt_clean: Vec<String> = txt.iter().map(|s| clean_txt(s)).collect();
    let dmarc_clean: Vec<String> = dmarc_raw.iter().map(|s| clean_txt(s)).collect();

    let spf_rec = txt_clean
        .iter()
        .find(|t| t.to_ascii_lowercase().starts_with("v=spf1"))
        .cloned();
    let spf = match &spf_rec {
        None => EmailSecVerdict {
            status: "FAIL",
            record: None,
            note: "Thiếu bản ghi SPF (v=spf1) — tên miền có thể bị giả mạo gửi thư.".into(),
        },
        Some(r) if r.contains("-all") => EmailSecVerdict {
            status: "PASS",
            record: Some(r.clone()),
            note: "SPF Strict HardFail (-all) — cấu hình chặt chẽ.".into(),
        },
        Some(r) if r.contains("~all") => EmailSecVerdict {
            status: "WARN",
            record: Some(r.clone()),
            note: "SPF SoftFail (~all) — nên nâng cấp lên -all nếu đã khóa IP nguồn.".into(),
        },
        Some(r) if r.contains("+all") => EmailSecVerdict {
            status: "FAIL",
            record: Some(r.clone()),
            note: "NGUY HIỂM: +all cho phép bất kỳ server nào gửi email thay domain!".into(),
        },
        Some(r) => EmailSecVerdict {
            status: "WARN",
            record: Some(r.clone()),
            note: "Có SPF nhưng cơ chế all chưa chặt.".into(),
        },
    };

    let dmarc_rec = dmarc_clean
        .iter()
        .find(|t| t.to_ascii_lowercase().starts_with("v=dmarc1"))
        .cloned();
    let dmarc = match &dmarc_rec {
        None => EmailSecVerdict {
            status: "FAIL",
            record: None,
            note: "Thiếu bản ghi _dmarc — thiếu lớp bảo vệ chống email spoofing.".into(),
        },
        Some(r) if r.to_ascii_lowercase().contains("p=reject") => EmailSecVerdict {
            status: "PASS",
            record: Some(r.clone()),
            note: "DMARC p=reject — mức bảo vệ cao nhất.".into(),
        },
        Some(r) if r.to_ascii_lowercase().contains("p=quarantine") => EmailSecVerdict {
            status: "WARN",
            record: Some(r.clone()),
            note: "DMARC p=quarantine — đưa thư nghi ngờ vào spam.".into(),
        },
        Some(r) => EmailSecVerdict {
            status: "WARN",
            record: Some(r.clone()),
            note: "DMARC chỉ ở mức giám sát (p=none), chưa chặn thư giả.".into(),
        },
    };

    Ok(DnsReconReport {
        domain,
        resolver: "Cloudflare / Google DoH".into(),
        a,
        aaaa,
        mx,
        ns,
        txt: txt_clean,
        caa,
        soa,
        spf,
        dmarc,
    })
}

// ============================================
// SAFE HTTP REPEATER & CORS PROBE
// ============================================

#[derive(Clone, Debug)]
pub struct HttpProbeReport {
    pub method: String,
    pub final_url: String,
    pub status: u16,
    pub timing_ms: u64,
    pub cors_verdict: String,
    pub headers: Vec<(String, String)>,
    pub body_preview: String,
}

pub async fn run_http_probe(
    raw_url: &str,
    method_str: &str,
    custom_headers: &[(String, String)],
    allow_local: bool,
) -> Result<HttpProbeReport, String> {
    let method = match method_str.trim().to_ascii_uppercase().as_str() {
        "GET" => reqwest::Method::GET,
        "HEAD" => reqwest::Method::HEAD,
        "OPTIONS" => reqwest::Method::OPTIONS,
        other => return Err(format!("Chỉ cho phép GET, HEAD, OPTIONS (không hỗ trợ {})", other)),
    };

    let parsed = validate_external_url(raw_url, allow_local)?;
    let host = parsed.host_str().unwrap_or("");
    let port = parsed.port_or_known_default().unwrap_or(443);
    let _ip = resolve_target_ip(host, port, allow_local).await?;

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .user_agent("LVXos-HttpRepeater/3.0")
        .build()
        .map_err(|e| e.to_string())?;

    let mut req = client.request(method.clone(), parsed);
    let mut sent_origin: Option<String> = None;
    for (k, v) in custom_headers.iter().take(12) {
        let key_clean = k.trim();
        if key_clean.eq_ignore_ascii_case("host") || key_clean.is_empty() {
            continue;
        }
        if key_clean.eq_ignore_ascii_case("origin") {
            sent_origin = Some(v.trim().to_string());
        }
        req = req.header(key_clean, v.trim());
    }

    let t0 = Instant::now();
    let resp = req.send().await.map_err(|e| format!("HTTP Probe lỗi: {}", e))?;
    let timing_ms = t0.elapsed().as_millis() as u64;
    let final_url = resp.url().to_string();
    let status = resp.status().as_u16();

    let headers: Vec<(String, String)> = resp
        .headers()
        .iter()
        .map(|(k, v)| (k.as_str().to_string(), v.to_str().unwrap_or("").to_string()))
        .collect();

    let acao = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("access-control-allow-origin"))
        .map(|(_, v)| v.as_str())
        .unwrap_or("");
    let acac = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("access-control-allow-credentials"))
        .map(|(_, v)| v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);

    let cors_verdict = if acao == "*" && acac {
        "HIGH RISK: ACAO '*' kết hợp Allow-Credentials: true!".into()
    } else if sent_origin.as_deref() == Some(acao) && !acao.is_empty() {
        if acac {
            format!("HIGH RISK: Phản chiếu Origin '{}' + Allow-Credentials: true!", acao)
        } else {
            format!("NOTICE: Phản chiếu Origin '{}' trong ACAO.", acao)
        }
    } else if !acao.is_empty() {
        format!("ACAO: {} (Credentials: {})", acao, acac)
    } else {
        "Restricted (không phát hiện header ACAO mở rộng)".into()
    };

    let bytes = resp.bytes().await.unwrap_or_default();
    let preview_bytes = &bytes[..bytes.len().min(65_536)];
    let body_preview = String::from_utf8_lossy(preview_bytes).into_owned();

    Ok(HttpProbeReport {
        method: method.to_string(),
        final_url,
        status,
        timing_ms,
        cors_verdict,
        headers,
        body_preview,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn local_loopback_port_scan_finds_bound_socket() {
        let ports = parse_port_spec("80,443,8080-8082").unwrap();
        assert_eq!(ports, vec![80, 443, 8080, 8081, 8082]);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let bound_port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let _ = sock.write_all(b"LVX-TEST-BANNER\r\n").await;
            }
        });

        let (tx, rx) = std::sync::mpsc::channel();
        // Verify SSRF Guard rejects 127.0.0.1 when allow_local=false
        assert!(resolve_target_ip("127.0.0.1", bound_port, false).await.is_err());

        // Verify local scan succeeds when allow_local=true
        scan_ports_async("127.0.0.1".into(), vec![bound_port], 800, 4, true, tx).await;
        let mut found = Vec::new();
        while let Ok(ev) = rx.try_recv() {
            if let ScanEvent::Found(hit) = ev {
                found.push(hit);
            }
        }
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].port, bound_port);
        assert!(found[0].banner.contains("LVX-TEST-BANNER"));
    }
}
