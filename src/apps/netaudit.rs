use crate::core::network::{
    run_dns_doh_recon, run_http_probe, run_web_audit, DnsReconReport, HttpProbeReport, WebAuditReport,
};
use crate::theme::{badge, card_frame, severity_color, ThemePalette};
use crate::types::{AppId, Finding, OsAction, ToastKind};
use egui::{RichText, ScrollArea};
use std::sync::mpsc::{self, Receiver};

#[derive(Copy, Clone, PartialEq, Eq)]
enum NetTab {
    WebAudit,
    DnsRecon,
    HttpRepeater,
}

#[derive(Copy, Clone, PartialEq, Eq)]
enum RemStack {
    Nginx,
    Express,
    Cloudflare,
}

pub struct NetAuditApp {
    tab: NetTab,
    allow_local: bool,

    // Web Audit
    audit_url: String,
    audit_loading: bool,
    audit_rx: Option<Receiver<Result<WebAuditReport, String>>>,
    audit_report: Option<WebAuditReport>,
    audit_err: Option<String>,
    rem_stack: RemStack,

    // DNS DoH
    dns_domain: String,
    dns_loading: bool,
    dns_rx: Option<Receiver<Result<DnsReconReport, String>>>,
    dns_report: Option<DnsReconReport>,
    dns_err: Option<String>,

    // HTTP Repeater
    probe_method: String,
    probe_url: String,
    probe_headers_raw: String,
    probe_loading: bool,
    probe_rx: Option<Receiver<Result<HttpProbeReport, String>>>,
    probe_report: Option<HttpProbeReport>,
    probe_err: Option<String>,
}

impl NetAuditApp {
    pub fn new() -> Self {
        Self {
            tab: NetTab::WebAudit,
            allow_local: false,
            audit_url: "https://example.com".into(),
            audit_loading: false,
            audit_rx: None,
            audit_report: None,
            audit_err: None,
            rem_stack: RemStack::Nginx,
            dns_domain: "example.com".into(),
            dns_loading: false,
            dns_rx: None,
            dns_report: None,
            dns_err: None,
            probe_method: "GET".into(),
            probe_url: "https://example.com".into(),
            probe_headers_raw: "Accept: application/json, text/html\nOrigin: https://untrusted-origin-check.example".into(),
            probe_loading: false,
            probe_rx: None,
            probe_report: None,
            probe_err: None,
        }
    }

    pub fn trigger_audit(&mut self, url: String, rt: &tokio::runtime::Handle) {
        self.tab = NetTab::WebAudit;
        self.audit_url = url.clone();
        if url.contains("127.0.0.1") || url.contains("localhost") {
            self.allow_local = true;
        }
        self.start_web_audit(rt);
    }

    pub fn trigger_dns(&mut self, domain: String, rt: &tokio::runtime::Handle) {
        self.tab = NetTab::DnsRecon;
        self.dns_domain = domain;
        self.start_dns(rt);
    }

    fn start_web_audit(&mut self, rt: &tokio::runtime::Handle) {
        self.audit_loading = true;
        self.audit_err = None;
        let (tx, rx) = mpsc::channel();
        self.audit_rx = Some(rx);
        let url = self.audit_url.clone();
        let allow_local = self.allow_local;
        rt.spawn(async move {
            let _ = tx.send(run_web_audit(&url, allow_local).await);
        });
    }

    fn start_dns(&mut self, rt: &tokio::runtime::Handle) {
        self.dns_loading = true;
        self.dns_err = None;
        let (tx, rx) = mpsc::channel();
        self.dns_rx = Some(rx);
        let dom = self.dns_domain.clone();
        rt.spawn(async move {
            let _ = tx.send(run_dns_doh_recon(&dom).await);
        });
    }

    fn start_probe(&mut self, rt: &tokio::runtime::Handle) {
        self.probe_loading = true;
        self.probe_err = None;
        let (tx, rx) = mpsc::channel();
        self.probe_rx = Some(rx);
        let url = self.probe_url.clone();
        let method = self.probe_method.clone();
        let allow_local = self.allow_local;
        let headers: Vec<(String, String)> = self
            .probe_headers_raw
            .lines()
            .filter_map(|l| l.split_once(':'))
            .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
            .collect();
        rt.spawn(async move {
            let _ = tx.send(run_http_probe(&url, &method, &headers, allow_local).await);
        });
    }

    pub fn ui(
        &mut self,
        ui: &mut egui::Ui,
        p: &ThemePalette,
        rt: &tokio::runtime::Handle,
        actions: &mut Vec<OsAction>,
    ) {
        if let Some(rx) = &self.audit_rx {
            if let Ok(res) = rx.try_recv() {
                self.audit_loading = false;
                self.audit_rx = None;
                match res {
                    Ok(r) => {
                        actions.push(OsAction::Toast(
                            format!("Audit {}: Grade {} ({}/100)", r.final_url, r.header_audit.grade, r.header_audit.score),
                            ToastKind::Ok,
                        ));
                        self.audit_report = Some(r);
                    }
                    Err(e) => self.audit_err = Some(e),
                }
            }
        }
        if let Some(rx) = &self.dns_rx {
            if let Ok(res) = rx.try_recv() {
                self.dns_loading = false;
                self.dns_rx = None;
                match res {
                    Ok(r) => self.dns_report = Some(r),
                    Err(e) => self.dns_err = Some(e),
                }
            }
        }
        if let Some(rx) = &self.probe_rx {
            if let Ok(res) = rx.try_recv() {
                self.probe_loading = false;
                self.probe_rx = None;
                match res {
                    Ok(r) => self.probe_report = Some(r),
                    Err(e) => self.probe_err = Some(e),
                }
            }
        }

        ui.horizontal(|ui| {
            ui.selectable_value(&mut self.tab, NetTab::WebAudit, "Web Headers & TLS");
            ui.selectable_value(&mut self.tab, NetTab::DnsRecon, "DNS DoH & SPF/DMARC");
            ui.selectable_value(&mut self.tab, NetTab::HttpRepeater, "HTTP Repeater & CORS");
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.checkbox(&mut self.allow_local, "Allow Localhost");
            });
        });

        ui.separator();

        match self.tab {
            NetTab::WebAudit => self.ui_web_audit(ui, p, rt, actions),
            NetTab::DnsRecon => self.ui_dns(ui, p, rt),
            NetTab::HttpRepeater => self.ui_probe(ui, p, rt),
        }
    }

    fn ui_web_audit(
        &mut self,
        ui: &mut egui::Ui,
        p: &ThemePalette,
        rt: &tokio::runtime::Handle,
        actions: &mut Vec<OsAction>,
    ) {
        ui.horizontal(|ui| {
            ui.add_sized([340.0, 24.0], egui::TextEdit::singleline(&mut self.audit_url));
            if ui.button(if self.audit_loading { "Auditing..." } else { "Run Live Audit" }).clicked() && !self.audit_loading {
                self.start_web_audit(rt);
            }
            for preset in ["https://example.com", "https://github.com", "https://cloudflare.com"] {
                if ui.small_button(preset.trim_start_matches("https://")).clicked() {
                    self.audit_url = preset.into();
                    self.start_web_audit(rt);
                }
            }
        });

        if let Some(err) = &self.audit_err {
            ui.label(RichText::new(err).color(p.err));
        }

        let Some(r) = &self.audit_report else {
            ui.label(RichText::new("Nhập URL hợp pháp để phân tích Security Headers, Cookies, TLS X.509 & security.txt.").color(p.text_muted));
            return;
        };

        let mut send_finding: Option<Finding> = None;
        card_frame(p).show(ui, |ui| {
            ui.horizontal(|ui| {
                let g_col = if r.header_audit.score >= 85 {
                    p.ok
                } else if r.header_audit.score >= 60 {
                    p.warn
                } else {
                    p.err
                };
                badge(ui, &format!("GRADE {} ({}/100)", r.header_audit.grade, r.header_audit.score), g_col);
                ui.label(RichText::new(&r.final_url).monospace().strong());
                ui.label(format!("HTTP {} · {}ms", r.status_code, r.timing_ms));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button("Send to ReportForge").clicked() {
                        let failed_list: Vec<String> = r
                            .header_audit
                            .checks
                            .iter()
                            .filter(|c| c.status != "PASS")
                            .map(|c| format!("- [{}] {}: {}", c.status, c.header, c.summary))
                            .collect();
                        send_finding = Some(Finding {
                            id: chrono::Utc::now().timestamp_millis() as u64,
                            title: format!("Missing/Weak Security Hardening Headers ({})", r.final_url),
                            target: r.final_url.clone(),
                            cwe: "CWE-693: Protection Mechanism Failure".into(),
                            cvss_score: 5.3,
                            severity: "Medium".into(),
                            vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N".into(),
                            evidence: format!("Grade: {} ({}/100)\n{}", r.header_audit.grade, r.header_audit.score, failed_list.join("\n")),
                            remediation: r.header_audit.remediations.nginx.clone(),
                            created_at: chrono::Utc::now().to_rfc3339(),
                        });
                    }
                });
            });
        });

        if let Some(f) = send_finding {
            actions.push(OsAction::AddFinding(f));
            actions.push(OsAction::OpenApp(AppId::ReportForge));
        }

        ScrollArea::vertical().id_salt("netaudit_web_scroll").show(ui, |ui| {
            for chk in &r.header_audit.checks {
                card_frame(p).show(ui, |ui| {
                    ui.horizontal(|ui| {
                        badge(ui, chk.status, severity_color(p, chk.status));
                        ui.label(RichText::new(chk.header).strong());
                        ui.label(RichText::new(format!("{}/{} pts", chk.earned, chk.weight)).monospace().color(p.text_muted));
                    });
                    ui.label(&chk.summary);
                    if let Some(v) = &chk.value {
                        ui.label(RichText::new(v).monospace().size(11.5).color(p.text_secondary));
                    }
                });
                ui.add_space(4.0);
            }

            if !r.header_audit.cookies.is_empty() {
                card_frame(p).show(ui, |ui| {
                    ui.label(RichText::new("Cookie Security Flags").strong());
                    for ck in &r.header_audit.cookies {
                        ui.horizontal(|ui| {
                            badge(ui, if ck.passed { "HARDENED" } else { "WEAK" }, if ck.passed { p.ok } else { p.warn });
                            ui.label(RichText::new(&ck.name).monospace());
                            ui.label(format!(
                                "HttpOnly={} | Secure={} | SameSite={}{}",
                                ck.http_only,
                                ck.secure,
                                ck.same_site.as_deref().unwrap_or("missing"),
                                if ck.issues.is_empty() { String::new() } else { format!(" (Thiếu: {})", ck.issues.join(", ")) }
                            ));
                        });
                    }
                });
                ui.add_space(4.0);
            }

            if !r.header_audit.disclosures.is_empty() {
                card_frame(p).show(ui, |ui| {
                    ui.label(RichText::new("Server Banner / Info Disclosure").strong());
                    for d in &r.header_audit.disclosures {
                        ui.horizontal(|ui| {
                            badge(ui, d.severity, severity_color(p, d.severity));
                            ui.label(RichText::new(format!("{}: {}", d.header, d.value)).monospace().size(12.0));
                            ui.label(RichText::new(&d.note).size(12.0).color(p.text_secondary));
                        });
                    }
                });
                ui.add_space(4.0);
            }

            if let Some(tls_res) = &r.tls {
                card_frame(p).show(ui, |ui| {
                    ui.label(RichText::new("TLS / X.509 Certificate").strong());
                    match tls_res {
                        Ok(t) => {
                            ui.label(RichText::new(format!("{}:{} | {} | {} | Còn {} ngày", t.host, t.port, t.protocol, t.cipher, t.days_remaining)).color(p.accent));
                            ui.label(RichText::new(format!("Subject: {}", t.subject)).monospace().size(12.0));
                            ui.label(RichText::new(format!("Issuer : {}", t.issuer)).monospace().size(12.0));
                            ui.label(RichText::new(format!("Valid  : {} -> {} | Serial: {}", t.valid_from, t.valid_to, t.serial_hex)).monospace().size(11.5));
                            ui.label(RichText::new(format!("SHA-256: {}", t.sha256_fp)).monospace().size(11.5));
                            if !t.sans.is_empty() {
                                ui.label(RichText::new(format!("SANs: {}", t.sans.join(", "))).size(11.5).color(p.text_secondary));
                            }
                        }
                        Err(e) => {
                            ui.label(RichText::new(e).color(p.warn));
                        }
                    }
                });
                ui.add_space(4.0);
            }

            card_frame(p).show(ui, |ui| {
                ui.label(RichText::new("RFC 9116 /.well-known/security.txt").strong());
                if let Some(txt) = &r.security_txt {
                    ui.label(RichText::new(txt).monospace().size(11.5));
                } else {
                    ui.label(RichText::new("Không tìm thấy security.txt.").color(p.text_muted));
                }
            });

            ui.add_space(4.0);
            card_frame(p).show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Copyable Remediation").strong());
                    ui.selectable_value(&mut self.rem_stack, RemStack::Nginx, "Nginx");
                    ui.selectable_value(&mut self.rem_stack, RemStack::Express, "Express");
                    ui.selectable_value(&mut self.rem_stack, RemStack::Cloudflare, "Cloudflare");
                    let snippet = match self.rem_stack {
                        RemStack::Nginx => &r.header_audit.remediations.nginx,
                        RemStack::Express => &r.header_audit.remediations.express,
                        RemStack::Cloudflare => &r.header_audit.remediations.cloudflare,
                    };
                    if ui.small_button("Copy").clicked() {
                        ui.ctx().copy_text(snippet.clone());
                        actions.push(OsAction::Toast("Đã copy remediation snippet!".into(), ToastKind::Ok));
                    }
                });
                let snippet = match self.rem_stack {
                    RemStack::Nginx => &r.header_audit.remediations.nginx,
                    RemStack::Express => &r.header_audit.remediations.express,
                    RemStack::Cloudflare => &r.header_audit.remediations.cloudflare,
                };
                ui.label(RichText::new(snippet).monospace().size(12.0));
            });
        });
    }

    fn ui_dns(&mut self, ui: &mut egui::Ui, p: &ThemePalette, rt: &tokio::runtime::Handle) {
        ui.horizontal(|ui| {
            ui.add_sized([260.0, 24.0], egui::TextEdit::singleline(&mut self.dns_domain));
            if ui.button(if self.dns_loading { "Querying..." } else { "Query DoH DNS" }).clicked() && !self.dns_loading {
                self.start_dns(rt);
            }
            for dom in ["example.com", "github.com", "cloudflare.com"] {
                if ui.small_button(dom).clicked() {
                    self.dns_domain = dom.into();
                    self.start_dns(rt);
                }
            }
        });

        if let Some(err) = &self.dns_err {
            ui.label(RichText::new(err).color(p.err));
        }

        let Some(d) = &self.dns_report else {
            ui.label(RichText::new("Truy vấn bản ghi DNS qua DoH và đánh giá chính sách email SPF/DMARC.").color(p.text_muted));
            return;
        };

        ui.columns(2, |cols| {
            card_frame(p).show(&mut cols[0], |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("SPF Policy").strong());
                    badge(ui, d.spf.status, severity_color(p, d.spf.status));
                });
                ui.label(&d.spf.note);
                ui.label(RichText::new(d.spf.record.as_deref().unwrap_or("(none)")).monospace().size(11.5));
            });
            card_frame(p).show(&mut cols[1], |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("DMARC Policy").strong());
                    badge(ui, d.dmarc.status, severity_color(p, d.dmarc.status));
                });
                ui.label(&d.dmarc.note);
                ui.label(RichText::new(d.dmarc.record.as_deref().unwrap_or("(none)")).monospace().size(11.5));
            });
        });

        ScrollArea::vertical().id_salt("netaudit_dns_scroll").show(ui, |ui| {
            for (label, vals) in [
                ("A (IPv4)", &d.a),
                ("AAAA (IPv6)", &d.aaaa),
                ("MX", &d.mx),
                ("NS", &d.ns),
                ("CAA", &d.caa),
                ("SOA", &d.soa),
                ("TXT", &d.txt),
            ] {
                card_frame(p).show(ui, |ui| {
                    ui.label(RichText::new(label).strong().color(p.accent));
                    ui.label(
                        RichText::new(if vals.is_empty() { "(none)".into() } else { vals.join("\n") })
                            .monospace()
                            .size(12.0),
                    );
                });
                ui.add_space(4.0);
            }
        });
    }

    fn ui_probe(&mut self, ui: &mut egui::Ui, p: &ThemePalette, rt: &tokio::runtime::Handle) {
        ui.horizontal(|ui| {
            egui::ComboBox::from_id_salt("probe_method_cb")
                .selected_text(&self.probe_method)
                .width(88.0)
                .show_ui(ui, |ui| {
                    for m in ["GET", "HEAD", "OPTIONS"] {
                        ui.selectable_value(&mut self.probe_method, m.to_string(), m);
                    }
                });
            ui.add_sized([300.0, 24.0], egui::TextEdit::singleline(&mut self.probe_url));
            if ui.button(if self.probe_loading { "Sending..." } else { "Send Probe" }).clicked() && !self.probe_loading {
                self.start_probe(rt);
            }
        });
        ui.add_sized([ui.available_width(), 44.0], egui::TextEdit::multiline(&mut self.probe_headers_raw).font(egui::TextStyle::Monospace));

        if let Some(err) = &self.probe_err {
            ui.label(RichText::new(err).color(p.err));
        }

        if let Some(pr) = &self.probe_report {
            card_frame(p).show(ui, |ui| {
                ui.horizontal(|ui| {
                    badge(ui, &format!("HTTP {}", pr.status), if pr.status < 400 { p.ok } else { p.warn });
                    ui.label(format!("{} · {}ms · {}", pr.method, pr.timing_ms, pr.final_url));
                });
                ui.label(RichText::new(format!("CORS: {}", pr.cors_verdict)).color(p.accent));
            });

            ScrollArea::vertical().id_salt("netaudit_probe_scroll").show(ui, |ui| {
                card_frame(p).show(ui, |ui| {
                    ui.label(RichText::new("Response Headers").strong());
                    for (k, v) in &pr.headers {
                        ui.label(RichText::new(format!("{}: {}", k, v)).monospace().size(12.0));
                    }
                });
                ui.add_space(4.0);
                card_frame(p).show(ui, |ui| {
                    ui.label(RichText::new("Body Preview (max 64KB)").strong());
                    ui.label(RichText::new(&pr.body_preview).monospace().size(11.5));
                });
            });
        }
    }
}
