use crate::core::crypto::compute_hashes;
use crate::core::network::{run_dns_doh_recon, run_web_audit};
use crate::core::security::{analyze_jwt, calculate_cidr};
use crate::core::sysmon::{SysSnapshot, CREATE_NO_WINDOW};
use crate::theme::ThemePalette;
use crate::types::{AppId, OsAction, ToastKind};
use egui::{Key, RichText, ScrollArea, TextEdit};
use std::path::PathBuf;
use std::process::Command;
use std::sync::mpsc::{self, Receiver, Sender};

#[derive(Clone, Copy, PartialEq, Eq)]
enum LineKind {
    Normal,
    Echo,
    Ok,
    Warn,
    Err,
    Accent,
}

struct TermLine {
    text: String,
    kind: LineKind,
}

pub struct TerminalApp {
    input: String,
    cwd: PathBuf,
    lines: Vec<TermLine>,
    history: Vec<String>,
    history_idx: Option<usize>,
    busy: bool,
    rx: Receiver<(String, LineKind)>,
    tx: Sender<(String, LineKind)>,
}

impl TerminalApp {
    pub fn new() -> Self {
        let (tx, rx) = mpsc::channel();
        let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from(r"C:\"));
        let mut app = Self {
            input: String::new(),
            cwd,
            lines: Vec::new(),
            history: Vec::new(),
            history_idx: None,
            busy: false,
            rx,
            tx,
        };
        app.push("LVX-Term v3.0 [Native Rust Shell + PowerShell Engine]", LineKind::Accent);
        app.push("Gõ 'help' để xem các lệnh SecOps tích hợp, hoặc gõ trực tiếp lệnh Windows/PowerShell.", LineKind::Normal);
        app
    }

    fn push(&mut self, text: impl Into<String>, kind: LineKind) {
        self.lines.push(TermLine {
            text: text.into(),
            kind,
        });
        if self.lines.len() > 800 {
            let excess = self.lines.len() - 800;
            self.lines.drain(0..excess);
        }
    }

    pub fn ui(
        &mut self,
        ui: &mut egui::Ui,
        p: &ThemePalette,
        rt: &tokio::runtime::Handle,
        snap: &SysSnapshot,
        actions: &mut Vec<OsAction>,
    ) {
        while let Ok((msg, kind)) = self.rx.try_recv() {
            if msg == "__LVX_DONE__" {
                self.busy = false;
            } else {
                self.push(msg, kind);
            }
        }

        ui.horizontal_wrapped(|ui| {
            for (label, cmd) in [
                ("help", "help"),
                ("sysinfo", "sysinfo"),
                ("cidr 10.20.0.0/22", "cidr 10.20.0.0/22"),
                ("dns github.com", "dns github.com"),
                ("audit https://example.com", "audit https://example.com"),
                ("ps Get-Date", "Get-Date"),
            ] {
                if ui.small_button(label).clicked() {
                    self.execute(cmd.to_string(), rt, snap, actions);
                }
            }
            if ui.small_button("Clear").clicked() {
                self.lines.clear();
            }
        });

        ui.separator();

        let output_h = (ui.available_height() - 36.0).max(120.0);
        egui::Frame::NONE
            .fill(p.bg_input)
            .inner_margin(egui::Margin::same(8))
            .corner_radius(egui::CornerRadius::same(6))
            .show(ui, |ui| {
                ScrollArea::vertical()
                    .id_salt("lvx_term_scroll")
                    .max_height(output_h)
                    .stick_to_bottom(true)
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        for line in &self.lines {
                            let color = match line.kind {
                                LineKind::Normal => p.text_primary,
                                LineKind::Echo | LineKind::Accent => p.accent,
                                LineKind::Ok => p.ok,
                                LineKind::Warn => p.warn,
                                LineKind::Err => p.err,
                            };
                            ui.label(RichText::new(&line.text).monospace().size(12.5).color(color));
                        }
                    });
            });

        ui.add_space(4.0);
        ui.horizontal(|ui| {
            let prompt = format!("{} >", self.cwd.display());
            ui.label(RichText::new(prompt).monospace().strong().color(p.accent));
            let resp = ui.add_sized(
                [ui.available_width() - 68.0, 24.0],
                TextEdit::singleline(&mut self.input)
                    .font(egui::TextStyle::Monospace)
                    .hint_text("Nhập lệnh (Up/Down lịch sử, Enter thực thi)..."),
            );

            if resp.has_focus() {
                if ui.input(|i| i.key_pressed(Key::ArrowUp)) && !self.history.is_empty() {
                    let next = match self.history_idx {
                        None => 0,
                        Some(idx) => (idx + 1).min(self.history.len() - 1),
                    };
                    self.history_idx = Some(next);
                    self.input = self.history[next].clone();
                } else if ui.input(|i| i.key_pressed(Key::ArrowDown)) {
                    if let Some(idx) = self.history_idx {
                        if idx == 0 {
                            self.history_idx = None;
                            self.input.clear();
                        } else {
                            self.history_idx = Some(idx - 1);
                            self.input = self.history[idx - 1].clone();
                        }
                    }
                }
            }

            let submit = (resp.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)))
                || ui.button(if self.busy { "Running..." } else { "Run" }).clicked();

            if submit {
                let cmd = self.input.trim().to_string();
                self.input.clear();
                if !cmd.is_empty() {
                    self.execute(cmd, rt, snap, actions);
                }
                resp.request_focus();
            }
        });
    }

    fn execute(
        &mut self,
        cmd_raw: String,
        rt: &tokio::runtime::Handle,
        snap: &SysSnapshot,
        actions: &mut Vec<OsAction>,
    ) {
        self.history.insert(0, cmd_raw.clone());
        if self.history.len() > 80 {
            self.history.pop();
        }
        self.history_idx = None;
        self.push(format!("> {}", cmd_raw), LineKind::Echo);

        let parts: Vec<&str> = cmd_raw.split_whitespace().collect();
        if parts.is_empty() {
            return;
        }
        let op = parts[0].to_ascii_lowercase();
        let rest = cmd_raw[parts[0].len()..].trim();

        match op.as_str() {
            "clear" | "cls" => {
                self.lines.clear();
            }
            "help" => {
                for l in [
                    "=== BUILT-IN SECOPS COMMANDS ===",
                    "  sysinfo            Hiển thị CPU/RAM/Net/Process hiện tại",
                    "  cidr <ip/prefix>   Tính dải mạng IPv4 CIDR (vd: cidr 10.20.0.0/22)",
                    "  hash <text>        Tính MD5, SHA-1, SHA-256, SHA-512",
                    "  jwt <token>        Giải mã & kiểm tra lỗ hổng JWT",
                    "  audit <url>        Live Web Security Headers + TLS + security.txt",
                    "  dns <domain>       Truy vấn DNS DoH + SPF/DMARC",
                    "  scan <host>        Mở PortHawk và điền mục tiêu",
                    "  open <app>         Mở app (sysguard, porthawk, netaudit, binsight, ciphervault, reportforge)",
                    "  cd <path>          Đổi thư mục làm việc hiện tại",
                    "  <any other cmd>    Thực thi trực tiếp bằng PowerShell (ẩn cửa sổ đen)",
                ] {
                    self.push(l, if l.starts_with("===") { LineKind::Accent } else { LineKind::Normal });
                }
            }
            "cd" => {
                if rest.is_empty() {
                    self.push(self.cwd.display().to_string(), LineKind::Normal);
                } else {
                    let target = self.cwd.join(rest);
                    if target.is_dir() {
                        self.cwd = target.canonicalize().unwrap_or(target);
                        self.push(format!("CWD -> {}", self.cwd.display()), LineKind::Ok);
                    } else {
                        self.push(format!("Thư mục không tồn tại: {}", target.display()), LineKind::Err);
                    }
                }
            }
            "sysinfo" => {
                self.push(
                    format!(
                        "CPU: {:.1}% ({} cores) | RAM: {:.2}/{:.2} GB ({:.1}%) | Procs: {} | Net RX: {:.1} KB/s TX: {:.1} KB/s",
                        snap.cpu_global,
                        snap.cpu_cores.len(),
                        snap.mem_used_gb,
                        snap.mem_total_gb,
                        snap.mem_pct,
                        snap.proc_count,
                        snap.rx_kbps,
                        snap.tx_kbps
                    ),
                    LineKind::Ok,
                );
            }
            "cidr" => match calculate_cidr(rest) {
                Ok(c) => {
                    self.push(format!("CIDR: {} ({}, Class {})", c.cidr, if c.is_private { "Private" } else { "Public" }, c.ip_class), LineKind::Accent);
                    self.push(format!("Network: {} | Broadcast: {} | Mask: {}", c.network, c.broadcast, c.mask), LineKind::Normal);
                    self.push(format!("Usable: {} ({} - {})", c.usable_hosts, c.first_host, c.last_host), LineKind::Ok);
                }
                Err(e) => self.push(e, LineKind::Err),
            },
            "hash" => {
                if rest.is_empty() {
                    self.push("Cách dùng: hash <chuỗi>", LineKind::Warn);
                } else {
                    let d = compute_hashes(rest.as_bytes());
                    self.push(format!("MD5    : {}", d.md5), LineKind::Normal);
                    self.push(format!("SHA-1  : {}", d.sha1), LineKind::Normal);
                    self.push(format!("SHA-256: {}", d.sha256), LineKind::Ok);
                    self.push(format!("SHA-512: {}", d.sha512), LineKind::Normal);
                }
            }
            "jwt" => match analyze_jwt(rest) {
                Ok(j) => {
                    self.push(format!("Alg: {} | Header: {}", j.alg, j.header_json.replace('\n', " ")), LineKind::Accent);
                    self.push(format!("Payload: {}", j.payload_json.replace('\n', " ")), LineKind::Normal);
                    for f in j.findings {
                        self.push(format!("[{}] {}", f.severity, f.message), LineKind::Warn);
                    }
                }
                Err(e) => self.push(e, LineKind::Err),
            },
            "scan" => {
                if rest.is_empty() {
                    self.push("Cách dùng: scan <host>", LineKind::Warn);
                } else {
                    actions.push(OsAction::ScanPorts(rest.to_string()));
                    self.push(format!("Đã chuyển '{}' sang PortHawk.", rest), LineKind::Ok);
                }
            }
            "open" => {
                let target = rest.to_ascii_lowercase();
                let found = AppId::all().iter().copied().find(|a| a.short_name().to_ascii_lowercase() == target);
                if let Some(app) = found {
                    actions.push(OsAction::OpenApp(app));
                } else {
                    actions.push(OsAction::Toast(format!("Không tìm thấy app '{}'", rest), ToastKind::Warn));
                }
            }
            "audit" => {
                let url = rest.to_string();
                let tx = self.tx.clone();
                self.busy = true;
                rt.spawn(async move {
                    match run_web_audit(&url, false).await {
                        Ok(r) => {
                            let _ = tx.send((
                                format!("[+] {} -> HTTP {} ({}ms) | Grade {} ({}/100)", r.final_url, r.status_code, r.timing_ms, r.header_audit.grade, r.header_audit.score),
                                LineKind::Ok,
                            ));
                            for c in r.header_audit.checks {
                                let k = match c.status {
                                    "PASS" => LineKind::Ok,
                                    "WARN" => LineKind::Warn,
                                    _ => LineKind::Err,
                                };
                                let _ = tx.send((format!("  [{}] {}: {}", c.status, c.header, c.summary), k));
                            }
                            if let Some(Ok(t)) = r.tls {
                                let _ = tx.send((format!("  [TLS] {} | {} | Expires in {} days", t.protocol, t.cipher, t.days_remaining), LineKind::Accent));
                            }
                        }
                        Err(e) => {
                            let _ = tx.send((format!("[ERR] {}", e), LineKind::Err));
                        }
                    }
                    let _ = tx.send(("__LVX_DONE__".into(), LineKind::Normal));
                });
            }
            "dns" => {
                let dom = rest.to_string();
                let tx = self.tx.clone();
                self.busy = true;
                rt.spawn(async move {
                    match run_dns_doh_recon(&dom).await {
                        Ok(d) => {
                            let _ = tx.send((format!("[+] DNS {} ({})", d.domain, d.resolver), LineKind::Accent));
                            let _ = tx.send((format!("  A   : {}", d.a.join(", ")), LineKind::Normal));
                            let _ = tx.send((format!("  MX  : {}", d.mx.join(", ")), LineKind::Normal));
                            let _ = tx.send((format!("  NS  : {}", d.ns.join(", ")), LineKind::Normal));
                            let _ = tx.send((format!("  SPF  [{}]: {}", d.spf.status, d.spf.note), LineKind::Warn));
                            let _ = tx.send((format!("  DMARC[{}]: {}", d.dmarc.status, d.dmarc.note), LineKind::Warn));
                        }
                        Err(e) => {
                            let _ = tx.send((format!("[ERR] {}", e), LineKind::Err));
                        }
                    }
                    let _ = tx.send(("__LVX_DONE__".into(), LineKind::Normal));
                });
            }
            _ => {
                let tx = self.tx.clone();
                let cwd = self.cwd.clone();
                let ps_cmd = cmd_raw;
                self.busy = true;
                std::thread::spawn(move || {
                    let mut c = Command::new("powershell");
                    c.args(["-NoProfile", "-NonInteractive", "-Command", &ps_cmd])
                        .current_dir(&cwd);
                    #[cfg(windows)]
                    {
                        use std::os::windows::process::CommandExt;
                        c.creation_flags(CREATE_NO_WINDOW);
                    }

                    match c.output() {
                        Ok(out) => {
                            let stdout = String::from_utf8_lossy(&out.stdout);
                            let stderr = String::from_utf8_lossy(&out.stderr);
                            for line in stdout.lines().take(200) {
                                let _ = tx.send((line.to_string(), LineKind::Normal));
                            }
                            for line in stderr.lines().take(100) {
                                let _ = tx.send((line.to_string(), LineKind::Err));
                            }
                            if stdout.trim().is_empty() && stderr.trim().is_empty() {
                                let _ = tx.send((format!("(exit code: {})", out.status.code().unwrap_or(0)), LineKind::Ok));
                            }
                        }
                        Err(e) => {
                            let _ = tx.send((format!("Không chạy được PowerShell: {}", e), LineKind::Err));
                        }
                    }
                    let _ = tx.send(("__LVX_DONE__".into(), LineKind::Normal));
                });
            }
        }
    }
}
