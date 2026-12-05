use crate::core::network::{parse_port_spec, scan_ports_async, OpenPortHit, ScanEvent};
use crate::theme::{badge, card_frame, ThemePalette};
use crate::types::{OsAction, ToastKind};
use egui::{RichText, ScrollArea};
use std::sync::mpsc::{self, Receiver};

pub struct PortHawkApp {
    pub host: String,
    port_spec: String,
    timeout_ms: u64,
    concurrency: usize,
    allow_local: bool,
    authorized_scope: bool,
    scanning: bool,
    done: usize,
    total: usize,
    elapsed_ms: Option<u64>,
    hits: Vec<OpenPortHit>,
    error: Option<String>,
    rx: Option<Receiver<ScanEvent>>,
}

impl PortHawkApp {
    pub fn new() -> Self {
        Self {
            host: "127.0.0.1".into(),
            port_spec: "21,22,25,53,80,135,139,443,445,1433,3000,3001,3306,3389,5432,6379,8000,8080,8443".into(),
            timeout_ms: 450,
            concurrency: 64,
            allow_local: true,
            authorized_scope: true,
            scanning: false,
            done: 0,
            total: 0,
            elapsed_ms: None,
            hits: Vec::new(),
            error: None,
            rx: None,
        }
    }

    pub fn set_target_and_scan(&mut self, host: String, rt: &tokio::runtime::Handle) {
        self.host = host;
        self.start_scan(rt);
    }

    fn start_scan(&mut self, rt: &tokio::runtime::Handle) {
        if !self.authorized_scope {
            self.error = Some("Vui lòng xác nhận target nằm trong phạm vi được phép kiểm thử.".into());
            return;
        }
        let ports = match parse_port_spec(&self.port_spec) {
            Ok(p) => p,
            Err(e) => {
                self.error = Some(e);
                return;
            }
        };

        self.hits.clear();
        self.error = None;
        self.elapsed_ms = None;
        self.done = 0;
        self.total = ports.len();
        self.scanning = true;

        let (tx, rx) = mpsc::channel();
        self.rx = Some(rx);
        let host = self.host.clone();
        let timeout_ms = self.timeout_ms;
        let concurrency = self.concurrency;
        let allow_local = self.allow_local;

        rt.spawn(async move {
            scan_ports_async(host, ports, timeout_ms, concurrency, allow_local, tx).await;
        });
    }

    pub fn ui(
        &mut self,
        ui: &mut egui::Ui,
        p: &ThemePalette,
        rt: &tokio::runtime::Handle,
        actions: &mut Vec<OsAction>,
    ) {
        let mut finished = false;
        if let Some(rx) = &self.rx {
            while let Ok(ev) = rx.try_recv() {
                match ev {
                    ScanEvent::Progress { done, total } => {
                        self.done = done;
                        self.total = total;
                    }
                    ScanEvent::Found(hit) => {
                        self.hits.push(hit);
                        self.hits.sort_by_key(|h| h.port);
                    }
                    ScanEvent::Finished { elapsed_ms } => {
                        self.scanning = false;
                        self.elapsed_ms = Some(elapsed_ms);
                        self.done = self.total;
                        finished = true;
                    }
                    ScanEvent::Error(err) => {
                        self.scanning = false;
                        self.error = Some(err);
                        finished = true;
                    }
                }
            }
        }
        if finished {
            self.rx = None;
            if let Some(ms) = self.elapsed_ms {
                actions.push(OsAction::Toast(
                    format!("PortHawk xong: {} open port ({}ms)", self.hits.len(), ms),
                    ToastKind::Ok,
                ));
            }
        }

        card_frame(p).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label("Host / IP:");
                ui.add_sized([220.0, 24.0], egui::TextEdit::singleline(&mut self.host));
                if ui.button(if self.scanning { "Scanning..." } else { "Start TCP Scan" }).clicked() && !self.scanning {
                    self.start_scan(rt);
                }
            });

            ui.horizontal(|ui| {
                ui.label("Ports:");
                ui.add_sized([ui.available_width() - 10.0, 24.0], egui::TextEdit::singleline(&mut self.port_spec));
            });

            ui.horizontal_wrapped(|ui| {
                if ui.small_button("Top 20").clicked() {
                    self.port_spec = "21,22,23,25,53,80,110,135,139,143,443,445,1433,3306,3389,5432,6379,8080,8443,27017".into();
                }
                if ui.small_button("Web/API").clicked() {
                    self.port_spec = "80,443,3000,3001,5000,8000,8080,8443,8888,9000".into();
                }
                if ui.small_button("1-1024").clicked() {
                    self.port_spec = "1-1024".into();
                }
                ui.add(egui::Slider::new(&mut self.concurrency, 8..=256).text("Threads"));
                ui.add(egui::Slider::new(&mut self.timeout_ms, 150..=2000).text("Timeout ms"));
            });

            ui.horizontal_wrapped(|ui| {
                ui.checkbox(&mut self.authorized_scope, "Mục tiêu thuộc phạm vi ủy quyền");
                ui.checkbox(&mut self.allow_local, "Allow Localhost / RFC1918 Lab");
            });
        });

        if self.total > 0 {
            let frac = (self.done as f32 / self.total as f32).clamp(0.0, 1.0);
            let txt = match self.elapsed_ms {
                Some(ms) => format!("Hoàn tất {}/{} port ({}ms) — {} mở", self.done, self.total, ms, self.hits.len()),
                None => format!("Đang quét {}/{} port...", self.done, self.total),
            };
            ui.add(egui::ProgressBar::new(frac).text(txt).fill(p.accent));
        }

        if let Some(err) = &self.error {
            ui.label(RichText::new(err).color(p.err));
        }

        ui.separator();
        ScrollArea::vertical().id_salt("porthawk_results").show(ui, |ui| {
            if self.hits.is_empty() {
                ui.label(RichText::new("Chưa có open port nào được ghi nhận.").color(p.text_muted));
                return;
            }
            egui::Grid::new("porthawk_grid")
                .num_columns(5)
                .striped(true)
                .spacing([12.0, 6.0])
                .show(ui, |ui| {
                    ui.label(RichText::new("Port").strong());
                    ui.label(RichText::new("Service").strong());
                    ui.label(RichText::new("Latency").strong());
                    ui.label(RichText::new("Grabbed Banner").strong());
                    ui.label(RichText::new("Action").strong());
                    ui.end_row();

                    for hit in &self.hits {
                        badge(ui, &hit.port.to_string(), p.ok);
                        ui.label(hit.service);
                        ui.label(RichText::new(format!("{} ms", hit.latency_ms)).monospace());
                        ui.label(RichText::new(if hit.banner.is_empty() { "-" } else { &hit.banner }).monospace().size(12.0));
                        if matches!(hit.port, 80 | 443 | 3000 | 3001 | 8000 | 8080 | 8443) {
                            if ui.small_button("Audit Web").clicked() {
                                let scheme = if hit.port == 443 || hit.port == 8443 { "https" } else { "http" };
                                actions.push(OsAction::AuditUrl(format!("{}://{}:{}", scheme, self.host.trim(), hit.port)));
                            }
                        } else {
                            ui.label("-");
                        }
                        ui.end_row();
                    }
                });
        });
    }
}
