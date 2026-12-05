use crate::core::secrets::{scan_directory_for_secrets, SecretScanReport};
use crate::theme::{badge, card_frame, severity_color, ThemePalette};
use crate::types::{AppId, Finding, OsAction, ToastKind};
use egui::{RichText, ScrollArea};
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver};

pub struct SecretHunterApp {
    folder_input: String,
    sev_filter: String,
    scanning: bool,
    rx: Option<Receiver<Result<SecretScanReport, String>>>,
    report: Option<SecretScanReport>,
    error: Option<String>,
}

impl SecretHunterApp {
    pub fn new() -> Self {
        let cwd = std::env::current_dir()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|_| ".".into());
        Self {
            folder_input: cwd,
            sev_filter: "ALL".into(),
            scanning: false,
            rx: None,
            report: None,
            error: None,
        }
    }

    pub fn scan_path(&mut self, path: PathBuf) {
        self.folder_input = path.display().to_string();
        self.start_scan();
    }

    fn start_scan(&mut self) {
        let p = PathBuf::from(self.folder_input.trim());
        self.scanning = true;
        self.error = None;
        let (tx, rx) = mpsc::channel();
        self.rx = Some(rx);
        std::thread::spawn(move || {
            let _ = tx.send(scan_directory_for_secrets(&p));
        });
    }

    pub fn ui(&mut self, ui: &mut egui::Ui, p: &ThemePalette, actions: &mut Vec<OsAction>) {
        if let Some(rx) = &self.rx {
            if let Ok(res) = rx.try_recv() {
                self.scanning = false;
                self.rx = None;
                match res {
                    Ok(r) => {
                        actions.push(OsAction::Toast(
                            format!("SecretHunter: quét {} file, phát hiện {} hit", r.files_scanned, r.hits.len()),
                            if r.hits.is_empty() { ToastKind::Ok } else { ToastKind::Warn },
                        ));
                        self.report = Some(r);
                    }
                    Err(e) => self.error = Some(e),
                }
            }
        }

        ui.horizontal(|ui| {
            ui.add_sized([340.0, 24.0], egui::TextEdit::singleline(&mut self.folder_input));
            if ui.button("Pick Folder...").clicked() {
                if let Some(dir) = rfd::FileDialog::new().pick_folder() {
                    self.folder_input = dir.display().to_string();
                    self.start_scan();
                }
            }
            if ui.button(if self.scanning { "Scanning..." } else { "Scan Secrets" }).clicked() && !self.scanning {
                self.start_scan();
            }
        });

        ui.horizontal(|ui| {
            ui.label("Filter:");
            for s in ["ALL", "CRITICAL", "HIGH", "MEDIUM"] {
                ui.selectable_value(&mut self.sev_filter, s.to_string(), s);
            }
        });

        if let Some(err) = &self.error {
            ui.label(RichText::new(err).color(p.err));
        }

        ui.separator();
        let Some(r) = &self.report else {
            ui.label(RichText::new("Quét mã nguồn nội bộ tìm API key, Private Key, DB URI, JWT cứng (preview tự động che giữa để an toàn).").color(p.text_muted));
            return;
        };

        ui.label(
            RichText::new(format!(
                "Files scanned: {} | Skipped: {} | Hits: {}",
                r.files_scanned,
                r.files_skipped,
                r.hits.len()
            ))
            .strong(),
        );

        let mut push_finding: Option<Finding> = None;
        ScrollArea::vertical().id_salt("secrethunter_hits").show(ui, |ui| {
            for hit in r
                .hits
                .iter()
                .filter(|h| self.sev_filter == "ALL" || h.severity == self.sev_filter)
            {
                card_frame(p).show(ui, |ui| {
                    ui.horizontal(|ui| {
                        badge(ui, hit.severity, severity_color(p, hit.severity));
                        ui.label(RichText::new(&hit.rule_name).strong());
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui.small_button("Log Finding").clicked() {
                                let (score, sev, vec) = match hit.severity {
                                    "CRITICAL" => (9.1, "Critical", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"),
                                    "HIGH" => (7.5, "High", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"),
                                    _ => (5.3, "Medium", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"),
                                };
                                push_finding = Some(Finding {
                                    id: chrono::Utc::now().timestamp_millis() as u64,
                                    title: format!("Hardcoded Secret Exposed: {}", hit.rule_name),
                                    target: format!("{}:{}", hit.file_path, hit.line_num),
                                    cwe: "CWE-798: Use of Hard-coded Credentials".into(),
                                    cvss_score: score,
                                    severity: sev.into(),
                                    vector: vec.into(),
                                    evidence: format!("Rule: {}\nLocation: {}:{}\nMasked Preview: {}", hit.rule_name, hit.file_path, hit.line_num, hit.masked_preview),
                                    remediation: "Thu hồi (rotate) secret ngay lập tức và chuyển sang biến môi trường / secret manager.".into(),
                                    created_at: chrono::Utc::now().to_rfc3339(),
                                });
                            }
                        });
                    });
                    ui.label(RichText::new(format!("{}:{}  |  {}", hit.file_path, hit.line_num, hit.masked_preview)).monospace().size(12.0));
                });
                ui.add_space(4.0);
            }
        });

        if let Some(f) = push_finding {
            actions.push(OsAction::AddFinding(f));
            actions.push(OsAction::OpenApp(AppId::ReportForge));
        }
    }
}
