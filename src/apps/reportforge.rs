use crate::core::security::{calculate_cvss31, Cvss31Metrics};
use crate::theme::{badge, card_frame, severity_color, ThemePalette};
use crate::types::{Finding, OsAction, ToastKind};
use egui::{RichText, ScrollArea};
use std::fs;
use std::path::PathBuf;

pub struct ReportForgeApp {
    metrics: Cvss31Metrics,
    title: String,
    target: String,
    cwe: String,
    evidence: String,
    remediation: String,
    sev_filter: String,
    pub findings: Vec<Finding>,
    store_path: PathBuf,
}

impl ReportForgeApp {
    pub fn new() -> Self {
        let store_path = std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join("lvxos_findings.json");
        let findings = fs::read_to_string(&store_path)
            .ok()
            .and_then(|s| serde_json::from_str::<Vec<Finding>>(&s).ok())
            .unwrap_or_default();

        Self {
            metrics: Cvss31Metrics::default(),
            title: String::new(),
            target: String::new(),
            cwe: "CWE-693: Protection Mechanism Failure".into(),
            evidence: String::new(),
            remediation: String::new(),
            sev_filter: "ALL".into(),
            findings,
            store_path,
        }
    }

    pub fn add_finding(&mut self, f: Finding) {
        self.findings.insert(0, f);
        self.save();
    }

    fn save(&self) {
        if let Ok(json) = serde_json::to_string_pretty(&self.findings) {
            let _ = fs::write(&self.store_path, json);
        }
    }

    fn build_markdown(&self) -> String {
        let mut out = vec![
            "# LVX//OS White-Hat Security Assessment Report".to_string(),
            format!("Generated: {}", chrono::Utc::now().to_rfc3339()),
            format!("Total Findings: {}", self.findings.len()),
            String::new(),
            "---".to_string(),
            String::new(),
        ];

        for (i, f) in self.findings.iter().enumerate() {
            out.push(format!("## {}. [{} — {:.1}] {}", i + 1, f.severity.to_uppercase(), f.cvss_score, f.title));
            out.push(format!("- **Target**: `{}`", f.target));
            out.push(format!("- **CWE**: {}", f.cwe));
            out.push(format!("- **CVSS v3.1 Vector**: `{}`", f.vector));
            out.push(String::new());
            out.push("### Evidence".into());
            out.push(f.evidence.clone());
            out.push(String::new());
            out.push("### Remediation".into());
            out.push("```text".into());
            out.push(f.remediation.clone());
            out.push("```".into());
            out.push(String::new());
        }
        out.join("\n")
    }

    pub fn ui(&mut self, ui: &mut egui::Ui, p: &ThemePalette, actions: &mut Vec<OsAction>) {
        let cvss = calculate_cvss31(&self.metrics).unwrap_or_else(|_| calculate_cvss31(&Cvss31Metrics::default()).unwrap());

        ui.columns(2, |cols| {
            // Left: Interactive FIRST CVSS v3.1 Calculator
            ScrollArea::vertical().id_salt("rf_cvss_left").show(&mut cols[0], |ui| {
                card_frame(p).show(ui, |ui| {
                    ui.horizontal(|ui| {
                        badge(ui, &format!("{:.1} {}", cvss.score, cvss.severity.to_uppercase()), severity_color(p, cvss.severity));
                        ui.label(RichText::new(&cvss.vector).monospace().size(11.5));
                        if ui.small_button("Copy").clicked() {
                            ui.ctx().copy_text(cvss.vector.clone());
                            actions.push(OsAction::Toast("Copied CVSS vector".into(), ToastKind::Ok));
                        }
                    });
                    ui.label(format!("Impact: {:.1} | Exploitability: {:.1}", cvss.impact_subscore, cvss.exploitability_subscore));
                });

                ui.add_space(4.0);
                card_frame(p).show(ui, |ui| {
                    let mut chip_row = |label: &str, cur: &mut &'static str, opts: &[(&'static str, &'static str)]| {
                        ui.label(RichText::new(label).strong().size(12.0));
                        ui.horizontal_wrapped(|ui| {
                            for &(val, name) in opts {
                                ui.selectable_value(cur, val, format!("{} ({})", name, val));
                            }
                        });
                    };
                    chip_row("Attack Vector (AV)", &mut self.metrics.av, &[("N", "Network"), ("A", "Adjacent"), ("L", "Local"), ("P", "Physical")]);
                    chip_row("Attack Complexity (AC)", &mut self.metrics.ac, &[("L", "Low"), ("H", "High")]);
                    chip_row("Privileges Required (PR)", &mut self.metrics.pr, &[("N", "None"), ("L", "Low"), ("H", "High")]);
                    chip_row("User Interaction (UI)", &mut self.metrics.ui, &[("N", "None"), ("R", "Required")]);
                    chip_row("Scope (S)", &mut self.metrics.s, &[("U", "Unchanged"), ("C", "Changed")]);
                    chip_row("Confidentiality (C)", &mut self.metrics.c, &[("N", "None"), ("L", "Low"), ("H", "High")]);
                    chip_row("Integrity (I)", &mut self.metrics.i, &[("N", "None"), ("L", "Low"), ("H", "High")]);
                    chip_row("Availability (A)", &mut self.metrics.a, &[("N", "None"), ("L", "Low"), ("H", "High")]);
                });
            });

            // Right: Findings Editor & Register
            ScrollArea::vertical().id_salt("rf_findings_right").show(&mut cols[1], |ui| {
                card_frame(p).show(ui, |ui| {
                    ui.label(RichText::new(format!("New Finding (CVSS {:.1} {})", cvss.score, cvss.severity)).strong());
                    ui.add_sized([ui.available_width(), 22.0], egui::TextEdit::singleline(&mut self.title).hint_text("Tiêu đề lỗ hổng..."));
                    ui.horizontal(|ui| {
                        ui.add_sized([180.0, 22.0], egui::TextEdit::singleline(&mut self.target).hint_text("Target URL / File"));
                        ui.add_sized([160.0, 22.0], egui::TextEdit::singleline(&mut self.cwe).hint_text("CWE-xxx"));
                    });
                    ui.add_sized([ui.available_width(), 48.0], egui::TextEdit::multiline(&mut self.evidence).hint_text("Evidence / PoC..."));
                    ui.add_sized([ui.available_width(), 38.0], egui::TextEdit::multiline(&mut self.remediation).hint_text("Remediation..."));
                    ui.horizontal_wrapped(|ui| {
                        if ui.button("Save Finding").clicked() {
                            if self.title.trim().is_empty() {
                                actions.push(OsAction::Toast("Vui lòng nhập tiêu đề finding!".into(), ToastKind::Warn));
                            } else {
                                self.add_finding(Finding {
                                    id: chrono::Utc::now().timestamp_millis() as u64,
                                    title: self.title.trim().to_string(),
                                    target: self.target.trim().to_string(),
                                    cwe: self.cwe.trim().to_string(),
                                    cvss_score: cvss.score,
                                    severity: cvss.severity.to_string(),
                                    vector: cvss.vector.clone(),
                                    evidence: self.evidence.trim().to_string(),
                                    remediation: self.remediation.trim().to_string(),
                                    created_at: chrono::Utc::now().to_rfc3339(),
                                });
                                self.title.clear();
                                self.target.clear();
                                self.evidence.clear();
                                self.remediation.clear();
                                actions.push(OsAction::Toast("Đã lưu finding vào lvxos_findings.json".into(), ToastKind::Ok));
                            }
                        }
                        if ui.small_button("Export .MD").clicked() {
                            if let Some(path) = rfd::FileDialog::new().set_file_name("lvxos-pentest-report.md").save_file() {
                                let _ = fs::write(&path, self.build_markdown());
                                actions.push(OsAction::Toast(format!("Đã xuất {}", path.display()), ToastKind::Ok));
                            }
                        }
                        if ui.small_button("Export .JSON").clicked() {
                            if let Some(path) = rfd::FileDialog::new().set_file_name("lvxos-pentest-report.json").save_file() {
                                if let Ok(j) = serde_json::to_string_pretty(&self.findings) {
                                    let _ = fs::write(&path, j);
                                    actions.push(OsAction::Toast(format!("Đã xuất {}", path.display()), ToastKind::Ok));
                                }
                            }
                        }
                    });
                });

                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    ui.label(RichText::new(format!("Register ({})", self.findings.len())).strong());
                    for s in ["ALL", "Critical", "High", "Medium", "Low"] {
                        ui.selectable_value(&mut self.sev_filter, s.to_string(), s);
                    }
                });

                let mut del_id: Option<u64> = None;
                for f in self
                    .findings
                    .iter()
                    .filter(|f| self.sev_filter == "ALL" || f.severity == self.sev_filter)
                {
                    card_frame(p).show(ui, |ui| {
                        ui.horizontal(|ui| {
                            badge(ui, &format!("{} {:.1}", f.severity, f.cvss_score), severity_color(p, &f.severity));
                            ui.label(RichText::new(&f.title).strong());
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if ui.small_button("Del").clicked() {
                                    del_id = Some(f.id);
                                }
                            });
                        });
                        ui.label(RichText::new(format!("{} | {}", f.target, f.vector)).monospace().size(11.0).color(p.text_secondary));
                    });
                    ui.add_space(3.0);
                }
                if let Some(id) = del_id {
                    self.findings.retain(|f| f.id != id);
                    self.save();
                }
            });
        });
    }
}
