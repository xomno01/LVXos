use crate::core::binary::{
    analyze_binary_file, extract_strings, format_hexdump, BinaryAnalysis, ExtractedString,
};
use crate::theme::{badge, card_frame, ThemePalette};
use crate::types::{OsAction, ToastKind};
use egui::{RichText, ScrollArea};
use std::path::PathBuf;

#[derive(Copy, Clone, PartialEq, Eq)]
enum BinTab {
    Overview,
    Sections,
    Strings,
    Hexdump,
}

pub struct BinSightApp {
    path_input: String,
    tab: BinTab,
    analysis: Option<BinaryAnalysis>,
    strings_cache: Vec<ExtractedString>,
    string_filter: String,
    hex_page: usize,
    hex_offset_input: String,
    error: Option<String>,
}

impl BinSightApp {
    pub fn new() -> Self {
        let exe_str = std::env::current_exe()
            .map(|p| p.display().to_string())
            .unwrap_or_default();
        Self {
            path_input: exe_str,
            tab: BinTab::Overview,
            analysis: None,
            strings_cache: Vec::new(),
            string_filter: String::new(),
            hex_page: 0,
            hex_offset_input: "0".into(),
            error: None,
        }
    }

    pub fn open_path(&mut self, path: PathBuf) {
        self.path_input = path.display().to_string();
        self.analyze_now();
    }

    fn analyze_now(&mut self) {
        let p = PathBuf::from(self.path_input.trim());
        match analyze_binary_file(&p) {
            Ok(res) => {
                self.strings_cache = extract_strings(&res.raw_bytes, 5, 1500);
                self.analysis = Some(res);
                self.hex_page = 0;
                self.error = None;
            }
            Err(e) => {
                self.error = Some(e);
            }
        }
    }

    pub fn ui(&mut self, ui: &mut egui::Ui, p: &ThemePalette, actions: &mut Vec<OsAction>) {
        ui.horizontal(|ui| {
            ui.add_sized([340.0, 24.0], egui::TextEdit::singleline(&mut self.path_input));
            if ui.button("Pick File...").clicked() {
                if let Some(path) = rfd::FileDialog::new().pick_file() {
                    self.path_input = path.display().to_string();
                    self.analyze_now();
                }
            }
            if ui.button("Analyze Binary").clicked() {
                self.analyze_now();
            }
            if ui.small_button("Inspect Self (.exe)").clicked() {
                if let Ok(exe) = std::env::current_exe() {
                    self.open_path(exe);
                }
            }
        });

        if let Some(err) = &self.error {
            ui.label(RichText::new(err).color(p.err));
        }

        ui.horizontal(|ui| {
            ui.selectable_value(&mut self.tab, BinTab::Overview, "Mitigations & Hashes");
            ui.selectable_value(&mut self.tab, BinTab::Sections, "Sections & Entropy");
            ui.selectable_value(
                &mut self.tab,
                BinTab::Strings,
                format!("Strings ({})", self.strings_cache.len()),
            );
            ui.selectable_value(&mut self.tab, BinTab::Hexdump, "Hex / ASCII");
        });
        ui.separator();

        let Some(a) = &self.analysis else {
            ui.label(RichText::new("Chọn file PE (.exe/.dll) hoặc ELF để phân tích mitigation ASLR/DEP/CFG, entropy section, strings và hex.").color(p.text_muted));
            return;
        };

        match self.tab {
            BinTab::Overview => {
                ScrollArea::vertical().id_salt("binsight_overview").show(ui, |ui| {
                    card_frame(p).show(ui, |ui| {
                        ui.label(RichText::new(&a.file_name).strong());
                        ui.horizontal_wrapped(|ui| {
                            badge(ui, &a.format, p.accent);
                            badge(ui, &a.machine, p.info);
                            badge(
                                ui,
                                &format!("Entropy: {:.3}/8.0", a.overall_entropy),
                                if a.overall_entropy >= 7.2 { p.warn } else { p.ok },
                            );
                            ui.label(format!("{} bytes | Subsystem: {}", a.file_size, a.subsystem));
                        });
                        ui.label(RichText::new(format!("Entry RVA: 0x{:X} | ImageBase: 0x{:X}", a.entry_point, a.image_base)).monospace());
                        ui.label(RichText::new(format!("SHA-256: {}", a.digests.sha256)).monospace().size(11.5));
                        ui.label(RichText::new(format!("SHA-1  : {}", a.digests.sha1)).monospace().size(11.5));
                        ui.label(RichText::new(format!("MD5    : {}", a.digests.md5)).monospace().size(11.5));
                    });

                    if !a.alerts.is_empty() {
                        ui.add_space(4.0);
                        card_frame(p).show(ui, |ui| {
                            ui.label(RichText::new("Security Alerts").strong().color(p.warn));
                            for al in &a.alerts {
                                ui.label(RichText::new(format!("- {}", al)).color(p.warn));
                            }
                        });
                    }

                    ui.add_space(4.0);
                    card_frame(p).show(ui, |ui| {
                        ui.label(RichText::new("Exploit Mitigation Flags").strong());
                        for m in &a.mitigations {
                            ui.horizontal(|ui| {
                                badge(ui, if m.enabled { "ENABLED" } else { "MISSING" }, if m.enabled { p.ok } else { p.err });
                                ui.label(RichText::new(m.name).strong());
                                ui.label(RichText::new(m.detail).color(p.text_secondary).size(12.0));
                            });
                        }
                    });
                });
            }

            BinTab::Sections => {
                ScrollArea::vertical().id_salt("binsight_sections").show(ui, |ui| {
                    egui::Grid::new("binsight_sec_grid")
                        .num_columns(7)
                        .striped(true)
                        .spacing([10.0, 6.0])
                        .show(ui, |ui| {
                            ui.label(RichText::new("Section").strong());
                            ui.label(RichText::new("VirtAddr").strong());
                            ui.label(RichText::new("VirtSize").strong());
                            ui.label(RichText::new("RawOffset").strong());
                            ui.label(RichText::new("RawSize").strong());
                            ui.label(RichText::new("Perms").strong());
                            ui.label(RichText::new("Shannon Entropy").strong());
                            ui.end_row();

                            for s in &a.sections {
                                ui.label(RichText::new(&s.name).monospace().strong());
                                ui.label(RichText::new(format!("0x{:X}", s.virtual_addr)).monospace());
                                ui.label(RichText::new(format!("0x{:X}", s.virtual_size)).monospace());
                                ui.label(RichText::new(format!("0x{:X}", s.raw_offset)).monospace());
                                ui.label(RichText::new(format!("0x{:X}", s.raw_size)).monospace());
                                badge(ui, &s.permissions, if s.is_rwx { p.err } else { p.info });
                                let bar_col = if s.entropy >= 7.2 { p.err } else if s.entropy >= 6.4 { p.warn } else { p.accent };
                                ui.add(
                                    egui::ProgressBar::new((s.entropy as f32 / 8.0).clamp(0.0, 1.0))
                                        .desired_width(170.0)
                                        .text(format!("{:.2}", s.entropy))
                                        .fill(bar_col),
                                );
                                ui.end_row();
                            }
                        });
                });
            }

            BinTab::Strings => {
                ui.horizontal(|ui| {
                    ui.label("Lọc chuỗi:");
                    ui.text_edit_singleline(&mut self.string_filter);
                });
                let q = self.string_filter.trim().to_ascii_lowercase();
                ScrollArea::vertical().id_salt("binsight_strings").show(ui, |ui| {
                    for s in self
                        .strings_cache
                        .iter()
                        .filter(|s| q.is_empty() || s.text.to_ascii_lowercase().contains(&q))
                        .take(500)
                    {
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(format!("0x{:06X} [{}]", s.offset, s.encoding)).monospace().size(11.5).color(p.accent));
                            ui.label(RichText::new(&s.text).monospace().size(12.0));
                        });
                    }
                });
            }

            BinTab::Hexdump => {
                let page_bytes = 256usize;
                let max_pages = a.raw_bytes.len().div_ceil(page_bytes).max(1);
                ui.horizontal(|ui| {
                    if ui.button("< Prev").clicked() && self.hex_page > 0 {
                        self.hex_page -= 1;
                    }
                    ui.label(format!("Page {}/{} (Offset 0x{:X})", self.hex_page + 1, max_pages, self.hex_page * page_bytes));
                    if ui.button("Next >").clicked() && self.hex_page + 1 < max_pages {
                        self.hex_page += 1;
                    }
                    ui.label("Jump Hex:");
                    ui.add_sized([90.0, 22.0], egui::TextEdit::singleline(&mut self.hex_offset_input));
                    if ui.small_button("Go").clicked() {
                        let clean = self.hex_offset_input.trim().trim_start_matches("0x").trim_start_matches("0X");
                        if let Ok(off) = usize::from_str_radix(clean, 16) {
                            self.hex_page = (off / page_bytes).min(max_pages - 1);
                        } else {
                            actions.push(OsAction::Toast("Offset hex không hợp lệ".into(), ToastKind::Warn));
                        }
                    }
                });
                let dump = format_hexdump(&a.raw_bytes, self.hex_page * page_bytes, 16);
                ScrollArea::vertical().id_salt("binsight_hex").show(ui, |ui| {
                    ui.label(RichText::new(dump).monospace().size(12.5));
                });
            }
        }
    }
}
