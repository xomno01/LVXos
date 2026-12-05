use crate::core::crypto::compute_file_hashes;
use crate::theme::{badge, card_frame, ThemePalette};
use crate::types::{OsAction, ToastKind};
use egui::{RichText, ScrollArea};
use std::fs;
use std::path::PathBuf;

struct FileRow {
    name: String,
    path: PathBuf,
    is_dir: bool,
    size: u64,
}

fn resolve_desktop_dir() -> Option<PathBuf> {
    let home = std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from)?;
    for rel in ["OneDrive\\Desktop", "Desktop"] {
        let p = home.join(rel);
        if p.exists() {
            return Some(p);
        }
    }
    Some(home)
}

pub struct FileOpsApp {
    current_dir: PathBuf,
    rows: Vec<FileRow>,
    selected_path: Option<PathBuf>,
    preview_text: String,
    selected_hash: String,
    error: Option<String>,
}

impl FileOpsApp {
    pub fn new() -> Self {
        let start = std::env::current_dir().unwrap_or_else(|_| PathBuf::from(r"C:\"));
        let mut app = Self {
            current_dir: start,
            rows: Vec::new(),
            selected_path: None,
            preview_text: String::new(),
            selected_hash: String::new(),
            error: None,
        };
        app.reload();
        app
    }

    fn reload(&mut self) {
        self.rows.clear();
        self.error = None;
        match fs::read_dir(&self.current_dir) {
            Ok(rd) => {
                for entry in rd.flatten() {
                    let path = entry.path();
                    let name = entry.file_name().to_string_lossy().into_owned();
                    let meta = entry.metadata().ok();
                    let is_dir = meta.as_ref().map(|m| m.is_dir()).unwrap_or(false);
                    let size = meta.map(|m| m.len()).unwrap_or(0);
                    self.rows.push(FileRow {
                        name,
                        path,
                        is_dir,
                        size,
                    });
                }
                self.rows.sort_by(|a, b| b.is_dir.cmp(&a.is_dir).then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase())));
            }
            Err(e) => self.error = Some(format!("Không đọc được thư mục: {}", e)),
        }
    }

    fn select_file(&mut self, path: PathBuf) {
        self.selected_path = Some(path.clone());
        self.selected_hash.clear();
        self.preview_text.clear();

        if let Ok(bytes) = fs::read(&path) {
            if bytes.iter().take(2048).any(|&b| b == 0) {
                self.preview_text = format!("[Binary file - {} bytes] Dùng nút 'Inspect in BinSight' để phân tích PE/ELF/Hex.", bytes.len());
            } else {
                self.preview_text = String::from_utf8_lossy(&bytes[..bytes.len().min(16_384)]).into_owned();
            }
        }
    }

    pub fn ui(&mut self, ui: &mut egui::Ui, p: &ThemePalette, actions: &mut Vec<OsAction>) {
        ui.horizontal_wrapped(|ui| {
            if ui.button(".. Up").clicked() {
                if let Some(parent) = self.current_dir.parent() {
                    self.current_dir = parent.to_path_buf();
                    self.reload();
                }
            }
            if ui.small_button("LVXos").clicked() {
                if let Ok(cwd) = std::env::current_dir() {
                    self.current_dir = cwd;
                    self.reload();
                }
            }
            if ui.small_button("Desktop").clicked() {
                if let Some(d) = resolve_desktop_dir() {
                    self.current_dir = d;
                    self.reload();
                }
            }
            if ui.small_button("C:\\").clicked() {
                self.current_dir = PathBuf::from(r"C:\");
                self.reload();
            }
            if ui.small_button("Scan Secrets Here").clicked() {
                actions.push(OsAction::ScanFolderSecrets(self.current_dir.clone()));
            }
            if ui.small_button("Refresh").clicked() {
                self.reload();
            }
        });

        ui.label(RichText::new(self.current_dir.display().to_string()).monospace().color(p.accent));
        if let Some(err) = &self.error {
            ui.label(RichText::new(err).color(p.err));
        }
        ui.separator();

        let mut nav_dir: Option<PathBuf> = None;
        let mut pick_file: Option<PathBuf> = None;

        ui.columns(2, |cols| {
            ScrollArea::vertical().id_salt("fileops_list").show(&mut cols[0], |ui| {
                for row in &self.rows {
                    ui.horizontal(|ui| {
                        badge(ui, if row.is_dir { "DIR" } else { "FILE" }, if row.is_dir { p.warn } else { p.info });
                        if ui.selectable_label(self.selected_path.as_ref() == Some(&row.path), &row.name).clicked() {
                            if row.is_dir {
                                nav_dir = Some(row.path.clone());
                            } else {
                                pick_file = Some(row.path.clone());
                            }
                        }
                        if !row.is_dir {
                            ui.label(RichText::new(format!("{} B", row.size)).monospace().size(11.0).color(p.text_muted));
                        }
                    });
                }
            });

            card_frame(p).show(&mut cols[1], |ui| {
                if let Some(sel) = &self.selected_path {
                    ui.label(RichText::new(sel.file_name().unwrap_or_default().to_string_lossy()).strong());
                    ui.horizontal_wrapped(|ui| {
                        if ui.small_button("Inspect in BinSight").clicked() {
                            actions.push(OsAction::InspectBinary(sel.clone()));
                        }
                        if ui.small_button("SHA-256").clicked() {
                            match compute_file_hashes(sel) {
                                Ok((_, d)) => {
                                    self.selected_hash = d.sha256;
                                    actions.push(OsAction::Toast("Đã tính SHA-256".into(), ToastKind::Ok));
                                }
                                Err(e) => actions.push(OsAction::Toast(e, ToastKind::Err)),
                            }
                        }
                    });
                    if !self.selected_hash.is_empty() {
                        ui.label(RichText::new(format!("SHA-256: {}", self.selected_hash)).monospace().size(11.0).color(p.accent));
                    }
                    ui.separator();
                    ScrollArea::vertical().id_salt("fileops_preview").show(ui, |ui| {
                        ui.label(RichText::new(&self.preview_text).monospace().size(11.5));
                    });
                } else {
                    ui.label(RichText::new("Chọn file bên trái để xem nội dung, tính SHA-256 hoặc mở trong BinSight.").color(p.text_muted));
                }
            });
        });

        if let Some(dir) = nav_dir {
            self.current_dir = dir;
            self.reload();
        }
        if let Some(file) = pick_file {
            self.select_file(file);
        }
    }
}
