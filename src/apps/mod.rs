pub mod binsight;
pub mod ciphervault;
pub mod fileops;
pub mod netaudit;
pub mod porthawk;
pub mod reportforge;
pub mod secrethunter;
pub mod sysguard;
pub mod terminal;

use crate::core::security::calculate_cidr;
use crate::core::sysmon::{SysMonitor, SysSnapshot};
use crate::theme::{
    apply_theme, badge, card_frame, draw_sparkline, load_vietnamese_fonts, paint_app_icon,
    paint_tactical_grid, palette,
};
use crate::types::{AppId, OsAction, ThemeKind, ToastKind, WorkspaceId};
use binsight::BinSightApp;
use ciphervault::CipherVaultApp;
use egui::{Align2, CornerRadius, Key, Pos2, Rect, RichText, Stroke, StrokeKind, Vec2};
use fileops::FileOpsApp;
use netaudit::NetAuditApp;
use porthawk::PortHawkApp;
use reportforge::ReportForgeApp;
use secrethunter::SecretHunterApp;
use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};
use sysguard::SysGuardApp;
use terminal::TerminalApp;

struct ToastMsg {
    text: String,
    kind: ToastKind,
    expires: Instant,
}

#[derive(Copy, Clone, PartialEq, Eq)]
enum LayoutRequest {
    Tile,
    Cascade,
}

pub struct LvxOsApp {
    rt: tokio::runtime::Runtime,
    theme: ThemeKind,
    active_ws: WorkspaceId,
    open_windows: HashSet<AppId>,
    window_workspaces: HashMap<AppId, WorkspaceId>,
    layout_epoch: u64,
    layout_overrides: HashMap<AppId, (Pos2, Vec2)>,
    pending_layout: Option<LayoutRequest>,

    // Telemetry
    sys_mon: SysMonitor,
    last_snap: SysSnapshot,
    last_sample_at: Instant,

    // Desktop HUD inputs
    quick_target: String,
    palette_open: bool,
    palette_query: String,
    toasts: Vec<ToastMsg>,
    event_log: Vec<String>,

    // 9 Native Apps
    terminal: TerminalApp,
    sysguard: SysGuardApp,
    porthawk: PortHawkApp,
    netaudit: NetAuditApp,
    binsight: BinSightApp,
    secrethunter: SecretHunterApp,
    ciphervault: CipherVaultApp,
    fileops: FileOpsApp,
    reportforge: ReportForgeApp,
}

impl LvxOsApp {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        load_vietnamese_fonts(&cc.egui_ctx);
        let theme = ThemeKind::Obsidian;
        let pal = palette(theme);
        apply_theme(&cc.egui_ctx, &pal);

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .build()
            .expect("Failed to create Tokio runtime");

        let mut sys_mon = SysMonitor::new();
        let last_snap = sys_mon.sample(1.0);

        let mut window_workspaces = HashMap::new();
        for &app in AppId::all() {
            window_workspaces.insert(app, app.default_workspace());
        }

        Self {
            rt,
            theme,
            active_ws: WorkspaceId::Ws1Recon,
            open_windows: HashSet::new(),
            window_workspaces,
            layout_epoch: 0,
            layout_overrides: HashMap::new(),
            pending_layout: None,
            sys_mon,
            last_snap,
            last_sample_at: Instant::now(),
            quick_target: "https://example.com".into(),
            palette_open: false,
            palette_query: String::new(),
            toasts: Vec::new(),
            event_log: vec!["LVX//OS v3.0 Native Rust Kernel booted. Press Ctrl+K for Command Palette.".into()],
            terminal: TerminalApp::new(),
            sysguard: SysGuardApp::new(),
            porthawk: PortHawkApp::new(),
            netaudit: NetAuditApp::new(),
            binsight: BinSightApp::new(),
            secrethunter: SecretHunterApp::new(),
            ciphervault: CipherVaultApp::new(),
            fileops: FileOpsApp::new(),
            reportforge: ReportForgeApp::new(),
        }
    }

    fn open_app(&mut self, app: AppId) {
        self.window_workspaces.insert(app, self.active_ws);
        self.open_windows.insert(app);
    }

    fn push_toast(&mut self, text: impl Into<String>, kind: ToastKind) {
        let msg = text.into();
        self.event_log.insert(0, format!("[{}] {}", chrono::Local::now().format("%H:%M:%S"), msg));
        if self.event_log.len() > 60 {
            self.event_log.pop();
        }
        self.toasts.push(ToastMsg {
            text: msg,
            kind,
            expires: Instant::now() + Duration::from_secs(4),
        });
    }

    fn process_actions(&mut self, ctx: &egui::Context, actions: Vec<OsAction>) {
        let handle = self.rt.handle().clone();
        for act in actions {
            match act {
                OsAction::OpenApp(app) => self.open_app(app),
                OsAction::InspectBinary(path) => {
                    self.open_app(AppId::BinSight);
                    self.binsight.open_path(path);
                }
                OsAction::ScanFolderSecrets(path) => {
                    self.open_app(AppId::SecretHunter);
                    self.secrethunter.scan_path(path);
                }
                OsAction::AuditUrl(url) => {
                    self.open_app(AppId::NetAudit);
                    self.netaudit.trigger_audit(url, &handle);
                }
                OsAction::ScanPorts(host) => {
                    self.open_app(AppId::PortHawk);
                    self.porthawk.set_target_and_scan(host, &handle);
                }
                OsAction::AddFinding(f) => {
                    self.reportforge.add_finding(f);
                    self.push_toast("Đã thêm Finding vào ReportForge", ToastKind::Ok);
                }
                OsAction::Toast(msg, kind) => self.push_toast(msg, kind),
                OsAction::SwitchTheme(t) => {
                    self.theme = t;
                    let pal = palette(t);
                    apply_theme(ctx, &pal);
                    self.push_toast(format!("Đã chuyển theme: {}", t.name()), ToastKind::Info);
                }
            }
        }
    }

    fn handle_hotkeys(&mut self, ctx: &egui::Context) {
        ctx.input(|i| {
            if i.modifiers.ctrl && i.key_pressed(Key::K) {
                self.palette_open = !self.palette_open;
                self.palette_query.clear();
            }
            if i.key_pressed(Key::Escape) && self.palette_open {
                self.palette_open = false;
            }
            if i.modifiers.alt {
                let num_keys = [
                    Key::Num1, Key::Num2, Key::Num3, Key::Num4, Key::Num5,
                    Key::Num6, Key::Num7, Key::Num8, Key::Num9,
                ];
                for (idx, k) in num_keys.iter().enumerate() {
                    if i.key_pressed(*k) {
                        if let Some(&app) = AppId::all().get(idx) {
                            self.open_app(app);
                        }
                    }
                }
            }
        });
    }
}

impl eframe::App for LvxOsApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        ctx.request_repaint_after(Duration::from_millis(250));

        // Periodic OS telemetry sample (1Hz)
        let elapsed = self.last_sample_at.elapsed().as_secs_f64();
        if elapsed >= 1.0 {
            self.last_snap = self.sys_mon.sample(elapsed);
            self.last_sample_at = Instant::now();
        }

        // Purge expired toasts
        let now_inst = Instant::now();
        self.toasts.retain(|t| t.expires > now_inst);

        self.handle_hotkeys(ctx);

        let p = palette(self.theme);
        let mut actions: Vec<OsAction> = Vec::new();
        let rt_handle = self.rt.handle().clone();

        // 1. TOP WAYBAR
        egui::TopBottomPanel::top("lvx_waybar")
            .exact_height(38.0)
            .frame(
                egui::Frame::NONE
                    .fill(p.bg_surface)
                    .stroke(Stroke::new(1.0_f32, p.border))
                    .inner_margin(egui::Margin::symmetric(12, 6)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("LVX//OS").strong().size(15.0).color(p.accent));
                    ui.label(RichText::new("v3.0").monospace().size(11.5).color(p.text_muted));
                    ui.separator();

                    // 4 Virtual Workspaces
                    for &ws in WorkspaceId::all() {
                        let count = self
                            .open_windows
                            .iter()
                            .filter(|a| self.window_workspaces.get(a) == Some(&ws))
                            .count();
                        let label = if count > 0 {
                            format!("{} ({})", ws.label(), count)
                        } else {
                            ws.label().to_string()
                        };
                        if ui.selectable_label(self.active_ws == ws, label).clicked() {
                            self.active_ws = ws;
                        }
                    }

                    ui.separator();
                    if ui.small_button("Tile").clicked() {
                        self.pending_layout = Some(LayoutRequest::Tile);
                    }
                    if ui.small_button("Cascade").clicked() {
                        self.pending_layout = Some(LayoutRequest::Cascade);
                    }
                    if ui.small_button("Show Desktop").clicked() {
                        let ws = self.active_ws;
                        self.open_windows.retain(|a| self.window_workspaces.get(a) != Some(&ws));
                    }

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let local_now = chrono::Local::now();
                        let utc_now = chrono::Utc::now();
                        ui.label(
                            RichText::new(format!(
                                "{} · {} UTC",
                                local_now.format("%H:%M:%S"),
                                utc_now.format("%H:%M")
                            ))
                            .monospace()
                            .size(12.0),
                        );
                        ui.separator();
                        if ui.small_button(format!("Theme: {}", self.theme.name())).clicked() {
                            actions.push(OsAction::SwitchTheme(self.theme.next()));
                        }
                        if ui.small_button("Ctrl+K").clicked() {
                            self.palette_open = !self.palette_open;
                            self.palette_query.clear();
                        }
                        ui.separator();
                        ui.label(
                            RichText::new(format!(
                                "CPU {:.0}% | RAM {:.1}/{:.0}G | PROC {} | RX {:.0}K",
                                self.last_snap.cpu_global,
                                self.last_snap.mem_used_gb,
                                self.last_snap.mem_total_gb,
                                self.last_snap.proc_count,
                                self.last_snap.rx_kbps
                            ))
                            .monospace()
                            .size(11.5)
                            .color(p.text_secondary),
                        );
                    });
                });
            });

        // 2. BOTTOM VECTOR DOCK
        egui::TopBottomPanel::bottom("lvx_dock")
            .exact_height(60.0)
            .frame(
                egui::Frame::NONE
                    .fill(p.bg_surface)
                    .stroke(Stroke::new(1.0_f32, p.border))
                    .inner_margin(egui::Margin::symmetric(12, 6)),
            )
            .show(ctx, |ui| {
                ui.horizontal_centered(|ui| {
                    let dock_w = AppId::all().len() as f32 * 56.0;
                    let pad = ((ui.available_width() - dock_w) * 0.5).max(0.0);
                    ui.add_space(pad);

                    for (idx, &app) in AppId::all().iter().enumerate() {
                        let is_open = self.open_windows.contains(&app);
                        let (rect, resp) = ui.allocate_exact_size(Vec2::new(46.0, 44.0), egui::Sense::click());
                        let hovered = resp.hovered();

                        let fill = if is_open {
                            p.accent_dim
                        } else if hovered {
                            p.bg_elevated
                        } else {
                            p.bg_card
                        };
                        let border_col = if is_open || hovered { p.accent } else { p.border };

                        ui.painter().rect_filled(rect, CornerRadius::same(8), fill);
                        ui.painter().rect_stroke(rect, CornerRadius::same(8), Stroke::new(1.0_f32, border_col), StrokeKind::Inside);

                        let icon_rect = Rect::from_center_size(
                            Pos2::new(rect.center().x, rect.center().y - 2.0),
                            Vec2::splat(26.0),
                        );
                        paint_app_icon(ui.painter(), icon_rect, app, if is_open || hovered { p.accent } else { p.text_secondary });

                        if is_open {
                            ui.painter().circle_filled(Pos2::new(rect.center().x, rect.bottom() - 4.0), 2.5, p.accent);
                        }

                        if resp.clicked() {
                            if is_open && self.window_workspaces.get(&app) == Some(&self.active_ws) {
                                self.open_windows.remove(&app);
                            } else {
                                self.open_app(app);
                            }
                        }

                        resp.on_hover_text(format!("{} (Alt+{})", app.title(), idx + 1));
                    }
                });
            });

        // 3. CENTRAL DESKTOP + COMMAND HUB + MULTI-WINDOW LAYER
        let mut desktop_rect = Rect::NOTHING;
        egui::CentralPanel::default()
            .frame(egui::Frame::NONE.fill(p.bg_canvas))
            .show(ctx, |ui| {
                desktop_rect = ui.max_rect();
                paint_tactical_grid(ui.painter(), desktop_rect, &p);

                // Desktop Command Hub
                let hub_rect = desktop_rect.shrink(20.0);
                ui.scope_builder(egui::UiBuilder::new().max_rect(hub_rect), |ui| {
                    ui.horizontal(|ui| {
                        ui.vertical(|ui| {
                            ui.label(RichText::new("LVX//OS NATIVE RUST WORKSTATION").size(22.0).strong().color(p.text_primary));
                            ui.label(RichText::new("Zero Browser Overhead · Real Process/Socket/PE/Crypto/Network Engines").color(p.text_secondary));
                        });
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            badge(ui, "SSRF GUARD ON", p.ok);
                            badge(ui, &format!("WS: {}", self.active_ws.label()), p.accent);
                        });
                    });

                    ui.add_space(10.0);
                    // Quick Target Bar
                    card_frame(&p).show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.label(RichText::new("Quick Target:").strong());
                            ui.add_sized([340.0, 26.0], egui::TextEdit::singleline(&mut self.quick_target));
                            if ui.button("Run Web Audit").clicked() {
                                actions.push(OsAction::AuditUrl(self.quick_target.trim().to_string()));
                            }
                            if ui.button("Scan Ports").clicked() {
                                let host = self
                                    .quick_target
                                    .trim()
                                    .trim_start_matches("https://")
                                    .trim_start_matches("http://")
                                    .split('/')
                                    .next()
                                    .unwrap_or("127.0.0.1")
                                    .to_string();
                                actions.push(OsAction::ScanPorts(host));
                            }
                            if ui.button("DNS DoH").clicked() {
                                let dom = self
                                    .quick_target
                                    .trim()
                                    .trim_start_matches("https://")
                                    .trim_start_matches("http://")
                                    .split('/')
                                    .next()
                                    .unwrap_or("example.com")
                                    .to_string();
                                self.open_app(AppId::NetAudit);
                                self.netaudit.trigger_dns(dom, &rt_handle);
                            }
                        });
                    });

                    ui.add_space(10.0);
                    // Live Telemetry + Event Log Row
                    ui.columns(3, |cols| {
                        card_frame(&p).show(&mut cols[0], |ui| {
                            ui.horizontal(|ui| {
                                ui.label(RichText::new("CPU Telemetry").strong());
                                badge(ui, &format!("{:.1}%", self.last_snap.cpu_global), p.accent);
                            });
                            draw_sparkline(ui, &self.sys_mon.cpu_history, 100.0, p.accent, &p, 58.0);
                        });

                        card_frame(&p).show(&mut cols[1], |ui| {
                            ui.horizontal(|ui| {
                                ui.label(RichText::new("Memory Telemetry").strong());
                                badge(ui, &format!("{:.1}/{:.1} GB", self.last_snap.mem_used_gb, self.last_snap.mem_total_gb), p.info);
                            });
                            draw_sparkline(ui, &self.sys_mon.ram_history, 100.0, p.info, &p, 58.0);
                        });

                        card_frame(&p).show(&mut cols[2], |ui| {
                            ui.label(RichText::new("Workstation Status").strong());
                            ui.label(RichText::new(format!("Processes: {} | Findings: {}", self.last_snap.proc_count, self.reportforge.findings.len())).monospace().size(12.0));
                            ui.label(RichText::new(format!("Net RX/TX: {:.1} / {:.1} KB/s", self.last_snap.rx_kbps, self.last_snap.tx_kbps)).monospace().size(12.0).color(p.text_secondary));
                            if let Some(last) = self.event_log.first() {
                                ui.label(RichText::new(last).size(11.0).color(p.accent));
                            }
                        });
                    });

                    ui.add_space(12.0);
                    // 9 App Launch Grid (3x3)
                    ui.label(RichText::new("White-Hat SecOps Suite").strong().color(p.text_secondary));
                    ui.add_space(4.0);
                    let apps = AppId::all();
                    for row in apps.chunks(3) {
                        ui.columns(3, |cols| {
                            for (c_idx, &app) in row.iter().enumerate() {
                                let col_ui = &mut cols[c_idx];
                                card_frame(&p).show(col_ui, |ui| {
                                    ui.horizontal(|ui| {
                                        let (icon_r, _) = ui.allocate_exact_size(Vec2::splat(28.0), egui::Sense::hover());
                                        paint_app_icon(ui.painter(), icon_r, app, p.accent);
                                        ui.vertical(|ui| {
                                            ui.label(RichText::new(app.short_name()).strong().size(14.0));
                                            ui.label(RichText::new(app.subtitle()).size(11.5).color(p.text_secondary));
                                        });
                                    });
                                    ui.add_space(4.0);
                                    if ui.button(if self.open_windows.contains(&app) { "Focus / Toggle" } else { "Launch" }).clicked() {
                                        self.open_app(app);
                                    }
                                });
                            }
                        });
                        ui.add_space(6.0);
                    }
                });
            });

        // 4. OPEN WINDOWS IN ACTIVE WORKSPACE
        let visible_apps: Vec<AppId> = AppId::all()
            .iter()
            .copied()
            .filter(|a| self.open_windows.contains(a) && self.window_workspaces.get(a) == Some(&self.active_ws))
            .collect();

        let layout_req = self.pending_layout.take();
        if let Some(req) = layout_req {
            let n = visible_apps.len();
            if n > 0 && desktop_rect.width() > 100.0 {
                self.layout_epoch = self.layout_epoch.wrapping_add(1);
                self.layout_overrides.clear();
                let area = desktop_rect.shrink(12.0);
                match req {
                    LayoutRequest::Tile => {
                        let cols = if n == 1 { 1 } else { 2 };
                        let rows = n.div_ceil(cols);
                        let gap = 10.0;
                        let cell_w = (area.width() - gap * (cols as f32 - 1.0)) / cols as f32;
                        let cell_h = (area.height() - gap * (rows as f32 - 1.0)) / rows as f32;
                        for (idx, &app) in visible_apps.iter().enumerate() {
                            let r = idx / cols;
                            let c = idx % cols;
                            let pos = Pos2::new(area.left() + c as f32 * (cell_w + gap), area.top() + r as f32 * (cell_h + gap));
                            self.layout_overrides.insert(app, (pos, Vec2::new(cell_w, cell_h)));
                        }
                    }
                    LayoutRequest::Cascade => {
                        for (idx, &app) in visible_apps.iter().enumerate() {
                            let step = idx as f32 * 28.0;
                            let pos = Pos2::new(area.left() + step, area.top() + step);
                            let sz = app.default_size();
                            self.layout_overrides.insert(app, (pos, Vec2::new(sz[0], sz[1])));
                        }
                    }
                }
            }
        }

        for (idx, app) in visible_apps.into_iter().enumerate() {
            let mut is_open = true;
            let def = app.default_size();
            let offset = (idx as f32 % 5.0) * 26.0;
            let (def_pos, def_sz) = self.layout_overrides.get(&app).copied().unwrap_or((
                Pos2::new(desktop_rect.left() + 40.0 + offset, desktop_rect.top() + 30.0 + offset),
                Vec2::new(def[0], def[1]),
            ));

            let win = egui::Window::new(app.title())
                .id(egui::Id::new(("lvx_win", app, self.layout_epoch)))
                .open(&mut is_open)
                .default_pos(def_pos)
                .default_size(def_sz)
                .min_width(480.0)
                .min_height(320.0)
                .constrain_to(desktop_rect)
                .resizable(true)
                .collapsible(true);

            win.show(ctx, |ui| {
                match app {
                    AppId::Terminal => self.terminal.ui(ui, &p, &rt_handle, &self.last_snap, &mut actions),
                    AppId::SysGuard => self.sysguard.ui(ui, &p, &mut self.sys_mon, &self.last_snap, &mut actions),
                    AppId::PortHawk => self.porthawk.ui(ui, &p, &rt_handle, &mut actions),
                    AppId::NetAudit => self.netaudit.ui(ui, &p, &rt_handle, &mut actions),
                    AppId::BinSight => self.binsight.ui(ui, &p, &mut actions),
                    AppId::SecretHunter => self.secrethunter.ui(ui, &p, &mut actions),
                    AppId::CipherVault => self.ciphervault.ui(ui, &p, &mut actions),
                    AppId::FileOps => self.fileops.ui(ui, &p, &mut actions),
                    AppId::ReportForge => self.reportforge.ui(ui, &p, &mut actions),
                }
            });

            if !is_open {
                self.open_windows.remove(&app);
            }
        }

        // 5. COMMAND PALETTE MODAL (Ctrl+K)
        if self.palette_open {
            egui::Window::new("Command Palette (Ctrl+K)")
                .collapsible(false)
                .resizable(false)
                .anchor(Align2::CENTER_TOP, Vec2::new(0.0, 90.0))
                .fixed_size(Vec2::new(520.0, 320.0))
                .show(ctx, |ui| {
                    let resp = ui.add_sized(
                        [ui.available_width(), 28.0],
                        egui::TextEdit::singleline(&mut self.palette_query)
                            .hint_text("Gõ tên app hoặc lệnh: audit <url>, scan <host>, dns <domain>, cidr <ip/24>..."),
                    );
                    resp.request_focus();
                    ui.separator();

                    let q = self.palette_query.trim().to_ascii_lowercase();
                    if q.starts_with("audit ") && q.len() > 6 {
                        let target = self.palette_query.trim()[6..].trim().to_string();
                        if ui.button(format!("Run Web Audit on '{}'", target)).clicked()
                            || ui.input(|i| i.key_pressed(Key::Enter))
                        {
                            actions.push(OsAction::AuditUrl(target));
                            self.palette_open = false;
                        }
                    } else if q.starts_with("scan ") && q.len() > 5 {
                        let host = self.palette_query.trim()[5..].trim().to_string();
                        if ui.button(format!("Scan Ports on '{}'", host)).clicked()
                            || ui.input(|i| i.key_pressed(Key::Enter))
                        {
                            actions.push(OsAction::ScanPorts(host));
                            self.palette_open = false;
                        }
                    } else if q.starts_with("dns ") && q.len() > 4 {
                        let dom = self.palette_query.trim()[4..].trim().to_string();
                        if ui.button(format!("Query DoH DNS for '{}'", dom)).clicked()
                            || ui.input(|i| i.key_pressed(Key::Enter))
                        {
                            self.open_app(AppId::NetAudit);
                            self.netaudit.trigger_dns(dom, &rt_handle);
                            self.palette_open = false;
                        }
                    } else if q.starts_with("cidr ") && q.len() > 5 {
                        let cidr_str = self.palette_query.trim()[5..].trim();
                        match calculate_cidr(cidr_str) {
                            Ok(c) => {
                                ui.label(RichText::new(format!("{} -> {} - {} ({} hosts)", c.cidr, c.first_host, c.last_host, c.usable_hosts)).monospace().color(p.accent));
                            }
                            Err(e) => {
                                ui.label(RichText::new(e).color(p.err));
                            }
                        }
                    }

                    egui::ScrollArea::vertical().id_salt("cmd_palette_list").show(ui, |ui| {
                        for &app in AppId::all() {
                            if q.is_empty()
                                || app.title().to_ascii_lowercase().contains(&q)
                                || app.subtitle().to_ascii_lowercase().contains(&q)
                            {
                                if ui.selectable_label(false, format!("{}  —  {}", app.short_name(), app.subtitle())).clicked() {
                                    actions.push(OsAction::OpenApp(app));
                                    self.palette_open = false;
                                }
                            }
                        }
                        for th in [ThemeKind::Obsidian, ThemeKind::Amber, ThemeKind::Crimson, ThemeKind::Arctic] {
                            let label = format!("Theme: {}", th.name());
                            if q.is_empty() || label.to_ascii_lowercase().contains(&q) {
                                if ui.selectable_label(false, label).clicked() {
                                    actions.push(OsAction::SwitchTheme(th));
                                    self.palette_open = false;
                                }
                            }
                        }
                    });
                });
        }

        // 6. TOAST OVERLAY
        if !self.toasts.is_empty() {
            egui::Area::new(egui::Id::new("lvx_toasts"))
                .anchor(Align2::RIGHT_TOP, Vec2::new(-16.0, 50.0))
                .show(ctx, |ui| {
                    for t in self.toasts.iter().rev().take(4) {
                        let col = match t.kind {
                            ToastKind::Info => p.info,
                            ToastKind::Ok => p.ok,
                            ToastKind::Warn => p.warn,
                            ToastKind::Err => p.err,
                        };
                        egui::Frame::NONE
                            .fill(p.bg_elevated)
                            .stroke(Stroke::new(1.0_f32, col))
                            .corner_radius(CornerRadius::same(6))
                            .inner_margin(egui::Margin::symmetric(10, 6))
                            .show(ui, |ui| {
                                ui.label(RichText::new(&t.text).color(p.text_primary).size(12.5));
                            });
                        ui.add_space(4.0);
                    }
                });
        }

        self.process_actions(ctx, actions);
    }
}
