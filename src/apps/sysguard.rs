use crate::core::sysmon::{SysMonitor, SysSnapshot};
use crate::theme::{badge, card_frame, draw_sparkline, ThemePalette};
use crate::types::{OsAction, ToastKind};
use egui::{RichText, ScrollArea};
use std::path::PathBuf;

#[derive(Copy, Clone, PartialEq, Eq)]
enum SysTab {
    Telemetry,
    Processes,
    Sockets,
}

pub struct SysGuardApp {
    tab: SysTab,
    proc_filter: String,
    socket_filter: String,
    only_listening: bool,
}

impl SysGuardApp {
    pub fn new() -> Self {
        Self {
            tab: SysTab::Telemetry,
            proc_filter: String::new(),
            socket_filter: String::new(),
            only_listening: false,
        }
    }

    pub fn ui(
        &mut self,
        ui: &mut egui::Ui,
        p: &ThemePalette,
        mon: &mut SysMonitor,
        snap: &SysSnapshot,
        actions: &mut Vec<OsAction>,
    ) {
        ui.horizontal(|ui| {
            ui.selectable_value(&mut self.tab, SysTab::Telemetry, "Telemetry & Cores");
            ui.selectable_value(
                &mut self.tab,
                SysTab::Processes,
                format!("Processes ({})", snap.proc_count),
            );
            if ui
                .selectable_value(
                    &mut self.tab,
                    SysTab::Sockets,
                    format!("Active Sockets ({})", mon.sockets.len()),
                )
                .clicked()
                && mon.sockets.is_empty()
            {
                mon.refresh_sockets();
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.small_button("Refresh Sockets").clicked() {
                    mon.refresh_sockets();
                    actions.push(OsAction::Toast("Đã làm mới bảng kết nối netstat".into(), ToastKind::Info));
                }
            });
        });

        ui.separator();

        match self.tab {
            SysTab::Telemetry => {
                ui.columns(2, |cols| {
                    card_frame(p).show(&mut cols[0], |ui| {
                        ui.horizontal(|ui| {
                            ui.label(RichText::new("CPU Total").strong());
                            badge(ui, &format!("{:.1}%", snap.cpu_global), p.accent);
                        });
                        draw_sparkline(ui, &mon.cpu_history, 100.0, p.accent, p, 84.0);
                    });

                    card_frame(p).show(&mut cols[1], |ui| {
                        ui.horizontal(|ui| {
                            ui.label(RichText::new("Memory Usage").strong());
                            badge(
                                ui,
                                &format!("{:.2}/{:.2} GB ({:.0}%)", snap.mem_used_gb, snap.mem_total_gb, snap.mem_pct),
                                p.info,
                            );
                        });
                        draw_sparkline(ui, &mon.ram_history, 100.0, p.info, p, 84.0);
                    });
                });

                ui.add_space(6.0);
                card_frame(p).show(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(format!("Net RX: {:.1} KB/s", snap.rx_kbps));
                        ui.separator();
                        ui.label(format!("Net TX: {:.1} KB/s", snap.tx_kbps));
                        ui.separator();
                        ui.label(format!("Swap: {:.2}/{:.2} GB", snap.swap_used_gb, snap.swap_total_gb));
                    });
                });

                ui.add_space(6.0);
                ui.label(RichText::new(format!("Per-Core Utilization ({} logical cores)", snap.cpu_cores.len())).strong());
                ScrollArea::vertical().id_salt("sysguard_cores").show(ui, |ui| {
                    for (idx, &usage) in snap.cpu_cores.iter().enumerate() {
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(format!("CPU {:02}", idx)).monospace().size(12.0));
                            let bar = egui::ProgressBar::new((usage / 100.0).clamp(0.0, 1.0))
                                .text(format!("{:.1}%", usage))
                                .fill(if usage > 85.0 { p.err } else { p.accent });
                            ui.add(bar);
                        });
                    }
                });
            }

            SysTab::Processes => {
                ui.horizontal(|ui| {
                    ui.label("Lọc tiến trình:");
                    ui.text_edit_singleline(&mut self.proc_filter);
                });
                ui.add_space(4.0);

                let q = self.proc_filter.trim().to_ascii_lowercase();
                ScrollArea::vertical().id_salt("sysguard_procs").show(ui, |ui| {
                    egui::Grid::new("sysguard_proc_grid")
                        .num_columns(5)
                        .striped(true)
                        .spacing([10.0, 4.0])
                        .show(ui, |ui| {
                            ui.label(RichText::new("PID").strong());
                            ui.label(RichText::new("Name").strong());
                            ui.label(RichText::new("CPU%").strong());
                            ui.label(RichText::new("RAM MB").strong());
                            ui.label(RichText::new("Actions").strong());
                            ui.end_row();

                            for proc_item in snap
                                .processes
                                .iter()
                                .filter(|pr| q.is_empty() || pr.name.to_ascii_lowercase().contains(&q) || pr.pid.to_string().contains(&q))
                                .take(140)
                            {
                                ui.label(RichText::new(proc_item.pid.to_string()).monospace());
                                ui.label(&proc_item.name);
                                ui.label(RichText::new(format!("{:.1}%", proc_item.cpu_pct)).monospace());
                                ui.label(RichText::new(format!("{:.1}", proc_item.mem_mb)).monospace());
                                ui.horizontal(|ui| {
                                    if !proc_item.exe_path.is_empty() && ui.small_button("Inspect PE").clicked() {
                                        actions.push(OsAction::InspectBinary(PathBuf::from(&proc_item.exe_path)));
                                    }
                                    if ui.small_button("Kill").clicked() {
                                        match mon.kill_process(proc_item.pid) {
                                            Ok(()) => actions.push(OsAction::Toast(format!("Đã kill PID {}", proc_item.pid), ToastKind::Warn)),
                                            Err(e) => actions.push(OsAction::Toast(e, ToastKind::Err)),
                                        }
                                    }
                                });
                                ui.end_row();
                            }
                        });
                });
            }

            SysTab::Sockets => {
                ui.horizontal(|ui| {
                    ui.label("Lọc IP/Port/Process:");
                    ui.text_edit_singleline(&mut self.socket_filter);
                    ui.checkbox(&mut self.only_listening, "Chỉ LISTENING");
                });
                ui.add_space(4.0);

                let q = self.socket_filter.trim().to_ascii_lowercase();
                ScrollArea::vertical().id_salt("sysguard_sockets").show(ui, |ui| {
                    egui::Grid::new("sysguard_sock_grid")
                        .num_columns(6)
                        .striped(true)
                        .spacing([10.0, 4.0])
                        .show(ui, |ui| {
                            ui.label(RichText::new("Proto").strong());
                            ui.label(RichText::new("Local Address").strong());
                            ui.label(RichText::new("Remote Address").strong());
                            ui.label(RichText::new("State").strong());
                            ui.label(RichText::new("PID").strong());
                            ui.label(RichText::new("Process").strong());
                            ui.end_row();

                            for s in mon
                                .sockets
                                .iter()
                                .filter(|s| !self.only_listening || s.state == "LISTENING")
                                .filter(|s| {
                                    q.is_empty()
                                        || s.local_addr.to_ascii_lowercase().contains(&q)
                                        || s.remote_addr.to_ascii_lowercase().contains(&q)
                                        || s.process_name.to_ascii_lowercase().contains(&q)
                                })
                                .take(250)
                            {
                                ui.label(RichText::new(&s.proto).monospace());
                                ui.label(RichText::new(&s.local_addr).monospace());
                                ui.label(RichText::new(&s.remote_addr).monospace());
                                let st_col = if s.state == "LISTENING" {
                                    p.accent
                                } else if s.state == "ESTABLISHED" {
                                    p.ok
                                } else {
                                    p.text_secondary
                                };
                                ui.label(RichText::new(&s.state).monospace().color(st_col));
                                ui.label(RichText::new(s.pid.to_string()).monospace());
                                ui.label(&s.process_name);
                                ui.end_row();
                            }
                        });
                });
            }
        }
    }
}
