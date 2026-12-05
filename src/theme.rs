use crate::types::{AppId, ThemeKind};
use egui::{Color32, CornerRadius, FontData, FontDefinitions, FontFamily, Pos2, Rect, Stroke, StrokeKind, Vec2};
use std::collections::VecDeque;
use std::fs;

#[allow(dead_code)]
#[derive(Clone, Copy, Debug)]
pub struct ThemePalette {
    pub kind: ThemeKind,
    pub is_dark: bool,
    pub bg_canvas: Color32,
    pub bg_surface: Color32,
    pub bg_elevated: Color32,
    pub bg_card: Color32,
    pub bg_input: Color32,
    pub border: Color32,
    pub border_strong: Color32,
    pub text_primary: Color32,
    pub text_secondary: Color32,
    pub text_muted: Color32,
    pub accent: Color32,
    pub accent_ink: Color32,
    pub accent_dim: Color32,
    pub ok: Color32,
    pub warn: Color32,
    pub err: Color32,
    pub crit: Color32,
    pub info: Color32,
    pub grid_line: Color32,
}

pub fn palette(kind: ThemeKind) -> ThemePalette {
    match kind {
        ThemeKind::Obsidian => ThemePalette {
            kind,
            is_dark: true,
            bg_canvas: Color32::from_rgb(9, 13, 18),
            bg_surface: Color32::from_rgb(14, 20, 28),
            bg_elevated: Color32::from_rgb(20, 29, 41),
            bg_card: Color32::from_rgb(17, 25, 36),
            bg_input: Color32::from_rgb(10, 15, 22),
            border: Color32::from_rgba_unmultiplied(148, 175, 204, 42),
            border_strong: Color32::from_rgba_unmultiplied(20, 241, 198, 120),
            text_primary: Color32::from_rgb(230, 237, 245),
            text_secondary: Color32::from_rgb(159, 176, 196),
            text_muted: Color32::from_rgb(110, 129, 150),
            accent: Color32::from_rgb(20, 241, 198),
            accent_ink: Color32::from_rgb(4, 29, 24),
            accent_dim: Color32::from_rgba_unmultiplied(20, 241, 198, 30),
            ok: Color32::from_rgb(34, 197, 94),
            warn: Color32::from_rgb(245, 158, 11),
            err: Color32::from_rgb(239, 68, 68),
            crit: Color32::from_rgb(251, 113, 133),
            info: Color32::from_rgb(56, 189, 248),
            grid_line: Color32::from_rgba_unmultiplied(148, 175, 204, 13),
        },
        ThemeKind::Amber => ThemePalette {
            kind,
            is_dark: true,
            bg_canvas: Color32::from_rgb(11, 9, 7),
            bg_surface: Color32::from_rgb(20, 16, 12),
            bg_elevated: Color32::from_rgb(28, 22, 16),
            bg_card: Color32::from_rgb(23, 18, 13),
            bg_input: Color32::from_rgb(14, 11, 8),
            border: Color32::from_rgba_unmultiplied(217, 179, 130, 48),
            border_strong: Color32::from_rgba_unmultiplied(245, 158, 11, 130),
            text_primary: Color32::from_rgb(246, 239, 230),
            text_secondary: Color32::from_rgb(203, 187, 166),
            text_muted: Color32::from_rgb(143, 126, 106),
            accent: Color32::from_rgb(245, 158, 11),
            accent_ink: Color32::from_rgb(30, 19, 2),
            accent_dim: Color32::from_rgba_unmultiplied(245, 158, 11, 36),
            ok: Color32::from_rgb(74, 222, 128),
            warn: Color32::from_rgb(251, 191, 36),
            err: Color32::from_rgb(248, 113, 113),
            crit: Color32::from_rgb(251, 113, 133),
            info: Color32::from_rgb(96, 165, 250),
            grid_line: Color32::from_rgba_unmultiplied(245, 158, 11, 13),
        },
        ThemeKind::Crimson => ThemePalette {
            kind,
            is_dark: true,
            bg_canvas: Color32::from_rgb(12, 9, 11),
            bg_surface: Color32::from_rgb(20, 14, 17),
            bg_elevated: Color32::from_rgb(29, 20, 24),
            bg_card: Color32::from_rgb(24, 16, 20),
            bg_input: Color32::from_rgb(14, 10, 12),
            border: Color32::from_rgba_unmultiplied(244, 63, 94, 48),
            border_strong: Color32::from_rgba_unmultiplied(244, 63, 94, 130),
            text_primary: Color32::from_rgb(245, 236, 239),
            text_secondary: Color32::from_rgb(201, 176, 184),
            text_muted: Color32::from_rgb(143, 118, 126),
            accent: Color32::from_rgb(244, 63, 94),
            accent_ink: Color32::from_rgb(255, 245, 247),
            accent_dim: Color32::from_rgba_unmultiplied(244, 63, 94, 34),
            ok: Color32::from_rgb(52, 211, 153),
            warn: Color32::from_rgb(251, 191, 36),
            err: Color32::from_rgb(248, 113, 113),
            crit: Color32::from_rgb(253, 164, 175),
            info: Color32::from_rgb(56, 189, 248),
            grid_line: Color32::from_rgba_unmultiplied(244, 63, 94, 13),
        },
        ThemeKind::Arctic => ThemePalette {
            kind,
            is_dark: false,
            bg_canvas: Color32::from_rgb(236, 242, 248),
            bg_surface: Color32::from_rgb(248, 250, 252),
            bg_elevated: Color32::from_rgb(255, 255, 255),
            bg_card: Color32::from_rgb(255, 255, 255),
            bg_input: Color32::from_rgb(241, 245, 249),
            border: Color32::from_rgba_unmultiplied(15, 23, 42, 34),
            border_strong: Color32::from_rgba_unmultiplied(13, 148, 136, 130),
            text_primary: Color32::from_rgb(15, 23, 42),
            text_secondary: Color32::from_rgb(51, 65, 85),
            text_muted: Color32::from_rgb(100, 116, 139),
            accent: Color32::from_rgb(13, 148, 136),
            accent_ink: Color32::from_rgb(255, 255, 255),
            accent_dim: Color32::from_rgba_unmultiplied(13, 148, 136, 28),
            ok: Color32::from_rgb(21, 128, 61),
            warn: Color32::from_rgb(180, 83, 9),
            err: Color32::from_rgb(185, 28, 28),
            crit: Color32::from_rgb(190, 18, 60),
            info: Color32::from_rgb(3, 105, 161),
            grid_line: Color32::from_rgba_unmultiplied(15, 23, 42, 13),
        },
    }
}

pub fn apply_theme(ctx: &egui::Context, p: &ThemePalette) {
    let mut visuals = if p.is_dark {
        egui::Visuals::dark()
    } else {
        egui::Visuals::light()
    };

    visuals.window_fill = p.bg_surface;
    visuals.panel_fill = p.bg_canvas;
    visuals.faint_bg_color = p.bg_elevated;
    visuals.extreme_bg_color = p.bg_input;
    visuals.code_bg_color = p.bg_input;
    visuals.window_stroke = Stroke::new(1.0_f32, p.border);
    visuals.window_corner_radius = CornerRadius::same(10);

    visuals.widgets.noninteractive.bg_fill = p.bg_card;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, p.border);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, p.text_primary);
    visuals.widgets.noninteractive.corner_radius = CornerRadius::same(6);

    visuals.widgets.inactive.bg_fill = p.bg_elevated;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, p.border);
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, p.text_secondary);
    visuals.widgets.inactive.corner_radius = CornerRadius::same(6);

    visuals.widgets.hovered.bg_fill = p.bg_card;
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, p.accent);
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.0_f32, p.text_primary);
    visuals.widgets.hovered.corner_radius = CornerRadius::same(6);

    visuals.widgets.active.bg_fill = p.accent_dim;
    visuals.widgets.active.bg_stroke = Stroke::new(1.5_f32, p.accent);
    visuals.widgets.active.fg_stroke = Stroke::new(1.0_f32, p.accent);
    visuals.widgets.active.corner_radius = CornerRadius::same(6);

    visuals.selection.bg_fill = p.accent_dim;
    visuals.selection.stroke = Stroke::new(1.0_f32, p.accent);
    visuals.override_text_color = Some(p.text_primary);

    ctx.set_visuals(visuals);
}

pub fn load_vietnamese_fonts(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();

    if let Ok(segoe_bytes) = fs::read(r"C:\Windows\Fonts\segoeui.ttf") {
        fonts
            .font_data
            .insert("segoeui".to_owned(), FontData::from_owned(segoe_bytes).into());
        if let Some(list) = fonts.families.get_mut(&FontFamily::Proportional) {
            list.insert(0, "segoeui".to_owned());
        }
    }

    if let Ok(consola_bytes) = fs::read(r"C:\Windows\Fonts\consola.ttf") {
        fonts
            .font_data
            .insert("consola".to_owned(), FontData::from_owned(consola_bytes).into());
        if let Some(list) = fonts.families.get_mut(&FontFamily::Monospace) {
            list.insert(0, "consola".to_owned());
        }
        // Fallback monospace glyphs if proportional misses anything
        if let Some(list) = fonts.families.get_mut(&FontFamily::Proportional) {
            list.push("consola".to_owned());
        }
    }

    ctx.set_fonts(fonts);
}

pub fn severity_color(p: &ThemePalette, sev: &str) -> Color32 {
    match sev.to_ascii_uppercase().as_str() {
        "CRITICAL" => p.crit,
        "HIGH" | "FAIL" => p.err,
        "MEDIUM" | "WARN" => p.warn,
        "LOW" | "PASS" => p.ok,
        _ => p.info,
    }
}

pub fn badge(ui: &mut egui::Ui, label: &str, color: Color32) {
    let bg = Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 32);
    egui::Frame::NONE
        .fill(bg)
        .stroke(Stroke::new(1.0_f32, color))
        .corner_radius(CornerRadius::same(4))
        .inner_margin(egui::Margin::symmetric(6, 2))
        .show(ui, |ui| {
            ui.label(egui::RichText::new(label).color(color).size(11.0).strong());
        });
}

pub fn card_frame(p: &ThemePalette) -> egui::Frame {
    egui::Frame::NONE
        .fill(p.bg_card)
        .stroke(Stroke::new(1.0_f32, p.border))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(egui::Margin::same(10))
}

pub fn draw_sparkline(
    ui: &mut egui::Ui,
    samples: &VecDeque<f32>,
    max_val: f32,
    line_color: Color32,
    p: &ThemePalette,
    height: f32,
) {
    let desired = Vec2::new(ui.available_width().max(80.0), height);
    let (rect, _) = ui.allocate_exact_size(desired, egui::Sense::hover());
    let painter = ui.painter_at(rect);

    painter.rect_filled(rect, CornerRadius::same(6), p.bg_input);
    painter.rect_stroke(rect, CornerRadius::same(6), Stroke::new(1.0_f32, p.border), StrokeKind::Inside);

    if samples.len() < 2 {
        return;
    }

    let pad = 4.0;
    let w = (rect.width() - pad * 2.0).max(1.0);
    let h = (rect.height() - pad * 2.0).max(1.0);
    let n = (samples.len() - 1) as f32;

    let points: Vec<Pos2> = samples
        .iter()
        .enumerate()
        .map(|(i, &val)| {
            let x = rect.left() + pad + (i as f32 / n) * w;
            let norm = (val / max_val.max(1.0)).clamp(0.0, 1.0);
            let y = rect.bottom() - pad - norm * h;
            Pos2::new(x, y)
        })
        .collect();

    for w_pts in points.windows(2) {
        painter.line_segment([w_pts[0], w_pts[1]], Stroke::new(1.8_f32, line_color));
    }
}

pub fn paint_tactical_grid(painter: &egui::Painter, rect: Rect, p: &ThemePalette) {
    painter.rect_filled(rect, CornerRadius::ZERO, p.bg_canvas);
    let step = 36.0;
    let mut x = rect.left();
    while x <= rect.right() {
        painter.line_segment(
            [Pos2::new(x, rect.top()), Pos2::new(x, rect.bottom())],
            Stroke::new(1.0_f32, p.grid_line),
        );
        x += step;
    }
    let mut y = rect.top();
    while y <= rect.bottom() {
        painter.line_segment(
            [Pos2::new(rect.left(), y), Pos2::new(rect.right(), y)],
            Stroke::new(1.0_f32, p.grid_line),
        );
        y += step;
    }
}

pub fn paint_app_icon(painter: &egui::Painter, rect: Rect, app: AppId, color: Color32) {
    let c = rect.center();
    let r = rect.width().min(rect.height()) * 0.34;
    let stroke = Stroke::new(1.8_f32, color);

    match app {
        AppId::Terminal => {
            painter.rect_stroke(Rect::from_center_size(c, Vec2::splat(r * 2.0)), CornerRadius::same(3), stroke, StrokeKind::Inside);
            painter.line_segment([Pos2::new(c.x - r * 0.45, c.y - r * 0.35), Pos2::new(c.x - r * 0.05, c.y)], stroke);
            painter.line_segment([Pos2::new(c.x - r * 0.05, c.y), Pos2::new(c.x - r * 0.45, c.y + r * 0.35)], stroke);
            painter.line_segment([Pos2::new(c.x + r * 0.05, c.y + r * 0.35), Pos2::new(c.x + r * 0.55, c.y + r * 0.35)], stroke);
        }
        AppId::SysGuard => {
            painter.rect_stroke(Rect::from_center_size(c, Vec2::splat(r * 2.0)), CornerRadius::same(3), stroke, StrokeKind::Inside);
            let pts = [
                Pos2::new(c.x - r * 0.75, c.y + r * 0.1),
                Pos2::new(c.x - r * 0.3, c.y + r * 0.1),
                Pos2::new(c.x - r * 0.05, c.y - r * 0.5),
                Pos2::new(c.x + r * 0.25, c.y + r * 0.45),
                Pos2::new(c.x + r * 0.5, c.y),
                Pos2::new(c.x + r * 0.75, c.y),
            ];
            for w in pts.windows(2) {
                painter.line_segment([w[0], w[1]], stroke);
            }
        }
        AppId::PortHawk => {
            painter.circle_stroke(c, r, stroke);
            painter.circle_stroke(c, r * 0.48, stroke);
            painter.line_segment([c, Pos2::new(c.x + r * 0.75, c.y - r * 0.65)], stroke);
            painter.circle_filled(c, 2.2, color);
        }
        AppId::NetAudit => {
            let pts = vec![
                Pos2::new(c.x, c.y - r),
                Pos2::new(c.x + r * 0.82, c.y - r * 0.55),
                Pos2::new(c.x + r * 0.75, c.y + r * 0.35),
                Pos2::new(c.x, c.y + r),
                Pos2::new(c.x - r * 0.75, c.y + r * 0.35),
                Pos2::new(c.x - r * 0.82, c.y - r * 0.55),
            ];
            painter.add(egui::Shape::closed_line(pts, stroke));
            painter.line_segment([Pos2::new(c.x - r * 0.32, c.y + r * 0.02), Pos2::new(c.x - r * 0.05, c.y + r * 0.32)], stroke);
            painter.line_segment([Pos2::new(c.x - r * 0.05, c.y + r * 0.32), Pos2::new(c.x + r * 0.4, c.y - r * 0.25)], stroke);
        }
        AppId::BinSight => {
            // Hex cube / binary grid
            let box_r = r * 0.85;
            painter.rect_stroke(Rect::from_center_size(c, Vec2::splat(box_r * 2.0)), CornerRadius::same(2), stroke, StrokeKind::Inside);
            painter.line_segment([Pos2::new(c.x - box_r, c.y), Pos2::new(c.x + box_r, c.y)], stroke);
            painter.line_segment([Pos2::new(c.x, c.y - box_r), Pos2::new(c.x, c.y + box_r)], stroke);
        }
        AppId::SecretHunter => {
            // Key / magnifying loop
            painter.circle_stroke(Pos2::new(c.x - r * 0.28, c.y - r * 0.2), r * 0.48, stroke);
            painter.line_segment([Pos2::new(c.x + r * 0.1, c.y + r * 0.15), Pos2::new(c.x + r * 0.82, c.y + r * 0.82)], stroke);
            painter.line_segment([Pos2::new(c.x + r * 0.55, c.y + r * 0.55), Pos2::new(c.x + r * 0.78, c.y + r * 0.32)], stroke);
        }
        AppId::CipherVault => {
            // Padlock
            painter.rect_stroke(
                Rect::from_center_size(Pos2::new(c.x, c.y + r * 0.25), Vec2::new(r * 1.4, r * 1.1)),
                CornerRadius::same(3),
                stroke,
                StrokeKind::Inside,
            );
            painter.circle_stroke(Pos2::new(c.x, c.y - r * 0.45), r * 0.42, stroke);
            painter.circle_filled(Pos2::new(c.x, c.y + r * 0.25), 2.2, color);
        }
        AppId::FileOps => {
            // Folder outline
            let pts = vec![
                Pos2::new(c.x - r, c.y - r * 0.65),
                Pos2::new(c.x - r * 0.2, c.y - r * 0.65),
                Pos2::new(c.x, c.y - r * 0.38),
                Pos2::new(c.x + r, c.y - r * 0.38),
                Pos2::new(c.x + r, c.y + r * 0.75),
                Pos2::new(c.x - r, c.y + r * 0.75),
            ];
            painter.add(egui::Shape::closed_line(pts, stroke));
        }
        AppId::ReportForge => {
            // Document lines
            painter.rect_stroke(
                Rect::from_center_size(c, Vec2::new(r * 1.5, r * 1.9)),
                CornerRadius::same(2),
                stroke,
                StrokeKind::Inside,
            );
            painter.line_segment([Pos2::new(c.x - r * 0.4, c.y - r * 0.35), Pos2::new(c.x + r * 0.4, c.y - r * 0.35)], stroke);
            painter.line_segment([Pos2::new(c.x - r * 0.4, c.y + r * 0.05), Pos2::new(c.x + r * 0.4, c.y + r * 0.05)], stroke);
            painter.line_segment([Pos2::new(c.x - r * 0.4, c.y + r * 0.45), Pos2::new(c.x + r * 0.15, c.y + r * 0.45)], stroke);
        }
    }
}
