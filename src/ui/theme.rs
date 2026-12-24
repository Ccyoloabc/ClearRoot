use crate::config::ThemeMode;
use egui::{Color32, Context, CornerRadius, FontData, FontDefinitions, FontFamily, Pos2, Rect, Stroke, Ui, Vec2, Visuals};
use std::collections::VecDeque;
use std::fs;
use std::sync::Arc;

pub struct Palette {
    pub bg_canvas: Color32,
    pub bg_card: Color32,
    pub bg_card_hover: Color32,
    pub bg_subtle: Color32,
    pub border: Color32,
    pub text_primary: Color32,
    pub text_secondary: Color32,
    pub accent: Color32,
    pub healthy: Color32,
    pub warning: Color32,
    pub critical: Color32,
}

pub fn palette(mode: ThemeMode) -> Palette {
    match mode {
        ThemeMode::Dark => Palette {
            bg_canvas: Color32::from_rgb(15, 18, 25),
            bg_card: Color32::from_rgb(23, 27, 38),
            bg_card_hover: Color32::from_rgb(30, 36, 50),
            bg_subtle: Color32::from_rgb(33, 39, 54),
            border: Color32::from_rgb(48, 56, 74),
            text_primary: Color32::from_rgb(238, 242, 248),
            text_secondary: Color32::from_rgb(148, 160, 182),
            accent: Color32::from_rgb(56, 189, 248),
            healthy: Color32::from_rgb(34, 197, 94),
            warning: Color32::from_rgb(245, 158, 11),
            critical: Color32::from_rgb(239, 68, 68),
        },
        ThemeMode::Light => Palette {
            bg_canvas: Color32::from_rgb(245, 247, 251),
            bg_card: Color32::from_rgb(255, 255, 255),
            bg_card_hover: Color32::from_rgb(241, 245, 252),
            bg_subtle: Color32::from_rgb(232, 237, 245),
            border: Color32::from_rgb(212, 220, 232),
            text_primary: Color32::from_rgb(22, 28, 38),
            text_secondary: Color32::from_rgb(96, 108, 128),
            accent: Color32::from_rgb(2, 132, 199),
            healthy: Color32::from_rgb(22, 163, 74),
            warning: Color32::from_rgb(217, 119, 6),
            critical: Color32::from_rgb(220, 38, 38),
        },
    }
}

pub fn status_color(pct: f32, p: &Palette) -> Color32 {
    if pct >= 85.0 {
        p.critical
    } else if pct >= 70.0 {
        p.warning
    } else {
        p.healthy
    }
}

/// Dynamically loads Windows built-in CJK system font so Chinese renders crisply
/// without bloating the single-file executable by 15+ MB.
pub fn configure_fonts(ctx: &Context) {
    let mut fonts = FontDefinitions::default();
    let fonts_dir = crate::core::win_util::system_root_dir().join("Fonts");
    let candidates = ["msyh.ttc", "msyh.ttf", "simhei.ttf", "Deng.ttf"];
    for file in candidates {
        if let Ok(bytes) = fs::read(fonts_dir.join(file)) {
            fonts
                .font_data
                .insert("win_cjk".to_owned(), Arc::new(FontData::from_owned(bytes)));
            if let Some(fam) = fonts.families.get_mut(&FontFamily::Proportional) {
                fam.insert(0, "win_cjk".to_owned());
            }
            if let Some(fam) = fonts.families.get_mut(&FontFamily::Monospace) {
                fam.push("win_cjk".to_owned());
            }
            break;
        }
    }
    ctx.set_fonts(fonts);
}

pub fn apply_theme(ctx: &Context, mode: ThemeMode) {
    let p = palette(mode);
    let mut visuals = match mode {
        ThemeMode::Dark => Visuals::dark(),
        ThemeMode::Light => Visuals::light(),
    };
    visuals.window_fill = p.bg_canvas;
    visuals.panel_fill = p.bg_canvas;
    visuals.faint_bg_color = p.bg_card;
    visuals.extreme_bg_color = p.bg_subtle;
    visuals.widgets.noninteractive.bg_fill = p.bg_card;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, p.border);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, p.text_primary);
    visuals.widgets.inactive.bg_fill = p.bg_subtle;
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, p.text_primary);
    visuals.widgets.inactive.corner_radius = egui::CornerRadius::same(6);
    visuals.widgets.hovered.bg_fill = p.bg_card_hover;
    visuals.widgets.hovered.corner_radius = egui::CornerRadius::same(6);
    visuals.widgets.active.bg_fill = p.accent;
    visuals.widgets.active.corner_radius = egui::CornerRadius::same(6);
    visuals.selection.bg_fill = p.accent.linear_multiply(0.35);
    visuals.window_corner_radius = egui::CornerRadius::same(10);
    ctx.set_visuals(visuals);
}

pub fn badge_pill(ui: &mut Ui, text: &str, fg: Color32, bg: Color32) {
    egui::Frame::NONE
        .fill(bg)
        .corner_radius(egui::CornerRadius::same(4))
        .inner_margin(egui::Margin::symmetric(6, 2))
        .show(ui, |ui| {
            ui.label(egui::RichText::new(text).size(11.0).color(fg));
        });
}

pub fn draw_sparkline(ui: &mut Ui, history: &VecDeque<f32>, color: Color32, size: Vec2) {
    let (rect, _resp) = ui.allocate_exact_size(size, egui::Sense::hover());
    let painter = ui.painter_at(rect);
    painter.rect_filled(rect, CornerRadius::same(4), color.linear_multiply(0.10));

    if history.len() < 2 {
        return;
    }
    let n = history.len();
    let mut pts = Vec::with_capacity(n);
    for (i, &val) in history.iter().enumerate() {
        let x = rect.left() + (i as f32 / (n - 1) as f32) * rect.width();
        let norm = (val / 100.0).clamp(0.0, 1.0);
        let y = rect.bottom() - norm * (rect.height() - 4.0) - 2.0;
        pts.push(Pos2::new(x, y));
    }
    painter.add(egui::Shape::line(pts, Stroke::new(1.6_f32, color)));
}

pub fn draw_progress_bar(ui: &mut Ui, pct: f32, color: Color32, width: f32, height: f32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(width, height), egui::Sense::hover());
    let painter = ui.painter();
    painter.rect_filled(rect, CornerRadius::same(3), Color32::from_gray(70).linear_multiply(0.4));
    let fill_w = (rect.width() * (pct / 100.0).clamp(0.0, 1.0)).max(2.0);
    let fill_rect = Rect::from_min_size(rect.min, Vec2::new(fill_w, rect.height()));
    painter.rect_filled(fill_rect, CornerRadius::same(3), color);
}
