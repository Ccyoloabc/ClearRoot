use crate::config::{AppConfig, Language};
use crate::core::types::{format_bytes, SystemSnapshot};
use crate::core::win_util::is_fullscreen_dnd_active;
use crate::i18n::tr;
use crate::ui::theme::{badge_pill, palette};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlertKind {
    Ram,
    Vram,
}

#[derive(Debug, Clone)]
pub struct ActiveAlert {
    pub kind: AlertKind,
    pub value_pct: f32,
    pub triggered_at: Instant,
}

pub enum AlertAction {
    KillGroup { group_id: String, force: bool },
    ShutdownWsl,
    OpenMainPanel,
    Snooze,
}

pub struct AlertController {
    ram_high_since: Option<Instant>,
    vram_high_since: Option<Instant>,
    last_ram_alert_at: Option<Instant>,
    last_vram_alert_at: Option<Instant>,
    pub active: Option<ActiveAlert>,
}

impl AlertController {
    pub fn new() -> Self {
        Self {
            ram_high_since: None,
            vram_high_since: None,
            last_ram_alert_at: None,
            last_vram_alert_at: None,
            active: None,
        }
    }

    pub fn evaluate(&mut self, snap: &SystemSnapshot, cfg: &AppConfig, main_panel_visible: bool) {
        if !cfg.alert.enabled {
            self.active = None;
            return;
        }
        // Auto-clear alert if user already opened the main panel.
        if main_panel_visible {
            self.active = None;
            return;
        }
        if cfg.alert.dnd_fullscreen && is_fullscreen_dnd_active() {
            self.active = None;
            return;
        }

        let now = Instant::now();
        let debounce = Duration::from_secs(cfg.alert.debounce_secs);
        let cooldown = Duration::from_secs(cfg.alert.cooldown_secs);

        // RAM or Commit Charge debounce + cooldown
        let ram_or_commit_high = snap.ram_pct >= cfg.alert.ram_threshold_pct as f32 || snap.commit_pct >= 90.0;
        if ram_or_commit_high {
            let since = *self.ram_high_since.get_or_insert(now);
            let cd_ok = self
                .last_ram_alert_at
                .map(|t| now.duration_since(t) >= cooldown)
                .unwrap_or(true);
            if now.duration_since(since) >= debounce && cd_ok && self.active.is_none() {
                self.last_ram_alert_at = Some(now);
                self.active = Some(ActiveAlert {
                    kind: AlertKind::Ram,
                    value_pct: snap.ram_pct.max(snap.commit_pct),
                    triggered_at: now,
                });
                return;
            }
        } else {
            self.ram_high_since = None;
        }

        // VRAM debounce + cooldown
        let vram_pct = snap.primary_vram_pct();
        let gpu_sleeping = snap.primary_gpu().map(|g| g.is_sleeping).unwrap_or(true);
        if !gpu_sleeping && vram_pct >= cfg.alert.vram_threshold_pct as f32 {
            let since = *self.vram_high_since.get_or_insert(now);
            let cd_ok = self
                .last_vram_alert_at
                .map(|t| now.duration_since(t) >= cooldown)
                .unwrap_or(true);
            if now.duration_since(since) >= debounce && cd_ok && self.active.is_none() {
                self.last_vram_alert_at = Some(now);
                self.active = Some(ActiveAlert {
                    kind: AlertKind::Vram,
                    value_pct: vram_pct,
                    triggered_at: now,
                });
            }
        } else {
            self.vram_high_since = None;
        }

        // M5: Auto-dismiss card after 25s AND reset debounce/cooldown so it never loops.
        if let Some(a) = &self.active {
            if now.duration_since(a.triggered_at) > Duration::from_secs(25) {
                match a.kind {
                    AlertKind::Ram => {
                        self.last_ram_alert_at = Some(now);
                        self.ram_high_since = None;
                    }
                    AlertKind::Vram => {
                        self.last_vram_alert_at = Some(now);
                        self.vram_high_since = None;
                    }
                }
                self.active = None;
            }
        }
    }

    pub fn snooze(&mut self) {
        let now = Instant::now();
        self.last_ram_alert_at = Some(now);
        self.last_vram_alert_at = Some(now);
        self.active = None;
    }
}

/// Renders the non-activating bottom-right alert viewport so users can kill the top runaway group
/// in one click without losing keyboard focus in their active app.
pub fn render_alert_viewport(
    ctx: &egui::Context,
    alert: &ActiveAlert,
    snap: &SystemSnapshot,
    cfg: &AppConfig,
) -> Option<AlertAction> {
    let mut action = None;
    let p = palette(cfg.theme);
    let strings = tr(cfg.language);
    let zh = cfg.language == Language::ZhCn;

    // H2: Convert physical work-area pixels to logical points using `ctx.pixels_per_point()`
    // so the card always lands inside the visible bottom-right corner on 125%/150%/200% HiDPI laptops!
    let ppp = ctx.pixels_per_point().max(1.0);
    let (wa_left, wa_top, wa_right, wa_bottom) = query_primary_work_area();
    let card_w = 390.0f32;
    let card_h = 240.0f32;
    let logical_left = wa_left / ppp;
    let logical_top = wa_top / ppp;
    let logical_right = wa_right / ppp;
    let logical_bottom = wa_bottom / ppp;
    let pos_x = (logical_right - card_w - 18.0).max(logical_left + 12.0);
    let pos_y = (logical_bottom - card_h - 18.0).max(logical_top + 12.0);

    let vp_id = egui::ViewportId::from_hash_of("clearroot_alert_card");
    let builder = egui::ViewportBuilder::default()
        .with_title("ClearRoot Alert")
        .with_inner_size([card_w, card_h])
        .with_position([pos_x, pos_y])
        .with_decorations(false)
        .with_always_on_top()
        .with_taskbar(false)
        .with_active(false)
        .with_resizable(false);

    ctx.show_viewport_immediate(vp_id, builder, |ui_ctx, _class| {
        egui::CentralPanel::default()
            .frame(
                egui::Frame::NONE
                    .fill(p.bg_card)
                    .stroke(egui::Stroke::new(1.5_f32, p.critical))
                    .corner_radius(egui::CornerRadius::same(10))
                    .inner_margin(egui::Margin::same(12)),
            )
            .show(ui_ctx, |ui| {
                ui.horizontal(|ui| {
                    let title = match alert.kind {
                        AlertKind::Ram => strings.alert_title_ram,
                        AlertKind::Vram => strings.alert_title_vram,
                    };
                    badge_pill(ui, &format!("{:.0}%", alert.value_pct), egui::Color32::WHITE, p.critical);
                    ui.label(egui::RichText::new(title).strong().size(14.0).color(p.text_primary));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.small_button("✕").clicked() {
                            action = Some(AlertAction::Snooze);
                        }
                    });
                });

                ui.add_space(4.0);
                ui.label(
                    egui::RichText::new(if zh {
                        "头号占用大户（强杀自动记入救机日志，可一键回退）："
                    } else {
                        "Top resource hogs (kills logged for 1-click rollback):"
                    })
                    .size(11.5)
                    .color(p.text_secondary),
                );
                ui.add_space(6.0);

                // Pick top 3 killable groups sorted by RAM or VRAM depending on alert type.
                let mut candidates: Vec<_> = snap
                    .groups
                    .iter()
                    .filter(|g| g.killable_count > 0)
                    .collect();
                if alert.kind == AlertKind::Vram {
                    candidates.sort_by(|a, b| b.total_vram_bytes.cmp(&a.total_vram_bytes));
                } else {
                    candidates.sort_by(|a, b| {
                        let sa = a.killable_ram_bytes.saturating_add(
                            if a.ram_growth_bytes_per_sec > 20 * 1024 * 1024 {
                                a.ram_growth_bytes_per_sec as u64 * 12
                            } else {
                                0
                            },
                        );
                        let sb = b.killable_ram_bytes.saturating_add(
                            if b.ram_growth_bytes_per_sec > 20 * 1024 * 1024 {
                                b.ram_growth_bytes_per_sec as u64 * 12
                            } else {
                                0
                            },
                        );
                        sb.cmp(&sa)
                    });
                }

                for g in candidates.into_iter().take(3) {
                    egui::Frame::NONE
                        .fill(p.bg_subtle)
                        .corner_radius(egui::CornerRadius::same(6))
                        .inner_margin(egui::Margin::symmetric(8, 5))
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.label(
                                    egui::RichText::new(&g.display_name)
                                        .size(12.5)
                                        .color(p.text_primary),
                                );
                                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                    // H10: Use safe `wsl --shutdown` for vmmem instead of failing TerminateProcess.
                                    if g.is_wsl_vm {
                                        let btn = egui::Button::new(
                                            egui::RichText::new(if zh { "回收 WSL" } else { "Shutdown WSL" })
                                                .size(11.5)
                                                .color(egui::Color32::WHITE),
                                        )
                                        .fill(p.accent);
                                        if ui.add(btn).clicked() {
                                            action = Some(AlertAction::ShutdownWsl);
                                        }
                                    } else {
                                        let btn = egui::Button::new(
                                            egui::RichText::new(if zh { "强杀救机" } else { "Kill" })
                                                .size(11.5)
                                                .color(egui::Color32::WHITE),
                                        )
                                        .fill(p.critical);
                                        if ui.add(btn).clicked() {
                                            action = Some(AlertAction::KillGroup {
                                                group_id: g.id.clone(),
                                                force: true,
                                            });
                                        }
                                    }
                                    let metric = if alert.kind == AlertKind::Vram && g.total_vram_bytes > 0 {
                                        format!("VRAM {}", format_bytes(g.total_vram_bytes))
                                    } else {
                                        format_bytes(g.killable_ram_bytes)
                                    };
                                    ui.label(egui::RichText::new(metric).size(12.0).color(p.warning));
                                });
                            });
                        });
                    ui.add_space(4.0);
                }

                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    if ui.button(strings.alert_open_panel).clicked() {
                        action = Some(AlertAction::OpenMainPanel);
                    }
                    if ui.button(strings.alert_snooze).clicked() {
                        action = Some(AlertAction::Snooze);
                    }
                });
            });
    });

    action
}

fn query_primary_work_area() -> (f32, f32, f32, f32) {
    unsafe {
        use windows::Win32::Foundation::RECT;
        use windows::Win32::UI::WindowsAndMessaging::{
            SystemParametersInfoW, SPI_GETWORKAREA, SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS,
        };
        let mut rect = RECT::default();
        if SystemParametersInfoW(
            SPI_GETWORKAREA,
            0,
            Some(&mut rect as *mut _ as *mut _),
            SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS(0),
        )
        .is_ok()
        {
            return (
                rect.left as f32,
                rect.top as f32,
                rect.right as f32,
                rect.bottom as f32,
            );
        }
    }
    (0.0, 0.0, 1920.0, 1040.0)
}
