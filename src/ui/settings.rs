use crate::config::{
    AppConfig, CustomAgentRule, HotkeyConfig, Language, ThemeMode, WhitelistEntry,
};
use crate::i18n::{friendly_win32_error, tr};
use crate::ui::theme::{badge_pill, palette};
use egui::{Key, Ui};

pub struct SettingsState {
    pub recording_hotkey: bool,
    pub hotkey_feedback: Option<(bool, String)>,
    pub new_wl_pattern: String,
    pub new_wl_note: String,
    pub new_rule_name: String,
    pub new_rule_kw: String,
}

impl Default for SettingsState {
    fn default() -> Self {
        Self {
            recording_hotkey: false,
            hotkey_feedback: None,
            new_wl_pattern: String::new(),
            new_wl_note: String::new(),
            new_rule_name: String::new(),
            new_rule_kw: String::new(),
        }
    }
}

pub enum SettingsAction {
    None,
    BackToMain,
    SaveConfig,
    RebindHotkey(HotkeyConfig),
    ToggleAutostart(bool),
    ResetAllDefaults,
}

pub fn render_settings(
    ui: &mut Ui,
    cfg: &mut AppConfig,
    state: &mut SettingsState,
    config_path_display: &str,
    is_portable: bool,
) -> SettingsAction {
    let mut action = SettingsAction::None;
    let p = palette(cfg.theme);
    let s = tr(cfg.language);
    let zh = cfg.language == Language::ZhCn;

    // Header
    ui.horizontal(|ui| {
        if ui.button(format!("← {}", s.settings_back)).clicked() {
            state.recording_hotkey = false;
            action = SettingsAction::BackToMain;
        }
        ui.label(egui::RichText::new(s.settings_title).strong().size(16.0).color(p.text_primary));
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            let mode_badge = if is_portable {
                if zh { "便携模式" } else { "Portable" }
            } else {
                if zh { "标准配置" } else { "AppData" }
            };
            badge_pill(ui, mode_badge, p.accent, p.bg_subtle);
        });
    });

    // Check back click separately so layout stays clean.
    if ui.input(|i| i.key_pressed(Key::Escape)) && !state.recording_hotkey {
        return SettingsAction::BackToMain;
    }

    ui.separator();

    egui::ScrollArea::vertical().show(ui, |ui| {
        // 1. Hotkey Recorder Card
        section_card(ui, &p, s.settings_hotkey, |ui| {
            ui.horizontal(|ui| {
                badge_pill(
                    ui,
                    &cfg.hotkey.display_string(),
                    egui::Color32::WHITE,
                    p.accent.linear_multiply(0.85),
                );
                let btn_label = if state.recording_hotkey {
                    s.settings_hotkey_listening
                } else {
                    s.settings_hotkey_record
                };
                if ui.button(btn_label).clicked() {
                    state.recording_hotkey = !state.recording_hotkey;
                    state.hotkey_feedback = None;
                }
                if ui.button(s.settings_hotkey_reset).clicked() {
                    state.recording_hotkey = false;
                    let def = HotkeyConfig::default();
                    action = SettingsAction::RebindHotkey(def);
                }
            });

            if state.recording_hotkey {
                if let Some(captured) = capture_hotkey_from_egui(ui.ctx()) {
                    state.recording_hotkey = false;
                    match captured {
                        CaptureResult::Cancelled => {}
                        CaptureResult::Combo(hk) => {
                            action = SettingsAction::RebindHotkey(hk);
                        }
                    }
                }
            }

            if let Some((ok, msg)) = &state.hotkey_feedback {
                ui.add_space(4.0);
                let color = if *ok { p.healthy } else { p.critical };
                ui.label(egui::RichText::new(msg).size(12.0).color(color));
            }
        });

        ui.add_space(8.0);

        // 2. Appearance, Language & Startup
        section_card(ui, &p, if zh { "外观、语言与启动" } else { "Appearance, Language & Startup" }, |ui| {
            ui.horizontal(|ui| {
                ui.label(s.settings_language);
                if ui.selectable_label(cfg.language == Language::ZhCn, "简体中文").clicked() {
                    cfg.language = Language::ZhCn;
                    action = SettingsAction::SaveConfig;
                }
                if ui.selectable_label(cfg.language == Language::EnUs, "English").clicked() {
                    cfg.language = Language::EnUs;
                    action = SettingsAction::SaveConfig;
                }
                ui.add_space(20.0);
                ui.label(s.settings_theme);
                if ui.selectable_label(cfg.theme == ThemeMode::Dark, s.settings_theme_dark).clicked() {
                    cfg.theme = ThemeMode::Dark;
                    action = SettingsAction::SaveConfig;
                }
                if ui.selectable_label(cfg.theme == ThemeMode::Light, s.settings_theme_light).clicked() {
                    cfg.theme = ThemeMode::Light;
                    action = SettingsAction::SaveConfig;
                }
            });
            ui.add_space(4.0);
            let mut auto = cfg.autostart;
            if ui.checkbox(&mut auto, s.settings_autostart).changed() {
                cfg.autostart = auto;
                action = SettingsAction::ToggleAutostart(auto);
            }
        });

        ui.add_space(8.0);

        // 3. Alerts Card
        section_card(ui, &p, s.settings_alerts, |ui| {
            if ui.checkbox(&mut cfg.alert.enabled, s.settings_alert_enable).changed() {
                action = SettingsAction::SaveConfig;
            }
            ui.add_enabled_ui(cfg.alert.enabled, |ui| {
                ui.horizontal(|ui| {
                    ui.label(s.settings_ram_threshold);
                    if ui.add(egui::Slider::new(&mut cfg.alert.ram_threshold_pct, 60..=95).suffix("%")).changed() {
                        action = SettingsAction::SaveConfig;
                    }
                });
                ui.horizontal(|ui| {
                    ui.label(s.settings_vram_threshold);
                    if ui.add(egui::Slider::new(&mut cfg.alert.vram_threshold_pct, 60..=95).suffix("%")).changed() {
                        action = SettingsAction::SaveConfig;
                    }
                });
                ui.horizontal(|ui| {
                    ui.label(s.settings_debounce);
                    if ui.add(egui::Slider::new(&mut cfg.alert.debounce_secs, 2..=30).suffix("s")).changed() {
                        action = SettingsAction::SaveConfig;
                    }
                });
                ui.horizontal(|ui| {
                    ui.label(s.settings_cooldown);
                    if ui.add(egui::Slider::new(&mut cfg.alert.cooldown_secs, 30..=600).suffix("s")).changed() {
                        action = SettingsAction::SaveConfig;
                    }
                });
                if ui.checkbox(&mut cfg.alert.dnd_fullscreen, s.settings_dnd_fullscreen).changed() {
                    action = SettingsAction::SaveConfig;
                }
            });
        });

        ui.add_space(8.0);

        // 4. Safety & First-Principles Guards
        section_card(ui, &p, s.settings_safety, |ui| {
            ui.horizontal(|ui| {
                ui.label(s.settings_graceful_ms);
                if ui
                    .add(egui::Slider::new(&mut cfg.safety.graceful_timeout_ms, 500..=5000).suffix(" ms"))
                    .changed()
                {
                    action = SettingsAction::SaveConfig;
                }
            });
            if ui.checkbox(&mut cfg.safety.avoid_dgpu_wake, s.settings_avoid_dgpu_wake).changed() {
                action = SettingsAction::SaveConfig;
            }
            if ui.checkbox(&mut cfg.safety.elevate_priority, s.settings_elevate_prio).changed() {
                action = SettingsAction::SaveConfig;
            }
        });

        ui.add_space(8.0);

        // 5. Builtin & Custom Agent Grouping + Whitelist
        section_card(ui, &p, s.settings_rules, |ui| {
            ui.horizontal_wrapped(|ui| {
                if ui.checkbox(&mut cfg.builtin_rules.node_mcp_workers, "Node / MCP").changed() {
                    action = SettingsAction::SaveConfig;
                }
                if ui.checkbox(&mut cfg.builtin_rules.python_agent_workers, "Python Worker").changed() {
                    action = SettingsAction::SaveConfig;
                }
                if ui.checkbox(&mut cfg.builtin_rules.headless_browsers, if zh { "无头浏览器" } else { "Headless Browsers" }).changed() {
                    action = SettingsAction::SaveConfig;
                }
                if ui.checkbox(&mut cfg.builtin_rules.ai_ides_and_clis, "AI IDE / CLI").changed() {
                    action = SettingsAction::SaveConfig;
                }
                if ui.checkbox(&mut cfg.builtin_rules.local_llm_engines, if zh { "本地模型/显存" } else { "Local LLM" }).changed() {
                    action = SettingsAction::SaveConfig;
                }
            });

            ui.separator();
            ui.label(egui::RichText::new(s.settings_add_rule).size(12.5).color(p.text_secondary));
            let mut remove_rule = None;
            for (i, r) in cfg.custom_agent_rules.iter_mut().enumerate() {
                ui.horizontal(|ui| {
                    if ui.checkbox(&mut r.enabled, "").changed() {
                        action = SettingsAction::SaveConfig;
                    }
                    ui.label(&r.name);
                    badge_pill(ui, &r.match_keyword, p.accent, p.bg_subtle);
                    if ui.small_button("✕").clicked() {
                        remove_rule = Some(i);
                    }
                });
            }
            if let Some(idx) = remove_rule {
                cfg.custom_agent_rules.remove(idx);
                action = SettingsAction::SaveConfig;
            }
            ui.horizontal(|ui| {
                ui.add(egui::TextEdit::singleline(&mut state.new_rule_name).desired_width(140.0).hint_text(if zh { "分组名" } else { "Group name" }));
                ui.add(egui::TextEdit::singleline(&mut state.new_rule_kw).desired_width(180.0).hint_text(if zh { "进程/路径关键字" } else { "Keyword" }));
                if ui.button(if zh { "+ 添加规则" } else { "+ Add Rule" }).clicked() {
                    let n = state.new_rule_name.trim().to_string();
                    let k = state.new_rule_kw.trim().to_string();
                    if !n.is_empty() && !k.is_empty() {
                        cfg.custom_agent_rules.push(CustomAgentRule {
                            name: n,
                            match_keyword: k,
                            enabled: true,
                        });
                        state.new_rule_name.clear();
                        state.new_rule_kw.clear();
                        action = SettingsAction::SaveConfig;
                    }
                }
            });

            ui.separator();
            ui.label(egui::RichText::new(s.settings_add_whitelist).size(12.5).color(p.text_secondary));
            let mut remove_wl = None;
            for (i, w) in cfg.whitelist.iter_mut().enumerate() {
                ui.horizontal(|ui| {
                    if ui.checkbox(&mut w.enabled, "").changed() {
                        action = SettingsAction::SaveConfig;
                    }
                    badge_pill(ui, &w.pattern, p.healthy, p.bg_subtle);
                    ui.label(egui::RichText::new(&w.note).color(p.text_secondary));
                    if ui.small_button("✕").clicked() {
                        remove_wl = Some(i);
                    }
                });
            }
            if let Some(idx) = remove_wl {
                cfg.whitelist.remove(idx);
                action = SettingsAction::SaveConfig;
            }
            ui.horizontal(|ui| {
                ui.add(egui::TextEdit::singleline(&mut state.new_wl_pattern).desired_width(160.0).hint_text(if zh { "如 code.exe" } else { "e.g. code.exe" }));
                ui.add(egui::TextEdit::singleline(&mut state.new_wl_note).desired_width(160.0).hint_text(if zh { "备注（可选）" } else { "Note (optional)" }));
                if ui.button(if zh { "+ 加入白名单" } else { "+ Protect" }).clicked() {
                    let pat = state.new_wl_pattern.trim().to_string();
                    if !pat.is_empty() {
                        cfg.whitelist.push(WhitelistEntry {
                            pattern: pat.clone(),
                            note: if state.new_wl_note.trim().is_empty() {
                                pat
                            } else {
                                state.new_wl_note.trim().to_string()
                            },
                            enabled: true,
                        });
                        state.new_wl_pattern.clear();
                        state.new_wl_note.clear();
                        action = SettingsAction::SaveConfig;
                    }
                }
            });
        });

        ui.add_space(10.0);
        ui.horizontal(|ui| {
            ui.label(
                egui::RichText::new(format!("Config: {}", config_path_display))
                    .size(11.0)
                    .color(p.text_secondary),
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button(s.settings_reset_all).clicked() {
                    action = SettingsAction::ResetAllDefaults;
                }
            });
        });
    });

    action
}

pub fn set_hotkey_feedback(state: &mut SettingsState, res: Result<(), u32>, lang: Language, combo: &str) {
    match res {
        Ok(()) => {
            let msg = if lang == Language::ZhCn {
                format!("快捷键已立即生效：{}", combo)
            } else {
                format!("Hotkey active: {}", combo)
            };
            state.hotkey_feedback = Some((true, msg));
        }
        Err(code) => {
            state.hotkey_feedback = Some((false, friendly_win32_error(code, lang)));
        }
    }
}

fn section_card(ui: &mut Ui, p: &crate::ui::theme::Palette, title: &str, body: impl FnOnce(&mut Ui)) {
    egui::Frame::NONE
        .fill(p.bg_card)
        .stroke(egui::Stroke::new(1.0_f32, p.border))
        .corner_radius(egui::CornerRadius::same(8))
        .inner_margin(egui::Margin::same(12))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(egui::RichText::new(title).strong().size(13.5).color(p.text_primary));
            ui.add_space(6.0);
            body(ui);
        });
}

enum CaptureResult {
    Cancelled,
    Combo(HotkeyConfig),
}

fn capture_hotkey_from_egui(ctx: &egui::Context) -> Option<CaptureResult> {
    let mut result = None;
    ctx.input(|i| {
        if i.key_pressed(Key::Escape) {
            result = Some(CaptureResult::Cancelled);
            return;
        }
        let m = i.modifiers;
        // H1: On Windows, egui's `m.command` aliases `m.ctrl`! Never map `m.command` to Win key.
        if !(m.ctrl || m.shift || m.alt) {
            return;
        }
        for ev in &i.events {
            if let egui::Event::Key { key, pressed: true, .. } = ev {
                if let Some((vk, label)) = egui_key_to_vk(*key) {
                    result = Some(CaptureResult::Combo(HotkeyConfig {
                        ctrl: m.ctrl,
                        shift: m.shift,
                        alt: m.alt,
                        win: false,
                        vk_code: vk,
                        key_label: label.to_string(),
                    }));
                    return;
                }
            }
        }
    });
    result
}

fn egui_key_to_vk(key: Key) -> Option<(u32, &'static str)> {
    Some(match key {
        Key::A => (0x41, "A"),
        Key::B => (0x42, "B"),
        Key::C => (0x43, "C"),
        Key::D => (0x44, "D"),
        Key::E => (0x45, "E"),
        Key::F => (0x46, "F"),
        Key::G => (0x47, "G"),
        Key::H => (0x48, "H"),
        Key::I => (0x49, "I"),
        Key::J => (0x4A, "J"),
        Key::K => (0x4B, "K"),
        Key::L => (0x4C, "L"),
        Key::M => (0x4D, "M"),
        Key::N => (0x4E, "N"),
        Key::O => (0x4F, "O"),
        Key::P => (0x50, "P"),
        Key::Q => (0x51, "Q"),
        Key::R => (0x52, "R"),
        Key::S => (0x53, "S"),
        Key::T => (0x54, "T"),
        Key::U => (0x55, "U"),
        Key::V => (0x56, "V"),
        Key::W => (0x57, "W"),
        Key::X => (0x58, "X"),
        Key::Y => (0x59, "Y"),
        Key::Z => (0x5A, "Z"),
        Key::Num0 => (0x30, "0"),
        Key::Num1 => (0x31, "1"),
        Key::Num2 => (0x32, "2"),
        Key::Num3 => (0x33, "3"),
        Key::Num4 => (0x34, "4"),
        Key::Num5 => (0x35, "5"),
        Key::Num6 => (0x36, "6"),
        Key::Num7 => (0x37, "7"),
        Key::Num8 => (0x38, "8"),
        Key::Num9 => (0x39, "9"),
        Key::F1 => (0x70, "F1"),
        Key::F2 => (0x71, "F2"),
        Key::F3 => (0x72, "F3"),
        Key::F4 => (0x73, "F4"),
        Key::F5 => (0x74, "F5"),
        Key::F6 => (0x75, "F6"),
        Key::F7 => (0x76, "F7"),
        Key::F8 => (0x77, "F8"),
        Key::F9 => (0x78, "F9"),
        Key::F10 => (0x79, "F10"),
        Key::F11 => (0x7A, "F11"),
        Key::F12 => (0x7B, "F12"),
        Key::Space => (0x20, "Space"),
        Key::Backtick => (0xC0, "`"),
        _ => return None,
    })
}
