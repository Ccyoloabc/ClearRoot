use crate::config::{AppConfig, Language};
use crate::core::journal::{redact_cmdline_for_display, KillJournalEntry};
use crate::core::types::{
    format_bytes, GroupCategory, ProcessGroup, ProcessInfo, ProcessKey, ProtectionLevel, RiskTag,
    SystemSnapshot,
};
use crate::core::whitelist::whitelist_entry_matches_proc;
use crate::i18n::tr;
use crate::ui::theme::{badge_pill, draw_progress_bar, draw_sparkline, palette, status_color, Palette};
use egui::{Color32, RichText, Ui, Vec2};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MainTab {
    AgentGroups,
    PortRadar,
    ProcessTree,
    VramRank,
    RescueLog,
    Whitelist,
}

pub struct MainPanelState {
    pub active_tab: MainTab,
    pub search_query: String,
    pub expanded_groups: HashSet<String>,
    pub pending_confirm_group: Option<String>,
    /// Inline confirmation for Port Radar `(port, pid)` and Process Tree root `pid` (H3).
    pub pending_confirm_port: Option<(u16, u32)>,
    pub pending_confirm_tree_pid: Option<u32>,
    /// Optional per-PID opt-out inside the pending confirmation drawer.
    pub unchecked_pids: HashSet<u32>,
    /// Pending high-RAM rollback warning confirmation (entry_id).
    pub pending_high_ram_rollback: Option<String>,
    /// Loaded lazily from disk ONLY when RescueLog tab is active (0 resident RAM otherwise!).
    pub cached_journal: Option<Vec<KillJournalEntry>>,
    pub status_toast: Option<(bool, String)>,
}

impl Default for MainPanelState {
    fn default() -> Self {
        Self {
            active_tab: MainTab::AgentGroups,
            search_query: String::new(),
            expanded_groups: HashSet::new(),
            pending_confirm_group: None,
            pending_confirm_port: None,
            pending_confirm_tree_pid: None,
            unchecked_pids: HashSet::new(),
            pending_high_ram_rollback: None,
            cached_journal: None,
            status_toast: None,
        }
    }
}

pub enum PanelAction {
    None,
    OpenSettings,
    TrimIdleCache,
    RelaunchAsAdmin,
    DismissOnboarding,
    KillProcesses {
        group_name: String,
        targets: Vec<ProcessInfo>,
        force: bool,
        override_whitelist: bool,
        trigger: &'static str,
    },
    FreezeProcesses {
        group_name: String,
        targets: Vec<ProcessInfo>,
    },
    ResumeKeys(Vec<ProcessKey>),
    ResumeAllFrozen,
    ShutdownWsl,
    CleanGitLock(PathBuf),
    ToggleWhitelistPattern {
        pattern: String,
        note: String,
        protect: bool,
    },
    UnprotectProcess(ProcessInfo),
    LoadJournal,
    RollbackJournalEntry(String),
    ClearJournal,
    OpenDirectory(String),
}

pub fn render_main_panel(
    ui: &mut Ui,
    snap: &SystemSnapshot,
    cfg: &AppConfig,
    state: &mut MainPanelState,
    trim_cooldown_secs: u64,
    frozen_keys: &HashSet<ProcessKey>,
) -> PanelAction {
    let mut action = PanelAction::None;
    let p = palette(cfg.theme);
    let s = tr(cfg.language);
    let zh = cfg.language == Language::ZhCn;

    // 1. Top Telemetry Strip
    egui::Frame::NONE
        .fill(p.bg_card)
        .stroke(egui::Stroke::new(1.0_f32, p.border))
        .corner_radius(egui::CornerRadius::same(8))
        .inner_margin(egui::Margin::symmetric(12, 10))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                // RAM block
                let ram_col = status_color(snap.ram_pct, &p);
                ui.vertical(|ui| {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("RAM").strong().size(12.0).color(p.text_secondary));
                        ui.label(
                            RichText::new(format!(
                                "{} / {} ({:.0}%)",
                                format_bytes(snap.ram_used_bytes),
                                format_bytes(snap.ram_total_bytes),
                                snap.ram_pct
                            ))
                            .strong()
                            .size(13.5)
                            .color(ram_col),
                        );
                    });
                    ui.horizontal(|ui| {
                        draw_progress_bar(ui, snap.ram_pct, ram_col, 120.0, 6.0);
                        draw_sparkline(ui, &snap.ram_history, ram_col, Vec2::new(48.0, 18.0));
                        if snap.commit_pct >= 75.0 {
                            badge_pill(
                                ui,
                                &format!("{} {:.0}%", if zh { "虚拟" } else { "Commit" }, snap.commit_pct),
                                if snap.commit_pct >= 90.0 { Color32::WHITE } else { p.warning },
                                if snap.commit_pct >= 90.0 { p.critical } else { p.bg_subtle },
                            );
                        }
                    });
                });

                ui.separator();

                // Primary GPU block
                ui.vertical(|ui| {
                    if let Some(gpu) = snap.primary_gpu() {
                        let short_name = shorten_gpu_name(&gpu.name);
                        if gpu.is_sleeping {
                            ui.horizontal(|ui| {
                                ui.label(RichText::new(short_name).strong().size(12.0).color(p.text_secondary));
                                badge_pill(ui, s.gpu_sleeping, p.healthy, p.bg_subtle);
                            });
                            ui.label(
                                RichText::new(format!("VRAM 0 / {}", format_bytes(gpu.vram_total_bytes)))
                                    .size(11.5)
                                    .color(p.text_secondary),
                            );
                        } else {
                            let vpct = gpu.vram_pct();
                            let vcol = status_color(vpct, &p);
                            ui.horizontal(|ui| {
                                ui.label(RichText::new(short_name).strong().size(12.0).color(p.text_secondary));
                                if let Some(u) = gpu.util_pct {
                                    ui.label(RichText::new(format!("{:.0}%", u)).strong().size(12.5).color(p.accent));
                                }
                                if let Some(t) = gpu.temp_c {
                                    ui.label(RichText::new(format!("{}°C", t)).size(12.0).color(p.text_secondary));
                                }
                            });
                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new(format!(
                                        "VRAM {}/{}",
                                        format_bytes(gpu.vram_used_bytes),
                                        format_bytes(gpu.vram_total_bytes)
                                    ))
                                    .size(11.5)
                                    .color(vcol),
                                );
                                draw_sparkline(ui, &snap.vram_history, vcol, Vec2::new(48.0, 16.0));
                            });
                        }
                    } else {
                        ui.label(RichText::new(s.gpu_unavailable).size(12.0).color(p.text_secondary));
                    }
                });

                ui.separator();

                // CPU + low C-drive warning
                ui.vertical(|ui| {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("CPU").size(11.5).color(p.text_secondary));
                        ui.label(
                            RichText::new(format!("{:.0}%", snap.cpu_pct))
                                .strong()
                                .size(13.5)
                                .color(status_color(snap.cpu_pct, &p)),
                        );
                    });
                    if snap.sys_disk_free_bytes < 5 * 1024 * 1024 * 1024 {
                        badge_pill(
                            ui,
                            &format!(
                                "C: {} {}",
                                format_bytes(snap.sys_disk_free_bytes),
                                if zh { "告急" } else { "LOW" }
                            ),
                            Color32::WHITE,
                            p.critical,
                        );
                    } else if snap.commit_total_bytes > 0 {
                        ui.label(
                            RichText::new(format!(
                                "{} {:.0}%",
                                if zh { "虚拟内存" } else { "Commit" },
                                snap.commit_pct
                            ))
                            .size(10.5)
                            .color(p.text_secondary),
                        );
                    }
                });

                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button(format!("⚙ {}", s.btn_settings)).clicked() {
                        action = PanelAction::OpenSettings;
                    }
                    let trim_label = if trim_cooldown_secs > 0 {
                        format!("{} ({}s)", s.btn_trim_cache, trim_cooldown_secs)
                    } else {
                        s.btn_trim_cache.to_string()
                    };
                    let trim_btn = ui
                        .add_enabled(trim_cooldown_secs == 0, egui::Button::new(trim_label))
                        .on_hover_text(s.btn_trim_tooltip);
                    if trim_btn.clicked() {
                        action = PanelAction::TrimIdleCache;
                    }
                });
            });
        });

    // 2. Onboarding micro-guide (first run only)
    if !cfg.first_run_completed {
        ui.add_space(6.0);
        egui::Frame::NONE
            .fill(p.accent.linear_multiply(0.14))
            .stroke(egui::Stroke::new(1.0_f32, p.accent))
            .corner_radius(egui::CornerRadius::same(8))
            .inner_margin(egui::Margin::same(10))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(s.onboarding_title).strong().size(13.5).color(p.text_primary));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.button(s.onboarding_got_it).clicked() {
                            action = PanelAction::DismissOnboarding;
                        }
                    });
                });
                ui.label(RichText::new(s.onboarding_step1).size(12.0).color(p.text_primary));
                ui.label(
                    RichText::new(format!("{} [{}]", s.onboarding_step2, cfg.hotkey.display_string()))
                        .size(12.0)
                        .color(p.text_primary),
                );
                ui.label(RichText::new(s.onboarding_step3).size(12.0).color(p.text_primary));
            });
    }

    // 3. Elevated process notice banner (only if running non-elevated and elevated heavy processes exist)
    if !snap.is_running_elevated && snap.inaccessible_high_ram_count > 0 {
        ui.add_space(6.0);
        egui::Frame::NONE
            .fill(p.warning.linear_multiply(0.15))
            .stroke(egui::Stroke::new(1.0_f32, p.warning))
            .corner_radius(egui::CornerRadius::same(6))
            .inner_margin(egui::Margin::symmetric(10, 6))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(format!(
                            "⚠ {} ({})",
                            s.admin_banner_prefix, snap.inaccessible_high_ram_count
                        ))
                        .size(12.0)
                        .color(p.text_primary),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.small_button(s.btn_relaunch_admin).clicked() {
                            action = PanelAction::RelaunchAsAdmin;
                        }
                    });
                });
            });
    }

    // 3B. Active Frozen Processes Reminder Banner
    if !frozen_keys.is_empty() {
        ui.add_space(6.0);
        egui::Frame::NONE
            .fill(p.accent.linear_multiply(0.16))
            .stroke(egui::Stroke::new(1.0_f32, p.accent))
            .corner_radius(egui::CornerRadius::same(6))
            .inner_margin(egui::Margin::symmetric(10, 6))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(if zh {
                            format!(
                                "⏸ 当前已冻结暂停 {} 个进程（释放了 CPU 争抢；退出 ClearRoot 时会自动恢复）",
                                frozen_keys.len()
                            )
                        } else {
                            format!(
                                "⏸ {} process(es) currently frozen (auto-resumed when ClearRoot exits)",
                                frozen_keys.len()
                            )
                        })
                        .size(12.0)
                        .color(p.text_primary),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui
                            .small_button(if zh { "▶ 全部恢复运行" } else { "▶ Resume All" })
                            .clicked()
                        {
                            action = PanelAction::ResumeAllFrozen;
                        }
                    });
                });
            });
    }

    // 4. Action feedback toast
    if let Some((ok, msg)) = state.status_toast.clone() {
        ui.add_space(6.0);
        let col = if ok { p.healthy } else { p.warning };
        egui::Frame::NONE
            .fill(col.linear_multiply(0.14))
            .stroke(egui::Stroke::new(1.0_f32, col))
            .corner_radius(egui::CornerRadius::same(6))
            .inner_margin(egui::Margin::symmetric(10, 5))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(&msg).size(12.0).color(p.text_primary));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.small_button("✕").clicked() {
                            state.status_toast = None;
                        }
                    });
                });
            });
    }

    ui.add_space(8.0);

    // 5. Search bar + View Tabs
    ui.horizontal(|ui| {
        ui.add(
            egui::TextEdit::singleline(&mut state.search_query)
                .desired_width(220.0)
                .hint_text(s.search_placeholder),
        );
        if !state.search_query.is_empty() && ui.small_button("✕").clicked() {
            state.search_query.clear();
        }
        ui.add_space(6.0);

        let prev_tab = state.active_tab;
        ui.selectable_value(&mut state.active_tab, MainTab::AgentGroups, s.tab_agent_groups);
        ui.selectable_value(&mut state.active_tab, MainTab::PortRadar, s.tab_ports);
        ui.selectable_value(&mut state.active_tab, MainTab::ProcessTree, s.tab_process_tree);
        ui.selectable_value(&mut state.active_tab, MainTab::VramRank, s.tab_vram_rank);
        ui.selectable_value(&mut state.active_tab, MainTab::RescueLog, s.tab_rescue_log);
        ui.selectable_value(&mut state.active_tab, MainTab::Whitelist, s.tab_whitelist);

        // Zero-RAM journal lifecycle: load only on entering RescueLog, drop when leaving!
        if state.active_tab == MainTab::RescueLog && (prev_tab != MainTab::RescueLog || state.cached_journal.is_none()) {
            action = PanelAction::LoadJournal;
        } else if state.active_tab != MainTab::RescueLog && state.cached_journal.is_some() {
            state.cached_journal = None;
            state.pending_high_ram_rollback = None;
        }
    });

    ui.add_space(6.0);

    // 6. Main Scrollable Content
    let query = state.search_query.trim().to_lowercase();
    let footer_reserve = 26.0;
    let scroll_h = (ui.available_height() - footer_reserve).max(160.0);

    egui::ScrollArea::vertical()
        .max_height(scroll_h)
        .auto_shrink([false, false])
        .show(ui, |ui| {
            let sub_act = match state.active_tab {
                MainTab::AgentGroups => render_agent_groups_tab(ui, snap, cfg, state, &p, &query, frozen_keys),
                MainTab::PortRadar => render_port_radar_tab(ui, snap, cfg, state, &p, &query),
                MainTab::ProcessTree => render_process_tree_tab(ui, snap, cfg, state, &p, &query),
                MainTab::VramRank => render_vram_rank_tab(ui, snap, cfg, &p, &query),
                MainTab::RescueLog => render_rescue_log_tab(ui, snap, cfg, state, &p, zh),
                MainTab::Whitelist => render_whitelist_tab(ui, snap, cfg, &p, zh),
            };
            if !matches!(sub_act, PanelAction::None) {
                action = sub_act;
            }
        });

    ui.add_space(4.0);
    ui.horizontal(|ui| {
        ui.label(RichText::new(s.footer_hint).size(11.0).color(p.text_secondary));
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            ui.label(
                RichText::new(format!(
                    "{} {} · {}",
                    if zh { "快捷键" } else { "Hotkey" },
                    cfg.hotkey.display_string(),
                    if snap.is_running_elevated {
                        if zh { "管理员模式" } else { "Admin" }
                    } else {
                        if zh { "标准权限" } else { "Standard" }
                    }
                ))
                .size(11.0)
                .color(p.text_secondary),
            );
        });
    });

    action
}

fn render_agent_groups_tab(
    ui: &mut Ui,
    snap: &SystemSnapshot,
    cfg: &AppConfig,
    state: &mut MainPanelState,
    p: &Palette,
    query: &str,
    frozen_keys: &HashSet<ProcessKey>,
) -> PanelAction {
    let mut action = PanelAction::None;
    let s = tr(cfg.language);
    let zh = cfg.language == Language::ZhCn;

    let mut shown = 0usize;
    for g in &snap.groups {
        if !query.is_empty() && !group_matches_query(g, query) {
            continue;
        }
        shown += 1;
        let is_expanded = state.expanded_groups.contains(&g.id);
        let is_confirming = state.pending_confirm_group.as_deref() == Some(g.id.as_str());

        egui::Frame::NONE
            .fill(p.bg_card)
            .stroke(egui::Stroke::new(
                if is_confirming { 1.5_f32 } else { 1.0_f32 },
                if is_confirming { p.warning } else { p.border },
            ))
            .corner_radius(egui::CornerRadius::same(8))
            .inner_margin(egui::Margin::symmetric(10, 8))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    let arrow = if is_expanded { "▼" } else { "▶" };
                    if ui.small_button(arrow).clicked() {
                        if is_expanded {
                            state.expanded_groups.remove(&g.id);
                        } else {
                            state.expanded_groups.insert(g.id.clone());
                        }
                    }

                    let cat_icon = match g.category {
                        GroupCategory::AgentToolchain => "🤖",
                        GroupCategory::HeadlessBrowser => "🌐",
                        GroupCategory::AiIdeOrClient => "⚡",
                        GroupCategory::LocalLlmOrGpu => "🧠",
                        GroupCategory::WslVirtualMachine => "🐧",
                        GroupCategory::GeneralApp => "📦",
                        GroupCategory::SystemProtected => "🛡",
                    };
                    ui.label(RichText::new(format!("{} {}", cat_icon, g.display_name)).strong().size(13.5).color(p.text_primary));

                    let count_txt = if g.orphan_count > 0 {
                        if zh {
                            format!("{}进程 · 含{}孤儿", g.processes.len(), g.orphan_count)
                        } else {
                            format!("{} procs · {} orphan", g.processes.len(), g.orphan_count)
                        }
                    } else if zh {
                        format!("{}进程", g.processes.len())
                    } else {
                        format!("{} procs", g.processes.len())
                    };
                    badge_pill(
                        ui,
                        &count_txt,
                        if g.orphan_count > 0 { p.warning } else { p.text_secondary },
                        p.bg_subtle,
                    );

                    if g.hard_locked_count == g.processes.len() {
                        badge_pill(ui, s.badge_hard_locked, p.healthy, p.bg_subtle);
                    } else if g.protected_count > 0 && g.killable_count == 0 {
                        badge_pill(ui, s.badge_protected, p.healthy, p.bg_subtle);
                    }

                    let group_frozen_keys: Vec<ProcessKey> = g
                        .processes
                        .iter()
                        .map(|pr| pr.key)
                        .filter(|k| frozen_keys.contains(k))
                        .collect();

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if g.is_wsl_vm {
                            let wsl_btn = egui::Button::new(
                                RichText::new(if zh { "安全回收 WSL" } else { "Shutdown WSL" })
                                    .size(12.0)
                                    .color(Color32::WHITE),
                            )
                            .fill(p.accent);
                            if ui.add(wsl_btn).clicked() {
                                action = PanelAction::ShutdownWsl;
                            }
                        } else if g.killable_count > 0 {
                            let btn = egui::Button::new(
                                RichText::new(s.btn_kill_root).size(12.0).color(Color32::WHITE),
                            )
                            .fill(if is_confirming { p.warning } else { p.critical.linear_multiply(0.88) });
                            if ui.add(btn).clicked() {
                                if is_confirming {
                                    state.pending_confirm_group = None;
                                } else {
                                    state.pending_confirm_group = Some(g.id.clone());
                                    state.unchecked_pids.clear();
                                    state.expanded_groups.insert(g.id.clone());
                                }
                            }

                            if !group_frozen_keys.is_empty() {
                                if ui
                                    .small_button(if zh { "▶ 恢复" } else { "▶ Resume" })
                                    .clicked()
                                {
                                    action = PanelAction::ResumeKeys(group_frozen_keys);
                                }
                            } else if ui
                                .small_button(if zh { "⏸ 冻结" } else { "⏸ Freeze" })
                                .on_hover_text(if zh {
                                    "先冻结暂停整组释放 CPU/阻止内存继续暴涨，不丢状态，随时恢复"
                                } else {
                                    "Suspend group to halt CPU/RAM spike without losing state"
                                })
                                .clicked()
                            {
                                action = PanelAction::FreezeProcesses {
                                    group_name: g.display_name.clone(),
                                    targets: g.processes.clone(),
                                };
                            }
                        } else {
                            badge_pill(
                                ui,
                                if g.hard_locked_count > 0 { s.badge_hard_locked } else { s.badge_protected },
                                p.text_secondary,
                                p.bg_subtle,
                            );
                        }

                        if g.total_vram_bytes >= 10 * 1024 * 1024 {
                            badge_pill(
                                ui,
                                &format!("VRAM {}", format_bytes(g.total_vram_bytes)),
                                p.accent,
                                p.bg_subtle,
                            );
                        }
                        ui.label(
                            RichText::new(format_bytes(g.total_ram_bytes))
                                .strong()
                                .size(13.0)
                                .color(if g.total_ram_bytes > 1024 * 1024 * 1024 {
                                    p.critical
                                } else if g.total_ram_bytes > 400 * 1024 * 1024 {
                                    p.warning
                                } else {
                                    p.text_primary
                                }),
                        );
                    });
                });

                // Explainable reason badges + port badges + leak spike + safety risk tags
                ui.horizontal_wrapped(|ui| {
                    ui.add_space(24.0);
                    if g.ram_growth_bytes_per_sec >= 20 * 1024 * 1024 {
                        badge_pill(
                            ui,
                            &format!(
                                "🔥 {} +{}/s",
                                if zh { "暴涨" } else { "Spike" },
                                format_bytes(g.ram_growth_bytes_per_sec as u64)
                            ),
                            Color32::WHITE,
                            p.critical,
                        );
                    }
                    for &port in g.listening_ports.iter().take(4) {
                        badge_pill(ui, &format!(":{}", port), p.accent, p.accent.linear_multiply(0.14));
                    }
                    for reason in &g.reason_badges {
                        badge_pill(ui, reason, p.text_secondary, p.bg_subtle);
                    }
                    if g.has_unsaved_risk {
                        badge_pill(ui, s.badge_unsaved_risk, p.warning, p.warning.linear_multiply(0.16));
                    }
                    if g.has_service_respawn_risk {
                        badge_pill(ui, s.badge_service_respawn, p.accent, p.accent.linear_multiply(0.16));
                    }
                    if g.has_admin_inaccessible && !snap.is_running_elevated {
                        badge_pill(ui, s.badge_admin_needed, p.critical, p.critical.linear_multiply(0.16));
                    }
                });

                // Fool-proof inline confirmation bar before killing a group
                if is_confirming {
                    ui.add_space(6.0);
                    let selected: Vec<ProcessInfo> = g
                        .processes
                        .iter()
                        .filter(|pr| {
                            pr.protection == ProtectionLevel::None
                                && !state.unchecked_pids.contains(&pr.key.pid)
                        })
                        .cloned()
                        .collect();
                    let sel_ram: u64 = selected.iter().map(|pr| pr.ram_bytes).sum();
                    let skipped_wl = g.protected_count + g.hard_locked_count;

                    egui::Frame::NONE
                        .fill(p.warning.linear_multiply(0.12))
                        .stroke(egui::Stroke::new(1.0_f32, p.warning))
                        .corner_radius(egui::CornerRadius::same(6))
                        .inner_margin(egui::Margin::same(8))
                        .show(ui, |ui| {
                            let summary = if zh {
                                format!(
                                    "即将清理 {} 个进程，预计释放 {}（已自动跳过 {} 个保护项，且自动记录救机日志支持一键回退）。下方可取消勾选单个进程：",
                                    selected.len(),
                                    format_bytes(sel_ram),
                                    skipped_wl
                                )
                            } else {
                                format!(
                                    "Ready to clean {} process(es), freeing ~{} ({} protected skipped; logged for 1-click rollback). Uncheck items below if needed:",
                                    selected.len(),
                                    format_bytes(sel_ram),
                                    skipped_wl
                                )
                            };
                            ui.label(RichText::new(summary).size(12.0).color(p.text_primary));
                            ui.add_space(4.0);
                            ui.horizontal(|ui| {
                                let ok_btn = egui::Button::new(
                                    RichText::new(s.btn_confirm_kill).color(Color32::WHITE),
                                )
                                .fill(p.warning);
                                if ui.add_enabled(!selected.is_empty(), ok_btn).clicked() {
                                    action = PanelAction::KillProcesses {
                                        group_name: g.display_name.clone(),
                                        targets: selected.clone(),
                                        force: false,
                                        override_whitelist: false,
                                        trigger: "manual_panel",
                                    };
                                    state.pending_confirm_group = None;
                                }

                                let force_btn = egui::Button::new(
                                    RichText::new(s.btn_force_kill_now).color(Color32::WHITE),
                                )
                                .fill(p.critical);
                                if ui.add_enabled(!selected.is_empty(), force_btn).clicked() {
                                    action = PanelAction::KillProcesses {
                                        group_name: g.display_name.clone(),
                                        targets: selected,
                                        force: true,
                                        override_whitelist: false,
                                        trigger: "manual_panel_force",
                                    };
                                    state.pending_confirm_group = None;
                                }

                                if ui.button(s.btn_cancel).clicked() {
                                    state.pending_confirm_group = None;
                                }
                            });
                        });
                }

                // Expanded process details
                if is_expanded {
                    ui.add_space(6.0);
                    ui.separator();
                    for proc_item in &g.processes {
                        ui.horizontal(|ui| {
                            ui.add_space(16.0);
                            if is_confirming && proc_item.protection == ProtectionLevel::None {
                                let mut checked = !state.unchecked_pids.contains(&proc_item.key.pid);
                                if ui.checkbox(&mut checked, "").changed() {
                                    if checked {
                                        state.unchecked_pids.remove(&proc_item.key.pid);
                                    } else {
                                        state.unchecked_pids.insert(proc_item.key.pid);
                                    }
                                }
                            }
                            ui.label(
                                RichText::new(format!("{} (PID {})", proc_item.name, proc_item.key.pid))
                                    .size(12.0)
                                    .color(p.text_primary),
                            );
                            if proc_item.is_orphan {
                                badge_pill(ui, s.badge_orphan, p.warning, p.bg_subtle);
                            }
                            if proc_item.protection == ProtectionLevel::SystemHardLocked {
                                badge_pill(ui, s.badge_hard_locked, p.healthy, p.bg_subtle);
                            } else if proc_item.protection == ProtectionLevel::UserProtected {
                                badge_pill(ui, s.badge_protected, p.healthy, p.bg_subtle);
                            }

                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if proc_item.protection == ProtectionLevel::None {
                                    if ui.small_button(s.btn_kill_single).clicked() {
                                        action = PanelAction::KillProcesses {
                                            group_name: proc_item.name.clone(),
                                            targets: vec![proc_item.clone()],
                                            force: false,
                                            override_whitelist: false,
                                            trigger: "single_kill",
                                        };
                                    }
                                    if ui.small_button(s.btn_protect).clicked() {
                                        action = PanelAction::ToggleWhitelistPattern {
                                            pattern: proc_item.name.clone(),
                                            note: g.display_name.clone(),
                                            protect: true,
                                        };
                                    }
                                } else if proc_item.protection == ProtectionLevel::UserProtected {
                                    if ui.small_button(s.btn_unprotect).clicked() {
                                        action = PanelAction::UnprotectProcess(proc_item.clone());
                                    }
                                }

                                if proc_item.vram_bytes >= 5 * 1024 * 1024 {
                                    ui.label(
                                        RichText::new(format!("VRAM {}", format_bytes(proc_item.vram_bytes)))
                                            .size(11.5)
                                            .color(p.accent),
                                    );
                                }
                                ui.label(
                                    RichText::new(format_bytes(proc_item.ram_bytes))
                                        .size(12.0)
                                        .color(p.text_secondary),
                                );
                            });
                        });

                        if let Some(cmd) = &proc_item.cmdline {
                            let display = truncate_middle(&redact_cmdline_for_display(cmd), 108);
                            ui.horizontal(|ui| {
                                ui.add_space(34.0);
                                ui.label(RichText::new(display).size(10.5).color(p.text_secondary));
                            });
                        }
                    }
                }
            });
        ui.add_space(6.0);
    }

    if shown == 0 {
        ui.centered_and_justified(|ui| {
            ui.label(RichText::new(s.empty_search).color(p.text_secondary));
        });
    }
    action
}

fn render_process_tree_tab(
    ui: &mut Ui,
    snap: &SystemSnapshot,
    cfg: &AppConfig,
    state: &mut MainPanelState,
    p: &Palette,
    query: &str,
) -> PanelAction {
    let mut action = PanelAction::None;
    let s = tr(cfg.language);
    let zh = cfg.language == Language::ZhCn;

    // H3: Verify true parent-child relationship (!is_orphan AND child.creation_time >= parent.creation_time)
    // so PID-reuse orphans are NEVER mistakenly attached and killed as children!
    let by_pid: HashMap<u32, &ProcessInfo> = snap.processes.iter().map(|pr| (pr.key.pid, pr)).collect();
    let mut children_map: HashMap<u32, Vec<&ProcessInfo>> = HashMap::new();
    let mut attached: HashSet<u32> = HashSet::new();
    let mut roots: Vec<&ProcessInfo> = Vec::new();

    for pr in &snap.processes {
        if !query.is_empty() && !proc_matches_query(pr, query) {
            continue;
        }
        let valid_parent = query.is_empty()
            && !pr.is_orphan
            && pr.ppid != 0
            && pr.ppid != pr.key.pid
            && by_pid.get(&pr.ppid).is_some_and(|parent| {
                parent.key.creation_time == 0
                    || pr.key.creation_time == 0
                    || pr.key.creation_time >= parent.key.creation_time
            });
        if valid_parent {
            children_map.entry(pr.ppid).or_default().push(pr);
            attached.insert(pr.key.pid);
        } else {
            roots.push(pr);
        }
    }
    // Ensure any cycle nodes are still surfaced rather than hidden.
    let mut visited_all = HashSet::new();
    for r in &roots {
        mark_tree_visited(r.key.pid, &children_map, &mut visited_all);
    }
    for pr in &snap.processes {
        if (query.is_empty() || proc_matches_query(pr, query)) && !visited_all.contains(&pr.key.pid) {
            roots.push(pr);
            mark_tree_visited(pr.key.pid, &children_map, &mut visited_all);
        }
    }
    roots.sort_by(|a, b| b.ram_bytes.cmp(&a.ram_bytes));

    for root in roots.into_iter().take(80) {
        let mut subtree = Vec::new();
        let mut seen_sub = HashSet::new();
        collect_subtree(root, &children_map, &mut subtree, &mut seen_sub, 0);
        let sub_ram: u64 = subtree.iter().map(|(pr, _)| pr.ram_bytes).sum();
        let is_confirming = state.pending_confirm_tree_pid == Some(root.key.pid);

        for (idx, (pr, depth)) in subtree.iter().enumerate() {
            ui.horizontal(|ui| {
                ui.add_space((*depth as f32 * 16.0).min(80.0));
                let prefix = if *depth == 0 { "●" } else { "└─" };
                ui.label(RichText::new(format!("{} {} (PID {})", prefix, pr.name, pr.key.pid)).size(12.0).color(p.text_primary));
                if pr.is_orphan {
                    badge_pill(ui, s.badge_orphan, p.warning, p.bg_subtle);
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if idx == 0 && subtree.len() > 1 && pr.protection == ProtectionLevel::None {
                        let lbl = if zh { format!("杀整棵树 ({})", subtree.len()) } else { format!("Kill Tree ({})", subtree.len()) };
                        if ui.small_button(lbl).clicked() {
                            state.pending_confirm_tree_pid = if is_confirming { None } else { Some(root.key.pid) };
                        }
                    } else if pr.protection == ProtectionLevel::None {
                        if ui.small_button(s.btn_kill_single).clicked() {
                            action = PanelAction::KillProcesses {
                                group_name: pr.name.clone(),
                                targets: vec![(*pr).clone()],
                                force: false,
                                override_whitelist: false,
                                trigger: "single_kill",
                            };
                        }
                    }
                    ui.label(
                        RichText::new(if idx == 0 && subtree.len() > 1 {
                            format!("{} (树 {})", format_bytes(pr.ram_bytes), format_bytes(sub_ram))
                        } else {
                            format_bytes(pr.ram_bytes)
                        })
                        .size(11.5)
                        .color(p.text_secondary),
                    );
                });
            });
        }
        if is_confirming {
            let killable: Vec<ProcessInfo> = subtree
                .iter()
                .filter(|(pr, _)| pr.protection == ProtectionLevel::None)
                .map(|(pr, _)| (*pr).clone())
                .collect();
            ui.horizontal(|ui| {
                ui.add_space(16.0);
                ui.label(
                    RichText::new(if zh {
                        format!("⚠ 确认结束整棵树 {} 个可清理进程？", killable.len())
                    } else {
                        format!("⚠ Confirm killing {} process(es) in this tree?", killable.len())
                    })
                    .size(11.5)
                    .color(p.warning),
                );
                if ui.small_button(s.btn_confirm_kill).clicked() {
                    action = PanelAction::KillProcesses {
                        group_name: format!("Tree: {}", root.name),
                        targets: killable,
                        force: false,
                        override_whitelist: false,
                        trigger: "process_tree",
                    };
                    state.pending_confirm_tree_pid = None;
                }
                if ui.small_button(s.btn_cancel).clicked() {
                    state.pending_confirm_tree_pid = None;
                }
            });
        }
        ui.separator();
    }

    action
}

fn mark_tree_visited(
    pid: u32,
    children_map: &HashMap<u32, Vec<&ProcessInfo>>,
    visited: &mut HashSet<u32>,
) {
    if !visited.insert(pid) {
        return;
    }
    if let Some(kids) = children_map.get(&pid) {
        for k in kids {
            mark_tree_visited(k.key.pid, children_map, visited);
        }
    }
}

fn collect_subtree<'a>(
    node: &'a ProcessInfo,
    children_map: &HashMap<u32, Vec<&'a ProcessInfo>>,
    out: &mut Vec<(&'a ProcessInfo, usize)>,
    seen: &mut HashSet<u32>,
    depth: usize,
) {
    if depth > 6 || out.len() > 40 || !seen.insert(node.key.pid) {
        return;
    }
    out.push((node, depth));
    if let Some(kids) = children_map.get(&node.key.pid) {
        let mut sorted = kids.clone();
        sorted.sort_by(|a, b| b.ram_bytes.cmp(&a.ram_bytes));
        for k in sorted {
            collect_subtree(k, children_map, out, seen, depth + 1);
        }
    }
}

fn render_vram_rank_tab(
    ui: &mut Ui,
    snap: &SystemSnapshot,
    cfg: &AppConfig,
    p: &Palette,
    query: &str,
) -> PanelAction {
    let mut action = PanelAction::None;
    let s = tr(cfg.language);
    let zh = cfg.language == Language::ZhCn;

    let mut vram_procs: Vec<&ProcessInfo> = snap
        .processes
        .iter()
        .filter(|pr| pr.vram_bytes > 0 && (query.is_empty() || proc_matches_query(pr, query)))
        .collect();
    vram_procs.sort_by(|a, b| b.vram_bytes.cmp(&a.vram_bytes));

    if vram_procs.is_empty() {
        ui.centered_and_justified(|ui| {
            ui.label(
                RichText::new(if zh {
                    "当前没有占显存的活跃进程（独显可能处于休眠省电状态）"
                } else {
                    "No active VRAM consumers right now (dGPU may be sleeping)"
                })
                .color(p.text_secondary),
            );
        });
        return action;
    }

    for pr in vram_procs.into_iter().take(60) {
        egui::Frame::NONE
            .fill(p.bg_card)
            .stroke(egui::Stroke::new(1.0_f32, p.border))
            .corner_radius(egui::CornerRadius::same(6))
            .inner_margin(egui::Margin::symmetric(10, 6))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(format!("{} (PID {})", pr.name, pr.key.pid)).strong().size(13.0).color(p.text_primary));
                    if pr.protection != ProtectionLevel::None {
                        badge_pill(
                            ui,
                            if pr.protection == ProtectionLevel::SystemHardLocked {
                                s.badge_hard_locked
                            } else {
                                s.badge_protected
                            },
                            p.healthy,
                            p.bg_subtle,
                        );
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if pr.protection == ProtectionLevel::None && ui.small_button(s.btn_kill_single).clicked() {
                            action = PanelAction::KillProcesses {
                                group_name: pr.name.clone(),
                                targets: vec![pr.clone()],
                                force: false,
                                override_whitelist: false,
                                trigger: "vram_rank",
                            };
                        }
                        ui.label(RichText::new(format!("RAM {}", format_bytes(pr.ram_bytes))).size(11.5).color(p.text_secondary));
                        badge_pill(ui, &format!("VRAM {}", format_bytes(pr.vram_bytes)), Color32::WHITE, p.accent.linear_multiply(0.85));
                    });
                });
            });
        ui.add_space(4.0);
    }

    action
}

fn render_rescue_log_tab(
    ui: &mut Ui,
    snap: &SystemSnapshot,
    cfg: &AppConfig,
    state: &mut MainPanelState,
    p: &Palette,
    zh: bool,
) -> PanelAction {
    let mut action = PanelAction::None;

    ui.horizontal(|ui| {
        ui.label(
            RichText::new(if zh {
                "磁盘环形救机日志（常驻 0 内存，仅本页打开时读取；一键回退仅重启主入口，避免拉起畸形子进程）"
            } else {
                "Disk-backed Rescue Journal (0 resident RAM; Rollback relaunches root entrypoint only)"
            })
            .size(11.5)
            .color(p.text_secondary),
        );
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if ui.small_button(if zh { "清空日志" } else { "Clear Log" }).clicked() {
                action = PanelAction::ClearJournal;
            }
            if ui.small_button(if zh { "刷新" } else { "Refresh" }).clicked() {
                action = PanelAction::LoadJournal;
            }
        });
    });
    ui.add_space(6.0);

    let entries = state.cached_journal.as_deref().unwrap_or(&[]);
    if entries.is_empty() {
        ui.centered_and_justified(|ui| {
            ui.label(
                RichText::new(if zh {
                    "暂无救机清理记录。每次强杀/连根清理前都会自动记录主入口，方便随时一键复活。"
                } else {
                    "No rescue records yet. Every kill automatically logs root entrypoints for 1-click rollback."
                })
                .color(p.text_secondary),
            );
        });
        return action;
    }

    let ram_still_high = snap.ram_pct >= cfg.alert.ram_threshold_pct as f32;

    for e in entries {
        let is_confirm_warn = state.pending_high_ram_rollback.as_deref() == Some(e.id.as_str());
        egui::Frame::NONE
            .fill(p.bg_card)
            .stroke(egui::Stroke::new(1.0_f32, if is_confirm_warn { p.warning } else { p.border }))
            .corner_radius(egui::CornerRadius::same(8))
            .inner_margin(egui::Margin::same(10))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.label(RichText::new(&e.group_name).strong().size(13.5).color(p.text_primary));
                    badge_pill(
                        ui,
                        &format!("{} · -{}", e.timestamp_local, format_bytes(e.freed_bytes)),
                        p.text_secondary,
                        p.bg_subtle,
                    );
                    badge_pill(
                        ui,
                        &format!("RAM {:.0}% / VRAM {:.0}%", e.system_ram_pct_before, e.system_vram_pct_before),
                        p.warning,
                        p.bg_subtle,
                    );
                    if e.rolled_back {
                        badge_pill(ui, if zh { "已回退" } else { "Rolled Back" }, p.healthy, p.bg_subtle);
                    }

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let can_rollback = !e.relaunch_targets.is_empty();
                        let btn = egui::Button::new(
                            RichText::new(if zh { "↩ 一键回退复活" } else { "↩ Rollback" })
                                .size(12.0)
                                .color(Color32::WHITE),
                        )
                        .fill(if can_rollback { p.accent } else { p.bg_subtle });
                        if ui.add_enabled(can_rollback, btn).clicked() {
                            if ram_still_high && !is_confirm_warn {
                                state.pending_high_ram_rollback = Some(e.id.clone());
                            } else {
                                state.pending_high_ram_rollback = None;
                                action = PanelAction::RollbackJournalEntry(e.id.clone());
                            }
                        }
                    });
                });

                if is_confirm_warn {
                    ui.add_space(4.0);
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(if zh {
                                format!("⚠ 当前内存仍高达 {:.0}%，立刻复活可能再次触发卡顿，确定现在恢复？", snap.ram_pct)
                            } else {
                                format!("⚠ RAM is still at {:.0}%. Relaunching now may spike memory again. Proceed?", snap.ram_pct)
                            })
                            .size(12.0)
                            .color(p.warning),
                        );
                        if ui.small_button(if zh { "确定复活" } else { "Relaunch Anyway" }).clicked() {
                            state.pending_high_ram_rollback = None;
                            action = PanelAction::RollbackJournalEntry(e.id.clone());
                        }
                        if ui.small_button(if zh { "算了" } else { "Cancel" }).clicked() {
                            state.pending_high_ram_rollback = None;
                        }
                    });
                }

                for rt in &e.relaunch_targets {
                    ui.horizontal(|ui| {
                        ui.add_space(12.0);
                        ui.label(RichText::new(format!("↳ {}", rt.name)).size(11.5).color(p.accent));
                        let cmd_preview = rt
                            .cmdline
                            .as_deref()
                            .map(|c| truncate_middle(&redact_cmdline_for_display(c), 88))
                            .unwrap_or_else(|| rt.exe_path.clone());
                        ui.label(RichText::new(cmd_preview).size(11.0).color(p.text_secondary));
                        if let Some(cwd) = &rt.cwd {
                            if ui.small_button(if zh { "打开目录" } else { "Open Dir" }).clicked() {
                                action = PanelAction::OpenDirectory(cwd.clone());
                            }
                        }
                        // H9: Uses lock path cached once on journal load (zero per-frame stat() calls!).
                        if let Some(lock_path) = &rt.detected_git_lock {
                            let lock_btn = egui::Button::new(
                                RichText::new(if zh { "🧹 清理 .git/index.lock" } else { "🧹 Clean .git/index.lock" })
                                    .size(11.0)
                                    .color(Color32::WHITE),
                            )
                            .fill(p.warning);
                            if ui.add(lock_btn).clicked() {
                                action = PanelAction::CleanGitLock(lock_path.clone());
                            }
                        }
                    });
                }
            });
        ui.add_space(6.0);
    }

    action
}

fn render_whitelist_tab(
    ui: &mut Ui,
    snap: &SystemSnapshot,
    cfg: &AppConfig,
    p: &Palette,
    zh: bool,
) -> PanelAction {
    let mut action = PanelAction::None;
    let s = tr(cfg.language);

    ui.label(
        RichText::new(if zh {
            "系统核心进程已硬锁保护，无法在界面关闭。以下为你的自定义白名单（可在设置页增删）："
        } else {
            "Core Windows processes are hard-locked. Your custom whitelist entries:"
        })
        .size(12.0)
        .color(p.text_secondary),
    );
    ui.add_space(6.0);

    for w in &cfg.whitelist {
        let live_count = snap
            .processes
            .iter()
            .filter(|pr| whitelist_entry_matches_proc(w, pr))
            .count();
        egui::Frame::NONE
            .fill(p.bg_card)
            .stroke(egui::Stroke::new(1.0_f32, p.border))
            .corner_radius(egui::CornerRadius::same(6))
            .inner_margin(egui::Margin::symmetric(10, 6))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    badge_pill(
                        ui,
                        &w.pattern,
                        if w.enabled { p.healthy } else { p.text_secondary },
                        p.bg_subtle,
                    );
                    ui.label(RichText::new(&w.note).color(p.text_primary));
                    if live_count > 0 {
                        badge_pill(
                            ui,
                            &if zh { format!("运行中 {} 个", live_count) } else { format!("{} running", live_count) },
                            p.accent,
                            p.bg_subtle,
                        );
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let lbl = if w.enabled { s.btn_unprotect } else { s.btn_protect };
                        if ui.small_button(lbl).clicked() {
                            action = PanelAction::ToggleWhitelistPattern {
                                pattern: w.pattern.clone(),
                                note: w.note.clone(),
                                protect: !w.enabled,
                            };
                        }
                    });
                });
            });
        ui.add_space(4.0);
    }

    action
}

fn render_port_radar_tab(
    ui: &mut Ui,
    snap: &SystemSnapshot,
    cfg: &AppConfig,
    state: &mut MainPanelState,
    p: &Palette,
    query: &str,
) -> PanelAction {
    let mut action = PanelAction::None;
    let s = tr(cfg.language);
    let zh = cfg.language == Language::ZhCn;

    ui.label(
        RichText::new(if zh {
            "本地 TCP 监听端口雷达（专治 EADDRINUSE 端口被残留 Dev Server 占用；搜索框可直接输入 :3000 / :5173）"
        } else {
            "Local TCP Listening Port Radar (fixes EADDRINUSE port conflicts; search ':3000' or ':5173')"
        })
        .size(11.5)
        .color(p.text_secondary),
    );
    ui.add_space(6.0);

    let by_pid: HashMap<u32, &ProcessInfo> = snap.processes.iter().map(|pr| (pr.key.pid, pr)).collect();
    let q_port = query.strip_prefix(':').unwrap_or(query);
    let mut shown = 0usize;

    for b in &snap.port_bindings {
        let owner = by_pid.get(&b.pid).copied();
        let port_str = b.port.to_string();
        if !query.is_empty() {
            let port_match = port_str.contains(q_port);
            let proc_match = owner.map(|o| proc_matches_query(o, query)).unwrap_or(false);
            let tag_match = b.dev_tag.map(|t| t.to_lowercase().contains(query)).unwrap_or(false);
            if !port_match && !proc_match && !tag_match {
                continue;
            }
        }
        shown += 1;
        let is_confirming = state.pending_confirm_port == Some((b.port, b.pid));

        egui::Frame::NONE
            .fill(p.bg_card)
            .stroke(egui::Stroke::new(
                if is_confirming { 1.5_f32 } else { 1.0_f32 },
                if is_confirming {
                    p.warning
                } else if b.dev_tag.is_some() {
                    p.accent
                } else {
                    p.border
                },
            ))
            .corner_radius(egui::CornerRadius::same(6))
            .inner_margin(egui::Margin::symmetric(10, 6))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    badge_pill(
                        ui,
                        &format!(":{}", b.port),
                        Color32::WHITE,
                        if b.dev_tag.is_some() { p.accent } else { p.bg_subtle },
                    );
                    if let Some(tag) = b.dev_tag {
                        badge_pill(ui, tag, p.healthy, p.bg_subtle);
                    }
                    if let Some(o) = owner {
                        ui.label(
                            RichText::new(format!("{} (PID {})", o.name, o.key.pid))
                                .strong()
                                .size(12.5)
                                .color(p.text_primary),
                        );
                        if o.risks.contains(&RiskTag::DatabaseRisk) {
                            badge_pill(ui, if zh { "数据库风险" } else { "DB Risk" }, p.warning, p.warning.linear_multiply(0.16));
                        }
                        if let Some(cwd) = &o.cwd {
                            ui.label(
                                RichText::new(truncate_middle(cwd, 38))
                                    .size(11.0)
                                    .color(p.text_secondary),
                            );
                        }
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if o.protection == ProtectionLevel::None {
                                let kill_btn = egui::Button::new(
                                    RichText::new(if zh { "释放端口" } else { "Free Port" })
                                        .size(11.5)
                                        .color(Color32::WHITE),
                                )
                                .fill(if is_confirming { p.warning } else { p.critical.linear_multiply(0.88) });
                                if ui.add(kill_btn).clicked() {
                                    state.pending_confirm_port = if is_confirming {
                                        None
                                    } else {
                                        Some((b.port, b.pid))
                                    };
                                }
                            } else {
                                badge_pill(
                                    ui,
                                    if zh { "受保护" } else { "Protected" },
                                    p.healthy,
                                    p.bg_subtle,
                                );
                            }
                            ui.label(
                                RichText::new(format_bytes(o.ram_bytes))
                                    .size(11.5)
                                    .color(p.text_secondary),
                            );
                        });
                    } else {
                        ui.label(RichText::new(format!("PID {}", b.pid)).color(p.text_secondary));
                    }
                });

                // H3: Inline confirmation + verified transitive descendant walk (never hits reused-PID orphans!).
                if is_confirming {
                    if let Some(o) = owner {
                        let targets = collect_verified_descendants(o, &snap.processes);
                        let total_ram: u64 = targets.iter().map(|t| t.ram_bytes).sum();
                        ui.add_space(4.0);
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new(if zh {
                                    format!(
                                        "⚠ 确认释放 :{} ？将结束 {} 个关联进程（{}），已记录回退日志：",
                                        b.port,
                                        targets.len(),
                                        format_bytes(total_ram)
                                    )
                                } else {
                                    format!(
                                        "⚠ Free :{}? Will end {} process(es) ({}), logged for rollback:",
                                        b.port,
                                        targets.len(),
                                        format_bytes(total_ram)
                                    )
                                })
                                .size(11.5)
                                .color(p.warning),
                            );
                            if ui.small_button(s.btn_confirm_kill).clicked() {
                                action = PanelAction::KillProcesses {
                                    group_name: format!("Port :{} ({})", b.port, o.name),
                                    targets,
                                    force: false,
                                    override_whitelist: false,
                                    trigger: "port_radar",
                                };
                                state.pending_confirm_port = None;
                            }
                            if ui.small_button(s.btn_cancel).clicked() {
                                state.pending_confirm_port = None;
                            }
                        });
                    }
                }
            });
        ui.add_space(4.0);
    }

    if shown == 0 {
        ui.centered_and_justified(|ui| {
            ui.label(RichText::new(if zh { "没有匹配的监听端口" } else { "No matching listening ports" }).color(p.text_secondary));
        });
    }
    action
}

/// Collects `root` plus all transitive verified descendants (`!is_orphan` and `child.creation_time >= parent.creation_time`).
fn collect_verified_descendants(root: &ProcessInfo, all: &[ProcessInfo]) -> Vec<ProcessInfo> {
    let mut out = vec![root.clone()];
    let mut frontier: Vec<(u32, u64)> = vec![(root.key.pid, root.key.creation_time)];
    let mut seen: HashSet<u32> = HashSet::from([root.key.pid]);

    while let Some((ppid, parent_ct)) = frontier.pop() {
        for cand in all {
            if cand.ppid == ppid
                && !cand.is_orphan
                && cand.protection == ProtectionLevel::None
                && (parent_ct == 0 || cand.key.creation_time == 0 || cand.key.creation_time >= parent_ct)
                && seen.insert(cand.key.pid)
            {
                frontier.push((cand.key.pid, cand.key.creation_time));
                out.push(cand.clone());
            }
        }
    }
    out
}

fn group_matches_query(g: &ProcessGroup, q: &str) -> bool {
    if let Some(p_str) = q.strip_prefix(':') {
        if let Ok(port) = p_str.parse::<u16>() {
            return g.listening_ports.contains(&port);
        }
    }
    if g.display_name.to_lowercase().contains(q) {
        return true;
    }
    g.processes.iter().any(|p| proc_matches_query(p, q))
}

fn proc_matches_query(p: &ProcessInfo, q: &str) -> bool {
    if let Some(p_str) = q.strip_prefix(':') {
        if let Ok(port) = p_str.parse::<u16>() {
            return p.listening_ports.contains(&port);
        }
    }
    p.name.to_lowercase().contains(q)
        || p.cmdline.as_deref().unwrap_or("").to_lowercase().contains(q)
        || p.cwd.as_deref().unwrap_or("").to_lowercase().contains(q)
        || p.key.pid.to_string() == q
        || p.listening_ports.iter().any(|port| port.to_string() == q)
}

fn shorten_gpu_name(name: &str) -> String {
    name.replace("NVIDIA GeForce ", "")
        .replace(" Laptop GPU", "")
        .replace("Intel(R) ", "Intel ")
}

fn truncate_middle(s: &str, max_chars: usize) -> String {
    let chars: Vec<char> = s.chars().collect();
    if chars.len() <= max_chars {
        return s.to_string();
    }
    let keep = (max_chars.saturating_sub(3)) / 2;
    let head: String = chars[..keep].iter().collect();
    let tail: String = chars[chars.len() - keep..].iter().collect();
    format!("{}...{}", head, tail)
}
