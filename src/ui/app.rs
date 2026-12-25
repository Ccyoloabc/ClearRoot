use crate::config::{AppConfig, ConfigStore, Language, WhitelistEntry};
use crate::core::collector::SystemCollector;
use crate::core::journal::{remove_git_index_lock, KillJournalStore};
use crate::core::killer::{execute_safe_kill, freeze_processes, resume_processes, shutdown_wsl_safely};
use crate::core::trimmer::IdleTrimmer;
use crate::core::types::{format_bytes, ProcessInfo, ProcessKey, SystemSnapshot};
use crate::core::whitelist::whitelist_entry_matches_proc;
use crate::core::win_util::{
    apply_process_priority, find_own_main_hwnd, relaunch_as_admin, sync_autostart,
    win32_hide_window, win32_show_and_focus,
};
use crate::tray_hotkey::{TrayEvent, TrayHotkeyController, TraySharedFlags, TrayStatusTier};
use crate::ui::alert_card::{render_alert_viewport, AlertAction, AlertController};
use crate::ui::main_panel::{render_main_panel, MainPanelState, MainTab, PanelAction};
use crate::ui::settings::{render_settings, set_hotkey_feedback, SettingsAction, SettingsState};
use crate::ui::theme::{apply_theme, configure_fonts};
use parking_lot::{Mutex, RwLock};
use std::collections::HashSet;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActiveView {
    Main,
    Settings,
}

enum WorkerJob {
    Kill {
        group_name: String,
        targets: Vec<ProcessInfo>,
        force: bool,
        override_whitelist: bool,
        trigger: String,
        snapshot: Arc<SystemSnapshot>,
        graceful_timeout_ms: u64,
        lang: Language,
    },
    Trim {
        processes: Vec<ProcessInfo>,
        cooldown_secs: u64,
        lang: Language,
    },
    ShutdownWsl {
        lang: Language,
    },
}

enum WorkerResult {
    Toast {
        ok: bool,
        msg: String,
        terminated_keys: Vec<ProcessKey>,
        refresh_journal: bool,
    },
    TrimCooldown(u64),
}

pub struct ClearRootApp {
    config_store: ConfigStore,
    config: Arc<RwLock<AppConfig>>,
    /// Stored behind Arc so UI frames perform an O(1) refcount clone instead of deep-cloning 300+ processes! (H9)
    snapshot: Arc<RwLock<Arc<SystemSnapshot>>>,
    journal: Arc<KillJournalStore>,
    alert_ctrl: AlertController,
    tray: Arc<Mutex<TrayHotkeyController>>,
    tray_rx: Receiver<TrayEvent>,
    worker_tx: Sender<WorkerJob>,
    worker_rx: Receiver<WorkerResult>,
    is_visible: Arc<AtomicBool>,
    main_hwnd: Arc<AtomicIsize>,
    recording_hotkey_flag: Arc<AtomicBool>,
    quit_requested_flag: Arc<AtomicBool>,
    force_scan_now: Arc<AtomicBool>,
    stop_worker: Arc<AtomicBool>,
    active_view: ActiveView,
    main_state: MainPanelState,
    settings_state: SettingsState,
    /// Shared with panic hook so frozen user processes are ALWAYS resumed even on panic or logoff! (C2)
    frozen_keys: Arc<Mutex<HashSet<ProcessKey>>>,
    trim_cooldown_until: Option<Instant>,
    should_quit: bool,
    start_minimized: bool,
    applied_initial_visibility: bool,
}

impl ClearRootApp {
    pub fn new(
        cc: &eframe::CreationContext<'_>,
        start_minimized: bool,
        elevated_relaunch: bool,
    ) -> Self {
        configure_fonts(&cc.egui_ctx);

        let mut config_store = ConfigStore::resolve();
        let cfg = config_store.load();
        apply_theme(&cc.egui_ctx, cfg.theme);
        apply_process_priority(cfg.safety.elevate_priority);

        let journal = Arc::new(KillJournalStore::from_config_path(&config_store.path));
        let config = Arc::new(RwLock::new(cfg.clone()));
        let snapshot = Arc::new(RwLock::new(Arc::new(SystemSnapshot::default())));
        let is_visible = Arc::new(AtomicBool::new(!start_minimized));
        let main_hwnd = Arc::new(AtomicIsize::new(find_own_main_hwnd().unwrap_or(0)));
        let recording_hotkey_flag = Arc::new(AtomicBool::new(false));
        let quit_requested_flag = Arc::new(AtomicBool::new(false));
        let force_scan_now = Arc::new(AtomicBool::new(!start_minimized));
        let stop_worker = Arc::new(AtomicBool::new(false));
        let frozen_keys = Arc::new(Mutex::new(HashSet::<ProcessKey>::new()));

        // C2: Register panic hook so any unexpected panic immediately resumes all frozen user processes!
        let frozen_for_panic = Arc::clone(&frozen_keys);
        let prev_hook = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            let keys: Vec<ProcessKey> = frozen_for_panic.lock().drain().collect();
            if !keys.is_empty() {
                let _ = resume_processes(&keys);
            }
            prev_hook(info);
        }));

        let (tray_tx, tray_rx) = mpsc::channel::<TrayEvent>();
        let ctx_for_tray = cc.egui_ctx.clone();
        let (tray_ctrl, hk_res) = TrayHotkeyController::spawn(
            cfg.hotkey.clone(),
            cfg.language,
            elevated_relaunch,
            TraySharedFlags {
                main_hwnd: Arc::clone(&main_hwnd),
                is_visible: Arc::clone(&is_visible),
                force_scan_now: Arc::clone(&force_scan_now),
                recording_hotkey: Arc::clone(&recording_hotkey_flag),
                quit_requested: Arc::clone(&quit_requested_flag),
            },
            Box::new(move |ev| {
                let _ = tray_tx.send(ev);
                ctx_for_tray.request_repaint();
            }),
        );
        let tray = Arc::new(Mutex::new(tray_ctrl));

        let mut settings_state = SettingsState::default();
        let mut main_state = MainPanelState::default();
        if let Err(code) = hk_res {
            set_hotkey_feedback(
                &mut settings_state,
                Err(code),
                cfg.language,
                &cfg.hotkey.display_string(),
            );
            // Also surface hotkey conflict visibly on Main Panel so user immediately knows!
            let conflict_msg = if cfg.language == Language::ZhCn {
                format!(
                    "⚠ 全局快捷键 {} 已被其他软件占用（错误 {}），请点右上角「⚙ 设置」更换快捷键",
                    cfg.hotkey.display_string(),
                    code
                )
            } else {
                format!(
                    "⚠ Hotkey {} is already in use by another app (err {}). Change it in Settings.",
                    cfg.hotkey.display_string(),
                    code
                )
            };
            main_state.status_toast = Some((false, conflict_msg));
        }

        if let Some(recovered) = &config_store.recovered_from_corrupt {
            main_state.status_toast = Some((
                false,
                if cfg.language == Language::ZhCn {
                    format!("检测到配置文件损坏，已自动备份并恢复默认配置（{}）", recovered)
                } else {
                    format!("Corrupted config detected; backed up and restored defaults ({})", recovered)
                },
            ));
        }

        // H9: Dedicated async action worker so Kill / Trim / WSL Shutdown NEVER block the UI render loop!
        let (worker_tx, job_rx) = mpsc::channel::<WorkerJob>();
        let (res_tx, worker_rx) = mpsc::channel::<WorkerResult>();
        let journal_bg = Arc::clone(&journal);
        let force_after_job = Arc::clone(&force_scan_now);
        let ctx_after_job = cc.egui_ctx.clone();
        thread::Builder::new()
            .name("clearroot-action-worker".into())
            .spawn(move || {
                let mut trimmer = IdleTrimmer::new();
                while let Ok(job) = job_rx.recv() {
                    match job {
                        WorkerJob::Kill {
                            group_name,
                            targets,
                            force,
                            override_whitelist,
                            trigger,
                            snapshot,
                            graceful_timeout_ms,
                            lang,
                        } => {
                            let outcome = execute_safe_kill(
                                &targets,
                                graceful_timeout_ms,
                                force,
                                override_whitelist,
                            );
                            let _ = journal_bg.record_kill(
                                &trigger,
                                &group_name,
                                &targets,
                                &outcome,
                                &snapshot,
                                force,
                            );
                            let killed = outcome.terminated_gracefully + outcome.terminated_forcefully;
                            let zh = lang == Language::ZhCn;
                            let mut msg = if zh {
                                format!(
                                    "「{}」清理完成：结束 {} 个进程，预计释放 {}（已记入救机日志，可一键回退）",
                                    group_name,
                                    killed,
                                    format_bytes(outcome.estimated_freed_bytes)
                                )
                            } else {
                                format!(
                                    "Cleaned '{}': ended {} process(es), ~{} freed (logged for 1-click rollback)",
                                    group_name,
                                    killed,
                                    format_bytes(outcome.estimated_freed_bytes)
                                )
                            };
                            if outcome.failed_access_denied > 0 {
                                msg.push_str(if zh {
                                    "；部分管理员进程权限不足，可点击「以管理员权限重启」"
                                } else {
                                    "; some elevated processes denied access (restart as Admin)"
                                });
                            }
                            if outcome.service_respawn_warning {
                                msg.push_str(if zh {
                                    "；注意：含 Windows 服务托管进程，可能会被系统自动重启"
                                } else {
                                    "; note: includes Windows service-hosted process that may auto-respawn"
                                });
                            }
                            let _ = res_tx.send(WorkerResult::Toast {
                                ok: outcome.failed_access_denied == 0,
                                msg,
                                terminated_keys: outcome.terminated_keys,
                                refresh_journal: true,
                            });
                            force_after_job.store(true, Ordering::Relaxed);
                            ctx_after_job.request_repaint();
                        }
                        WorkerJob::Trim {
                            processes,
                            cooldown_secs,
                            lang,
                        } => {
                            let out = trimmer.trim_idle_processes(&processes, cooldown_secs);
                            let zh = lang == Language::ZhCn;
                            let msg = if out.cooldown_remaining_secs > 0 {
                                if zh {
                                    format!(
                                        "整理冷却中，请 {} 秒后再试（避免频繁整理引发磁盘缺页卡顿）",
                                        out.cooldown_remaining_secs
                                    )
                                } else {
                                    format!(
                                        "Trim cooldown active ({}s left to avoid pagefile thrashing)",
                                        out.cooldown_remaining_secs
                                    )
                                }
                            } else if zh {
                                format!(
                                    "已温和整理 {} 个闲置后台进程缓存（跳过 {} 个活跃/白名单项）。长期减压请关闭不用进程。",
                                    out.trimmed_processes, out.skipped_active_or_protected
                                )
                            } else {
                                format!(
                                    "Trimmed {} idle background processes (skipped {} active/protected).",
                                    out.trimmed_processes, out.skipped_active_or_protected
                                )
                            };
                            let _ = res_tx.send(WorkerResult::TrimCooldown(
                                trimmer.cooldown_remaining(cooldown_secs),
                            ));
                            let _ = res_tx.send(WorkerResult::Toast {
                                ok: out.cooldown_remaining_secs == 0,
                                msg,
                                terminated_keys: Vec::new(),
                                refresh_journal: false,
                            });
                            force_after_job.store(true, Ordering::Relaxed);
                            ctx_after_job.request_repaint();
                        }
                        WorkerJob::ShutdownWsl { lang } => {
                            let zh = lang == Language::ZhCn;
                            let (ok, msg) = match shutdown_wsl_safely() {
                                Ok(()) => (
                                    true,
                                    if zh {
                                        "🐧 已执行 `wsl --shutdown`，正在安全回收 WSL2/Docker 虚拟内存池".into()
                                    } else {
                                        "🐧 Executed `wsl --shutdown` to safely reclaim WSL2/Docker memory".into()
                                    },
                                ),
                                Err(e) => (
                                    false,
                                    if zh {
                                        format!("执行 wsl --shutdown 失败：{}", e)
                                    } else {
                                        format!("wsl --shutdown failed: {}", e)
                                    },
                                ),
                            };
                            let _ = res_tx.send(WorkerResult::Toast {
                                ok,
                                msg,
                                terminated_keys: Vec::new(),
                                refresh_journal: false,
                            });
                            force_after_job.store(true, Ordering::Relaxed);
                            ctx_after_job.request_repaint();
                        }
                    }
                }
            })
            .expect("spawn action worker");

        // H9: Dedicated adaptive background collector thread ALSO updates tray icon directly,
        // so hidden mode executes 0 UI/wgpu repaints unless an alert triggers!
        let cfg_bg = Arc::clone(&config);
        let snap_bg = Arc::clone(&snapshot);
        let vis_bg = Arc::clone(&is_visible);
        let force_bg = Arc::clone(&force_scan_now);
        let stop_bg = Arc::clone(&stop_worker);
        let tray_bg = Arc::clone(&tray);
        let frozen_bg = Arc::clone(&frozen_keys);
        let ctx_bg = cc.egui_ctx.clone();

        thread::Builder::new()
            .name("clearroot-collector".into())
            .spawn(move || {
                let mut collector = SystemCollector::new();
                let mut last_tier: Option<TrayStatusTier> = None;
                let mut last_bucket: u8 = 255;

                while !stop_bg.load(Ordering::Relaxed) {
                    let cur_cfg = cfg_bg.read().clone();
                    let visible = vis_bg.load(Ordering::Relaxed);
                    let forced = force_bg.swap(false, Ordering::Relaxed);
                    let snap = Arc::new(collector.collect(&cur_cfg, visible || forced));

                    // M5: Prune exited processes from `frozen_keys` on full scans so banner never goes stale.
                    if snap.full_scan && !snap.processes.is_empty() {
                        let live: HashSet<ProcessKey> = snap.processes.iter().map(|p| p.key).collect();
                        frozen_bg.lock().retain(|k| live.contains(k));
                    }

                    // Sync tray visual directly from collector thread (zero UI wakeup when hidden!).
                    let tier = if snap.ram_pct >= 85.0 {
                        TrayStatusTier::Critical
                    } else if snap.ram_pct >= 70.0 {
                        TrayStatusTier::Warning
                    } else {
                        TrayStatusTier::Healthy
                    };
                    let pct_bucket = (snap.ram_pct as u8) / 2;
                    if last_tier != Some(tier) || last_bucket != pct_bucket {
                        last_tier = Some(tier);
                        last_bucket = pct_bucket;
                        let gpu_part = snap
                            .primary_gpu()
                            .map(|g| {
                                if g.is_sleeping {
                                    "GPU Sleep".to_string()
                                } else {
                                    format!("VRAM {:.0}%", g.vram_pct())
                                }
                            })
                            .unwrap_or_default();
                        let tip = format!(
                            "ClearRoot · RAM {:.0}% ({}/{}) {}",
                            snap.ram_pct,
                            format_bytes(snap.ram_used_bytes),
                            format_bytes(snap.ram_total_bytes),
                            gpu_part
                        );
                        tray_bg.lock().update_visual(tier, tip);
                    }

                    let threshold_hit = snap.full_scan && !visible;
                    *snap_bg.write() = snap;

                    if visible || threshold_hit {
                        ctx_bg.request_repaint();
                    }

                    let sleep_ms = if visible || threshold_hit { 1000 } else { 2500 };
                    let mut waited = 0u64;
                    while waited < sleep_ms && !stop_bg.load(Ordering::Relaxed) {
                        if force_bg.load(Ordering::Relaxed) {
                            break;
                        }
                        thread::sleep(Duration::from_millis(100));
                        waited += 100;
                    }
                }
            })
            .expect("spawn collector thread");

        Self {
            config_store,
            config,
            snapshot,
            journal,
            alert_ctrl: AlertController::new(),
            tray,
            tray_rx,
            worker_tx,
            worker_rx,
            is_visible,
            main_hwnd,
            recording_hotkey_flag,
            quit_requested_flag,
            force_scan_now,
            stop_worker,
            active_view: ActiveView::Main,
            main_state,
            settings_state,
            frozen_keys,
            trim_cooldown_until: None,
            should_quit: false,
            start_minimized,
            applied_initial_visibility: false,
        }
    }

    fn ensure_main_hwnd(&self) -> isize {
        let cur = self.main_hwnd.load(Ordering::Relaxed);
        if cur != 0 {
            return cur;
        }
        if let Some(found) = find_own_main_hwnd() {
            self.main_hwnd.store(found, Ordering::Relaxed);
            found
        } else {
            0
        }
    }

    fn set_window_visible(&mut self, ctx: &egui::Context, visible: bool) {
        let hwnd = self.ensure_main_hwnd();
        self.is_visible.store(visible, Ordering::Relaxed);
        if visible {
            self.force_scan_now.store(true, Ordering::Relaxed);
            win32_show_and_focus(hwnd);
            ctx.request_repaint();
        } else {
            self.main_state.pending_confirm_group = None;
            self.main_state.pending_confirm_port = None;
            self.main_state.pending_confirm_tree_pid = None;
            self.main_state.cached_journal = None; // Drop journal from RAM on hide!
            win32_hide_window(hwnd);
            // Reclaim inactive UI/font working-set pages immediately when hiding to tray!
            unsafe {
                let _ = windows::Win32::System::ProcessStatus::EmptyWorkingSet(
                    windows::Win32::System::Threading::GetCurrentProcess(),
                );
            }
        }
    }

    fn handle_tray_events(&mut self, ctx: &egui::Context) {
        while let Ok(ev) = self.tray_rx.try_recv() {
            match ev {
                TrayEvent::TogglePanel => {
                    // Window visibility was already toggled natively on the WM_HOTKEY/Tray thread;
                    // just clear transient panel state if now hidden!
                    if !self.is_visible.load(Ordering::Relaxed) {
                        self.main_state.pending_confirm_group = None;
                        self.main_state.pending_confirm_port = None;
                        self.main_state.pending_confirm_tree_pid = None;
                        self.main_state.cached_journal = None;
                    }
                }
                TrayEvent::ShowPanel => {
                    self.active_view = ActiveView::Main;
                    self.force_scan_now.store(true, Ordering::Relaxed);
                    ctx.request_repaint();
                }
                TrayEvent::OpenSettings => {
                    self.active_view = ActiveView::Settings;
                    self.force_scan_now.store(true, Ordering::Relaxed);
                    ctx.request_repaint();
                }
                TrayEvent::TrimCache => {
                    self.dispatch_trim_cache();
                }
                TrayEvent::SessionEnding => {
                    self.resume_all_frozen();
                }
                TrayEvent::Quit => {
                    self.resume_all_frozen();
                    self.should_quit = true;
                    self.stop_worker.store(true, Ordering::Relaxed);
                    self.tray.lock().shutdown();
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    // Clean fast exit after tray icon is removed and all frozen processes are resumed.
                    std::process::exit(0);
                }
            }
        }
    }

    fn drain_worker_results(&mut self) {
        while let Ok(res) = self.worker_rx.try_recv() {
            match res {
                WorkerResult::Toast {
                    ok,
                    msg,
                    terminated_keys,
                    refresh_journal,
                } => {
                    self.main_state.status_toast = Some((ok, msg));
                    // C2: Remove ONLY keys that actually terminated!
                    if !terminated_keys.is_empty() {
                        let mut guard = self.frozen_keys.lock();
                        for k in terminated_keys {
                            guard.remove(&k);
                        }
                    }
                    if refresh_journal && self.main_state.active_tab == MainTab::RescueLog {
                        self.main_state.cached_journal = Some(self.journal.load_recent_desc());
                    }
                }
                WorkerResult::TrimCooldown(cd) => {
                    self.trim_cooldown_until = if cd > 0 {
                        Some(Instant::now() + Duration::from_secs(cd))
                    } else {
                        None
                    };
                }
            }
        }
    }

    fn dispatch_trim_cache(&mut self) {
        let cfg = self.config.read().clone();
        let snap = Arc::clone(&self.snapshot.read());
        let _ = self.worker_tx.send(WorkerJob::Trim {
            processes: snap.processes.clone(),
            cooldown_secs: cfg.safety.trim_cooldown_secs,
            lang: cfg.language,
        });
    }

    fn dispatch_kill(
        &mut self,
        group_name: String,
        targets: Vec<ProcessInfo>,
        force: bool,
        override_whitelist: bool,
        trigger: &str,
    ) {
        let cfg = self.config.read().clone();
        let snap = Arc::clone(&self.snapshot.read());
        let _ = self.worker_tx.send(WorkerJob::Kill {
            group_name,
            targets,
            force,
            override_whitelist,
            trigger: trigger.to_string(),
            snapshot: snap,
            graceful_timeout_ms: cfg.safety.graceful_timeout_ms,
            lang: cfg.language,
        });
    }

    fn dispatch_wsl_shutdown(&mut self) {
        let lang = self.config.read().language;
        let _ = self.worker_tx.send(WorkerJob::ShutdownWsl { lang });
    }

    fn resume_all_frozen(&self) {
        let keys: Vec<ProcessKey> = self.frozen_keys.lock().drain().collect();
        if !keys.is_empty() {
            let _ = resume_processes(&keys);
        }
    }
}

impl Drop for ClearRootApp {
    fn drop(&mut self) {
        self.resume_all_frozen();
        self.stop_worker.store(true, Ordering::Relaxed);
        self.tray.lock().shutdown();
    }
}

impl eframe::App for ClearRootApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        let _ = self.ensure_main_hwnd();
        if !self.applied_initial_visibility {
            self.applied_initial_visibility = true;
            if self.start_minimized {
                self.set_window_visible(ctx, false);
            }
        }

        if self.quit_requested_flag.load(Ordering::Relaxed) {
            self.should_quit = true;
        }

        if ctx.input(|i| i.viewport().close_requested()) && !self.should_quit {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            self.set_window_visible(ctx, false);
        }

        self.handle_tray_events(ctx);
        self.drain_worker_results();
        if self.should_quit {
            return;
        }

        self.recording_hotkey_flag.store(
            self.active_view == ActiveView::Settings && self.settings_state.recording_hotkey,
            Ordering::Relaxed,
        );

        // H9: O(1) Arc refcount clone instead of deep-cloning 300+ processes every UI frame!
        let snap = Arc::clone(&self.snapshot.read());
        let cfg_clone = self.config.read().clone();
        let visible = self.is_visible.load(Ordering::Relaxed);

        self.alert_ctrl.evaluate(&snap, &cfg_clone, visible);

        if let Some(active_alert) = self.alert_ctrl.active.clone() {
            if let Some(alert_act) = render_alert_viewport(ctx, &active_alert, &snap, &cfg_clone) {
                match alert_act {
                    AlertAction::KillGroup { group_id, force } => {
                        if let Some(g) = snap.groups.iter().find(|x| x.id == group_id) {
                            self.dispatch_kill(
                                g.display_name.clone(),
                                g.processes.clone(),
                                force,
                                false,
                                "alert_rescue",
                            );
                        }
                        self.alert_ctrl.snooze();
                    }
                    AlertAction::ShutdownWsl => {
                        self.dispatch_wsl_shutdown();
                        self.alert_ctrl.snooze();
                    }
                    AlertAction::OpenMainPanel => {
                        self.alert_ctrl.active = None;
                        self.active_view = ActiveView::Main;
                        self.set_window_visible(ctx, true);
                    }
                    AlertAction::Snooze => {
                        self.alert_ctrl.snooze();
                    }
                }
            }
        }

        // H9: When hidden in tray with no active alert, trim inactive UI pages once and request ZERO repaints!
        if !visible {
            if self.alert_ctrl.active.is_some() {
                ctx.request_repaint_after(Duration::from_secs(1));
            } else {
                unsafe {
                    let _ = windows::Win32::System::ProcessStatus::EmptyWorkingSet(
                        windows::Win32::System::Threading::GetCurrentProcess(),
                    );
                }
            }
            return;
        }

        if self.active_view == ActiveView::Main && ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
            if self.main_state.pending_confirm_group.is_some()
                || self.main_state.pending_confirm_port.is_some()
                || self.main_state.pending_confirm_tree_pid.is_some()
            {
                self.main_state.pending_confirm_group = None;
                self.main_state.pending_confirm_port = None;
                self.main_state.pending_confirm_tree_pid = None;
            } else {
                self.set_window_visible(ctx, false);
                return;
            }
        }

        let frozen_snapshot: HashSet<ProcessKey> = self.frozen_keys.lock().clone();

        egui::CentralPanel::default()
            .frame(
                egui::Frame::NONE
                    .fill(crate::ui::theme::palette(cfg_clone.theme).bg_canvas)
                    .inner_margin(egui::Margin::same(12)),
            )
            .show(ctx, |ui| match self.active_view {
                ActiveView::Main => {
                    let cd_secs = self
                        .trim_cooldown_until
                        .and_then(|t| t.checked_duration_since(Instant::now()))
                        .map(|d| d.as_secs().max(1))
                        .unwrap_or(0);
                    let act = render_main_panel(
                        ui,
                        &snap,
                        &cfg_clone,
                        &mut self.main_state,
                        cd_secs,
                        &frozen_snapshot,
                    );
                    match act {
                        PanelAction::None => {}
                        PanelAction::OpenSettings => {
                            self.active_view = ActiveView::Settings;
                        }
                        PanelAction::TrimIdleCache => self.dispatch_trim_cache(),
                        PanelAction::RelaunchAsAdmin => {
                            // H7 & M5: Unbind hotkey BEFORE UAC so elevated instance binds cleanly;
                            // only resume frozen processes & quit if UAC actually succeeded!
                            self.tray.lock().unbind_hotkey();
                            if relaunch_as_admin().is_ok() {
                                self.resume_all_frozen();
                                self.should_quit = true;
                                self.stop_worker.store(true, Ordering::Relaxed);
                                self.tray.lock().shutdown();
                                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                            } else {
                                let _ = self.tray.lock().rebind_hotkey(cfg_clone.hotkey.clone());
                            }
                        }
                        PanelAction::DismissOnboarding => {
                            let mut w = self.config.write();
                            w.first_run_completed = true;
                            let _ = self.config_store.save(&w);
                        }
                        PanelAction::KillProcesses {
                            group_name,
                            targets,
                            force,
                            override_whitelist,
                            trigger,
                        } => {
                            self.dispatch_kill(
                                group_name,
                                targets,
                                force,
                                override_whitelist,
                                trigger,
                            );
                        }
                        PanelAction::FreezeProcesses { group_name, targets } => {
                            let mut guard = self.frozen_keys.lock();
                            let frozen = freeze_processes(&targets, &guard);
                            let n = frozen.len();
                            for k in frozen {
                                guard.insert(k);
                            }
                            drop(guard);
                            let zh = cfg_clone.language == Language::ZhCn;
                            self.main_state.status_toast = Some((
                                n > 0,
                                if zh {
                                    format!("⏸ 已冻结「{}」的 {} 个进程（随时点「恢复」继续运行）", group_name, n)
                                } else {
                                    format!("⏸ Frozen {} process(es) in '{}'", n, group_name)
                                },
                            ));
                            self.force_scan_now.store(true, Ordering::Relaxed);
                        }
                        PanelAction::ResumeKeys(keys) => {
                            let n = resume_processes(&keys);
                            {
                                let mut guard = self.frozen_keys.lock();
                                for k in &keys {
                                    guard.remove(k);
                                }
                            }
                            let zh = cfg_clone.language == Language::ZhCn;
                            self.main_state.status_toast = Some((
                                true,
                                if zh {
                                    format!("▶ 已恢复 {} 个冻结进程继续运行", n)
                                } else {
                                    format!("▶ Resumed {} frozen process(es)", n)
                                },
                            ));
                            self.force_scan_now.store(true, Ordering::Relaxed);
                        }
                        PanelAction::ResumeAllFrozen => {
                            let keys: Vec<ProcessKey> = self.frozen_keys.lock().drain().collect();
                            let n = resume_processes(&keys);
                            let zh = cfg_clone.language == Language::ZhCn;
                            self.main_state.status_toast = Some((
                                true,
                                if zh {
                                    format!("▶ 已全部恢复 {} 个冻结进程", n)
                                } else {
                                    format!("▶ Resumed all {} frozen process(es)", n)
                                },
                            ));
                            self.force_scan_now.store(true, Ordering::Relaxed);
                        }
                        PanelAction::ShutdownWsl => self.dispatch_wsl_shutdown(),
                        PanelAction::CleanGitLock(lock_path) => {
                            let zh = cfg_clone.language == Language::ZhCn;
                            match remove_git_index_lock(&lock_path) {
                                Ok(()) => {
                                    self.main_state.status_toast = Some((
                                        true,
                                        if zh {
                                            format!("🧹 已清理残留锁文件：{}", lock_path.display())
                                        } else {
                                            format!("🧹 Removed stale lock: {}", lock_path.display())
                                        },
                                    ));
                                    self.main_state.cached_journal = Some(self.journal.load_recent_desc());
                                }
                                Err(e) => {
                                    self.main_state.status_toast = Some((false, e));
                                }
                            }
                        }
                        PanelAction::ToggleWhitelistPattern {
                            pattern,
                            note,
                            protect,
                        } => {
                            let mut w = self.config.write();
                            if let Some(existing) = w
                                .whitelist
                                .iter_mut()
                                .find(|e| e.pattern.eq_ignore_ascii_case(&pattern))
                            {
                                existing.enabled = protect;
                            } else if protect {
                                w.whitelist.push(WhitelistEntry {
                                    pattern,
                                    note,
                                    enabled: true,
                                });
                            }
                            let _ = self.config_store.save(&w);
                            drop(w);
                            self.force_scan_now.store(true, Ordering::Relaxed);
                        }
                        PanelAction::UnprotectProcess(proc_item) => {
                            // H11: Disable ALL enabled whitelist entries that actually matched this process!
                            let mut w = self.config.write();
                            for e in &mut w.whitelist {
                                if e.enabled && whitelist_entry_matches_proc(e, &proc_item) {
                                    e.enabled = false;
                                }
                            }
                            let _ = self.config_store.save(&w);
                            drop(w);
                            self.force_scan_now.store(true, Ordering::Relaxed);
                        }
                        PanelAction::LoadJournal => {
                            self.main_state.cached_journal = Some(self.journal.load_recent_desc());
                        }
                        PanelAction::RollbackJournalEntry(entry_id) => {
                            let zh = cfg_clone.language == Language::ZhCn;
                            match self.journal.rollback_entry(&entry_id) {
                                Ok(n) => {
                                    self.main_state.status_toast = Some((
                                        true,
                                        if zh {
                                            format!("已一键回退复活 {} 个主工作台入口进程", n)
                                        } else {
                                            format!("Rolled back and relaunched {} root entrypoint(s)", n)
                                        },
                                    ));
                                    self.main_state.cached_journal = Some(self.journal.load_recent_desc());
                                    self.force_scan_now.store(true, Ordering::Relaxed);
                                }
                                Err(err) => {
                                    self.main_state.status_toast = Some((
                                        false,
                                        if zh {
                                            format!("回退失败：{}", err)
                                        } else {
                                            format!("Rollback failed: {}", err)
                                        },
                                    ));
                                }
                            }
                        }
                        PanelAction::ClearJournal => {
                            let _ = self.journal.clear();
                            self.main_state.cached_journal = Some(Vec::new());
                        }
                        PanelAction::OpenDirectory(dir) => {
                            let _ = Command::new("explorer.exe").arg(dir).spawn();
                        }
                    }
                }
                ActiveView::Settings => {
                    let mut cfg_edit = self.config.read().clone();
                    let cfg_path_str = self.config_store.path.to_string_lossy().to_string();
                    let act = render_settings(
                        ui,
                        &mut cfg_edit,
                        &mut self.settings_state,
                        &cfg_path_str,
                        self.config_store.is_portable,
                    );
                    match act {
                        SettingsAction::None => {}
                        SettingsAction::BackToMain => {
                            self.active_view = ActiveView::Main;
                        }
                        SettingsAction::SaveConfig => {
                            apply_theme(ctx, cfg_edit.theme);
                            apply_process_priority(cfg_edit.safety.elevate_priority);
                            self.tray.lock().update_language(cfg_edit.language);
                            let _ = self.config_store.save(&cfg_edit);
                            *self.config.write() = cfg_edit;
                            self.force_scan_now.store(true, Ordering::Relaxed);
                        }
                        SettingsAction::RebindHotkey(new_hk) => {
                            let res = self.tray.lock().rebind_hotkey(new_hk.clone());
                            set_hotkey_feedback(
                                &mut self.settings_state,
                                res,
                                cfg_edit.language,
                                &new_hk.display_string(),
                            );
                            if res.is_ok() {
                                cfg_edit.hotkey = new_hk;
                                let _ = self.config_store.save(&cfg_edit);
                                *self.config.write() = cfg_edit;
                            } else {
                                let _ = self.tray.lock().rebind_hotkey(cfg_edit.hotkey.clone());
                            }
                        }
                        SettingsAction::ToggleAutostart(enable) => {
                            // M6: Surface registry errors instead of silently discarding!
                            match sync_autostart(enable) {
                                Ok(()) => {
                                    let _ = self.config_store.save(&cfg_edit);
                                    *self.config.write() = cfg_edit;
                                }
                                Err(err) => {
                                    let zh = cfg_edit.language == Language::ZhCn;
                                    self.main_state.status_toast = Some((
                                        false,
                                        if zh {
                                            format!("开机自启设置失败：{}", err)
                                        } else {
                                            format!("Autostart update failed: {}", err)
                                        },
                                    ));
                                }
                            }
                        }
                        SettingsAction::ResetAllDefaults => {
                            let prev_hk = cfg_edit.hotkey.clone();
                            let mut def = AppConfig::default();
                            def.first_run_completed = true;
                            // H11: Check hotkey rebind result and keep working previous hotkey on conflict!
                            let hk_res = self.tray.lock().rebind_hotkey(def.hotkey.clone());
                            set_hotkey_feedback(
                                &mut self.settings_state,
                                hk_res,
                                def.language,
                                &def.hotkey.display_string(),
                            );
                            if hk_res.is_err() {
                                def.hotkey = prev_hk.clone();
                                let _ = self.tray.lock().rebind_hotkey(prev_hk);
                            }
                            let _ = sync_autostart(false);
                            apply_theme(ctx, def.theme);
                            self.tray.lock().update_language(def.language);
                            let _ = self.config_store.save(&def);
                            *self.config.write() = def;
                            self.force_scan_now.store(true, Ordering::Relaxed);
                        }
                    }
                }
            });

        ctx.request_repaint_after(Duration::from_millis(900));
    }
}
