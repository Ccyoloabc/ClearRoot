use crate::config::AppConfig;
use crate::core::gpu::GpuMonitor;
use crate::core::grouper::build_process_groups;
use crate::core::ports::scan_listening_tcp_ports;
use crate::core::process::ProcessScanner;
use crate::core::types::SystemSnapshot;
use crate::core::whitelist::annotate_protection_and_risks;
use crate::core::win_util::is_process_elevated;
use std::collections::VecDeque;

const HISTORY_LEN: usize = 60;

pub struct SystemCollector {
    proc_scanner: ProcessScanner,
    gpu_monitor: GpuMonitor,
    ram_history: VecDeque<f32>,
    vram_history: VecDeque<f32>,
    is_elevated: bool,
    cached_sys_disk_free: u64,
    disk_tick: u32,
}

impl SystemCollector {
    pub fn new() -> Self {
        Self {
            proc_scanner: ProcessScanner::new(),
            gpu_monitor: GpuMonitor::new(),
            ram_history: VecDeque::with_capacity(HISTORY_LEN),
            vram_history: VecDeque::with_capacity(HISTORY_LEN),
            is_elevated: is_process_elevated(),
            cached_sys_disk_free: ProcessScanner::query_system_drive_free_bytes(),
            disk_tick: 0,
        }
    }

    /// Captures a new snapshot.
    /// - `full_scan = false` (window hidden in tray): ultra-light global RAM/Commit/CPU + passive GPU check (~0.1% CPU).
    /// - `full_scan = true` (window visible OR alert threshold breached): full process tree, PEB cmdline/CWD,
    ///   per-process VRAM, listening TCP ports, leak velocity, whitelist/risk tags, and Agent smart grouping.
    pub fn collect(&mut self, cfg: &AppConfig, full_scan: bool) -> SystemSnapshot {
        let (ram_used, ram_total, ram_pct, commit_used, commit_total, commit_pct) =
            ProcessScanner::sample_memory_and_commit();
        let (cpu_pct, sys_total_delta) = self.proc_scanner.sample_system_cpu();

        if self.disk_tick % 15 == 0 {
            self.cached_sys_disk_free = ProcessScanner::query_system_drive_free_bytes();
        }
        self.disk_tick = self.disk_tick.wrapping_add(1);

        let (gpus, vram_by_pid) = self
            .gpu_monitor
            .sample(full_scan, cfg.safety.avoid_dgpu_wake);

        let primary_vram_pct = gpus
            .iter()
            .find(|g| g.is_dedicated)
            .or_else(|| gpus.first())
            .map(|g| g.vram_pct())
            .unwrap_or(0.0);

        push_bounded(&mut self.ram_history, ram_pct, HISTORY_LEN);
        push_bounded(&mut self.vram_history, primary_vram_pct, HISTORY_LEN);

        // Auto-promote to full scan if RAM, Commit Charge, or VRAM crosses alert threshold.
        let threshold_breached = cfg.alert.enabled
            && (ram_pct >= cfg.alert.ram_threshold_pct as f32
                || commit_pct >= 90.0
                || primary_vram_pct >= cfg.alert.vram_threshold_pct as f32);
        let do_full = full_scan || threshold_breached;

        let (processes, groups, port_bindings, inaccessible_high_ram_count) = if do_full {
            let (bindings, ports_by_pid) = scan_listening_tcp_ports();
            let mut procs = self
                .proc_scanner
                .scan_processes(true, sys_total_delta, &vram_by_pid, &ports_by_pid);
            annotate_protection_and_risks(&mut procs, &cfg.whitelist);
            let inaccessible_high = procs
                .iter()
                .filter(|p| p.is_elevated_inaccessible && p.ram_bytes >= 150 * 1024 * 1024)
                .count();
            let groups = build_process_groups(&procs, cfg);
            (procs, groups, bindings, inaccessible_high)
        } else {
            self.proc_scanner.clear_caches_for_idle();
            (Vec::new(), Vec::new(), Vec::new(), 0)
        };

        SystemSnapshot {
            captured_epoch_ms: chrono::Utc::now().timestamp_millis(),
            ram_used_bytes: ram_used,
            ram_total_bytes: ram_total,
            ram_pct,
            commit_used_bytes: commit_used,
            commit_total_bytes: commit_total,
            commit_pct,
            sys_disk_free_bytes: self.cached_sys_disk_free,
            cpu_pct,
            gpus,
            processes,
            groups,
            port_bindings,
            ram_history: self.ram_history.clone(),
            vram_history: self.vram_history.clone(),
            is_running_elevated: self.is_elevated,
            inaccessible_high_ram_count,
            full_scan: do_full,
        }
    }
}

fn push_bounded(q: &mut VecDeque<f32>, val: f32, max_len: usize) {
    if q.len() >= max_len {
        q.pop_front();
    }
    q.push_back(val);
}
