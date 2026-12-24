#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod config;
mod core;
mod i18n;
mod tray_hotkey;
mod ui;
#[cfg(test)]
mod stress_tests;

use crate::core::win_util::acquire_single_instance;
use crate::ui::app::ClearRootApp;

fn main() -> eframe::Result<()> {
    let args: Vec<String> = std::env::args().collect();

    // Headless self-diagnostic mode for real-machine CI/stress inspection (writes JSON and exits).
    if let Some(pos) = args.iter().position(|a| a == "--diagnostic-out") {
        if let Some(out_path) = args.get(pos + 1) {
            run_headless_diagnostic(out_path);
            return Ok(());
        }
    }

    let start_minimized = args.iter().any(|a| a == "--minimized");
    let elevated_relaunch = args.iter().any(|a| a == "--elevated-relaunch");

    let _single_instance = match acquire_single_instance(elevated_relaunch) {
        Some(guard) => guard,
        None => {
            // Existing instance has already been woken up to show its panel.
            return Ok(());
        }
    };

    // First-principles hybrid-GPU & low-RAM guard:
    // Using lightweight OpenGL (`glow`) without NvOptimusEnablement keeps rendering on the
    // integrated GPU (~0 MB discrete RTX VRAM, ~0 dGPU wakeups) and slashes ~300 MB of wgpu/Vulkan RAM!
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("ClearRoot")
            .with_inner_size([860.0, 580.0])
            .with_min_inner_size([720.0, 460.0])
            .with_resizable(true)
            .with_visible(!start_minimized),
        ..Default::default()
    };

    eframe::run_native(
        "ClearRoot",
        options,
        Box::new(move |cc| Ok(Box::new(ClearRootApp::new(cc, start_minimized, elevated_relaunch)))),
    )
}

fn run_headless_diagnostic(out_path: &str) {
    use crate::config::AppConfig;
    use crate::core::collector::SystemCollector;
    use std::time::Instant;

    let cfg = AppConfig::default();
    let mut collector = SystemCollector::new();
    let t0 = Instant::now();
    let _light = collector.collect(&cfg, false);
    let light_ms = t0.elapsed().as_secs_f64() * 1000.0;

    std::thread::sleep(std::time::Duration::from_millis(300));
    let t1 = Instant::now();
    let snap = collector.collect(&cfg, true);
    let full_ms = t1.elapsed().as_secs_f64() * 1000.0;

    // Measure our own live Working Set RAM.
    let self_pid = std::process::id();
    let self_ram_bytes = snap
        .processes
        .iter()
        .find(|p| p.key.pid == self_pid)
        .map(|p| p.ram_bytes)
        .unwrap_or(0);

    let report = serde_json::json!({
        "self_pid": self_pid,
        "self_ram_mb": (self_ram_bytes as f64) / (1024.0 * 1024.0),
        "light_scan_ms": light_ms,
        "full_scan_ms": full_ms,
        "ram_used_gb": (snap.ram_used_bytes as f64) / (1024.0 * 1024.0 * 1024.0),
        "ram_total_gb": (snap.ram_total_bytes as f64) / (1024.0 * 1024.0 * 1024.0),
        "ram_pct": snap.ram_pct,
        "commit_pct": snap.commit_pct,
        "sys_disk_free_gb": (snap.sys_disk_free_bytes as f64) / (1024.0 * 1024.0 * 1024.0),
        "process_count": snap.processes.len(),
        "group_count": snap.groups.len(),
        "listening_ports_count": snap.port_bindings.len(),
        "gpus": snap.gpus.iter().map(|g| serde_json::json!({
            "name": g.name,
            "is_dedicated": g.is_dedicated,
            "is_sleeping": g.is_sleeping,
            "util_pct": g.util_pct,
            "vram_used_mb": g.vram_used_bytes / (1024 * 1024),
            "vram_total_mb": g.vram_total_bytes / (1024 * 1024),
            "temp_c": g.temp_c,
            "backend": g.backend,
        })).collect::<Vec<_>>(),
        "top_5_groups": snap.groups.iter().take(5).map(|g| serde_json::json!({
            "name": g.display_name,
            "procs": g.processes.len(),
            "orphans": g.orphan_count,
            "ram_mb": g.total_ram_bytes / (1024 * 1024),
            "vram_mb": g.total_vram_bytes / (1024 * 1024),
            "ports": g.listening_ports,
            "reasons": g.reason_badges,
        })).collect::<Vec<_>>(),
    });
    let _ = std::fs::write(out_path, serde_json::to_string_pretty(&report).unwrap_or_default());
}
