use crate::core::ports::PortBinding;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;

/// Unique process identity that guards against Windows PID reuse races.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ProcessKey {
    pub pid: u32,
    /// Windows FILETIME 100-ns ticks since 1601-01-01; 0 if unreadable.
    pub creation_time: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProtectionLevel {
    /// Can be terminated normally.
    None,
    /// User whitelist / protected app — skipped by group-kill unless unlocked.
    UserProtected,
    /// OS critical / ClearRoot itself — impossible to terminate.
    SystemHardLocked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RiskTag {
    /// Editor, IDE, or office app that may have unsaved work.
    UnsavedWorkRisk,
    /// Database or persistent state engine.
    DatabaseRisk,
    /// Hosted by Windows Service Control Manager; may respawn automatically.
    ServiceAutoRespawn,
    /// Elevated process that requires Administrator permission to inspect/kill.
    RequiresAdmin,
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct ProcessInfo {
    pub key: ProcessKey,
    pub ppid: u32,
    pub name: String,
    pub exe_path: Option<String>,
    pub cmdline: Option<String>,
    pub cwd: Option<String>,
    pub ram_bytes: u64,
    pub private_bytes: u64,
    /// Estimated memory growth velocity in bytes/sec (positive = growing, catches leaks early).
    pub ram_delta_bytes_per_sec: i64,
    pub vram_bytes: u64,
    pub cpu_pct: f32,
    pub listening_ports: Vec<u16>,
    pub has_visible_window: bool,
    pub is_foreground: bool,
    pub is_elevated_inaccessible: bool,
    pub is_service_hosted: bool,
    pub protection: ProtectionLevel,
    pub risks: Vec<RiskTag>,
    /// True if parent PID no longer exists (or was reused by a newer process).
    pub is_orphan: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum GroupCategory {
    AgentToolchain,
    HeadlessBrowser,
    AiIdeOrClient,
    LocalLlmOrGpu,
    WslVirtualMachine,
    GeneralApp,
    SystemProtected,
}

#[derive(Debug, Clone)]
pub struct ProcessGroup {
    pub id: String,
    pub display_name: String,
    pub category: GroupCategory,
    /// Human-readable reasons explaining why these processes were grouped together.
    pub reason_badges: Vec<String>,
    pub processes: Vec<ProcessInfo>,
    pub orphan_count: usize,
    pub total_ram_bytes: u64,
    pub total_vram_bytes: u64,
    pub ram_growth_bytes_per_sec: i64,
    pub listening_ports: Vec<u16>,
    pub protected_count: usize,
    pub hard_locked_count: usize,
    pub killable_count: usize,
    pub killable_ram_bytes: u64,
    pub has_unsaved_risk: bool,
    pub has_service_respawn_risk: bool,
    pub has_admin_inaccessible: bool,
    pub is_wsl_vm: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GpuVendor {
    Nvidia,
    Amd,
    Intel,
    Other,
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct GpuAdapterSnapshot {
    pub name: String,
    pub vendor: GpuVendor,
    pub is_dedicated: bool,
    /// True when the dGPU is sleeping (D3) so we intentionally skip NVML polling to save battery.
    pub is_sleeping: bool,
    pub util_pct: Option<f32>,
    pub vram_used_bytes: u64,
    pub vram_total_bytes: u64,
    pub temp_c: Option<u32>,
    pub backend: String,
}

impl GpuAdapterSnapshot {
    pub fn vram_pct(&self) -> f32 {
        if self.vram_total_bytes == 0 {
            0.0
        } else {
            (self.vram_used_bytes as f64 / self.vram_total_bytes as f64 * 100.0) as f32
        }
    }
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct SystemSnapshot {
    pub captured_epoch_ms: i64,
    pub ram_used_bytes: u64,
    pub ram_total_bytes: u64,
    pub ram_pct: f32,
    /// Windows Commit Charge (RAM + Pagefile) — catches imminent OOM even when physical RAM looks <85%.
    pub commit_used_bytes: u64,
    pub commit_total_bytes: u64,
    pub commit_pct: f32,
    /// System drive (C:\) free bytes — warns when < 5 GB threatens pagefile expansion.
    pub sys_disk_free_bytes: u64,
    pub cpu_pct: f32,
    pub gpus: Vec<GpuAdapterSnapshot>,
    pub processes: Vec<ProcessInfo>,
    pub groups: Vec<ProcessGroup>,
    pub port_bindings: Vec<PortBinding>,
    pub ram_history: VecDeque<f32>,
    pub vram_history: VecDeque<f32>,
    pub is_running_elevated: bool,
    pub inaccessible_high_ram_count: usize,
    pub full_scan: bool,
}

impl Default for SystemSnapshot {
    fn default() -> Self {
        Self {
            captured_epoch_ms: 0,
            ram_used_bytes: 0,
            ram_total_bytes: 0,
            ram_pct: 0.0,
            commit_used_bytes: 0,
            commit_total_bytes: 0,
            commit_pct: 0.0,
            sys_disk_free_bytes: u64::MAX,
            cpu_pct: 0.0,
            gpus: Vec::new(),
            processes: Vec::new(),
            groups: Vec::new(),
            port_bindings: Vec::new(),
            ram_history: VecDeque::with_capacity(60),
            vram_history: VecDeque::with_capacity(60),
            is_running_elevated: false,
            inaccessible_high_ram_count: 0,
            full_scan: false,
        }
    }
}

impl SystemSnapshot {
    /// Returns the primary dedicated GPU if available, otherwise the first GPU with VRAM.
    pub fn primary_gpu(&self) -> Option<&GpuAdapterSnapshot> {
        self.gpus
            .iter()
            .find(|g| g.is_dedicated)
            .or_else(|| self.gpus.first())
    }

    pub fn primary_vram_pct(&self) -> f32 {
        self.primary_gpu().map(|g| g.vram_pct()).unwrap_or(0.0)
    }
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct KillOutcome {
    pub requested: usize,
    pub terminated_gracefully: usize,
    pub terminated_forcefully: usize,
    pub skipped_protected: usize,
    pub skipped_pid_reused: usize,
    pub failed_access_denied: usize,
    pub failed_other: usize,
    pub estimated_freed_bytes: u64,
    pub service_respawn_warning: bool,
    pub terminated_keys: Vec<ProcessKey>,
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct TrimOutcome {
    pub trimmed_processes: usize,
    pub skipped_active_or_protected: usize,
    pub estimated_reclaimed_bytes: u64,
    pub cooldown_remaining_secs: u64,
}

pub fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{:.2} GB", b / GB)
    } else if b >= MB {
        format!("{:.0} MB", b / MB)
    } else if b >= KB {
        format!("{:.0} KB", b / KB)
    } else {
        format!("{} B", bytes)
    }
}
