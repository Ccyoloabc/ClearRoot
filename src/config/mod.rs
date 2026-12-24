use crate::core::win_util::atomic_replace_file;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Language {
    ZhCn,
    EnUs,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ThemeMode {
    Dark,
    Light,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HotkeyConfig {
    pub ctrl: bool,
    pub shift: bool,
    pub alt: bool,
    pub win: bool,
    /// Windows Virtual-Key code (e.g., 0x4D = 'M').
    pub vk_code: u32,
    pub key_label: String,
}

impl Default for HotkeyConfig {
    fn default() -> Self {
        Self {
            ctrl: true,
            shift: true,
            alt: false,
            win: false,
            vk_code: 0x4D, // 'M'
            key_label: "M".to_string(),
        }
    }
}

impl HotkeyConfig {
    pub fn display_string(&self) -> String {
        let mut parts = Vec::new();
        if self.ctrl {
            parts.push("Ctrl");
        }
        if self.alt {
            parts.push("Alt");
        }
        if self.shift {
            parts.push("Shift");
        }
        if self.win {
            parts.push("Win");
        }
        parts.push(self.key_label.as_str());
        parts.join("+")
    }

    pub fn has_modifier(&self) -> bool {
        self.ctrl || self.shift || self.alt || self.win
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlertConfig {
    pub enabled: bool,
    pub ram_threshold_pct: u8,
    pub vram_threshold_pct: u8,
    pub debounce_secs: u64,
    pub cooldown_secs: u64,
    pub dnd_fullscreen: bool,
}

impl Default for AlertConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            ram_threshold_pct: 85,
            vram_threshold_pct: 85,
            debounce_secs: 5,
            cooldown_secs: 120,
            dnd_fullscreen: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SafetyConfig {
    pub graceful_timeout_ms: u64,
    pub default_force_kill: bool,
    pub trim_cooldown_secs: u64,
    pub elevate_priority: bool,
    pub avoid_dgpu_wake: bool,
}

impl Default for SafetyConfig {
    fn default() -> Self {
        Self {
            graceful_timeout_ms: 1500,
            default_force_kill: false,
            trim_cooldown_secs: 30,
            elevate_priority: true,
            avoid_dgpu_wake: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WhitelistEntry {
    pub pattern: String,
    pub note: String,
    pub enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomAgentRule {
    pub name: String,
    /// Substring matched case-insensitively against process name, exe path, cmdline, or cwd.
    pub match_keyword: String,
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BuiltinRuleToggles {
    pub node_mcp_workers: bool,
    pub python_agent_workers: bool,
    pub headless_browsers: bool,
    pub ai_ides_and_clis: bool,
    pub local_llm_engines: bool,
}

impl Default for BuiltinRuleToggles {
    fn default() -> Self {
        Self {
            node_mcp_workers: true,
            python_agent_workers: true,
            headless_browsers: true,
            ai_ides_and_clis: true,
            local_llm_engines: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppConfig {
    pub language: Language,
    pub theme: ThemeMode,
    pub hotkey: HotkeyConfig,
    pub alert: AlertConfig,
    pub safety: SafetyConfig,
    pub builtin_rules: BuiltinRuleToggles,
    pub whitelist: Vec<WhitelistEntry>,
    pub custom_agent_rules: Vec<CustomAgentRule>,
    pub autostart: bool,
    pub first_run_completed: bool,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            language: Language::ZhCn,
            theme: ThemeMode::Dark,
            hotkey: HotkeyConfig::default(),
            alert: AlertConfig::default(),
            safety: SafetyConfig::default(),
            builtin_rules: BuiltinRuleToggles::default(),
            whitelist: vec![
                WhitelistEntry {
                    pattern: "antigravity.exe".to_string(),
                    note: "Antigravity IDE".to_string(),
                    enabled: true,
                },
                WhitelistEntry {
                    pattern: "code.exe".to_string(),
                    note: "VS Code".to_string(),
                    enabled: true,
                },
                WhitelistEntry {
                    pattern: "cursor.exe".to_string(),
                    note: "Cursor IDE".to_string(),
                    enabled: true,
                },
                WhitelistEntry {
                    pattern: "wechat.exe".to_string(),
                    note: "WeChat".to_string(),
                    enabled: false,
                },
            ],
            custom_agent_rules: vec![
                CustomAgentRule {
                    name: "OpenClaw Agent".to_string(),
                    match_keyword: "openclaw".to_string(),
                    enabled: true,
                },
            ],
            autostart: false,
            first_run_completed: false,
        }
    }
}

pub struct ConfigStore {
    pub path: PathBuf,
    pub is_portable: bool,
    pub recovered_from_corrupt: Option<String>,
}

impl ConfigStore {
    pub fn resolve() -> Self {
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                let marker = dir.join("portable");
                let local_cfg = dir.join("clearroot.toml");
                if marker.exists() || local_cfg.exists() {
                    return Self {
                        path: local_cfg,
                        is_portable: true,
                        recovered_from_corrupt: None,
                    };
                }
            }
        }

        let base = dirs::config_dir().unwrap_or_else(|| PathBuf::from("."));
        let path = base.join("ClearRoot").join("config.toml");
        Self {
            path,
            is_portable: false,
            recovered_from_corrupt: None,
        }
    }

    pub fn load(&mut self) -> AppConfig {
        if !self.path.exists() {
            let cfg = AppConfig::default();
            let _ = self.save(&cfg);
            return cfg;
        }

        match fs::read_to_string(&self.path) {
            Ok(raw) => match toml::from_str::<AppConfig>(&raw) {
                Ok(mut cfg) => {
                    // Clamp thresholds defensively in case user edited file manually.
                    cfg.alert.ram_threshold_pct = cfg.alert.ram_threshold_pct.clamp(50, 98);
                    cfg.alert.vram_threshold_pct = cfg.alert.vram_threshold_pct.clamp(50, 98);
                    cfg.alert.debounce_secs = cfg.alert.debounce_secs.clamp(2, 60);
                    cfg.alert.cooldown_secs = cfg.alert.cooldown_secs.clamp(30, 3600);
                    cfg.safety.graceful_timeout_ms = cfg.safety.graceful_timeout_ms.clamp(300, 10000);
                    cfg.safety.trim_cooldown_secs = cfg.safety.trim_cooldown_secs.clamp(10, 600);
                    cfg
                }
                Err(err) => {
                    self.backup_corrupt(&err.to_string());
                    let cfg = AppConfig::default();
                    let _ = self.save(&cfg);
                    cfg
                }
            },
            Err(err) => {
                self.recovered_from_corrupt = Some(err.to_string());
                AppConfig::default()
            }
        }
    }

    fn backup_corrupt(&mut self, reason: &str) {
        let ts = chrono::Local::now().format("%Y%m%d_%H%M%S");
        let backup = self
            .path
            .with_extension(format!("toml.broken.{}", ts));
        let _ = fs::rename(&self.path, &backup);
        self.recovered_from_corrupt = Some(format!(
            "{} -> {}",
            reason,
            backup.file_name().and_then(|s| s.to_str()).unwrap_or("backup")
        ));
    }

    /// Atomic config save: write temporary file then replace target so crashes never corrupt state.
    pub fn save(&self, cfg: &AppConfig) -> Result<(), String> {
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let serialized = toml::to_string_pretty(cfg).map_err(|e| e.to_string())?;
        let tmp_path = self.path.with_extension("toml.tmp");
        fs::write(&tmp_path, serialized).map_err(|e| e.to_string())?;
        atomic_replace_file(&tmp_path, &self.path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hotkey_display_formats_cleanly() {
        let hk = HotkeyConfig::default();
        assert_eq!(hk.display_string(), "Ctrl+Shift+M");
        assert!(hk.has_modifier());
    }

    #[test]
    fn config_roundtrip_toml() {
        let cfg = AppConfig::default();
        let s = toml::to_string_pretty(&cfg).expect("serialize");
        let parsed: AppConfig = toml::from_str(&s).expect("deserialize");
        assert_eq!(parsed.hotkey, cfg.hotkey);
        assert_eq!(parsed.alert.ram_threshold_pct, 85);
    }
}
