use crate::config::WhitelistEntry;
use crate::core::types::{ProcessInfo, ProtectionLevel, RiskTag};
use crate::core::win_util::system_root_dir;

/// Core Windows / session / desktop processes that ClearRoot will NEVER terminate under any circumstance.
const SYSTEM_HARD_LOCKED_EXES: &[&str] = &[
    "system",
    "registry",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "services.exe",
    "lsass.exe",
    "lsaiso.exe",
    "svchost.exe",
    "winlogon.exe",
    "fontdrvhost.exe",
    "dwm.exe",
    "sihost.exe",
    "explorer.exe",
    "ctfmon.exe",
    "taskhostw.exe",
    "runtimebroker.exe",
    "shellexperiencehost.exe",
    "startmenuexperiencehost.exe",
    "textinputhost.exe",
    "audiodg.exe",
    "spoolsv.exe",
    "wudfhost.exe",
    "conhost.exe",
    "msmpeng.exe",
    "nissrv.exe",
    "securityhealthservice.exe",
    "searchindexer.exe",
    "clearroot.exe",
];

const UNSAVED_WORK_EXES: &[&str] = &[
    "code.exe",
    "cursor.exe",
    "antigravity.exe",
    "windsurf.exe",
    "devenv.exe",
    "idea64.exe",
    "pycharm64.exe",
    "winword.exe",
    "excel.exe",
    "powerpnt.exe",
    "wps.exe",
    "notepad.exe",
    "notepad++.exe",
    "obsidian.exe",
    "typora.exe",
    "photoshop.exe",
    "premiere pro.exe",
    "blender.exe",
];

const DATABASE_EXES: &[&str] = &[
    "postgres.exe",
    "mysqld.exe",
    "mongod.exe",
    "redis-server.exe",
    "sqlservr.exe",
    "qdrant.exe",
];

/// Shared single-source-of-truth whitelist matcher used by scanner, UI live counter, and Unprotect button.
pub fn whitelist_entry_matches_proc(entry: &WhitelistEntry, p: &ProcessInfo) -> bool {
    let pat = entry.pattern.trim().to_lowercase();
    if pat.is_empty() {
        return false;
    }
    let lower_name = p.name.to_lowercase();
    // If pattern ends with `.exe`, match strictly on process image name to avoid matching child cmdlines!
    if pat.ends_with(".exe") {
        return lower_name == pat;
    }
    let lower_path = p.exe_path.as_deref().unwrap_or("").to_lowercase();
    let lower_cmd = p.cmdline.as_deref().unwrap_or("").to_lowercase();
    lower_name.contains(&pat) || lower_path.contains(&pat) || lower_cmd.contains(&pat)
}

/// Fast check used by both scanner annotation and Stage 2A post-freeze child catch-up.
pub fn is_system_hard_locked_name(name: &str) -> bool {
    let lower = name.to_lowercase();
    SYSTEM_HARD_LOCKED_EXES.iter().any(|&sys| lower == sys)
}

/// Applies hard OS protection, user whitelist protection, and risk tags to every scanned process.
pub fn annotate_protection_and_risks(
    processes: &mut [ProcessInfo],
    whitelist: &[WhitelistEntry],
) {
    let self_pid = std::process::id();
    let driver_store = system_root_dir()
        .join("system32")
        .join("driverstore")
        .to_string_lossy()
        .to_lowercase();

    for p in processes.iter_mut() {
        let lower_name = p.name.to_lowercase();
        let lower_path = p.exe_path.as_deref().unwrap_or("").to_lowercase();

        if p.key.pid <= 4
            || p.key.pid == self_pid
            || SYSTEM_HARD_LOCKED_EXES.iter().any(|&sys| lower_name == sys)
            || (!driver_store.is_empty() && lower_path.starts_with(&driver_store))
        {
            p.protection = ProtectionLevel::SystemHardLocked;
        } else if whitelist
            .iter()
            .any(|e| e.enabled && whitelist_entry_matches_proc(e, p))
        {
            p.protection = ProtectionLevel::UserProtected;
        } else {
            p.protection = ProtectionLevel::None;
        }

        p.risks.clear();
        if UNSAVED_WORK_EXES.iter().any(|&e| lower_name == e) {
            p.risks.push(RiskTag::UnsavedWorkRisk);
        }
        if DATABASE_EXES.iter().any(|&e| lower_name == e) {
            p.risks.push(RiskTag::DatabaseRisk);
        }
        if p.is_service_hosted {
            p.risks.push(RiskTag::ServiceAutoRespawn);
        }
        if p.is_elevated_inaccessible {
            p.risks.push(RiskTag::RequiresAdmin);
        }
    }
}

/// Strictly distinguishes automated/headless Agent browsers from the user's daily browser.
/// Explicitly excludes standard daily Chrome/Edge/Brave default profiles so normal browsing is NEVER grouped as an Agent!
pub fn is_headless_or_agent_browser(p: &ProcessInfo) -> bool {
    let lower_name = p.name.to_lowercase();
    let is_browser = matches!(
        lower_name.as_str(),
        "chrome.exe" | "msedge.exe" | "chromium.exe" | "brave.exe" | "firefox.exe" | "chrome-headless-shell.exe"
    );
    if !is_browser {
        return false;
    }
    if lower_name == "chrome-headless-shell.exe" {
        return true;
    }
    let cmd = p.cmdline.as_deref().unwrap_or("").to_lowercase();
    if cmd.is_empty() {
        return false;
    }
    // Never classify a user's default browser profile as an Agent browser.
    if cmd.contains(r"\google\chrome\user data")
        || cmd.contains(r"\microsoft\edge\user data")
        || cmd.contains(r"\bravesoftware\brave-browser\user data")
    {
        return false;
    }
    let lower_exe = p.exe_path.as_deref().unwrap_or("").to_lowercase();
    cmd.contains(" --headless")
        || cmd.contains("--headless=")
        || cmd.contains("--enable-automation")
        || lower_exe.contains("ms-playwright")
        || lower_exe.contains("puppeteer")
        || cmd.contains("browser_sandbox")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::types::ProcessKey;

    fn dummy_proc(name: &str, exe: Option<&str>, cmd: Option<&str>) -> ProcessInfo {
        ProcessInfo {
            key: ProcessKey { pid: 9999, creation_time: 100 },
            ppid: 1,
            name: name.into(),
            exe_path: exe.map(|s| s.into()),
            cmdline: cmd.map(|s| s.into()),
            cwd: None,
            ram_bytes: 100,
            private_bytes: 100,
            ram_delta_bytes_per_sec: 0,
            vram_bytes: 0,
            cpu_pct: 0.0,
            listening_ports: vec![],
            has_visible_window: false,
            is_foreground: false,
            is_elevated_inaccessible: false,
            is_service_hosted: false,
            protection: ProtectionLevel::None,
            risks: vec![],
            is_orphan: false,
        }
    }

    #[test]
    fn daily_chrome_and_debug_url_never_classified_as_headless_agent() {
        let daily = dummy_proc(
            "chrome.exe",
            Some(r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
            Some(r#""C:\Program Files\Google\Chrome\Application\chrome.exe" --profile-directory=Default https://playwright.dev"#),
        );
        assert!(!is_headless_or_agent_browser(&daily));

        let daily_debug = dummy_proc(
            "chrome.exe",
            Some(r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
            Some(r#""C:\Program Files\Google\Chrome\Application\chrome.exe" --user-data-dir="C:\Users\ExampleUser\AppData\Local\Google\Chrome\User Data" --remote-debugging-port=9222"#),
        );
        assert!(!is_headless_or_agent_browser(&daily_debug));

        let pw = dummy_proc(
            "chrome.exe",
            Some(r"C:\ms-playwright\chromium-1148\chrome-win\chrome.exe"),
            Some(r#""C:\ms-playwright\chromium-1148\chrome-win\chrome.exe" --headless --remote-debugging-port=9222"#),
        );
        assert!(is_headless_or_agent_browser(&pw));
    }

    #[test]
    fn core_windows_processes_are_hard_locked() {
        let mut procs = vec![
            dummy_proc("dwm.exe", None, None),
            dummy_proc("explorer.exe", None, None),
        ];
        annotate_protection_and_risks(&mut procs, &[]);
        assert_eq!(procs[0].protection, ProtectionLevel::SystemHardLocked);
        assert_eq!(procs[1].protection, ProtectionLevel::SystemHardLocked);
    }

    #[test]
    fn exe_whitelist_does_not_leak_to_child_cmdline() {
        let wl = vec![WhitelistEntry {
            pattern: "antigravity.exe".into(),
            note: "IDE".into(),
            enabled: true,
        }];
        let mut procs = vec![
            dummy_proc("antigravity.exe", None, None),
            dummy_proc("node.exe", None, Some(r"node.exe C:\Users\ExampleUser\.gemini\antigravity\mcp.js")),
        ];
        annotate_protection_and_risks(&mut procs, &wl);
        assert_eq!(procs[0].protection, ProtectionLevel::UserProtected);
        assert_eq!(procs[1].protection, ProtectionLevel::None);
    }
}
