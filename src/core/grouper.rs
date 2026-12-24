use crate::config::{AppConfig, Language};
use crate::core::types::{GroupCategory, ProcessGroup, ProcessInfo, ProtectionLevel, RiskTag};
use crate::core::whitelist::is_headless_or_agent_browser;
use crate::core::win_util::system_root_dir;
use std::collections::{BTreeMap, HashMap};
use std::path::Path;

struct Bucket {
    display_name: String,
    category: GroupCategory,
    reasons: Vec<String>,
    processes: Vec<ProcessInfo>,
}

/// Groups processes using a 3-layer explainable evidence chain:
/// 1. User-defined custom Agent keyword rules
/// 2. Specialized Agent / Headless Browser / Local LLM / Toolchain (Node/Python/MCP keyed by FULL canonical dir path!)
/// 3. True parent-child process tree root (for normal desktop apps)
pub fn build_process_groups(processes: &[ProcessInfo], cfg: &AppConfig) -> Vec<ProcessGroup> {
    let by_pid: HashMap<u32, &ProcessInfo> = processes.iter().map(|p| (p.key.pid, p)).collect();
    let mut buckets: BTreeMap<String, Bucket> = BTreeMap::new();

    for p in processes {
        let (group_id, display_name, category, reason) = classify_process(p, &by_pid, cfg);
        let entry = buckets.entry(group_id).or_insert_with(|| Bucket {
            display_name,
            category,
            reasons: Vec::new(),
            processes: Vec::new(),
        });
        if !reason.is_empty() && !entry.reasons.contains(&reason) && entry.reasons.len() < 4 {
            entry.reasons.push(reason);
        }
        entry.processes.push(p.clone());
    }

    let mut groups: Vec<ProcessGroup> = buckets
        .into_iter()
        .map(|(id, mut b)| {
            b.processes.sort_by(|a, c| {
                c.ram_bytes
                    .cmp(&a.ram_bytes)
                    .then_with(|| a.key.creation_time.cmp(&c.key.creation_time))
            });

            let orphan_count = b.processes.iter().filter(|p| p.is_orphan).count();
            let total_ram_bytes: u64 = b.processes.iter().map(|p| p.ram_bytes).sum();
            let total_vram_bytes: u64 = b.processes.iter().map(|p| p.vram_bytes).sum();
            let ram_growth_bytes_per_sec: i64 = b
                .processes
                .iter()
                .map(|p| p.ram_delta_bytes_per_sec)
                .fold(0i64, |acc, d| acc.saturating_add(d));
            let mut listening_ports: Vec<u16> = b
                .processes
                .iter()
                .flat_map(|p| p.listening_ports.iter().copied())
                .collect();
            listening_ports.sort_unstable();
            listening_ports.dedup();
            let is_wsl_vm = b.category == GroupCategory::WslVirtualMachine;

            let protected_count = b
                .processes
                .iter()
                .filter(|p| p.protection == ProtectionLevel::UserProtected)
                .count();
            let hard_locked_count = b
                .processes
                .iter()
                .filter(|p| p.protection == ProtectionLevel::SystemHardLocked)
                .count();
            let killable_count = b
                .processes
                .iter()
                .filter(|p| p.protection == ProtectionLevel::None)
                .count();
            let killable_ram_bytes: u64 = b
                .processes
                .iter()
                .filter(|p| p.protection == ProtectionLevel::None)
                .map(|p| p.ram_bytes)
                .sum();

            let has_unsaved_risk = b
                .processes
                .iter()
                .any(|p| p.risks.contains(&RiskTag::UnsavedWorkRisk) || p.risks.contains(&RiskTag::DatabaseRisk));
            let has_service_respawn_risk = b
                .processes
                .iter()
                .any(|p| p.risks.contains(&RiskTag::ServiceAutoRespawn));
            let has_admin_inaccessible = b.processes.iter().any(|p| p.is_elevated_inaccessible);

            ProcessGroup {
                id,
                display_name: b.display_name,
                category: b.category,
                reason_badges: b.reasons,
                processes: b.processes,
                orphan_count,
                total_ram_bytes,
                total_vram_bytes,
                ram_growth_bytes_per_sec,
                listening_ports,
                protected_count,
                hard_locked_count,
                killable_count,
                killable_ram_bytes,
                has_unsaved_risk,
                has_service_respawn_risk,
                has_admin_inaccessible,
                is_wsl_vm,
            }
        })
        .collect();

    // Always place SystemProtected at the bottom so actionable user/Agent hogs appear first!
    groups.sort_by(|a, b| {
        let sys_a = a.category == GroupCategory::SystemProtected;
        let sys_b = b.category == GroupCategory::SystemProtected;
        sys_a.cmp(&sys_b).then_with(|| {
            let spike_a = if a.ram_growth_bytes_per_sec > 20 * 1024 * 1024 {
                a.ram_growth_bytes_per_sec as u64 * 10
            } else {
                0
            };
            let spike_b = if b.ram_growth_bytes_per_sec > 20 * 1024 * 1024 {
                b.ram_growth_bytes_per_sec as u64 * 10
            } else {
                0
            };
            let score_a = a.total_ram_bytes.saturating_add(a.total_vram_bytes * 2).saturating_add(spike_a);
            let score_b = b.total_ram_bytes.saturating_add(b.total_vram_bytes * 2).saturating_add(spike_b);
            score_b.cmp(&score_a)
        })
    });

    groups
}

fn classify_process(
    p: &ProcessInfo,
    by_pid: &HashMap<u32, &ProcessInfo>,
    cfg: &AppConfig,
) -> (String, String, GroupCategory, String) {
    let zh = cfg.language == Language::ZhCn;
    let lower_name = p.name.to_lowercase();
    let lower_cmd = p.cmdline.as_deref().unwrap_or("").to_lowercase();
    let lower_path = p.exe_path.as_deref().unwrap_or("").to_lowercase();
    let lower_cwd = p.cwd.as_deref().unwrap_or("").to_lowercase();

    // Hard-locked Windows core processes grouped cleanly together.
    if p.protection == ProtectionLevel::SystemHardLocked {
        return (
            "sys:windows_core".into(),
            if zh { "Windows 系统核心".into() } else { "Windows System Core".into() },
            GroupCategory::SystemProtected,
            if zh { "系统硬锁保护".into() } else { "OS Hard-Locked".into() },
        );
    }

    // WSL2 / Docker memory pool (`vmmem` / `vmmemWSL`): never force-kill blindly.
    if matches!(
        lower_name.as_str(),
        "vmmem" | "vmmem.exe" | "vmmemwsl" | "vmmemwsl.exe"
    ) {
        return (
            "wsl:vmmem".into(),
            if zh { "WSL2 / Docker 虚拟内存池 (vmmem)".into() } else { "WSL2 / Docker VM Pool (vmmem)".into() },
            GroupCategory::WslVirtualMachine,
            if zh { "需用 wsl --shutdown 安全回收".into() } else { "Reclaim safely via wsl --shutdown".into() },
        );
    }

    // Layer 1: User-defined custom Agent keyword rules (never override protected IDEs/browsers unless user explicitly targets them).
    if p.protection == ProtectionLevel::None {
        for rule in &cfg.custom_agent_rules {
            if !rule.enabled {
                continue;
            }
            let kw = rule.match_keyword.trim().to_lowercase();
            if kw.is_empty() {
                continue;
            }
            if lower_name.contains(&kw)
                || lower_cmd.contains(&kw)
                || lower_path.contains(&kw)
                || lower_cwd.contains(&kw)
            {
                let reason = if zh {
                    format!("命中规则: {}", rule.match_keyword)
                } else {
                    format!("Rule: {}", rule.match_keyword)
                };
                return (
                    format!("custom:{}", rule.name.to_lowercase()),
                    format!("Agent · {}", rule.name),
                    GroupCategory::AgentToolchain,
                    reason,
                );
            }
        }
    }

    // Layer 2A: Headless / automated Agent browsers (STRICTLY separated from user's daily browser!).
    if cfg.builtin_rules.headless_browsers && is_headless_or_agent_browser(p) {
        let (key_id, label) = extract_profile_or_dir_identity(p)
            .unwrap_or_else(|| ("headless".into(), "headless".into()));
        let reason = if zh {
            "无头/调试自动化浏览器".into()
        } else {
            "Headless / automation browser".into()
        };
        return (
            format!("headless:{}", key_id),
            format!("Headless Browser ({})", label),
            GroupCategory::HeadlessBrowser,
            reason,
        );
    }

    // Layer 2B: Local LLM / AI inference engines (strict exe/module matching to avoid false positives).
    if cfg.builtin_rules.local_llm_engines
        && (lower_name.starts_with("ollama")
            || lower_name.starts_with("llama-server")
            || lower_name.starts_with("llama-cli")
            || lower_name.contains("lmstudio")
            || lower_cmd.contains("comfyui")
            || lower_cmd.contains("vllm.entrypoints")
            || lower_cmd.contains("uvicorn ") && lower_cmd.contains("llm"))
    {
        let label = friendly_app_stem(&p.name);
        return (
            format!("llm:{}", label.to_lowercase()),
            format!("AI / GPU · {}", label),
            GroupCategory::LocalLlmOrGpu,
            if zh { "本地模型/显存推理".into() } else { "Local AI / VRAM Engine".into() },
        );
    }

    // Check true tree root BEFORE splitting Node/Python so VS Code / Cursor / Antigravity
    // internal extension hosts stay cleanly inside their parent IDE group instead of being exposed!
    let root = find_meaningful_tree_root(p, by_pid);
    let root_name_l = root.name.to_lowercase();
    let hosted_by_protected_ide = root.key.pid != p.key.pid
        && matches!(
            root_name_l.as_str(),
            "code.exe" | "cursor.exe" | "antigravity.exe" | "windsurf.exe"
        );

    // Layer 2C: Node / MCP / Deno / Bun Agent workers grouped by FULL canonical directory path!
    if !hosted_by_protected_ide
        && cfg.builtin_rules.node_mcp_workers
        && matches!(
            lower_name.as_str(),
            "node.exe" | "npm.exe" | "npx.exe" | "pnpm.exe" | "bun.exe" | "deno.exe" | "uvx.exe"
        )
    {
        if lower_cmd.contains("mcp") || lower_cmd.contains("modelcontextprotocol") {
            let (key_id, label) = extract_project_dir_identity(p)
                .unwrap_or_else(|| ("mcp".into(), "MCP".into()));
            return (
                format!("mcp:{}", key_id),
                format!("MCP Server · {}", label),
                GroupCategory::AgentToolchain,
                if zh { format!("MCP 服务 · {}", label) } else { format!("MCP · {}", label) },
            );
        }
        if let Some((key_id, label)) = extract_project_dir_identity(p) {
            return (
                format!("node_dir:{}", key_id),
                format!("Node Worker · {}", label),
                GroupCategory::AgentToolchain,
                if zh { format!("同项目目录: {}", label) } else { format!("Shared dir: {}", label) },
            );
        }
    }

    // Layer 2D: Python Agent / automation workers grouped by FULL canonical directory path!
    if !hosted_by_protected_ide
        && cfg.builtin_rules.python_agent_workers
        && matches!(lower_name.as_str(), "python.exe" | "pythonw.exe" | "python3.exe" | "uv.exe")
    {
        if let Some((key_id, label)) = extract_project_dir_identity(p) {
            return (
                format!("py_dir:{}", key_id),
                format!("Python · {}", label),
                GroupCategory::AgentToolchain,
                if zh { format!("同工作目录: {}", label) } else { format!("Shared dir: {}", label) },
            );
        }
    }

    // Layer 2E: Known AI IDEs / Agent CLIs (strict exe name / executable path matching, never arbitrary URL/doc names).
    if cfg.builtin_rules.ai_ides_and_clis {
        for &(exe_stem, label) in &[
            ("antigravity", "Antigravity"),
            ("claude", "Claude Code"),
            ("codex", "Codex CLI"),
            ("cursor", "Cursor"),
            ("windsurf", "Windsurf"),
        ] {
            let stem_match = lower_name == format!("{}.exe", exe_stem)
                || root_name_l == format!("{}.exe", exe_stem)
                || lower_path.contains(&format!("\\{}\\", exe_stem));
            if stem_match {
                return (
                    format!("ai_app:{}", exe_stem),
                    label.into(),
                    GroupCategory::AiIdeOrClient,
                    if zh { "AI 工作台 / 客户端".into() } else { "AI IDE / Client".into() },
                );
            }
        }
    }

    // Layer 3: Group by meaningful parent-child process tree root.
    let stem = friendly_app_stem(&root.name);
    let reason = if root.key.pid != p.key.pid {
        if zh {
            format!("进程树根 PID {}", root.key.pid)
        } else {
            format!("Tree root PID {}", root.key.pid)
        }
    } else if p.is_orphan {
        if zh { "独立/孤儿进程".into() } else { "Standalone / orphan".into() }
    } else if zh {
        "按应用聚合".into()
    } else {
        "Grouped by app".into()
    };

    (
        format!("app:{}", stem.to_lowercase()),
        stem,
        GroupCategory::GeneralApp,
        reason,
    )
}

fn find_meaningful_tree_root<'a>(
    start: &'a ProcessInfo,
    by_pid: &HashMap<u32, &'a ProcessInfo>,
) -> &'a ProcessInfo {
    let mut cur = start;
    for _ in 0..12 {
        if cur.ppid == 0 || cur.ppid == 4 || cur.ppid == cur.key.pid {
            break;
        }
        let Some(&parent) = by_pid.get(&cur.ppid) else {
            break;
        };
        if parent.key.creation_time > 0
            && cur.key.creation_time > 0
            && parent.key.creation_time > cur.key.creation_time
        {
            break;
        }
        let pname = parent.name.to_lowercase();
        if matches!(
            pname.as_str(),
            "explorer.exe"
                | "services.exe"
                | "svchost.exe"
                | "wininit.exe"
                | "sihost.exe"
                | "cmd.exe"
                | "powershell.exe"
                | "pwsh.exe"
                | "windowsterminal.exe"
                | "wt.exe"
        ) {
            break;
        }
        cur = parent;
    }
    cur
}

/// Returns `(canonical_full_key, short_disambiguated_label)` so two projects both named `frontend`
/// in different directories NEVER collide into one kill group.
fn extract_project_dir_identity(p: &ProcessInfo) -> Option<(String, String)> {
    if let Some(cwd) = &p.cwd {
        let trimmed = cwd.trim_end_matches(['\\', '/']);
        if !trimmed.is_empty() && !is_generic_system_dir(trimmed) {
            return Some(format_dir_identity(Path::new(trimmed)));
        }
    }
    // Fallback: quoted-path-aware script scan in cmdline.
    if let Some(cmd) = &p.cmdline {
        for token in split_windows_tokens(cmd).into_iter().skip(1) {
            let clean = token.trim_matches('"');
            if clean.ends_with(".js")
                || clean.ends_with(".mjs")
                || clean.ends_with(".cjs")
                || clean.ends_with(".ts")
                || clean.ends_with(".py")
            {
                if let Some(parent) = Path::new(clean).parent() {
                    let s = parent.to_string_lossy();
                    if !s.is_empty() && !is_generic_system_dir(&s) {
                        return Some(format_dir_identity(parent));
                    }
                }
            }
        }
    }
    None
}

fn extract_profile_or_dir_identity(p: &ProcessInfo) -> Option<(String, String)> {
    if let Some(cmd) = &p.cmdline {
        for token in split_windows_tokens(cmd) {
            let clean_tok = token.trim_matches('"');
            if let Some(rest) = clean_tok.strip_prefix("--user-data-dir=") {
                let dir = rest.trim_matches('"').trim_end_matches(['\\', '/']);
                if !dir.is_empty() {
                    return Some(format_dir_identity(Path::new(dir)));
                }
            }
        }
    }
    extract_project_dir_identity(p)
}

fn format_dir_identity(path: &Path) -> (String, String) {
    let full_key = path.to_string_lossy().to_lowercase().replace('/', "\\");
    let leaf = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(&full_key);
    let parent_name = path
        .parent()
        .and_then(|p| p.file_name())
        .and_then(|s| s.to_str());
    let label = match parent_name {
        Some(par) if !par.is_empty() && !par.eq_ignore_ascii_case("users") => {
            format!("{}/{}", par, leaf)
        }
        _ => leaf.to_string(),
    };
    (full_key, label)
}

/// Splits a Windows command line respecting double-quoted paths with spaces.
fn split_windows_tokens(cmd: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    for ch in cmd.chars() {
        match ch {
            '"' => {
                in_quotes = !in_quotes;
                cur.push(ch);
            }
            c if c.is_whitespace() && !in_quotes => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            _ => cur.push(ch),
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// Dynamically detects OS / user-home / temp / drive-root directories so unrelated tools
/// launched from `%USERPROFILE%` or `Desktop` NEVER get merged together on any machine.
fn is_generic_system_dir(path: &str) -> bool {
    let norm = path.trim_end_matches(['\\', '/']).to_lowercase().replace('/', "\\");
    if norm.len() <= 2 && norm.ends_with(':') {
        return true; // Drive root like "c:" or "e:"
    }
    let sys_root = system_root_dir().to_string_lossy().to_lowercase().replace('/', "\\");
    if norm == sys_root
        || norm == format!(r"{}\system32", sys_root)
        || norm == format!(r"{}\syswow64", sys_root)
        || norm == r"c:\users\public"
    {
        return true;
    }
    if let Some(home) = dirs::home_dir() {
        let h = home.to_string_lossy().to_lowercase().replace('/', "\\");
        let h_trim = h.trim_end_matches('\\');
        if norm == h_trim
            || norm == format!(r"{}\desktop", h_trim)
            || norm == format!(r"{}\downloads", h_trim)
            || norm == format!(r"{}\documents", h_trim)
        {
            return true;
        }
    }
    let tmp = std::env::temp_dir()
        .to_string_lossy()
        .trim_end_matches(['\\', '/'])
        .to_lowercase()
        .replace('/', "\\");
    if !tmp.is_empty() && norm == tmp {
        return true;
    }
    false
}

fn friendly_app_stem(exe_name: &str) -> String {
    let stem = exe_name
        .strip_suffix(".exe")
        .or_else(|| exe_name.strip_suffix(".EXE"))
        .unwrap_or(exe_name);
    let mut chars = stem.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().collect::<String>() + chars.as_str(),
        None => exe_name.to_string(),
    }
}

/// Identifies clean root entrypoints inside a killed process list for One-Click Rollback.
/// Skips Chromium/Electron internal child processes so rollback only launches the healthy parent workbench.
pub fn pick_rollback_entrypoints(procs: &[ProcessInfo]) -> Vec<&ProcessInfo> {
    let pids_in_group: std::collections::HashSet<u32> = procs.iter().map(|p| p.key.pid).collect();
    let mut roots: Vec<&ProcessInfo> = procs
        .iter()
        .filter(|p| {
            let Some(exe) = &p.exe_path else {
                return false;
            };
            if exe.is_empty() {
                return false;
            }
            let cmd_l = p.cmdline.as_deref().unwrap_or("").to_lowercase();
            if cmd_l.contains("--type=renderer")
                || cmd_l.contains("--type=gpu-process")
                || cmd_l.contains("--type=utility")
                || cmd_l.contains("--type=crashpad-handler")
                || cmd_l.contains("--type=broker")
                || cmd_l.contains("--type=zygote")
            {
                return false;
            }
            !pids_in_group.contains(&p.ppid)
        })
        .collect();

    let mut seen = std::collections::HashSet::new();
    roots.retain(|p| {
        let sig = (
            p.exe_path.clone().unwrap_or_default().to_lowercase(),
            p.cmdline.clone().unwrap_or_default(),
        );
        seen.insert(sig)
    });

    roots.truncate(5);
    roots
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distinct_frontend_dirs_do_not_collide() {
        let (k1, l1) = format_dir_identity(Path::new(r"C:\work\projA\frontend"));
        let (k2, l2) = format_dir_identity(Path::new(r"D:\other\projB\frontend"));
        assert_ne!(k1, k2);
        assert_eq!(l1, "projA/frontend");
        assert_eq!(l2, "projB/frontend");
    }

    #[test]
    fn home_dir_is_detected_dynamically_as_generic() {
        if let Some(home) = dirs::home_dir() {
            assert!(is_generic_system_dir(&home.to_string_lossy()));
        }
        assert!(is_generic_system_dir(r"C:\"));
        assert!(!is_generic_system_dir(r"C:\Dev\MyProject"));
    }
}
