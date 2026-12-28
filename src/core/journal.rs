use crate::core::grouper::pick_rollback_entrypoints;
use crate::core::process::is_process_name_running;
use crate::core::types::{KillOutcome, ProcessInfo, ProcessKey, SystemSnapshot};
use crate::core::win_util::atomic_replace_file;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

const MAX_JOURNAL_ENTRIES: usize = 50;
const DETACHED_PROCESS: u32 = 0x00000008;
const CREATE_NEW_PROCESS_GROUP: u32 = 0x00000200;

static ENTRY_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RelaunchTarget {
    pub name: String,
    pub exe_path: String,
    /// Stored ALREADY REDACTED on disk so credentials/API keys are never written in plaintext!
    pub cmdline: Option<String>,
    pub cwd: Option<String>,
    #[serde(default)]
    pub has_redacted_secrets: bool,
    /// Computed once off the render thread when loading journal (never `stat()` per frame!).
    #[serde(skip)]
    pub detected_git_lock: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KillJournalEntry {
    pub id: String,
    pub timestamp_local: String,
    pub trigger_source: String,
    pub group_name: String,
    pub killed_count: usize,
    pub freed_bytes: u64,
    pub system_ram_pct_before: f32,
    pub system_vram_pct_before: f32,
    pub force_mode: bool,
    pub relaunch_targets: Vec<RelaunchTarget>,
    pub rolled_back: bool,
}

/// Zero-resident-RAM disk-backed ring journal for kill history & one-click workbench rollback.
pub struct KillJournalStore {
    path: PathBuf,
}

impl KillJournalStore {
    pub fn from_config_path(config_path: &Path) -> Self {
        let dir = config_path.parent().unwrap_or_else(|| Path::new("."));
        Self {
            path: dir.join("kill_journal.jsonl"),
        }
    }

    #[allow(dead_code)]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Appends a rescue/kill record to disk using ONLY actually-terminated processes (`outcome.terminated_keys`),
    /// redacting any secrets BEFORE writing to disk, and atomically replacing the ring file.
    pub fn record_kill(
        &self,
        trigger_source: &str,
        group_name: &str,
        targets: &[ProcessInfo],
        outcome: &KillOutcome,
        snapshot: &SystemSnapshot,
        force_mode: bool,
    ) -> Result<(), String> {
        let killed = outcome.terminated_gracefully + outcome.terminated_forcefully;
        if killed == 0 {
            return Ok(());
        }

        // H5: Only inspect actually-terminated processes so skipped protected parents aren't mistakenly recorded.
        let terminated_set: HashSet<ProcessKey> = outcome.terminated_keys.iter().copied().collect();
        let actually_killed: Vec<ProcessInfo> = targets
            .iter()
            .filter(|p| terminated_set.is_empty() || terminated_set.contains(&p.key))
            .cloned()
            .collect();

        let roots = pick_rollback_entrypoints(&actually_killed);
        let relaunch_targets: Vec<RelaunchTarget> = roots
            .into_iter()
            .filter_map(|p| {
                let exe = p.exe_path.clone()?;
                let (redacted_cmd, had_secrets) = match &p.cmdline {
                    Some(raw) => {
                        let (r, changed) = redact_cmdline_checked(raw);
                        (Some(r), changed)
                    }
                    None => (None, false),
                };
                Some(RelaunchTarget {
                    name: p.name.clone(),
                    exe_path: exe,
                    cmdline: redacted_cmd,
                    cwd: p.cwd.clone(),
                    has_redacted_secrets: had_secrets,
                    detected_git_lock: None,
                })
            })
            .collect();

        let now = chrono::Local::now();
        let seq = ENTRY_SEQ.fetch_add(1, Ordering::Relaxed);
        let entry = KillJournalEntry {
            id: format!("{}-{}", now.timestamp_millis(), seq),
            timestamp_local: now.format("%Y-%m-%d %H:%M:%S").to_string(),
            trigger_source: trigger_source.to_string(),
            group_name: group_name.to_string(),
            killed_count: killed,
            freed_bytes: outcome.estimated_freed_bytes,
            system_ram_pct_before: snapshot.ram_pct,
            system_vram_pct_before: snapshot.primary_vram_pct(),
            force_mode,
            relaunch_targets,
            rolled_back: false,
        };

        let mut entries = self.load_recent();
        entries.push(entry);
        if entries.len() > MAX_JOURNAL_ENTRIES {
            let drain_n = entries.len() - MAX_JOURNAL_ENTRIES;
            entries.drain(0..drain_n);
        }
        self.write_all(&entries)
    }

    /// Reads recent entries from disk (newest first) AND caches `.git/index.lock` presence once
    /// so UI frames perform zero filesystem `stat()` calls.
    pub fn load_recent_desc(&self) -> Vec<KillJournalEntry> {
        let mut v = self.load_recent();
        v.reverse();
        for entry in &mut v {
            for rt in &mut entry.relaunch_targets {
                rt.detected_git_lock = rt.cwd.as_deref().and_then(detect_git_index_lock);
            }
        }
        v
    }

    fn load_recent(&self) -> Vec<KillJournalEntry> {
        let Ok(content) = fs::read_to_string(&self.path) else {
            return Vec::new();
        };
        content
            .lines()
            .filter_map(|line| serde_json::from_str::<KillJournalEntry>(line).ok())
            .collect()
    }

    fn write_all(&self, entries: &[KillJournalEntry]) -> Result<(), String> {
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let mut buf = String::new();
        for e in entries {
            if let Ok(line) = serde_json::to_string(e) {
                buf.push_str(&line);
                buf.push('\n');
            }
        }
        let tmp = self.path.with_extension("jsonl.tmp");
        fs::write(&tmp, buf).map_err(|e| e.to_string())?;
        atomic_replace_file(&tmp, &self.path)
    }

    pub fn clear(&self) -> Result<(), String> {
        if self.path.exists() {
            fs::remove_file(&self.path).map_err(|e| e.to_string())?;
        }
        Ok(())
    }

    /// One-click rollback: relaunches ONLY the clean root entrypoint(s) of a killed group,
    /// with null stdio handles (preventing `EBADF` crashes under `windows_subsystem = "windows"`).
    pub fn rollback_entry(&self, entry_id: &str) -> Result<usize, String> {
        let mut entries = self.load_recent();
        let Some(entry) = entries.iter_mut().find(|e| e.id == entry_id) else {
            return Err("Journal entry not found".into());
        };
        if entry.relaunch_targets.is_empty() {
            return Err("No relaunchable root entrypoint recorded for this group".into());
        }

        let mut launched = 0usize;
        let mut last_err: Option<String> = None;

        for target in &entry.relaunch_targets {
            match spawn_detached_target(target) {
                Ok(_) => launched += 1,
                Err(e) => last_err = Some(e),
            }
        }

        if launched > 0 {
            entry.rolled_back = true;
            let _ = self.write_all(&entries);
            Ok(launched)
        } else {
            Err(last_err.unwrap_or_else(|| "Failed to relaunch target".into()))
        }
    }
}

fn spawn_detached_target(target: &RelaunchTarget) -> Result<(), String> {
    let exe_path = Path::new(&target.exe_path);
    if !exe_path.exists() {
        return Err(format!("Executable no longer exists: {}", target.exe_path));
    }

    let mut cmd = Command::new(exe_path);
    // If secrets were scrubbed for security, launch the clean executable without redacted `***` tokens.
    if !target.has_redacted_secrets {
        if let Some(raw_cmdline) = &target.cmdline {
            if let Some(args_tail) = strip_program_prefix(raw_cmdline, &target.exe_path) {
                if !args_tail.is_empty() {
                    cmd.raw_arg(args_tail);
                }
            }
        }
    }
    if let Some(cwd) = &target.cwd {
        let p = Path::new(cwd);
        if p.is_dir() {
            cmd.current_dir(p);
        }
    }
    // Critical (H5): Always redirect stdio to null when spawning detached from a GUI subsystem app!
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP);
    cmd.spawn().map(|_| ()).map_err(|e| e.to_string())
}

/// Strips argv[0] safely even for unquoted paths containing spaces (e.g. `C:\Program Files\App\app.exe --port 3000`).
fn strip_program_prefix<'a>(cmdline: &'a str, exe_path: &str) -> Option<&'a str> {
    let trimmed = cmdline.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix('"') {
        let end = rest.find('"')?;
        return Some(rest[end + 1..].trim_start());
    }
    // Check case-insensitive exact prefix match against known `exe_path` first (handles unquoted spaces!).
    if !exe_path.is_empty() && trimmed.len() >= exe_path.len() {
        if trimmed.is_char_boundary(exe_path.len())
            && trimmed[..exe_path.len()].eq_ignore_ascii_case(exe_path)
        {
            return Some(trimmed[exe_path.len()..].trim_start());
        }
    }
    // Fallback: look for `.exe ` boundary before splitting on whitespace.
    let lower = trimmed.to_lowercase();
    if let Some(idx) = lower.find(".exe ") {
        let end = idx + 4;
        if trimmed.is_char_boundary(end) {
            return Some(trimmed[end..].trim_start());
        }
    }
    match trimmed.find(char::is_whitespace) {
        Some(idx) => Some(trimmed[idx..].trim_start()),
        None => Some(""),
    }
}

/// Detects a stale `.git/index.lock` file in the recorded working directory (or its immediate parent repo).
pub fn detect_git_index_lock(cwd: &str) -> Option<PathBuf> {
    let mut cur = Some(Path::new(cwd));
    for _ in 0..4 {
        let dir = cur?;
        let lock = dir.join(".git").join("index.lock");
        if let Ok(meta) = fs::symlink_metadata(&lock) {
            if meta.file_type().is_file() {
                return Some(lock);
            }
        }
        cur = dir.parent();
    }
    None
}

/// Safely removes ONLY a verified, non-symlink, non-active `.git/index.lock` file.
pub fn remove_git_index_lock(lock_path: &Path) -> Result<(), String> {
    let is_lock_name = lock_path
        .file_name()
        .and_then(|s| s.to_str())
        .map(|s| s.eq_ignore_ascii_case("index.lock"))
        .unwrap_or(false);
    let in_dot_git = lock_path
        .parent()
        .and_then(|p| p.file_name())
        .and_then(|s| s.to_str())
        .map(|s| s.eq_ignore_ascii_case(".git"))
        .unwrap_or(false);
    if !is_lock_name || !in_dot_git {
        return Err("Refused: path is not a .git/index.lock file".into());
    }

    let meta = fs::symlink_metadata(lock_path).map_err(|e| e.to_string())?;
    if !meta.file_type().is_file() || meta.file_type().is_symlink() {
        return Err("Refused: target is a symlink or not a regular file".into());
    }
    if is_process_name_running("git.exe") {
        return Err("Refused: git.exe is currently running (deleting lock could corrupt index)".into());
    }
    if let Ok(modified) = meta.modified() {
        if let Ok(age) = modified.elapsed() {
            if age < Duration::from_secs(5) {
                return Err("Refused: index.lock was modified less than 5 seconds ago".into());
            }
        }
    }
    fs::remove_file(lock_path).map_err(|e| e.to_string())
}

/// Redacts API keys, tokens, passwords, Bearer headers, and credentialed URLs.
/// Returns `(redacted_string, did_redact)`.
pub fn redact_cmdline_checked(cmdline: &str) -> (String, bool) {
    let mut out = Vec::new();
    let mut mask_next = false;
    let mut changed = false;

    for tok in cmdline.split_whitespace() {
        if mask_next {
            out.push("***".to_string());
            mask_next = false;
            changed = true;
            continue;
        }
        let lower = tok.to_lowercase();
        if matches!(
            lower.as_str(),
            "--api-key"
                | "--apikey"
                | "--token"
                | "--password"
                | "--passwd"
                | "--secret"
                | "--auth"
                | "-p"
                | "-k"
                | "bearer"
        ) {
            out.push(tok.to_string());
            mask_next = true;
            continue;
        }
        if let Some((k, _)) = tok.split_once('=') {
            let kl = k.to_lowercase();
            if kl.contains("key")
                || kl.contains("token")
                || kl.contains("secret")
                || kl.contains("pass")
                || kl.contains("auth")
            {
                out.push(format!("{}=***", k));
                changed = true;
                continue;
            }
        }
        // Redact credentialed URLs like postgres://user:pass@host/db
        if let Some(scheme_pos) = tok.find("://") {
            let after_scheme = &tok[scheme_pos + 3..];
            if let Some(at_pos) = after_scheme.find('@') {
                if after_scheme[..at_pos].contains(':') {
                    out.push(format!(
                        "{}://***@{}",
                        &tok[..scheme_pos],
                        &after_scheme[at_pos + 1..]
                    ));
                    changed = true;
                    continue;
                }
            }
        }
        // Redact bare well-known secret token prefixes (OpenAI, GitHub, Slack, Anthropic).
        if tok.starts_with("sk-")
            || tok.starts_with("ghp_")
            || tok.starts_with("gho_")
            || tok.starts_with("xoxb-")
            || tok.starts_with("xoxp-")
        {
            out.push("***".to_string());
            changed = true;
            continue;
        }
        out.push(tok.to_string());
    }
    (out.join(" "), changed)
}

pub fn redact_cmdline_for_display(cmdline: &str) -> String {
    redact_cmdline_checked(cmdline).0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_quoted_and_unquoted_paths_with_spaces() {
        assert_eq!(
            strip_program_prefix(
                r#""C:\Program Files\App\app.exe" --flag 123"#,
                r"C:\Program Files\App\app.exe"
            ),
            Some("--flag 123")
        );
        assert_eq!(
            strip_program_prefix(
                r"C:\Program Files\App\worker.exe --port 3000",
                r"C:\Program Files\App\worker.exe"
            ),
            Some("--port 3000")
        );
        assert_eq!(
            strip_program_prefix(
                r"E:\Node.js\node.exe server.js --port 3000",
                r"E:\Node.js\node.exe"
            ),
            Some("server.js --port 3000")
        );
    }

    #[test]
    fn redacts_tokens_urls_and_prefixes_before_disk_persist() {
        let s = "node.exe app.js --api-key=sk-12345 --token secretval postgres://admin:p@ss@db:5432/prod sk-proj-abc123 --port 8080";
        let (r, changed) = redact_cmdline_checked(s);
        assert!(changed);
        assert!(!r.contains("sk-12345"));
        assert!(!r.contains("secretval"));
        assert!(!r.contains("p@ss"));
        assert!(!r.contains("sk-proj-abc123"));
        assert!(r.contains("--port 8080"));
    }

    #[test]
    fn real_process_kill_journal_and_rollback_e2e() {
        use crate::config::AppConfig;
        use crate::core::collector::SystemCollector;
        use crate::core::killer::execute_safe_kill;

        // 1. Spawn a real harmless background ping process to simulate an Agent worker.
        let mut child = Command::new("cmd.exe")
            .args(["/c", "ping", "-n", "30", "127.0.0.1"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(0x08000000)
            .spawn()
            .expect("spawn dummy worker");
        let pid = child.id();
        std::thread::sleep(std::time::Duration::from_millis(350));

        // 2. Collect real system snapshot & verify hardware + dummy process detection.
        let cfg = AppConfig::default();
        let mut collector = SystemCollector::new();
        let snap = collector.collect(&cfg, true);
        assert!(snap.ram_total_bytes > 4 * 1024 * 1024 * 1024);
        // CI runners (windows-latest) report no real GPU: only require a
        // non-empty GPU list when the machine reports a hardware adapter.
        if !crate::core::gpu::pdh_dxgi::enumerate_dxgi_adapters().is_empty() {
            assert!(!snap.gpus.is_empty());
        }
        assert!(!snap.groups.is_empty());

        let found = snap
            .processes
            .iter()
            .find(|p| p.key.pid == pid)
            .cloned()
            .expect("scanner should find spawned dummy process");
        assert!(found.key.creation_time > 0);
        assert!(found.cmdline.as_deref().unwrap_or("").contains("ping"));

        // 3. Kill via two-stage anti-respawn killer (includes post-freeze child catch-up!).
        let outcome = execute_safe_kill(&[found.clone()], 500, true, false);
        assert!(outcome.terminated_forcefully >= 1);
        let _ = child.wait();

        let tmp_cfg = std::env::temp_dir().join(format!("clearroot_test_{}.toml", pid));
        let store = KillJournalStore::from_config_path(&tmp_cfg);
        let _ = store.clear();
        store
            .record_kill("e2e_test", "Dummy Worker", &[found], &outcome, &snap, true)
            .expect("write journal");

        let entries = store.load_recent_desc();
        assert_eq!(entries.len(), 1);
        assert!(!entries[0].relaunch_targets.is_empty());

        // 4. One-click rollback relaunch and clean up entire relaunched tree cleanly.
        let relaunched = store.rollback_entry(&entries[0].id).expect("rollback should relaunch");
        assert_eq!(relaunched, 1);
        std::thread::sleep(std::time::Duration::from_millis(250));
        let snap2 = collector.collect(&cfg, true);
        let reborn_parents: Vec<_> = snap2
            .processes
            .iter()
            .filter(|p| {
                p.name.eq_ignore_ascii_case("cmd.exe")
                    && p.cmdline.as_deref().unwrap_or("").contains("ping -n 30 127.0.0.1")
            })
            .cloned()
            .collect();
        assert!(!reborn_parents.is_empty(), "rolled-back worker should be running again");
        let _ = execute_safe_kill(&reborn_parents, 300, true, false);
        let _ = store.clear();
    }
}
