use crate::core::process::{enumerate_toolhelp_pids, query_creation_time_on_handle};
use crate::core::types::{KillOutcome, ProcessInfo, ProcessKey, ProtectionLevel, RiskTag};
use crate::core::whitelist::is_system_hard_locked_name;
use crate::core::win_util::get_ntdll_symbol;
use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::time::{Duration, Instant};
use windows::Win32::Foundation::{
    CloseHandle, GetLastError, BOOL, HANDLE, HWND, LPARAM, WAIT_OBJECT_0, WPARAM,
};
use windows::Win32::System::Threading::{
    OpenProcess, TerminateProcess, WaitForSingleObject, PROCESS_ACCESS_RIGHTS,
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SUSPEND_RESUME, PROCESS_SYNCHRONIZE,
    PROCESS_TERMINATE,
};
use windows::Win32::UI::WindowsAndMessaging::{
    EnumWindows, GetWindowThreadProcessId, PostMessageW, WM_CLOSE,
};

type NtSuspendResumeFn = unsafe extern "system" fn(process_handle: HANDLE) -> i32;

struct SuspendApi {
    suspend: Option<NtSuspendResumeFn>,
    resume: Option<NtSuspendResumeFn>,
}

impl SuspendApi {
    fn load() -> Self {
        unsafe {
            let suspend = get_ntdll_symbol(c"NtSuspendProcess")
                .map(|p| std::mem::transmute::<*const c_void, NtSuspendResumeFn>(p));
            let resume = get_ntdll_symbol(c"NtResumeProcess")
                .map(|p| std::mem::transmute::<*const c_void, NtSuspendResumeFn>(p));
            Self { suspend, resume }
        }
    }

    fn suspend_process(&self, handle: HANDLE) -> bool {
        if let Some(f) = self.suspend {
            unsafe { f(handle) >= 0 }
        } else {
            false
        }
    }

    fn resume_process(&self, handle: HANDLE) -> bool {
        if let Some(f) = self.resume {
            unsafe { f(handle) >= 0 }
        } else {
            false
        }
    }
}

/// Opens a process handle AND verifies `(PID, CreationTime)` directly on that exact pinned handle.
/// Rejects `creation_time == 0` so an unverified/reused PID is NEVER acted upon (zero TOCTOU).
fn open_verified_handle(
    key: ProcessKey,
    rights: PROCESS_ACCESS_RIGHTS,
) -> Result<HANDLE, IdentityError> {
    if key.creation_time == 0 {
        return Err(IdentityError::UnverifiedIdentity);
    }
    unsafe {
        match OpenProcess(rights | PROCESS_QUERY_LIMITED_INFORMATION, false, key.pid) {
            Ok(h) => {
                match query_creation_time_on_handle(h) {
                    Some(live_ct) if live_ct == key.creation_time => Ok(h),
                    _ => {
                        let _ = CloseHandle(h);
                        Err(IdentityError::PidReusedOrExited)
                    }
                }
            }
            Err(_) => {
                let code = GetLastError().0;
                if code == 5 {
                    Err(IdentityError::AccessDenied)
                } else {
                    Err(IdentityError::Other)
                }
            }
        }
    }
}

enum IdentityError {
    UnverifiedIdentity,
    PidReusedOrExited,
    AccessDenied,
    Other,
}

/// Suspends (freezes) killable processes without double-freezing already-frozen keys.
pub fn freeze_processes(
    targets: &[ProcessInfo],
    already_frozen: &HashSet<ProcessKey>,
) -> Vec<ProcessKey> {
    let api = SuspendApi::load();
    let self_pid = std::process::id();
    let mut frozen = Vec::new();

    for p in targets {
        if p.key.pid == self_pid
            || p.protection != ProtectionLevel::None
            || already_frozen.contains(&p.key)
        {
            continue;
        }
        if let Ok(h) = open_verified_handle(p.key, PROCESS_SUSPEND_RESUME) {
            if api.suspend_process(h) {
                frozen.push(p.key);
            }
            unsafe {
                let _ = CloseHandle(h);
            }
        }
    }
    frozen
}

/// Resumes previously frozen processes using verified pinned handles.
pub fn resume_processes(keys: &[ProcessKey]) -> usize {
    let api = SuspendApi::load();
    let mut resumed = 0usize;
    for &key in keys {
        if let Ok(h) = open_verified_handle(key, PROCESS_SUSPEND_RESUME) {
            if api.resume_process(h) {
                resumed += 1;
            }
            unsafe {
                let _ = CloseHandle(h);
            }
        }
    }
    resumed
}

/// Safely reclaims 4-8 GB of WSL2/Docker `vmmem` RAM via Microsoft's official `wsl --shutdown`.
pub fn shutdown_wsl_safely() -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    let status = std::process::Command::new("wsl.exe")
        .arg("--shutdown")
        .creation_flags(0x08000000)
        .status()
        .map_err(|e| e.to_string())?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("wsl --shutdown exited with {:?}", status.code()))
    }
}

/// Safe two-stage, anti-respawn, anti-PID-reuse, zero-TOCTOU process terminator:
/// 1. Drops hard-locked OS/self processes and user-protected items.
/// 2. Stage 1 (Graceful): Pins handles with verified `(PID, CreationTime)`, sends `WM_CLOSE`, waits up to `graceful_timeout_ms`.
/// 3. Stage 2A (Freeze): Pins handles with verified identity top-down, calls `NtSuspendProcess`, then runs ONE
///    post-freeze catch-up Toolhelp sweep to freeze any brand-new children spawned right before freeze!
/// 4. Stage 2B (Terminate): Calls `TerminateProcess`; if any terminate call fails after suspend, IMMEDIATELY calls
///    `NtResumeProcess` so NO process is ever left permanently frozen!
pub fn execute_safe_kill(
    targets: &[ProcessInfo],
    graceful_timeout_ms: u64,
    force_immediately: bool,
    override_user_whitelist: bool,
) -> KillOutcome {
    let mut outcome = KillOutcome {
        requested: targets.len(),
        terminated_gracefully: 0,
        terminated_forcefully: 0,
        skipped_protected: 0,
        skipped_pid_reused: 0,
        failed_access_denied: 0,
        failed_other: 0,
        estimated_freed_bytes: 0,
        service_respawn_warning: false,
        terminated_keys: Vec::new(),
    };

    let current_pid = std::process::id();
    let mut candidates: Vec<&ProcessInfo> = Vec::new();
    let mut seen_pids: HashSet<u32> = HashSet::new();

    for p in targets {
        if !seen_pids.insert(p.key.pid) {
            continue;
        }
        if p.key.pid == current_pid || p.protection == ProtectionLevel::SystemHardLocked {
            outcome.skipped_protected += 1;
            continue;
        }
        if p.protection == ProtectionLevel::UserProtected && !override_user_whitelist {
            outcome.skipped_protected += 1;
            continue;
        }
        if p.is_service_hosted || p.risks.contains(&RiskTag::ServiceAutoRespawn) {
            outcome.service_respawn_warning = true;
        }
        candidates.push(p);
    }

    if candidates.is_empty() {
        return outcome;
    }

    // Stage 1: Graceful WM_CLOSE for windowed processes (unless force_immediately).
    let mut survivors: Vec<&ProcessInfo> = Vec::new();
    if !force_immediately {
        let mut windowed: Vec<(&ProcessInfo, HANDLE)> = Vec::new();
        for p in &candidates {
            if p.has_visible_window {
                match open_verified_handle(p.key, PROCESS_SYNCHRONIZE) {
                    Ok(h) => {
                        send_wm_close_to_pid(p.key.pid);
                        windowed.push((p, h));
                    }
                    Err(IdentityError::UnverifiedIdentity | IdentityError::PidReusedOrExited) => {
                        outcome.skipped_pid_reused += 1;
                    }
                    Err(_) => survivors.push(p),
                }
            } else {
                survivors.push(p);
            }
        }

        if !windowed.is_empty() {
            let deadline = Instant::now() + Duration::from_millis(graceful_timeout_ms.clamp(200, 10000));
            let mut still_running = windowed;
            while !still_running.is_empty() && Instant::now() < deadline {
                let mut next = Vec::new();
                for (p, h) in still_running {
                    let res = unsafe { WaitForSingleObject(h, 25) };
                    if res == WAIT_OBJECT_0 {
                        outcome.terminated_gracefully += 1;
                        outcome.estimated_freed_bytes = outcome.estimated_freed_bytes.saturating_add(p.ram_bytes);
                        outcome.terminated_keys.push(p.key);
                        unsafe {
                            let _ = CloseHandle(h);
                        }
                    } else {
                        next.push((p, h));
                    }
                }
                still_running = next;
            }
            for (p, h) in still_running {
                unsafe {
                    let _ = CloseHandle(h);
                }
                survivors.push(p);
            }
        }
    } else {
        survivors = candidates;
    }

    if survivors.is_empty() {
        return outcome;
    }

    // Order survivors top-down (older creation_time first => parents frozen before children).
    survivors.sort_by_key(|p| p.key.creation_time);

    let suspend_api = SuspendApi::load();
    let mut frozen_handles: Vec<(Option<ProcessKey>, u64, HANDLE, bool)> =
        Vec::with_capacity(survivors.len() + 4);
    let mut frozen_parent_ct: HashMap<u32, u64> = HashMap::new();
    let mut handled_pids: HashSet<u32> = HashSet::new();

    // Stage 2A: Pin & verify handle once, then suspend to stop respawn races.
    for p in survivors {
        match open_verified_handle(
            p.key,
            PROCESS_TERMINATE | PROCESS_SUSPEND_RESUME | PROCESS_SYNCHRONIZE,
        ) {
            Ok(h) => {
                let was_suspended = suspend_api.suspend_process(h);
                frozen_parent_ct.insert(p.key.pid, p.key.creation_time);
                handled_pids.insert(p.key.pid);
                frozen_handles.push((Some(p.key), p.ram_bytes, h, was_suspended));
            }
            Err(IdentityError::UnverifiedIdentity | IdentityError::PidReusedOrExited) => {
                outcome.skipped_pid_reused += 1;
            }
            Err(IdentityError::AccessDenied) => {
                // Retry with terminate-only rights (without SUSPEND_RESUME) in case ACL only allows terminate.
                match open_verified_handle(p.key, PROCESS_TERMINATE | PROCESS_SYNCHRONIZE) {
                    Ok(h) => {
                        handled_pids.insert(p.key.pid);
                        frozen_handles.push((Some(p.key), p.ram_bytes, h, false));
                    }
                    Err(IdentityError::AccessDenied) => outcome.failed_access_denied += 1,
                    Err(IdentityError::UnverifiedIdentity | IdentityError::PidReusedOrExited) => {
                        outcome.skipped_pid_reused += 1;
                    }
                    Err(IdentityError::Other) => outcome.failed_other += 1,
                }
            }
            Err(IdentityError::Other) => {
                outcome.failed_other += 1;
            }
        }
    }

    // Stage 2A-Catchup (M1): Discover & freeze any brand-new child spawned by a parent right before freeze,
    // strictly skipping any hard-locked system process name (e.g., conhost.exe).
    if !frozen_parent_ct.is_empty() {
        for (pid, ppid, name) in enumerate_toolhelp_pids() {
            if pid == current_pid
                || handled_pids.contains(&pid)
                || is_system_hard_locked_name(&name)
            {
                continue;
            }
            let Some(&parent_ct) = frozen_parent_ct.get(&ppid) else {
                continue;
            };
            unsafe {
                if let Ok(h) = OpenProcess(
                    PROCESS_QUERY_LIMITED_INFORMATION
                        | PROCESS_TERMINATE
                        | PROCESS_SUSPEND_RESUME
                        | PROCESS_SYNCHRONIZE,
                    false,
                    pid,
                ) {
                    if let Some(child_ct) = query_creation_time_on_handle(h) {
                        if child_ct >= parent_ct {
                            let was_suspended = suspend_api.suspend_process(h);
                            handled_pids.insert(pid);
                            frozen_handles.push((
                                Some(ProcessKey { pid, creation_time: child_ct }),
                                0,
                                h,
                                was_suspended,
                            ));
                            continue;
                        }
                    }
                    let _ = CloseHandle(h);
                }
            }
        }
    }

    // Stage 2B: Terminate all frozen handles; rollback suspend on ANY failure so nothing stays permanently frozen!
    for (maybe_key, ram_bytes, h, was_suspended) in frozen_handles {
        unsafe {
            if TerminateProcess(h, 1).is_ok() {
                let _ = WaitForSingleObject(h, 100);
                outcome.terminated_forcefully += 1;
                outcome.estimated_freed_bytes = outcome.estimated_freed_bytes.saturating_add(ram_bytes);
                if let Some(k) = maybe_key {
                    outcome.terminated_keys.push(k);
                }
            } else {
                let code = GetLastError().0;
                // CRITICAL (C2): Always unfreeze if TerminateProcess failed!
                if was_suspended {
                    suspend_api.resume_process(h);
                }
                if code == 5 {
                    outcome.failed_access_denied += 1;
                } else {
                    outcome.failed_other += 1;
                }
            }
            let _ = CloseHandle(h);
        }
    }

    outcome
}

fn send_wm_close_to_pid(target_pid: u32) {
    unsafe extern "system" fn cb(hwnd: HWND, lparam: LPARAM) -> BOOL {
        let mut pid = 0u32;
        GetWindowThreadProcessId(hwnd, Some(&mut pid));
        if pid == lparam.0 as u32 {
            let _ = PostMessageW(hwnd, WM_CLOSE, WPARAM(0), LPARAM(0));
        }
        BOOL(1)
    }
    unsafe {
        let _ = EnumWindows(Some(cb), LPARAM(target_pid as isize));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dummy_proc(pid: u32, ct: u64, prot: ProtectionLevel) -> ProcessInfo {
        ProcessInfo {
            key: ProcessKey { pid, creation_time: ct },
            ppid: 0,
            name: "test.exe".into(),
            exe_path: None,
            cmdline: None,
            cwd: None,
            ram_bytes: 1024,
            private_bytes: 1024,
            ram_delta_bytes_per_sec: 0,
            vram_bytes: 0,
            cpu_pct: 0.0,
            listening_ports: vec![],
            has_visible_window: false,
            is_foreground: false,
            is_elevated_inaccessible: false,
            is_service_hosted: false,
            protection: prot,
            risks: vec![],
            is_orphan: false,
        }
    }

    #[test]
    fn never_kills_self_or_hard_locked() {
        let self_proc = dummy_proc(std::process::id(), 12345, ProtectionLevel::None);
        let out = execute_safe_kill(&[self_proc], 500, true, true);
        assert_eq!(out.skipped_protected, 1);
        assert_eq!(out.terminated_forcefully, 0);
    }

    #[test]
    fn rejects_zero_creation_time_to_prevent_pid_reuse() {
        let unverified = dummy_proc(999999, 0, ProtectionLevel::None);
        let out = execute_safe_kill(&[unverified], 300, true, false);
        assert_eq!(out.skipped_pid_reused, 1);
        assert_eq!(out.terminated_forcefully, 0);
    }
}
