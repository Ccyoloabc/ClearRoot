use crate::core::types::{ProcessInfo, ProcessKey, ProtectionLevel};
use crate::core::win_util::{get_ntdll_symbol, system_drive_root, to_wide_null, wide_slice_to_string};
use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::mem::{size_of, zeroed};
use std::time::Instant;
use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{
    CloseHandle, BOOL, ERROR_INSUFFICIENT_BUFFER, ERROR_MORE_DATA, FILETIME, HANDLE, HWND, LPARAM,
};
use windows::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;
use windows::Win32::System::Diagnostics::Debug::ReadProcessMemory;
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::ProcessStatus::{GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS_EX};
use windows::Win32::System::Services::{
    CloseServiceHandle, EnumServicesStatusExW, OpenSCManagerW, ENUM_SERVICE_STATUS_PROCESSW,
    SC_ENUM_PROCESS_INFO, SC_MANAGER_ENUMERATE_SERVICE, SERVICE_ACTIVE, SERVICE_WIN32,
};
use windows::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
use windows::Win32::System::Threading::{
    GetProcessTimes, GetSystemTimes, OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_VM_READ,
};
use windows::Win32::UI::WindowsAndMessaging::{
    EnumWindows, GetForegroundWindow, GetWindowThreadProcessId, IsWindowVisible,
};

#[derive(Clone)]
struct CachedProcessMeta {
    exe_path: Option<String>,
    cmdline: Option<String>,
    cwd: Option<String>,
    inaccessible: bool,
    captured_tick: u32,
}

#[repr(C)]
struct ProcessBasicInformation {
    exit_status: i32,
    _pad0: u32,
    peb_base_address: usize,
    affinity_mask: usize,
    base_priority: i32,
    _pad1: u32,
    unique_process_id: usize,
    inherited_from_unique_process_id: usize,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct UnicodeString64 {
    length: u16,
    maximum_length: u16,
    _pad: u32,
    buffer: u64,
}

type NtQueryInfoFn = unsafe extern "system" fn(
    process_handle: HANDLE,
    process_information_class: u32,
    process_information: *mut c_void,
    process_information_length: u32,
    return_length: *mut u32,
) -> i32;

pub struct ProcessScanner {
    meta_cache: HashMap<ProcessKey, CachedProcessMeta>,
    prev_sys_idle: u64,
    prev_sys_kernel: u64,
    prev_sys_user: u64,
    prev_proc_times: HashMap<ProcessKey, u64>,
    prev_proc_ram: HashMap<ProcessKey, (u64, Instant)>,
    nt_query_info: Option<NtQueryInfoFn>,
    service_pids: HashSet<u32>,
    scan_tick: u32,
}

impl ProcessScanner {
    pub fn new() -> Self {
        let nt_query_info = unsafe {
            get_ntdll_symbol(c"NtQueryInformationProcess")
                .map(|p| std::mem::transmute::<*const c_void, NtQueryInfoFn>(p))
        };

        let mut scanner = Self {
            meta_cache: HashMap::with_capacity(256),
            prev_sys_idle: 0,
            prev_sys_kernel: 0,
            prev_sys_user: 0,
            prev_proc_times: HashMap::with_capacity(256),
            prev_proc_ram: HashMap::with_capacity(256),
            nt_query_info,
            service_pids: HashSet::new(),
            scan_tick: 0,
        };
        let _ = scanner.sample_system_cpu();
        scanner
    }

    /// Drops cached metadata strings when hidden in tray so memory footprint shrinks to minimum.
    pub fn clear_caches_for_idle(&mut self) {
        if !self.meta_cache.is_empty() {
            self.meta_cache.clear();
            self.meta_cache.shrink_to_fit();
        }
    }

    /// Returns (ram_used, ram_total, ram_pct, commit_used, commit_total, commit_pct).
    pub fn sample_memory_and_commit() -> (u64, u64, f32, u64, u64, f32) {
        unsafe {
            let mut mem: MEMORYSTATUSEX = zeroed();
            mem.dwLength = size_of::<MEMORYSTATUSEX>() as u32;
            if GlobalMemoryStatusEx(&mut mem).is_ok() {
                let total = mem.ullTotalPhys;
                let avail = mem.ullAvailPhys;
                let used = total.saturating_sub(avail);
                let pct = if total > 0 {
                    (used as f64 / total as f64 * 100.0) as f32
                } else {
                    0.0
                };
                let c_total = mem.ullTotalPageFile;
                let c_avail = mem.ullAvailPageFile;
                let c_used = c_total.saturating_sub(c_avail);
                let c_pct = if c_total > 0 {
                    (c_used as f64 / c_total as f64 * 100.0) as f32
                } else {
                    0.0
                };
                (used, total, pct, c_used, c_total, c_pct)
            } else {
                (0, 0, 0.0, 0, 0, 0.0)
            }
        }
    }

    pub fn query_system_drive_free_bytes() -> u64 {
        let root = to_wide_null(&system_drive_root());
        let mut free_avail = 0u64;
        unsafe {
            if GetDiskFreeSpaceExW(
                PCWSTR(root.as_ptr()),
                Some(&mut free_avail),
                None,
                None,
            )
            .is_ok()
            {
                free_avail
            } else {
                u64::MAX
            }
        }
    }

    pub fn sample_system_cpu(&mut self) -> (f32, u64) {
        unsafe {
            let mut idle = FILETIME::default();
            let mut kernel = FILETIME::default();
            let mut user = FILETIME::default();
            if GetSystemTimes(Some(&mut idle), Some(&mut kernel), Some(&mut user)).is_err() {
                return (0.0, 0);
            }
            let i = filetime_to_u64(idle);
            let k = filetime_to_u64(kernel);
            let u = filetime_to_u64(user);

            let di = i.saturating_sub(self.prev_sys_idle);
            let dk = k.saturating_sub(self.prev_sys_kernel);
            let du = u.saturating_sub(self.prev_sys_user);
            let total = dk.saturating_add(du);

            self.prev_sys_idle = i;
            self.prev_sys_kernel = k;
            self.prev_sys_user = u;

            if total == 0 {
                (0.0, 0)
            } else {
                let busy = total.saturating_sub(di);
                let pct = (busy as f64 / total as f64 * 100.0).clamp(0.0, 100.0) as f32;
                (pct, total)
            }
        }
    }

    pub fn scan_processes(
        &mut self,
        read_deep_meta: bool,
        sys_total_delta: u64,
        vram_by_pid: &HashMap<u32, u64>,
        ports_by_pid: &HashMap<u32, Vec<u16>>,
    ) -> Vec<ProcessInfo> {
        let now = Instant::now();
        if read_deep_meta && self.scan_tick % 5 == 0 {
            self.service_pids = query_active_service_pids();
        }
        let cur_tick = self.scan_tick;
        self.scan_tick = self.scan_tick.wrapping_add(1);

        let (visible_pids, foreground_pid) = query_window_pids();
        let raw_list = enumerate_toolhelp_pids();

        let mut live_keys: HashSet<ProcessKey> = HashSet::with_capacity(raw_list.len());
        let mut results: Vec<ProcessInfo> = Vec::with_capacity(raw_list.len());
        let mut pid_creation: HashMap<u32, u64> = HashMap::with_capacity(raw_list.len());

        for (pid, ppid, name) in raw_list {
            let mut proc_cpu_ticks = 0u64;

            let (handle, has_vm_read) = open_process_best_effort(pid);
            if let Some(h) = handle {
                let creation_time = query_creation_and_cpu(h, &mut proc_cpu_ticks);
                let (ram_bytes, private_bytes) = query_memory_counters(h);

                let key = ProcessKey { pid, creation_time };
                live_keys.insert(key);
                pid_creation.insert(pid, creation_time);

                // Refresh CWD/PEB periodically (every 10 ticks) so `chdir` updates don't stay stale forever.
                let cached = match self.meta_cache.get(&key) {
                    Some(existing)
                        if !read_deep_meta
                            || existing.inaccessible
                            || (existing.cmdline.is_some()
                                && cur_tick.wrapping_sub(existing.captured_tick) < 10) =>
                    {
                        existing.clone()
                    }
                    _ if read_deep_meta => {
                        let meta = self.inspect_meta(h, has_vm_read, cur_tick);
                        self.meta_cache.insert(key, meta.clone());
                        meta
                    }
                    _ => CachedProcessMeta {
                        exe_path: query_exe_path(h),
                        cmdline: None,
                        cwd: None,
                        inaccessible: !has_vm_read,
                        captured_tick: cur_tick,
                    },
                };

                let inaccessible = cached.inaccessible;

                let cpu_pct = if sys_total_delta > 0 && proc_cpu_ticks > 0 {
                    let prev = self.prev_proc_times.insert(key, proc_cpu_ticks).unwrap_or(proc_cpu_ticks);
                    let delta = proc_cpu_ticks.saturating_sub(prev);
                    ((delta as f64 / sys_total_delta as f64) * 100.0).clamp(0.0, 100.0) as f32
                } else {
                    self.prev_proc_times.insert(key, proc_cpu_ticks);
                    0.0
                };

                let ram_delta_bytes_per_sec = match self.prev_proc_ram.insert(key, (ram_bytes, now)) {
                    Some((prev_ram, prev_t)) => {
                        let dt = now.duration_since(prev_t).as_secs_f64();
                        if dt >= 0.25 {
                            ((ram_bytes as i128 - prev_ram as i128) as f64 / dt) as i64
                        } else {
                            0
                        }
                    }
                    None => 0,
                };

                unsafe {
                    let _ = CloseHandle(h);
                }

                results.push(ProcessInfo {
                    key,
                    ppid,
                    name,
                    exe_path: cached.exe_path,
                    cmdline: cached.cmdline,
                    cwd: cached.cwd,
                    ram_bytes,
                    private_bytes,
                    ram_delta_bytes_per_sec,
                    vram_bytes: *vram_by_pid.get(&pid).unwrap_or(&0),
                    cpu_pct,
                    listening_ports: ports_by_pid.get(&pid).cloned().unwrap_or_default(),
                    has_visible_window: visible_pids.contains(&pid),
                    is_foreground: foreground_pid == Some(pid),
                    is_elevated_inaccessible: inaccessible,
                    is_service_hosted: self.service_pids.contains(&pid),
                    protection: ProtectionLevel::None,
                    risks: Vec::new(),
                    is_orphan: false,
                });
            } else {
                let key = ProcessKey { pid, creation_time: 0 };
                live_keys.insert(key);
                results.push(ProcessInfo {
                    key,
                    ppid,
                    name,
                    exe_path: None,
                    cmdline: None,
                    cwd: None,
                    ram_bytes: 0,
                    private_bytes: 0,
                    ram_delta_bytes_per_sec: 0,
                    vram_bytes: *vram_by_pid.get(&pid).unwrap_or(&0),
                    cpu_pct: 0.0,
                    listening_ports: ports_by_pid.get(&pid).cloned().unwrap_or_default(),
                    has_visible_window: visible_pids.contains(&pid),
                    is_foreground: foreground_pid == Some(pid),
                    is_elevated_inaccessible: true,
                    is_service_hosted: self.service_pids.contains(&pid),
                    protection: ProtectionLevel::None,
                    risks: Vec::new(),
                    is_orphan: false,
                });
            }
        }

        self.meta_cache.retain(|k, _| live_keys.contains(k));
        self.prev_proc_times.retain(|k, _| live_keys.contains(k));
        self.prev_proc_ram.retain(|k, _| live_keys.contains(k));

        for proc_info in &mut results {
            if proc_info.ppid == 0 || proc_info.ppid == 4 {
                proc_info.is_orphan = false;
            } else if let Some(&parent_ct) = pid_creation.get(&proc_info.ppid) {
                proc_info.is_orphan =
                    parent_ct > 0 && proc_info.key.creation_time > 0 && parent_ct > proc_info.key.creation_time;
            } else {
                proc_info.is_orphan = true;
            }
        }

        results
    }

    fn inspect_meta(&self, handle: HANDLE, has_vm_read: bool, tick: u32) -> CachedProcessMeta {
        let exe_path = query_exe_path(handle);
        if !has_vm_read {
            return CachedProcessMeta {
                exe_path,
                cmdline: None,
                cwd: None,
                inaccessible: true,
                captured_tick: tick,
            };
        }
        let (cmdline, cwd) = self.read_peb_strings(handle);
        CachedProcessMeta {
            exe_path,
            cmdline,
            cwd,
            inaccessible: false,
            captured_tick: tick,
        }
    }

    #[cfg(target_pointer_width = "64")]
    fn read_peb_strings(&self, handle: HANDLE) -> (Option<String>, Option<String>) {
        let Some(nt_query) = self.nt_query_info else {
            return (None, None);
        };
        unsafe {
            let mut pbi: ProcessBasicInformation = zeroed();
            let mut ret_len = 0u32;
            let status = nt_query(
                handle,
                0,
                &mut pbi as *mut _ as *mut c_void,
                size_of::<ProcessBasicInformation>() as u32,
                &mut ret_len,
            );
            if status < 0 || pbi.peb_base_address == 0 {
                return (None, None);
            }

            let Some(params_ptr_addr) = pbi.peb_base_address.checked_add(0x20) else {
                return (None, None);
            };
            let mut params_addr: u64 = 0;
            let mut read = 0usize;
            if ReadProcessMemory(
                handle,
                params_ptr_addr as *const c_void,
                &mut params_addr as *mut _ as *mut c_void,
                size_of::<u64>(),
                Some(&mut read),
            )
            .is_err()
                || params_addr == 0
            {
                return (None, None);
            }

            let cwd = params_addr
                .checked_add(0x38)
                .and_then(|a| usize::try_from(a).ok())
                .and_then(|a| read_remote_unicode_string(handle, a));
            let cmdline = params_addr
                .checked_add(0x70)
                .and_then(|a| usize::try_from(a).ok())
                .and_then(|a| read_remote_unicode_string(handle, a));
            (cmdline, cwd)
        }
    }

    #[cfg(not(target_pointer_width = "64"))]
    fn read_peb_strings(&self, _handle: HANDLE) -> (Option<String>, Option<String>) {
        (None, None)
    }
}

pub fn enumerate_toolhelp_pids() -> Vec<(u32, u32, String)> {
    let mut raw_list: Vec<(u32, u32, String)> = Vec::with_capacity(300);
    unsafe {
        let snap = match CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) {
            Ok(h) => h,
            Err(_) => return raw_list,
        };
        let mut entry: PROCESSENTRY32W = zeroed();
        entry.dwSize = size_of::<PROCESSENTRY32W>() as u32;
        if Process32FirstW(snap, &mut entry).is_ok() {
            loop {
                let pid = entry.th32ProcessID;
                let ppid = entry.th32ParentProcessID;
                let name = wide_slice_to_string(&entry.szExeFile);
                if pid != 0 {
                    raw_list.push((pid, ppid, name));
                }
                if Process32NextW(snap, &mut entry).is_err() {
                    break;
                }
            }
        }
        let _ = CloseHandle(snap);
    }
    raw_list
}

/// Checks quickly if any process matching `target_name` (case-insensitive) is running.
pub fn is_process_name_running(target_name: &str) -> bool {
    enumerate_toolhelp_pids()
        .into_iter()
        .any(|(_, _, name)| name.eq_ignore_ascii_case(target_name))
}

unsafe fn read_remote_unicode_string(handle: HANDLE, remote_us_addr: usize) -> Option<String> {
    let mut us: UnicodeString64 = zeroed();
    let mut read = 0usize;
    if ReadProcessMemory(
        handle,
        remote_us_addr as *const c_void,
        &mut us as *mut _ as *mut c_void,
        size_of::<UnicodeString64>(),
        Some(&mut read),
    )
    .is_err()
    {
        return None;
    }
    if us.length == 0 || us.buffer == 0 {
        return None;
    }
    let byte_len = (us.length as usize).min(4096);
    let char_len = byte_len / 2;
    let mut buf = vec![0u16; char_len];
    if ReadProcessMemory(
        handle,
        us.buffer as usize as *const c_void,
        buf.as_mut_ptr() as *mut c_void,
        char_len * 2,
        Some(&mut read),
    )
    .is_err()
    {
        return None;
    }
    let s = String::from_utf16_lossy(&buf).trim_end_matches('\0').to_string();
    if s.is_empty() { None } else { Some(s) }
}

fn open_process_best_effort(pid: u32) -> (Option<HANDLE>, bool) {
    unsafe {
        if let Ok(h) = OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ,
            false,
            pid,
        ) {
            return (Some(h), true);
        }
        if let Ok(h) = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) {
            return (Some(h), false);
        }
        (None, false)
    }
}

/// Queries process creation time directly on an already-opened handle (eliminates PID-reuse TOCTOU).
pub fn query_creation_time_on_handle(handle: HANDLE) -> Option<u64> {
    let mut dummy = 0u64;
    let ct = query_creation_and_cpu(handle, &mut dummy);
    if ct > 0 { Some(ct) } else { None }
}

fn query_creation_and_cpu(handle: HANDLE, out_cpu_ticks: &mut u64) -> u64 {
    unsafe {
        let mut creation = FILETIME::default();
        let mut exit = FILETIME::default();
        let mut kernel = FILETIME::default();
        let mut user = FILETIME::default();
        if GetProcessTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user).is_ok() {
            *out_cpu_ticks = filetime_to_u64(kernel).saturating_add(filetime_to_u64(user));
            filetime_to_u64(creation)
        } else {
            0
        }
    }
}

fn query_memory_counters(handle: HANDLE) -> (u64, u64) {
    unsafe {
        let mut pmc: PROCESS_MEMORY_COUNTERS_EX = zeroed();
        pmc.cb = size_of::<PROCESS_MEMORY_COUNTERS_EX>() as u32;
        if GetProcessMemoryInfo(
            handle,
            &mut pmc as *mut _ as *mut _,
            size_of::<PROCESS_MEMORY_COUNTERS_EX>() as u32,
        )
        .is_ok()
        {
            (pmc.WorkingSetSize as u64, pmc.PrivateUsage as u64)
        } else {
            (0, 0)
        }
    }
}

fn query_exe_path(handle: HANDLE) -> Option<String> {
    unsafe {
        let mut cap = 512usize;
        for _ in 0..2 {
            let mut buf = vec![0u16; cap];
            let mut len = buf.len() as u32;
            match QueryFullProcessImageNameW(
                handle,
                PROCESS_NAME_WIN32,
                PWSTR(buf.as_mut_ptr()),
                &mut len,
            ) {
                Ok(()) => {
                    let s = String::from_utf16_lossy(&buf[..len as usize]);
                    return if s.is_empty() { None } else { Some(s) };
                }
                Err(e) if e.code() == ERROR_INSUFFICIENT_BUFFER.to_hresult() => {
                    cap = 4096;
                }
                Err(_) => return None,
            }
        }
        None
    }
}

fn filetime_to_u64(ft: FILETIME) -> u64 {
    ((ft.dwHighDateTime as u64) << 32) | (ft.dwLowDateTime as u64)
}

fn query_window_pids() -> (HashSet<u32>, Option<u32>) {
    let mut visible = HashSet::new();
    let fg_pid = unsafe {
        let fg = GetForegroundWindow();
        if !fg.0.is_null() {
            let mut pid = 0u32;
            GetWindowThreadProcessId(fg, Some(&mut pid));
            if pid != 0 { Some(pid) } else { None }
        } else {
            None
        }
    };

    unsafe extern "system" fn enum_cb(hwnd: HWND, lparam: LPARAM) -> BOOL {
        if IsWindowVisible(hwnd).as_bool() {
            let mut pid = 0u32;
            GetWindowThreadProcessId(hwnd, Some(&mut pid));
            if pid != 0 {
                let set = &mut *(lparam.0 as *mut HashSet<u32>);
                set.insert(pid);
            }
        }
        BOOL(1)
    }

    unsafe {
        let _ = EnumWindows(Some(enum_cb), LPARAM(&mut visible as *mut _ as isize));
    }
    (visible, fg_pid)
}

/// Uses 8-byte aligned `Vec<u64>` backing buffer + bounded retry + strict bounds checks (no UB).
fn query_active_service_pids() -> HashSet<u32> {
    let mut pids = HashSet::new();
    unsafe {
        let Ok(scm) = OpenSCManagerW(None, None, SC_MANAGER_ENUMERATE_SERVICE) else {
            return pids;
        };
        let mut bytes_needed = 0u32;
        let mut services_returned = 0u32;
        let mut resume_handle = 0u32;
        let _ = EnumServicesStatusExW(
            scm,
            SC_ENUM_PROCESS_INFO,
            SERVICE_WIN32,
            SERVICE_ACTIVE,
            None,
            &mut bytes_needed,
            &mut services_returned,
            Some(&mut resume_handle),
            None,
        );

        let mut aligned: Vec<u64> = Vec::new();
        for _ in 0..3 {
            if bytes_needed == 0 {
                break;
            }
            let alloc_bytes = (bytes_needed as usize).saturating_add(1024);
            aligned.resize(alloc_bytes.div_ceil(8), 0u64);
            let byte_slice = std::slice::from_raw_parts_mut(
                aligned.as_mut_ptr() as *mut u8,
                aligned.len() * 8,
            );
            resume_handle = 0;
            services_returned = 0;
            match EnumServicesStatusExW(
                scm,
                SC_ENUM_PROCESS_INFO,
                SERVICE_WIN32,
                SERVICE_ACTIVE,
                Some(byte_slice),
                &mut bytes_needed,
                &mut services_returned,
                Some(&mut resume_handle),
                None,
            ) {
                Ok(()) => {
                    let Some(needed) = (services_returned as usize)
                        .checked_mul(size_of::<ENUM_SERVICE_STATUS_PROCESSW>())
                    else {
                        break;
                    };
                    if needed <= aligned.len() * 8 {
                        let entries = std::slice::from_raw_parts(
                            aligned.as_ptr() as *const ENUM_SERVICE_STATUS_PROCESSW,
                            services_returned as usize,
                        );
                        for entry in entries {
                            let pid = entry.ServiceStatusProcess.dwProcessId;
                            if pid != 0 {
                                pids.insert(pid);
                            }
                        }
                    }
                    break;
                }
                Err(e) if e.code() == ERROR_MORE_DATA.to_hresult() => continue,
                Err(_) => break,
            }
        }
        let _ = CloseServiceHandle(scm);
    }
    pids
}
