use std::ffi::{c_void, CStr, OsStr};
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use windows::core::{PCSTR, PCWSTR};
use windows::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_ALREADY_EXISTS, HANDLE, HMODULE, HWND, LPARAM, WPARAM,
};
use windows::Win32::Security::{GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY};
use windows::Win32::Storage::FileSystem::{
    MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
};
use windows::Win32::System::LibraryLoader::{
    GetModuleHandleW, GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32,
};
use windows::Win32::System::Registry::{
    RegCloseKey, RegDeleteValueW, RegOpenKeyExW, RegSetValueExW, HKEY, HKEY_CURRENT_USER,
    KEY_SET_VALUE, REG_SZ,
};
use windows::Win32::System::Threading::{
    AttachThreadInput, CreateMutexW, GetCurrentProcess, GetCurrentThreadId, OpenProcessToken,
    SetPriorityClass, ABOVE_NORMAL_PRIORITY_CLASS, NORMAL_PRIORITY_CLASS,
};
use windows::Win32::UI::Input::KeyboardAndMouse::SetActiveWindow;
use windows::Win32::UI::Shell::{
    QUNS_BUSY, QUNS_RUNNING_D3D_FULL_SCREEN, SHQueryUserNotificationState, ShellExecuteW,
};
use windows::Win32::UI::WindowsAndMessaging::{
    AllowSetForegroundWindow, BringWindowToTop, EnumWindows, FindWindowW, GetForegroundWindow,
    GetWindowTextW, GetWindowThreadProcessId, IsIconic, IsWindowVisible, PostMessageW,
    SetForegroundWindow, SetWindowPos, ShowWindowAsync, ASFW_ANY, HWND_NOTOPMOST, HWND_TOPMOST,
    SWP_ASYNCWINDOWPOS, SWP_NOMOVE, SWP_NOSIZE, SWP_SHOWWINDOW, SW_HIDE, SW_RESTORE, SW_SHOW,
    SW_SHOWNORMAL, WM_APP, WM_CLOSE,
};

pub const WM_CLEARROOT_WAKE: u32 = WM_APP + 42;
pub const IPC_WINDOW_CLASS: &str = "ClearRootHiddenMessageWindow";

pub fn to_wide_null(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

/// Returns `%SystemDrive%\` (e.g. `C:\`) dynamically instead of hardcoding `C:\`.
pub fn system_drive_root() -> String {
    let drv = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".to_string());
    let trimmed = drv.trim_end_matches(['\\', '/']);
    format!("{}\\", trimmed)
}

/// Returns `%SystemRoot%` (e.g. `C:\Windows`) dynamically.
pub fn system_root_dir() -> PathBuf {
    std::env::var("SystemRoot")
        .or_else(|_| std::env::var("windir"))
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(r"C:\Windows"))
}

/// Atomically replaces `dst` with `src` using `MoveFileExW(MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)`
/// so a crash or AV lock never leaves the destination deleted.
pub fn atomic_replace_file(src: &Path, dst: &Path) -> Result<(), String> {
    let src_w = to_wide_null(&src.to_string_lossy());
    let dst_w = to_wide_null(&dst.to_string_lossy());
    unsafe {
        MoveFileExW(
            PCWSTR(src_w.as_ptr()),
            PCWSTR(dst_w.as_ptr()),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
        .map_err(|e| format!("MoveFileExW failed: {}", e))
    }
}

/// Resolves an exported symbol from already-loaded `ntdll.dll` without calling `LoadLibrary`.
pub unsafe fn get_ntdll_symbol(name: &CStr) -> Option<*const c_void> {
    let ntdll_w = to_wide_null("ntdll.dll");
    let hmod: HMODULE = GetModuleHandleW(PCWSTR(ntdll_w.as_ptr())).ok()?;
    let proc = GetProcAddress(hmod, PCSTR(name.as_ptr() as *const u8))?;
    Some(proc as *const c_void)
}

/// Loads a system DLL strictly from `System32` (immune to current-dir DLL hijacking on UAC elevation).
pub unsafe fn load_system32_dll(filename: &str) -> Option<HMODULE> {
    let w = to_wide_null(filename);
    LoadLibraryExW(PCWSTR(w.as_ptr()), None, LOAD_LIBRARY_SEARCH_SYSTEM32).ok()
}

/// Loads a DLL strictly from an explicit verified absolute path (no relative search path).
pub unsafe fn load_absolute_dll(abs_path: &Path) -> Option<HMODULE> {
    if !abs_path.is_absolute() || !abs_path.is_file() {
        return None;
    }
    let w = to_wide_null(&abs_path.to_string_lossy());
    LoadLibraryExW(
        PCWSTR(w.as_ptr()),
        None,
        windows::Win32::System::LibraryLoader::LOAD_LIBRARY_FLAGS(0),
    )
    .ok()
}

/// Checks if the current process is running with Administrator elevation.
pub fn is_process_elevated() -> bool {
    unsafe {
        let mut token = HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION::default();
        let mut ret_len = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            Some(&mut elevation as *mut _ as *mut _),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        )
        .is_ok();
        let _ = CloseHandle(token);
        ok && elevation.TokenIsElevated != 0
    }
}

/// Relaunches ClearRoot with UAC elevation ("runas").
pub fn relaunch_as_admin() -> Result<(), u32> {
    let exe = std::env::current_exe().map_err(|_| 1u32)?;
    let exe_w = to_wide_null(&exe.to_string_lossy());
    let verb_w = to_wide_null("runas");
    let args_w = to_wide_null("--elevated-relaunch");
    unsafe {
        let res = ShellExecuteW(
            HWND::default(),
            PCWSTR(verb_w.as_ptr()),
            PCWSTR(exe_w.as_ptr()),
            PCWSTR(args_w.as_ptr()),
            PCWSTR::null(),
            SW_SHOWNORMAL,
        );
        if (res.0 as isize) <= 32 {
            Err(GetLastError().0)
        } else {
            Ok(())
        }
    }
}

/// Raises or resets ClearRoot's own priority so it stays responsive under 95%+ RAM/CPU load.
pub fn apply_process_priority(elevate: bool) {
    unsafe {
        let class = if elevate {
            ABOVE_NORMAL_PRIORITY_CLASS
        } else {
            NORMAL_PRIORITY_CLASS
        };
        let _ = SetPriorityClass(GetCurrentProcess(), class);
    }
}

/// Returns true if the user is in a fullscreen game or presentation (Do-Not-Disturb).
pub fn is_fullscreen_dnd_active() -> bool {
    unsafe {
        if let Ok(state) = SHQueryUserNotificationState() {
            return state == QUNS_BUSY || state == QUNS_RUNNING_D3D_FULL_SCREEN;
        }
        false
    }
}

/// Syncs HKCU\Software\Microsoft\Windows\CurrentVersion\Run\ClearRoot cleanly.
pub fn sync_autostart(enable: bool) -> Result<(), String> {
    let subkey = to_wide_null(r"Software\Microsoft\Windows\CurrentVersion\Run");
    let value_name = to_wide_null("ClearRoot");
    unsafe {
        let mut hkey = HKEY::default();
        let status = RegOpenKeyExW(
            HKEY_CURRENT_USER,
            PCWSTR(subkey.as_ptr()),
            0,
            KEY_SET_VALUE,
            &mut hkey,
        );
        if status.is_err() {
            return Err(format!("RegOpenKeyExW failed: {:?}", status));
        }

        let res = if enable {
            let exe = std::env::current_exe().map_err(|e| e.to_string())?;
            let cmd = format!("\"{}\" --minimized", exe.to_string_lossy());
            let cmd_w = to_wide_null(&cmd);
            let bytes: &[u8] =
                std::slice::from_raw_parts(cmd_w.as_ptr() as *const u8, cmd_w.len() * 2);
            RegSetValueExW(
                hkey,
                PCWSTR(value_name.as_ptr()),
                0,
                REG_SZ,
                Some(bytes),
            )
        } else {
            let del = RegDeleteValueW(hkey, PCWSTR(value_name.as_ptr()));
            if del.0 == 2 {
                windows::Win32::Foundation::ERROR_SUCCESS
            } else {
                del
            }
        };

        let _ = RegCloseKey(hkey);
        if res.is_ok() {
            Ok(())
        } else {
            Err(format!("Registry update failed: {:?}", res))
        }
    }
}

pub struct SingleInstanceGuard(HANDLE);

impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseHandle(self.0);
        }
    }
}

pub fn acquire_single_instance(allow_replace: bool) -> Option<SingleInstanceGuard> {
    let name = to_wide_null("Local\\ClearRoot_SingleInstance_Mutex_v1");
    unsafe {
        let handle = CreateMutexW(None, false, PCWSTR(name.as_ptr())).ok()?;
        if GetLastError() == ERROR_ALREADY_EXISTS && !allow_replace {
            let cls = to_wide_null(IPC_WINDOW_CLASS);
            if let Ok(hwnd) = FindWindowW(PCWSTR(cls.as_ptr()), PCWSTR::null()) {
                if !hwnd.0.is_null() {
                    let _ = PostMessageW(hwnd, WM_CLEARROOT_WAKE, WPARAM(0), LPARAM(0));
                }
            }
            let _ = CloseHandle(handle);
            return None;
        }
        Some(SingleInstanceGuard(handle))
    }
}

pub fn wide_slice_to_string(buf: &[u16]) -> String {
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..len])
}

/// Finds ClearRoot's own top-level GUI HWND by matching current PID and title "ClearRoot".
pub fn find_own_main_hwnd() -> Option<isize> {
    use windows::Win32::Foundation::BOOL;
    struct Ctx {
        pid: u32,
        found: isize,
    }
    unsafe extern "system" fn cb(hwnd: HWND, lparam: LPARAM) -> BOOL {
        let ctx = &mut *(lparam.0 as *mut Ctx);
        let mut pid = 0u32;
        GetWindowThreadProcessId(hwnd, Some(&mut pid));
        if pid == ctx.pid {
            let mut buf = [0u16; 64];
            let n = GetWindowTextW(hwnd, &mut buf);
            if n > 0 && wide_slice_to_string(&buf[..n as usize]) == "ClearRoot" {
                ctx.found = hwnd.0 as isize;
                return BOOL(0);
            }
        }
        BOOL(1)
    }
    let mut ctx = Ctx {
        pid: std::process::id(),
        found: 0,
    };
    unsafe {
        let _ = EnumWindows(Some(cb), LPARAM(&mut ctx as *mut _ as isize));
    }
    if ctx.found != 0 {
        Some(ctx.found)
    } else {
        None
    }
}

/// Shows and reliably brings the main HWND to foreground using async Win32 window ops
/// (zero cross-thread deadlock) plus `AttachThreadInput` + TOPMOST bounce for focus transfer.
pub fn win32_show_and_focus(hwnd_raw: isize) {
    if hwnd_raw == 0 {
        return;
    }
    let hwnd = HWND(hwnd_raw as *mut _);
    unsafe {
        let fg = GetForegroundWindow();
        let cur_tid = GetCurrentThreadId();
        let fg_tid = if !fg.0.is_null() {
            GetWindowThreadProcessId(fg, None)
        } else {
            0
        };
        let target_tid = GetWindowThreadProcessId(hwnd, None);

        let attached_fg = fg_tid != 0
            && fg_tid != cur_tid
            && AttachThreadInput(cur_tid, fg_tid, true).as_bool();
        let attached_target = target_tid != 0
            && target_tid != cur_tid
            && target_tid != fg_tid
            && AttachThreadInput(cur_tid, target_tid, true).as_bool();

        let _ = AllowSetForegroundWindow(ASFW_ANY);
        let _ = ShowWindowAsync(hwnd, SW_SHOW);
        let _ = ShowWindowAsync(hwnd, SW_RESTORE);
        let _ = SetWindowPos(
            hwnd,
            HWND_TOPMOST,
            0,
            0,
            0,
            0,
            SWP_NOMOVE | SWP_NOSIZE | SWP_SHOWWINDOW | SWP_ASYNCWINDOWPOS,
        );
        let _ = SetWindowPos(
            hwnd,
            HWND_NOTOPMOST,
            0,
            0,
            0,
            0,
            SWP_NOMOVE | SWP_NOSIZE | SWP_SHOWWINDOW | SWP_ASYNCWINDOWPOS,
        );
        let _ = BringWindowToTop(hwnd);
        let _ = SetForegroundWindow(hwnd);
        let _ = SetActiveWindow(hwnd);

        if attached_target {
            let _ = AttachThreadInput(cur_tid, target_tid, false);
        }
        if attached_fg {
            let _ = AttachThreadInput(cur_tid, fg_tid, false);
        }
    }
}

pub fn win32_hide_window(hwnd_raw: isize) {
    if hwnd_raw == 0 {
        return;
    }
    let hwnd = HWND(hwnd_raw as *mut _);
    unsafe {
        let _ = ShowWindowAsync(hwnd, SW_HIDE);
    }
}

/// Returns true if the window is currently visible and not minimized.
pub fn win32_is_visible(hwnd_raw: isize) -> bool {
    if hwnd_raw == 0 {
        return false;
    }
    let hwnd = HWND(hwnd_raw as *mut _);
    unsafe { IsWindowVisible(hwnd).as_bool() && !IsIconic(hwnd).as_bool() }
}

pub fn win32_post_close(hwnd_raw: isize) {
    if hwnd_raw == 0 {
        return;
    }
    let hwnd = HWND(hwnd_raw as *mut _);
    unsafe {
        let _ = PostMessageW(hwnd, WM_CLOSE, WPARAM(0), LPARAM(0));
    }
}
