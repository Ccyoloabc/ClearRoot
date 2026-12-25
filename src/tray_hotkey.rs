use crate::config::{HotkeyConfig, Language};
use crate::core::win_util::{
    find_own_main_hwnd, to_wide_null, win32_hide_window, win32_is_visible, win32_post_close,
    win32_show_and_focus, IPC_WINDOW_CLASS, WM_CLEARROOT_WAKE,
};
use crate::i18n::tr;
use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;
use windows::core::PCWSTR;
use windows::Win32::Foundation::{GetLastError, HINSTANCE, HWND, LPARAM, LRESULT, POINT, WPARAM};
use windows::Win32::Graphics::Gdi::{
    CreateBitmap, CreateDIBSection, DeleteObject, GetDC, ReleaseDC, BITMAPINFO, BITMAPINFOHEADER,
    BI_RGB, DIB_RGB_COLORS,
};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::Input::KeyboardAndMouse::{
    RegisterHotKey, UnregisterHotKey, HOT_KEY_MODIFIERS, MOD_ALT, MOD_CONTROL, MOD_NOREPEAT,
    MOD_SHIFT, MOD_WIN,
};
use windows::Win32::UI::Shell::{
    Shell_NotifyIconW, NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE, NIM_MODIFY,
    NOTIFYICONDATAW,
};
use windows::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, ChangeWindowMessageFilterEx, CreateIconIndirect, CreatePopupMenu, CreateWindowExW,
    DefWindowProcW, DestroyIcon, DestroyMenu, DestroyWindow, DispatchMessageW, GetCursorPos,
    GetMessageW, PostMessageW, PostQuitMessage, RegisterClassW, RegisterWindowMessageW,
    SetForegroundWindow, TrackPopupMenu, TranslateMessage, HICON, ICONINFO, MF_SEPARATOR,
    MF_STRING, MSG, MSGFLT_ALLOW, TPM_BOTTOMALIGN, TPM_LEFTALIGN, WM_APP, WM_COMMAND,
    WM_ENDSESSION, WM_HOTKEY, WM_LBUTTONDBLCLK, WM_LBUTTONUP, WM_NULL, WM_QUERYENDSESSION,
    WM_RBUTTONUP, WNDCLASSW,
};

const HOTKEY_ID: i32 = 1;
const WM_TRAY_CALLBACK: u32 = WM_APP + 1;
const WM_EXEC_CMD: u32 = WM_APP + 2;

const MENU_ID_OPEN: usize = 1001;
const MENU_ID_TRIM: usize = 1002;
const MENU_ID_SETTINGS: usize = 1003;
const MENU_ID_QUIT: usize = 1004;

#[derive(Debug, Clone)]
pub enum TrayEvent {
    TogglePanel,
    ShowPanel,
    OpenSettings,
    TrimCache,
    SessionEnding,
    Quit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayStatusTier {
    Healthy,
    Warning,
    Critical,
}

enum TrayCommand {
    RebindHotkey {
        hotkey: HotkeyConfig,
        reply: Sender<Result<(), u32>>,
    },
    UnbindHotkey {
        reply: Sender<()>,
    },
    UpdateVisual {
        tier: TrayStatusTier,
        tooltip: String,
    },
    UpdateLanguage(Language),
    Shutdown,
}

pub struct TrayHotkeyController {
    cmd_tx: Sender<TrayCommand>,
    hwnd_raw: isize,
    join_handle: Option<JoinHandle<()>>,
}

pub struct TraySharedFlags {
    pub main_hwnd: Arc<AtomicIsize>,
    pub is_visible: Arc<AtomicBool>,
    pub force_scan_now: Arc<AtomicBool>,
    pub recording_hotkey: Arc<AtomicBool>,
    pub quit_requested: Arc<AtomicBool>,
}

impl TrayHotkeyController {
    pub fn spawn(
        initial_hotkey: HotkeyConfig,
        initial_lang: Language,
        retry_hotkey_on_elevate: bool,
        shared: TraySharedFlags,
        on_event: Box<dyn Fn(TrayEvent) + Send + 'static>,
    ) -> (Self, Result<(), u32>) {
        let (cmd_tx, cmd_rx) = mpsc::channel::<TrayCommand>();
        let (ready_tx, ready_rx) = mpsc::channel::<(isize, Result<(), u32>)>();

        let handle = thread::Builder::new()
            .name("clearroot-tray-hotkey".into())
            .spawn(move || {
                run_win32_loop(
                    initial_hotkey,
                    initial_lang,
                    retry_hotkey_on_elevate,
                    shared,
                    cmd_rx,
                    ready_tx,
                    on_event,
                );
            })
            .expect("spawn tray/hotkey thread");

        let (hwnd_raw, hk_res) = ready_rx.recv().unwrap_or((0, Err(1)));
        (
            Self {
                cmd_tx,
                hwnd_raw,
                join_handle: Some(handle),
            },
            hk_res,
        )
    }

    pub fn rebind_hotkey(&self, hotkey: HotkeyConfig) -> Result<(), u32> {
        if self.hwnd_raw == 0 {
            return Err(1);
        }
        let (tx, rx) = mpsc::channel();
        if self
            .cmd_tx
            .send(TrayCommand::RebindHotkey { hotkey, reply: tx })
            .is_err()
        {
            return Err(1);
        }
        self.wake_loop();
        rx.recv_timeout(Duration::from_secs(2)).unwrap_or(Err(1))
    }

    pub fn unbind_hotkey(&self) {
        if self.hwnd_raw == 0 {
            return;
        }
        let (tx, rx) = mpsc::channel();
        if self.cmd_tx.send(TrayCommand::UnbindHotkey { reply: tx }).is_ok() {
            self.wake_loop();
            let _ = rx.recv_timeout(Duration::from_millis(500));
        }
    }

    pub fn update_visual(&self, tier: TrayStatusTier, tooltip: String) {
        if self.hwnd_raw == 0 {
            return;
        }
        let _ = self.cmd_tx.send(TrayCommand::UpdateVisual { tier, tooltip });
        self.wake_loop();
    }

    pub fn update_language(&self, lang: Language) {
        if self.hwnd_raw == 0 {
            return;
        }
        let _ = self.cmd_tx.send(TrayCommand::UpdateLanguage(lang));
        self.wake_loop();
    }

    /// Cleanly removes tray icon and joins the Win32 message thread so no ghost icon lingers.
    pub fn shutdown(&mut self) {
        if self.hwnd_raw != 0 {
            let _ = self.cmd_tx.send(TrayCommand::Shutdown);
            self.wake_loop();
        }
        if let Some(h) = self.join_handle.take() {
            let _ = h.join();
        }
    }

    fn wake_loop(&self) {
        if self.hwnd_raw != 0 {
            unsafe {
                let _ = PostMessageW(
                    HWND(self.hwnd_raw as *mut _),
                    WM_EXEC_CMD,
                    WPARAM(0),
                    LPARAM(0),
                );
            }
        }
    }
}

struct LoopState {
    cmd_rx: Receiver<TrayCommand>,
    shared: TraySharedFlags,
    on_event: Box<dyn Fn(TrayEvent) + Send + 'static>,
    lang: Language,
    current_icon: HICON,
    current_tier: TrayStatusTier,
    last_tooltip: String,
    wm_taskbar_created: u32,
}

thread_local! {
    static STATE: std::cell::RefCell<Option<LoopState>> = const { std::cell::RefCell::new(None) };
}

fn run_win32_loop(
    initial_hotkey: HotkeyConfig,
    initial_lang: Language,
    retry_hotkey_on_elevate: bool,
    shared: TraySharedFlags,
    cmd_rx: Receiver<TrayCommand>,
    ready_tx: Sender<(isize, Result<(), u32>)>,
    on_event: Box<dyn Fn(TrayEvent) + Send + 'static>,
) {
    unsafe {
        let hinst: HINSTANCE = GetModuleHandleW(PCWSTR::null()).unwrap_or_default().into();
        let cls_w = to_wide_null(IPC_WINDOW_CLASS);

        let wc = WNDCLASSW {
            lpfnWndProc: Some(wnd_proc),
            hInstance: hinst,
            lpszClassName: PCWSTR(cls_w.as_ptr()),
            ..Default::default()
        };
        RegisterClassW(&wc);

        let hwnd = match CreateWindowExW(
            Default::default(),
            PCWSTR(cls_w.as_ptr()),
            PCWSTR(cls_w.as_ptr()),
            Default::default(),
            0,
            0,
            0,
            0,
            HWND::default(),
            None,
            hinst,
            None,
        ) {
            Ok(h) if !h.0.is_null() => h,
            _ => {
                // Bail cleanly instead of leaving a deadlocked channel!
                let _ = ready_tx.send((0, Err(GetLastError().0)));
                return;
            }
        };

        // H7: Allow medium-IL second instances to send WM_CLEARROOT_WAKE even when ClearRoot is elevated.
        let _ = ChangeWindowMessageFilterEx(hwnd, WM_CLEARROOT_WAKE, MSGFLT_ALLOW, None);

        let taskbar_msg_w = to_wide_null("TaskbarCreated");
        let wm_taskbar_created = RegisterWindowMessageW(PCWSTR(taskbar_msg_w.as_ptr()));

        let icon = create_status_icon(TrayStatusTier::Healthy);
        add_tray_icon(hwnd, icon, "ClearRoot");

        // H7: When relaunching as Admin, briefly retry hotkey bind while previous instance finishes exiting.
        let mut hk_res = register_hotkey_win32(hwnd, &initial_hotkey);
        if retry_hotkey_on_elevate && hk_res == Err(1409) {
            for _ in 0..10 {
                thread::sleep(Duration::from_millis(180));
                hk_res = register_hotkey_win32(hwnd, &initial_hotkey);
                if hk_res.is_ok() {
                    break;
                }
            }
        }

        STATE.with(|s| {
            *s.borrow_mut() = Some(LoopState {
                cmd_rx,
                shared,
                on_event,
                lang: initial_lang,
                current_icon: icon,
                current_tier: TrayStatusTier::Healthy,
                last_tooltip: "ClearRoot".into(),
                wm_taskbar_created,
            });
        });

        let _ = ready_tx.send((hwnd.0 as isize, hk_res));

        // H6: Check `.0 > 0` (NOT `.as_bool()`), because GetMessageW returns -1 on error!
        let mut msg = MSG::default();
        while GetMessageW(&mut msg, HWND::default(), 0, 0).0 > 0 {
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }

        let _ = UnregisterHotKey(hwnd, HOTKEY_ID);
        remove_tray_icon(hwnd);
        STATE.with(|s| {
            if let Some(st) = s.borrow_mut().take() {
                if !st.current_icon.0.is_null() {
                    let _ = DestroyIcon(st.current_icon);
                }
            }
        });
        let _ = DestroyWindow(hwnd);
    }
}

unsafe extern "system" fn wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    // H6: Re-register tray icon automatically if Explorer.exe restarts.
    let is_taskbar_recreated = STATE.with(|s| {
        s.borrow()
            .as_ref()
            .map(|st| st.wm_taskbar_created != 0 && msg == st.wm_taskbar_created)
            .unwrap_or(false)
    });
    if is_taskbar_recreated {
        STATE.with(|s| {
            if let Some(st) = s.borrow().as_ref() {
                add_tray_icon(hwnd, st.current_icon, &st.last_tooltip);
            }
        });
        return LRESULT(0);
    }

    match msg {
        WM_HOTKEY => {
            if wparam.0 as i32 == HOTKEY_ID {
                handle_direct_toggle();
            }
            LRESULT(0)
        }
        WM_CLEARROOT_WAKE => {
            handle_direct_show(TrayEvent::ShowPanel);
            LRESULT(0)
        }
        WM_QUERYENDSESSION => {
            emit(TrayEvent::SessionEnding);
            LRESULT(1) // Allow Windows logoff/shutdown after unfreezing.
        }
        WM_ENDSESSION => {
            if wparam.0 != 0 {
                emit(TrayEvent::SessionEnding);
            }
            LRESULT(0)
        }
        WM_TRAY_CALLBACK => {
            let evt = (lparam.0 & 0xFFFF) as u32;
            match evt {
                WM_LBUTTONUP | WM_LBUTTONDBLCLK => handle_direct_toggle(),
                WM_RBUTTONUP => show_tray_context_menu(hwnd),
                _ => {}
            }
            LRESULT(0)
        }
        WM_COMMAND => {
            let id = wparam.0 & 0xFFFF;
            match id {
                MENU_ID_OPEN => handle_direct_show(TrayEvent::ShowPanel),
                MENU_ID_TRIM => emit(TrayEvent::TrimCache),
                MENU_ID_SETTINGS => handle_direct_show(TrayEvent::OpenSettings),
                MENU_ID_QUIT => handle_direct_quit(),
                _ => {}
            }
            LRESULT(0)
        }
        WM_EXEC_CMD => {
            process_pending_commands(hwnd);
            LRESULT(0)
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

fn resolve_main_hwnd(shared: &TraySharedFlags) -> isize {
    let cur = shared.main_hwnd.load(Ordering::Relaxed);
    if cur != 0 {
        return cur;
    }
    if let Some(found) = find_own_main_hwnd() {
        shared.main_hwnd.store(found, Ordering::Relaxed);
        found
    } else {
        0
    }
}

/// Directly toggles ClearRoot's OS HWND right on the WM_HOTKEY / Tray thread.
fn handle_direct_toggle() {
    STATE.with(|s| {
        let borrow = s.borrow();
        let Some(st) = borrow.as_ref() else { return };
        if st.shared.recording_hotkey.load(Ordering::Relaxed) {
            return;
        }
        let main_hwnd = resolve_main_hwnd(&st.shared);
        if win32_is_visible(main_hwnd) {
            st.shared.is_visible.store(false, Ordering::Relaxed);
            win32_hide_window(main_hwnd);
            (st.on_event)(TrayEvent::TogglePanel);
        } else {
            st.shared.is_visible.store(true, Ordering::Relaxed);
            st.shared.force_scan_now.store(true, Ordering::Relaxed);
            win32_show_and_focus(main_hwnd);
            (st.on_event)(TrayEvent::ShowPanel);
        }
    });
}

fn handle_direct_show(ev: TrayEvent) {
    STATE.with(|s| {
        let borrow = s.borrow();
        let Some(st) = borrow.as_ref() else { return };
        let main_hwnd = resolve_main_hwnd(&st.shared);
        st.shared.is_visible.store(true, Ordering::Relaxed);
        st.shared.force_scan_now.store(true, Ordering::Relaxed);
        win32_show_and_focus(main_hwnd);
        (st.on_event)(ev);
    });
}

fn handle_direct_quit() {
    STATE.with(|s| {
        let borrow = s.borrow();
        let Some(st) = borrow.as_ref() else { return };
        st.shared.quit_requested.store(true, Ordering::Relaxed);
        let main_hwnd = resolve_main_hwnd(&st.shared);
        (st.on_event)(TrayEvent::Quit);
        // Post async wake + close to UI thread, then immediately quit this tray message loop
        // so UI thread's `tray.shutdown().join()` NEVER deadlocks!
        win32_show_and_focus(main_hwnd);
        win32_post_close(main_hwnd);
    });
    unsafe {
        PostQuitMessage(0);
    }
}

fn emit(ev: TrayEvent) {
    STATE.with(|s| {
        if let Some(st) = s.borrow().as_ref() {
            (st.on_event)(ev);
        }
    });
}

unsafe fn process_pending_commands(hwnd: HWND) {
    let mut should_quit = false;
    STATE.with(|s| {
        let mut borrow = s.borrow_mut();
        let Some(st) = borrow.as_mut() else { return };
        while let Ok(cmd) = st.cmd_rx.try_recv() {
            match cmd {
                TrayCommand::RebindHotkey { hotkey, reply } => {
                    let _ = UnregisterHotKey(hwnd, HOTKEY_ID);
                    let res = register_hotkey_win32(hwnd, &hotkey);
                    let _ = reply.send(res);
                }
                TrayCommand::UnbindHotkey { reply } => {
                    let _ = UnregisterHotKey(hwnd, HOTKEY_ID);
                    let _ = reply.send(());
                }
                TrayCommand::UpdateVisual { tier, tooltip } => {
                    let new_icon = if tier != st.current_tier {
                        let ic = create_status_icon(tier);
                        let old = st.current_icon;
                        st.current_icon = ic;
                        st.current_tier = tier;
                        if !old.0.is_null() {
                            let _ = DestroyIcon(old);
                        }
                        ic
                    } else {
                        st.current_icon
                    };
                    st.last_tooltip = tooltip.clone();
                    modify_tray_icon(hwnd, new_icon, &tooltip);
                }
                TrayCommand::UpdateLanguage(lang) => {
                    st.lang = lang;
                }
                TrayCommand::Shutdown => {
                    should_quit = true;
                }
            }
        }
    });
    if should_quit {
        PostQuitMessage(0);
    }
}

unsafe fn show_tray_context_menu(hwnd: HWND) {
    let lang = STATE.with(|s| s.borrow().as_ref().map(|st| st.lang).unwrap_or(Language::ZhCn));
    let strings = tr(lang);

    let Ok(menu) = CreatePopupMenu() else { return };
    let open_w = to_wide_null(strings.tray_open);
    let trim_w = to_wide_null(strings.tray_trim);
    let set_w = to_wide_null(strings.tray_settings);
    let quit_w = to_wide_null(strings.tray_quit);

    let _ = AppendMenuW(menu, MF_STRING, MENU_ID_OPEN, PCWSTR(open_w.as_ptr()));
    let _ = AppendMenuW(menu, MF_STRING, MENU_ID_TRIM, PCWSTR(trim_w.as_ptr()));
    let _ = AppendMenuW(menu, MF_STRING, MENU_ID_SETTINGS, PCWSTR(set_w.as_ptr()));
    let _ = AppendMenuW(menu, MF_SEPARATOR, 0, PCWSTR::null());
    let _ = AppendMenuW(menu, MF_STRING, MENU_ID_QUIT, PCWSTR(quit_w.as_ptr()));

    let mut pt = POINT::default();
    let _ = GetCursorPos(&mut pt);
    let _ = SetForegroundWindow(hwnd);
    let _ = TrackPopupMenu(menu, TPM_LEFTALIGN | TPM_BOTTOMALIGN, pt.x, pt.y, 0, hwnd, None);
    // M4: Required by Win32 docs so the popup menu dismisses cleanly when clicking elsewhere.
    let _ = PostMessageW(hwnd, WM_NULL, WPARAM(0), LPARAM(0));
    let _ = DestroyMenu(menu);
}

unsafe fn register_hotkey_win32(hwnd: HWND, hk: &HotkeyConfig) -> Result<(), u32> {
    if !hk.has_modifier() || hk.vk_code == 0 {
        return Err(87);
    }
    let mut mods = MOD_NOREPEAT;
    if hk.ctrl {
        mods |= MOD_CONTROL;
    }
    if hk.shift {
        mods |= MOD_SHIFT;
    }
    if hk.alt {
        mods |= MOD_ALT;
    }
    if hk.win {
        mods |= MOD_WIN;
    }
    if RegisterHotKey(hwnd, HOTKEY_ID, HOT_KEY_MODIFIERS(mods.0), hk.vk_code).is_ok() {
        Ok(())
    } else {
        Err(GetLastError().0)
    }
}

unsafe fn add_tray_icon(hwnd: HWND, icon: HICON, tooltip: &str) {
    let mut nid = build_nid(hwnd, icon, tooltip);
    let _ = Shell_NotifyIconW(NIM_ADD, &mut nid);
}

unsafe fn modify_tray_icon(hwnd: HWND, icon: HICON, tooltip: &str) {
    let mut nid = build_nid(hwnd, icon, tooltip);
    let _ = Shell_NotifyIconW(NIM_MODIFY, &mut nid);
}

unsafe fn remove_tray_icon(hwnd: HWND) {
    let mut nid = NOTIFYICONDATAW::default();
    nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
    nid.hWnd = hwnd;
    nid.uID = 1;
    let _ = Shell_NotifyIconW(NIM_DELETE, &mut nid);
}

fn build_nid(hwnd: HWND, icon: HICON, tooltip: &str) -> NOTIFYICONDATAW {
    let mut nid = NOTIFYICONDATAW::default();
    nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
    nid.hWnd = hwnd;
    nid.uID = 1;
    nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
    nid.uCallbackMessage = WM_TRAY_CALLBACK;
    nid.hIcon = icon;
    let wide: Vec<u16> = tooltip.encode_utf16().take(127).collect();
    for (i, ch) in wide.into_iter().enumerate() {
        nid.szTip[i] = ch;
    }
    nid
}

unsafe fn create_status_icon(tier: TrayStatusTier) -> HICON {
    let size = 32i32;
    let (r, g, b): (u8, u8, u8) = match tier {
        TrayStatusTier::Healthy => (34, 197, 94),
        TrayStatusTier::Warning => (245, 158, 11),
        TrayStatusTier::Critical => (239, 68, 68),
    };

    let bmi = BITMAPINFO {
        bmiHeader: BITMAPINFOHEADER {
            biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
            biWidth: size,
            biHeight: -size,
            biPlanes: 1,
            biBitCount: 32,
            biCompression: BI_RGB.0,
            ..Default::default()
        },
        ..Default::default()
    };

    let hdc = GetDC(HWND::default());
    let mut bits_ptr: *mut std::ffi::c_void = std::ptr::null_mut();
    let Ok(hbm_color) = CreateDIBSection(hdc, &bmi, DIB_RGB_COLORS, &mut bits_ptr, None, 0) else {
        let _ = ReleaseDC(HWND::default(), hdc);
        return HICON::default();
    };
    let _ = ReleaseDC(HWND::default(), hdc);

    if !bits_ptr.is_null() {
        let pixels = std::slice::from_raw_parts_mut(bits_ptr as *mut u8, (size * size * 4) as usize);
        let cx = 15.5f32;
        let cy = 15.5f32;
        for y in 0..size {
            for x in 0..size {
                let dx = x as f32 - cx;
                let dy = y as f32 - cy;
                let dist = (dx * dx + dy * dy).sqrt();
                let idx = ((y * size + x) * 4) as usize;
                if dist <= 14.5 {
                    let is_ring = dist >= 10.2;
                    let is_stem = (x >= 14 && x <= 17 && y >= 8 && y <= 23)
                        || (y >= 17 && y <= 20 && ((x >= 9 && x <= 14) || (x >= 17 && x <= 22)));
                    let (pr, pg, pb, pa) = if is_ring {
                        (r, g, b, 255)
                    } else if is_stem {
                        (245, 248, 252, 255)
                    } else {
                        (18, 22, 30, 245)
                    };
                    pixels[idx] = pb;
                    pixels[idx + 1] = pg;
                    pixels[idx + 2] = pr;
                    pixels[idx + 3] = pa;
                } else {
                    pixels[idx] = 0;
                    pixels[idx + 1] = 0;
                    pixels[idx + 2] = 0;
                    pixels[idx + 3] = 0;
                }
            }
        }
    }

    // M4: Always provide an initialized zeroed monochrome mask (32x32 / 8 = 128 bytes).
    let mask_bits = [0u8; 128];
    let hbm_mask = CreateBitmap(size, size, 1, 1, Some(mask_bits.as_ptr() as *const _));
    let ii = ICONINFO {
        fIcon: true.into(),
        xHotspot: 0,
        yHotspot: 0,
        hbmMask: hbm_mask,
        hbmColor: hbm_color,
    };
    let icon = CreateIconIndirect(&ii).unwrap_or_default();
    let _ = DeleteObject(hbm_color);
    let _ = DeleteObject(hbm_mask);
    icon
}
