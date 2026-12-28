# ClearRoot

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](./LICENSE)
[![Made with Rust](https://img.shields.io/badge/Made%20with-Rust-orange.svg)](https://www.rust-lang.org/)
[![Platform: Windows](https://img.shields.io/badge/Platform-Windows-blue.svg)](https://github.com/Ccyoloabc/ClearRoot/releases)
[![Release: v0.1.0](https://img.shields.io/badge/Release-v0.1.0-green.svg)](https://github.com/Ccyoloabc/ClearRoot/releases/tag/v0.1.0)

**A 5.77 MB single-file Windows tray app that watches RAM/VRAM, cleans up Agent process trees Task Manager leaves behind, and rolls a bad kill back with one click — built for 16 GB laptops running AI Agents.**

[中文文档](./README_ZH.md)

> **Status: v0.1.0 works, memory target not yet met.** Minimized to tray it uses 35.14 MB working set / 127.39 MB private memory — the design target was under 25 MB. See [Measured performance](#measured-performance) for the honest numbers.

---

## Contents

- [Screenshot](#screenshot)
- [Quick start](#quick-start)
- [What it does](#what-it-does)
- [Measured performance](#measured-performance)
- [Safety & privacy](#safety--privacy)
- [Build from source](#build-from-source)
- [Contributing](#contributing)
- [License](#license)

---

## Screenshot

![ClearRoot main panel — Agent grouping, RAM/VRAM and Port Radar](docs/screenshot-main.png)

---

## Quick start

1. Download `clearroot-windows-x64.exe` from [Releases](https://github.com/Ccyoloabc/ClearRoot/releases) and verify it against the published `.sha256` file.
2. Double-click to run — no installer, no admin rights needed for normal use.
3. Press `Ctrl+Shift+M` anywhere to summon the panel, `Esc` to hide it back to the tray.
4. The tray icon is green / yellow / red by memory pressure. Right-click the icon for settings and quit.

No install, no background service. Delete the `.exe` and it is gone (plus a small config file next to it, or in `%LOCALAPPDATA%` if portable mode is off).

---

## What it does

| Feature | What happens |
|---|---|
| **Agent process grouping** | Merges parent–child trees, groups orphaned `node` / `python` / MCP workers by their full project directory, and isolates headless Playwright/Puppeteer browsers — your daily Chrome/Edge profile is never touched. |
| **Two-stage clean kill** | Sends graceful `WM_CLOSE` first, then freezes survivors top-down (`NtSuspendProcess`), sweeps for children spawned mid-freeze, and terminates. If a terminate fails unexpectedly it resumes instead of leaving a process frozen forever. |
| **Port Radar** | Native Win32 TCP listener scan (no `netstat`) highlights dev ports — `:3000`, `:5173`, `:8000`, `:11434`, `:9222` — with `:port` search and one-click release of a stuck port. |
| **Leak & OOM watch** | Flags processes spiking over +20 MB/s, watches Windows Commit Charge (RAM + pagefile) so an OOM is caught before physical RAM hits 100%, and warns when the system drive drops below 5 GB free. |
| **Freeze / Resume** | Pause a heavy build or runaway Agent without losing in-memory state. Auto-resumes on exit, panic, or Windows logoff/shutdown. |
| **WSL2 / Docker safe reclaim** | Recognises `vmmem` / `vmmemWSL` and offers `wsl --shutdown` instead of a `TerminateProcess` that cannot work. |
| **Rescue log & one-click rollback** | Every kill is written to a local ring journal (`kill_journal.jsonl`, max 50 entries, 0 bytes resident RAM while hidden). Rollback relaunches only the root workbench entrypoint. |
| **Hybrid-GPU battery guard** | Reads passive Windows WDDM/PDH counters first and never wakes a sleeping laptop dGPU via NVML. Works on NVIDIA, AMD, and Intel. |
| **Safety locks** | Windows core processes and ClearRoot itself are hard-locked; IDEs and apps can be whitelisted. Kill identity is verified by `(PID, CreationTime)` on the pinned handle, so a reused PID cannot cause a wrong kill. |
| **Settings** | Bilingual Chinese/English, dark/light theme, visual hotkey recorder with OS conflict check, alert sliders, fullscreen Do-Not-Disturb, autostart toggle, portable mode. |

---

## Measured performance

Measured on the real machine — CPU: 11th Gen Intel(R) Core(TM) i5-11260H @ 2.60GHz / GPU: RTX 3050 Ti + Intel UHD / Memory: 16 GB — final audit round, v0.1.0 release build `6,045,696` bytes, SHA256 `FC8C748BC84278ADC35BF9FB76291AC0759073171C810B59D67C98B97046E7D1`:

| Metric | Measured | Target | Verdict |
|---|---|---|---|
| Single-file size | 5.77 MB | — | ✓ |
| Minimized-to-tray working set (WS) | 35.14 MB | < 25 MB | ✗ ~1.4× over |
| Minimized-to-tray private memory | 127.39 MB | < 25 MB | ✗ ~5.1× over |
| Handles, minimized | 539, stable (T+3s → T+6s) | no leak | ✓ |
| Idle CPU, minimized | 0.0% (0.969 s total CPU at both T+3s and T+6s, zero increment) | 0% | ✓ |
| Automated tests | 22 / 22 passed, verified twice (6.51 s and 6.53 s) | all pass | ✓ |
| Full process scan | ~30 ms (319 processes, 86 groups, 60 ports) | — | measured |

The first build of the same code sat at 358.04 MB WS minimized; switching the renderer from `wgpu` to `glow` brought it to 35.14 MB. Private memory barely moved (127.89 → 127.39 MB) and is the known open item — v0.1.0 ships as usable now, the < 25 MB target is still open work.

---

## Safety & privacy

- **100% offline, zero telemetry, zero network calls.**
- **No kernel drivers, no injection** — documented Win32, DXGI, PDH APIs only; `nvml.dll` is loaded from `System32` only.
- **Secrets never touch disk in plaintext.** Command lines are scrubbed before journaling (`--api-key`, `--token`, `Bearer`, `sk-`, `ghp_`, `user:pass@` URLs). Covered by tests that assert the raw secret never appears in the written file.
- **Portable mode:** create an empty file named `portable` next to the `.exe` and all state stays beside it.

---

## Build from source

Requires a Rust toolchain (stable, MSVC target on Windows).

```powershell
cargo test -- --test-threads=1
cargo build --release
# Output: target\release\clearroot.exe
```

> Note: CI (`.github/workflows/release.yml`) currently runs `cargo test` without `--test-threads=1`. If a CI run flakes, that is the first thing to align.

---

## Contributing

Issues and pull requests are welcome. Please:

1. Keep the binary small and the tray footprint low — that is the point of this tool.
2. Do not add network calls, telemetry, or kernel drivers.
3. Run `cargo test -- --test-threads=1` before submitting.

---

## License

[MIT](./LICENSE)
