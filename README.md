# ClearRoot

**Ultra-lightweight Windows performance monitor, Agent process-tree/orphan cleaner, Web Dev Port Radar, and zero-RAM rescue rollback tool.**

Built in pure Rust (`eframe/egui` + native Win32 + DXGI/PDH + lazy NVML) into a single **5.7 MB** portable executable — engineered specifically for **16 GB RAM / low-VRAM laptops running AI Agents and Web Coding toolchains**.

[中文文档](./README_ZH.md)

---

## Core Features

- **Ultra-Light & Instant Rescue**:
  - Single portable `.exe` (~5.8 MB), zero Electron / WebView2 overhead, 0% idle CPU in tray.
  - Summon anywhere with a customizable global hotkey (`Ctrl+Shift+M` default, visual hotkey recorder + real OS conflict check in Settings), dismiss with `Esc`.
- **Cleans What Task Manager Leaves Behind**:
  - **3-Layer Explainable Agent Grouping**: Merges parent-child trees, groups detached orphan `node` / `python` / MCP workers by full canonical project directory (preventing leaf-name collisions), and isolates automated/headless Playwright/Puppeteer browsers (**never touches your daily Chrome/Edge profile**).
  - **Anti-Respawn Two-Stage Kill**: Sends graceful `WM_CLOSE` first, then freezes survivors top-down via `NtSuspendProcess`, runs a post-freeze catch-up sweep for newly spawned children, and terminates cleanly (automatically resuming on any unexpected terminate failure so nothing is ever left permanently frozen).
  - **Zero-TOCTOU Identity Verification**: Pins process handles and verifies `(PID, CreationTime)` directly on the handle before any action.
- **Built for Low-Spec Web Coding**:
  - **Port Radar (`:3000`, `:5173`, `:8000`, `:11434`...)**: Native Win32 `GetExtendedTcpTable` TCP listener scan (< 1 ms, no `netstat`), highlights Web Dev / AI ports, shows port badges directly on Agent groups, supports `:port` search, and frees stuck ports cleanly with confirmation.
  - **Memory Leak Velocity + Commit & C-Drive Guard**: Flags runaway processes spiking > +20 MB/s (`🔥 Spike`), monitors Windows Commit Charge (RAM + Pagefile) to catch imminent OOM before physical RAM hits 100%, and warns if the system drive drops below 5 GB free.
  - **Freeze / Resume (`⏸ / ▶`)**: Temporarily suspend a heavy build or runaway Agent without losing in-memory state — auto-resumes on exit, panic, or Windows logoff/shutdown.
  - **WSL2 / Docker (`vmmem`) Safe Reclaim**: Recognizes `vmmem`/`vmmemWSL` and provides a safe `wsl --shutdown` action instead of failing `TerminateProcess`.
- **Zero-RAM Rescue Log & One-Click Rollback**:
  - Every kill writes a compact redacted record to a local disk ring journal (`kill_journal.jsonl`, max 50 entries, **0 bytes resident RAM** while hidden). Secrets (`--api-key`, `--token`, `Bearer`, `sk-`, `ghp_`, `user:pass@` URLs) are scrubbed **before** touching disk.
  - One-click **Rollback** relaunches **only the clean root workbench entrypoint** (filtering out Chromium/Electron `--type=renderer`/`--type=gpu-process` children), warns if RAM is still critically high, and detects stale `.git/index.lock` files safely.
- **Hybrid-GPU Battery Guard & Multi-Vendor VRAM**:
  - Uses passive Windows WDDM/PDH counters first; **never wakes a sleeping laptop dGPU** via NVML. Enriches active NVIDIA GPUs with temperature + compute/graphics VRAM via System32-only `nvml.dll` loading (immune to DLL hijacking). Works on NVIDIA, AMD, and Intel GPUs.
- **Fool-Proof Safety & Customization**:
  - Hard-locks Windows core processes and ClearRoot itself; soft-protects whitelisted IDEs/apps.
  - Full Settings UI (bilingual Chinese / English, Dark / Light theme, hotkey recorder, alert sliders, fullscreen Do-Not-Disturb, whitelist & custom Agent rules, clean HKCU autostart toggle, portable mode, atomic `MoveFileExW` config persistence + corrupt config self-healing).

## Security & Transparency

- **100% Offline, Zero Telemetry**: Zero network calls.
- **Zero Kernel Drivers or Injection**: Pure documented Win32, DXGI, PDH, and System32 `nvml.dll` APIs.
- **Portable Mode**: Create an empty file named `portable` (or `clearroot.toml`) next to `clearroot.exe`.

## Build from Source

```powershell
cargo test -- --test-threads=1
cargo build --release
# Output: target\release\clearroot.exe
```

## License

[MIT](./LICENSE)
