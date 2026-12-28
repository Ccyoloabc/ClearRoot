# ClearRoot

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](./LICENSE)
[![Made with Rust](https://img.shields.io/badge/Made%20with-Rust-orange.svg)](https://www.rust-lang.org/)
[![Platform: Windows](https://img.shields.io/badge/Platform-Windows-blue.svg)](https://github.com/Ccyoloabc/ClearRoot/releases)
[![Release: v0.1.0](https://img.shields.io/badge/Release-v0.1.0-green.svg)](https://github.com/Ccyoloabc/ClearRoot/releases/tag/v0.1.0)

**5.77 MB 单文件 Windows 托盘工具：盯着内存/显存，把任务管理器关不干净的 Agent 进程树连根清理，杀错了还能一键回退——为 16 GB 内存、跑 AI Agent 的笔记本做的。**

[English README](./README.md)

> **状态：v0.1.0 能用，但内存目标还没达标。** 最小化到托盘时工作集 35.14 MB、私有内存 127.39 MB，设计目标是 25 MB 以下。实数见[实测性能](#实测性能)，不藏着。

---

## 目录

- [截图](#截图)
- [快速上手](#快速上手)
- [功能](#功能)
- [实测性能](#实测性能)
- [安全与隐私](#安全与隐私)
- [从源码编译](#从源码编译)
- [参与贡献](#参与贡献)
- [开源协议](#开源协议)

---

## 截图

![ClearRoot 主界面——Agent 归组、内存/显存与端口雷达](docs/screenshot-main.png)

---

## 快速上手

1. 去 [Releases](https://github.com/Ccyoloabc/ClearRoot/releases) 下载 `clearroot-windows-x64.exe`，用同页的 `.sha256` 文件核对哈希。
2. 双击运行——不用安装，日常使用不需要管理员权限。
3. 任何地方按 `Ctrl+Shift+M` 呼出面板，`Esc` 藏回托盘。
4. 托盘图标按内存压力变绿/黄/红，右键图标进设置或退出。

不装服务、不留后台。删掉 `.exe` 就干净了（旁边还有个小配置文件，便携模式下在同目录，否则在 `%LOCALAPPDATA%`）。

---

## 功能

| 功能 | 做了什么 |
|---|---|
| **Agent 进程归组** | 合并真实父子进程树，按完整项目路径聚合脱离父进程的 `node` / `python` / MCP 孤儿服务，隔离无头 Playwright/Puppeteer 浏览器——日常 Chrome/Edge 绝不碰。 |
| **两段式安全清理** | 先发温和关闭信号（保未保存的文档），超时后自顶向下冻结整组（`NtSuspendProcess`），补扫冻结瞬间冒出的新子进程再统一终止；万一终止失败自动解冻，绝不留永久假死进程。 |
| **端口雷达** | 原生 Win32 扫描本地 TCP 监听端口（不拉 `netstat`），高亮开发端口 `:3000`、`:5173`、`:8000`、`:11434`、`:9222`，支持 `:端口` 搜索，一键释放卡住的端口。 |
| **泄漏与 OOM 预警** | 内存增速超过 +20 MB/s 的进程自动打标；监控 Windows 虚拟内存 Commit Charge（物理内存看着没满也可能已 OOM）；系统盘低于 5 GB 告警。 |
| **冻结 / 恢复** | 编译或 Agent 突然吃满但不想丢进度？先冻结喘口气，随时恢复；退出、Panic 或注销时强制自动解冻。 |
| **WSL2 / Docker 安全回收** | 识别 `vmmem` / `vmmemWSL`，给官方安全的 `wsl --shutdown` 按钮，而不是无效强杀。 |
| **救机日志 + 一键回退** | 每次清理写本地环形日志（`kill_journal.jsonl`，最多 50 条，平时常驻内存 0 字节）；回退只复活最顶层主工作台入口。 |
| **双显卡防唤醒** | 优先读被动 Windows WDDM/PDH 计数器，独显休眠时绝不调 NVML 唤醒；NVIDIA / AMD / Intel 都支持。 |
| **防误杀锁** | Windows 系统核心与 ClearRoot 自身硬锁不可杀，常用 IDE/工具可加白名单；动手前用 `(PID, CreationTime)` 在句柄上核验身份，PID 复用也杀不错。 |
| **设置** | 中英双语、深/浅主题、可视化热键录制（含系统冲突检测）、告警阈值、全屏免打扰、自启开关、便携模式。 |

---

## 实测性能

真机实测（CPU：11th Gen Intel(R) Core(TM) i5-11260H @ 2.60GHz / GPU：RTX 3050 Ti + Intel UHD / 内存：16 GB），v0.1.0 Release 版最终审计轮，`6,045,696` 字节，SHA256 `FC8C748BC84278ADC35BF9FB76291AC0759073171C810B59D67C98B97046E7D1`：

| 指标 | 实测 | 目标 | 结论 |
|---|---|---|---|
| 单文件体积 | 5.77 MB | — | ✓ |
| 最小化到托盘的工作集 (WS) | 35.14 MB | < 25 MB | ✗ 约 1.4 倍 |
| 最小化到托盘的私有内存 | 127.39 MB | < 25 MB | ✗ 约 5.1 倍 |
| 句柄数（最小化） | 539，T+3s → T+6s 稳定 | 不泄漏 | ✓ |
| 待机 CPU（最小化） | 0.0%（T+3s 与 T+6s 总 CPU 均为 0.969s，零增长） | 0% | ✓ |
| 自动化测试 | 22 / 22 通过，独立核实两遍（6.51s、6.53s） | 全过 | ✓ |
| 全量进程扫描 | 约 30 ms（319 进程、86 组、60 端口） | — | 实测值 |

同一份代码的第一版最小化时工作集是 358.04 MB，渲染器从 `wgpu` 换成 `glow` 后降到 35.14 MB；但私有内存几乎没动（127.89 → 127.39 MB），这是已知的待办项——v0.1.0 先按能用交付，< 25 MB 目标继续攻。

---

## 安全与隐私

- **100% 离线，零遥测，零网络请求。**
- **无内核驱动，无注入**——只用公开 Win32、DXGI、PDH 接口；`nvml.dll` 只从 `System32` 加载。
- **凭据绝不明文落盘。** 写日志前先脱敏命令行（`--api-key`、`--token`、`Bearer`、`sk-`、`ghp_`、含密码的数据库 URL），有测试断言原始密钥绝不会出现在写盘内容里。
- **便携模式：** 在 `.exe` 旁边建一个空文件 `portable`，所有状态都留在同目录。

---

## 从源码编译

需要 Rust 工具链（Windows 上用 stable + MSVC target）。

```powershell
cargo test -- --test-threads=1
cargo build --release
# 输出单文件：target\release\clearroot.exe
```

> 注意：CI（`.github/workflows/release.yml`）现在跑的是不带 `--test-threads=1` 的 `cargo test`。如果 CI 第一次跑测试不稳，先对齐这一处。

---

## 参与贡献

欢迎提 Issue 和 PR。请注意：

1. 保持二进制小、托盘占用低——这就是这个工具存在的意义。
2. 不要加网络请求、遥测或内核驱动。
3. 提交前跑 `cargo test -- --test-threads=1`。

---

## 开源协议

[MIT](./LICENSE)
