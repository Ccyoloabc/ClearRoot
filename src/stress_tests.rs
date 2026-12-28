use crate::config::{AppConfig, ConfigStore};
use crate::core::collector::SystemCollector;
use crate::core::journal::{detect_git_index_lock, remove_git_index_lock, KillJournalStore};
use crate::core::killer::{execute_safe_kill, freeze_processes, resume_processes};
use crate::core::types::{KillOutcome, ProcessInfo, ProcessKey, ProtectionLevel};
use std::collections::HashSet;
use std::fs;
use std::net::TcpListener;
use std::os::windows::process::CommandExt;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const CREATE_NO_WINDOW: u32 = 0x08000000;
const DETACHED_PROCESS: u32 = 0x00000008;

/// Stress Test 1: Rogue Watchdog ("打地鼠") Respawn Tree.
/// Spawns a PowerShell supervisor that continuously respawns child processes every 120ms,
/// then verifies ClearRoot's Stage 2A freeze + catch-up sweep wipes parent + all children with 0 survivors.
#[test]
fn stress_1_respawn_watchdog_zero_survivors() {
    let marker = format!("CR_WATCHDOG_{}", std::process::id());
    let script = format!(
        "$env:CR_TAG='{}'; while($true) {{ $p = Start-Process cmd.exe -ArgumentList '/c','ping','-n','20','127.0.0.1','&&','echo','{}' -WindowStyle Hidden -PassThru; Start-Sleep -Milliseconds 180 }}",
        marker, marker
    );

    let mut parent = Command::new("powershell.exe")
        .args(["-NoProfile", "-Command", &script])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .expect("spawn watchdog");
    let parent_pid = parent.id();

    std::thread::sleep(Duration::from_millis(900));

    let cfg = AppConfig::default();
    let mut collector = SystemCollector::new();
    let snap = collector.collect(&cfg, true);

    let targets: Vec<ProcessInfo> = snap
        .processes
        .iter()
        .filter(|p| {
            p.key.pid == parent_pid
                || p.ppid == parent_pid
                || p.cmdline.as_deref().unwrap_or("").contains(&marker)
        })
        .cloned()
        .collect();
    assert!(!targets.is_empty(), "watchdog parent should be detected");

    let out = execute_safe_kill(&targets, 300, true, false);
    assert!(out.terminated_forcefully >= 1, "watchdog should be terminated");
    let _ = parent.wait();

    // Wait 600ms and verify NO newly respawned children remain.
    std::thread::sleep(Duration::from_millis(600));
    let snap_after = collector.collect(&cfg, true);
    let survivors: Vec<_> = snap_after
        .processes
        .iter()
        .filter(|p| {
            p.key.pid == parent_pid
                || p.ppid == parent_pid
                || p.cmdline.as_deref().unwrap_or("").contains(&marker)
        })
        .collect();
    // Clean up any ping grandchild that might have outlived cmd.exe if any, and assert zero watchdog survivors.
    assert!(
        survivors.is_empty(),
        "expected 0 watchdog survivors, found {:?}",
        survivors.iter().map(|s| (&s.name, s.key.pid)).collect::<Vec<_>>()
    );
}

/// Stress Test 2: Detached Orphan Swarm & Same-Leaf-Folder Project Isolation.
/// Spawns two distinct detached orphan workers in `proj_a/frontend` and `proj_b/frontend`,
/// verifies they do NOT collide into one group, and killing `proj_a` leaves `proj_b` alive!
#[test]
fn stress_2_orphan_isolation_no_folder_collision() {
    let base = std::env::temp_dir().join(format!("cr_iso_{}", std::process::id()));
    let dir_a = base.join("proj_alpha").join("frontend");
    let dir_b = base.join("proj_beta").join("frontend");
    let _ = fs::create_dir_all(&dir_a);
    let _ = fs::create_dir_all(&dir_b);

    let script_a = dir_a.join("worker_a.js");
    let script_b = dir_b.join("worker_b.js");
    fs::write(&script_a, "setInterval(() => {}, 1000);").unwrap();
    fs::write(&script_b, "setInterval(() => {}, 1000);").unwrap();

    // Spawn two detached node workers via short-lived cmd launchers so both become true orphans!
    let mut launcher_a = Command::new("cmd.exe")
        .args(["/c", "start", "/b", "node.exe", script_a.to_str().unwrap()])
        .current_dir(&dir_a)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW | DETACHED_PROCESS)
        .spawn()
        .expect("spawn orphan A");
    let mut launcher_b = Command::new("cmd.exe")
        .args(["/c", "start", "/b", "node.exe", script_b.to_str().unwrap()])
        .current_dir(&dir_b)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW | DETACHED_PROCESS)
        .spawn()
        .expect("spawn orphan B");
    let _ = launcher_a.wait();
    let _ = launcher_b.wait();

    std::thread::sleep(Duration::from_millis(700));

    let cfg = AppConfig::default();
    let mut collector = SystemCollector::new();
    let snap = collector.collect(&cfg, true);

    let grp_a = snap
        .groups
        .iter()
        .find(|g| g.display_name.contains("proj_alpha/frontend"))
        .cloned();
    let grp_b = snap
        .groups
        .iter()
        .find(|g| g.display_name.contains("proj_beta/frontend"))
        .cloned();

    assert!(grp_a.is_some(), "should group orphan A under proj_alpha/frontend");
    assert!(grp_b.is_some(), "should group orphan B under proj_beta/frontend");
    let ga = grp_a.unwrap();
    let gb = grp_b.unwrap();
    assert_ne!(ga.id, gb.id, "same-leaf frontend dirs must NEVER share a group id!");

    // Kill ONLY group A.
    let out_a = execute_safe_kill(&ga.processes, 300, true, false);
    assert!(out_a.terminated_forcefully >= 1);

    std::thread::sleep(Duration::from_millis(300));
    let snap2 = collector.collect(&cfg, true);
    let still_b = snap2
        .groups
        .iter()
        .find(|g| g.id == gb.id)
        .cloned();
    assert!(still_b.is_some(), "killing proj_alpha/frontend must leave proj_beta/frontend alive!");

    // Clean up group B and temp dirs.
    let _ = execute_safe_kill(&still_b.unwrap().processes, 300, true, false);
    let _ = fs::remove_dir_all(&base);
}

/// Stress Test 3: Freeze & Resume + Double-Freeze Idempotency Protection.
#[test]
fn stress_3_freeze_resume_double_freeze_safe() {
    let mut worker = Command::new("node.exe")
        .args(["-e", "setInterval(() => {}, 500)"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .expect("spawn node worker");
    let pid = worker.id();
    std::thread::sleep(Duration::from_millis(350));

    let cfg = AppConfig::default();
    let mut collector = SystemCollector::new();
    let snap = collector.collect(&cfg, true);
    let p = snap
        .processes
        .iter()
        .find(|x| x.key.pid == pid)
        .cloned()
        .expect("find node worker");

    let mut tracked: HashSet<ProcessKey> = HashSet::new();
    let f1 = freeze_processes(&[p.clone()], &tracked);
    assert_eq!(f1.len(), 1);
    tracked.insert(f1[0]);

    // Second freeze call on already-frozen key MUST be a no-op (prevents kernel suspend-count 2 leak!).
    let f2 = freeze_processes(&[p.clone()], &tracked);
    assert_eq!(f2.len(), 0, "already-frozen key must not be double-suspended");

    // Resume once -> should resume cleanly and then terminate cleanly.
    let resumed = resume_processes(&[f1[0]]);
    assert_eq!(resumed, 1);

    let out = execute_safe_kill(&[p.clone()], 300, true, false);
    assert_eq!(out.terminated_forcefully, 1);
    assert!(out.terminated_keys.contains(&p.key));
    let _ = worker.wait();
}

/// Stress Test 4: 200x Rapid Journal Writes + Ring Cap (50) + On-Disk Secret Redaction + Unique IDs.
#[test]
fn stress_4_journal_200_writes_ring_cap_and_zero_plaintext_secrets() {
    let tmp_dir = std::env::temp_dir().join(format!("cr_journal_stress_{}", std::process::id()));
    let _ = fs::create_dir_all(&tmp_dir);
    let store = KillJournalStore::from_config_path(&tmp_dir.join("config.toml"));
    let _ = store.clear();

    let cfg = AppConfig::default();
    let mut collector = SystemCollector::new();
    let snap = collector.collect(&cfg, false);

    let secret_proc = ProcessInfo {
        key: ProcessKey { pid: 42424, creation_time: 123456789 },
        ppid: 1,
        name: "node.exe".into(),
        exe_path: Some(r"E:\Node.js\node.exe".into()),
        cmdline: Some(
            "node.exe server.js --api-key=sk-TOPSECRET999 --token ghp_GITHUBSECRET postgres://admin:Hunter2Pass@127.0.0.1:5432/prod --port 3000"
                .into(),
        ),
        cwd: Some(tmp_dir.to_string_lossy().into()),
        ram_bytes: 512 * 1024 * 1024,
        private_bytes: 512 * 1024 * 1024,
        ram_delta_bytes_per_sec: 0,
        vram_bytes: 0,
        cpu_pct: 0.0,
        listening_ports: vec![3000],
        has_visible_window: false,
        is_foreground: false,
        is_elevated_inaccessible: false,
        is_service_hosted: false,
        protection: ProtectionLevel::None,
        risks: vec![],
        is_orphan: true,
    };

    let outcome = KillOutcome {
        requested: 1,
        terminated_gracefully: 0,
        terminated_forcefully: 1,
        skipped_protected: 0,
        skipped_pid_reused: 0,
        failed_access_denied: 0,
        failed_other: 0,
        estimated_freed_bytes: 512 * 1024 * 1024,
        service_respawn_warning: false,
        terminated_keys: vec![secret_proc.key],
    };

    for i in 0..200 {
        store
            .record_kill(
                "stress",
                &format!("Group {}", i),
                &[secret_proc.clone()],
                &outcome,
                &snap,
                true,
            )
            .expect("record kill");
    }

    let entries = store.load_recent_desc();
    assert_eq!(entries.len(), 50, "ring buffer must cap strictly at 50 entries");

    let unique_ids: HashSet<_> = entries.iter().map(|e| e.id.clone()).collect();
    assert_eq!(unique_ids.len(), 50, "all 50 rapid entries must have distinct monotonic IDs");

    let raw_disk = fs::read_to_string(store.path()).expect("read journal file");
    assert!(raw_disk.len() < 120 * 1024, "journal file must remain tiny (< 120 KB)");
    assert!(!raw_disk.contains("sk-TOPSECRET999"), "API key must NEVER touch disk in plaintext!");
    assert!(!raw_disk.contains("ghp_GITHUBSECRET"), "GitHub token must NEVER touch disk in plaintext!");
    assert!(!raw_disk.contains("Hunter2Pass"), "DB password must NEVER touch disk in plaintext!");
    assert!(entries[0].relaunch_targets[0].has_redacted_secrets);

    let _ = fs::remove_dir_all(&tmp_dir);
}

/// Stress Test 5: Corrupt Config Auto-Backup & Recovery + Stale `.git/index.lock` Safety Guard.
#[test]
fn stress_5_corrupt_config_recovery_and_git_lock_guard() {
    let tmp_dir = std::env::temp_dir().join(format!("cr_cfg_stress_{}", std::process::id()));
    let _ = fs::create_dir_all(&tmp_dir);
    let cfg_path = tmp_dir.join("config.toml");
    fs::write(&cfg_path, "this is = [[[ broken toml !!!").unwrap();

    let mut store = ConfigStore {
        path: cfg_path.clone(),
        is_portable: true,
        recovered_from_corrupt: None,
    };
    let loaded = store.load();
    assert!(store.recovered_from_corrupt.is_some(), "should report corruption recovery");
    assert_eq!(loaded.alert.ram_threshold_pct, 85);

    // Reloading should now succeed cleanly with no error.
    let mut store2 = ConfigStore {
        path: cfg_path.clone(),
        is_portable: true,
        recovered_from_corrupt: None,
    };
    let _ = store2.load();
    assert!(store2.recovered_from_corrupt.is_none());

    // Test `.git/index.lock` guard: refuses non-lock file AND refuses brand-new (<5s) lock!
    let fake_repo = tmp_dir.join("repo");
    let dot_git = fake_repo.join(".git");
    fs::create_dir_all(&dot_git).unwrap();
    let lock_file = dot_git.join("index.lock");
    fs::write(&lock_file, "lock").unwrap();
    assert_eq!(detect_git_index_lock(fake_repo.to_str().unwrap()), Some(lock_file.clone()));
    assert!(
        remove_git_index_lock(&lock_file).is_err(),
        "brand-new (<5s) index.lock must be refused to prevent corrupting active git!"
    );
    assert!(
        remove_git_index_lock(&cfg_path).is_err(),
        "non-.git/index.lock paths must always be refused!"
    );

    let _ = fs::remove_dir_all(&tmp_dir);
}

/// Stress Test 6: Port Radar Live Server Detection & Clean Port Liberation.
#[test]
fn stress_6_port_radar_live_server_kill_and_rebind() {
    // Find an open ephemeral port first, release it, then let a real Node HTTP server bind it.
    let probe = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = probe.local_addr().unwrap().port();
    drop(probe);

    let js = format!(
        "require('http').createServer((q,s)=>s.end('ok')).listen({}, '127.0.0.1');",
        port
    );
    let mut srv = Command::new("node.exe")
        .args(["-e", &js])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .expect("spawn node http server");
    let srv_pid = srv.id();

    let cfg = AppConfig::default();
    let mut collector = SystemCollector::new();
    // The Node server may need a moment to become visible to the collector;
    // poll until its port binding appears (up to ~5 s) instead of one shot.
    let mut snap = collector.collect(&cfg, true);
    for _ in 0..10 {
        if snap
            .port_bindings
            .iter()
            .any(|b| b.port == port && b.pid == srv_pid)
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(500));
        snap = collector.collect(&cfg, true);
    }

    assert!(
        snap.port_bindings.iter().any(|b| b.port == port && b.pid == srv_pid),
        "Port Radar must detect Node server listening on :{}",
        port
    );
    let owner = snap
        .processes
        .iter()
        .find(|p| p.key.pid == srv_pid)
        .cloned()
        .expect("find node server process");
    assert!(owner.listening_ports.contains(&port));

    let out = execute_safe_kill(&[owner.clone()], 300, true, false);
    assert_eq!(out.terminated_forcefully, 1);
    assert!(out.terminated_keys.contains(&owner.key));
    let _ = srv.wait();

    std::thread::sleep(Duration::from_millis(200));
    let rebound = TcpListener::bind(("127.0.0.1", port));
    assert!(rebound.is_ok(), "port :{} should be immediately free after kill", port);
}

/// Stress Test 7: 40-Cycle Continuous Sampling Latency & Zero-Memory-Leak Audit.
#[test]
fn stress_7_continuous_sampling_latency_and_memory_stability() {
    let cfg = AppConfig::default();
    let mut collector = SystemCollector::new();
    let self_pid = std::process::id();

    let mut full_times_ms = Vec::with_capacity(40);
    let mut light_times_ms = Vec::with_capacity(20);
    let mut ram_after_warmup = 0u64;
    let mut ram_at_end = 0u64;

    for i in 0..40 {
        let t0 = Instant::now();
        let snap = collector.collect(&cfg, true);
        full_times_ms.push(t0.elapsed().as_secs_f64() * 1000.0);

        if let Some(me) = snap.processes.iter().find(|p| p.key.pid == self_pid) {
            if i == 5 {
                ram_after_warmup = me.ram_bytes;
            }
            if i == 39 {
                ram_at_end = me.ram_bytes;
            }
        }
    }

    for _ in 0..20 {
        let t0 = Instant::now();
        let _ = collector.collect(&cfg, false);
        light_times_ms.push(t0.elapsed().as_secs_f64() * 1000.0);
    }

    let avg_full: f64 = full_times_ms.iter().sum::<f64>() / full_times_ms.len() as f64;
    let avg_light: f64 = light_times_ms.iter().sum::<f64>() / light_times_ms.len() as f64;
    let ram_growth_mb = (ram_at_end as i64 - ram_after_warmup as i64) as f64 / (1024.0 * 1024.0);

    println!(
        "[STRESS_7] avg_full_scan={:.2}ms | avg_light_scan={:.2}ms | self_ram_warmup={:.2}MB | self_ram_end={:.2}MB | growth={:+.2}MB",
        avg_full,
        avg_light,
        ram_after_warmup as f64 / (1024.0 * 1024.0),
        ram_at_end as f64 / (1024.0 * 1024.0),
        ram_growth_mb
    );

    assert!(avg_light < 100.0, "light tray scan should be fast (<100ms), got {:.2}ms", avg_light);
    assert!(avg_full < 500.0, "full scan should be responsive (<500ms), got {:.2}ms", avg_full);
    assert!(
        ram_growth_mb < 15.0,
        "40 continuous scans must not leak memory (grew {:+.2} MB)",
        ram_growth_mb
    );
}
