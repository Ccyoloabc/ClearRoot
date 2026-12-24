use crate::core::types::{ProcessInfo, ProtectionLevel, TrimOutcome};
use std::time::{Duration, Instant};
use windows::Win32::Foundation::CloseHandle;
use windows::Win32::System::ProcessStatus::EmptyWorkingSet;
use windows::Win32::System::Threading::{
    OpenProcess, PROCESS_QUERY_INFORMATION, PROCESS_SET_QUOTA,
};

pub struct IdleTrimmer {
    last_trim_at: Option<Instant>,
}

impl IdleTrimmer {
    pub fn new() -> Self {
        Self { last_trim_at: None }
    }

    pub fn cooldown_remaining(&self, cooldown_secs: u64) -> u64 {
        let Some(last) = self.last_trim_at else {
            return 0;
        };
        let elapsed = last.elapsed();
        let cd = Duration::from_secs(cooldown_secs);
        if elapsed < cd {
            (cd - elapsed).as_secs().max(1)
        } else {
            0
        }
    }

    /// Gently trims working sets ONLY for idle, non-foreground, non-protected background processes
    /// consuming > 32 MB RAM. Skips active foreground window and audio/system processes to avoid
    /// triggering hard page faults and unnecessary SSD pagefile wear.
    pub fn trim_idle_processes(
        &mut self,
        processes: &[ProcessInfo],
        cooldown_secs: u64,
    ) -> TrimOutcome {
        let rem = self.cooldown_remaining(cooldown_secs);
        if rem > 0 {
            return TrimOutcome {
                trimmed_processes: 0,
                skipped_active_or_protected: 0,
                estimated_reclaimed_bytes: 0,
                cooldown_remaining_secs: rem,
            };
        }

        let mut trimmed = 0usize;
        let mut skipped = 0usize;
        let mut estimated_reclaimed = 0u64;
        let self_pid = std::process::id();

        for p in processes {
            if p.key.pid == self_pid
                || p.protection != ProtectionLevel::None
                || p.is_foreground
                || p.cpu_pct > 2.0
                || p.ram_bytes < 32 * 1024 * 1024
            {
                skipped += 1;
                continue;
            }

            unsafe {
                if let Ok(h) = OpenProcess(
                    PROCESS_QUERY_INFORMATION | PROCESS_SET_QUOTA,
                    false,
                    p.key.pid,
                ) {
                    if EmptyWorkingSet(h).is_ok() {
                        trimmed += 1;
                        // Conservative heuristic (actual reclaimed is measured on next snapshot).
                        estimated_reclaimed =
                            estimated_reclaimed.saturating_add(p.ram_bytes / 4);
                    }
                    let _ = CloseHandle(h);
                }
            }
        }

        self.last_trim_at = Some(Instant::now());
        TrimOutcome {
            trimmed_processes: trimmed,
            skipped_active_or_protected: skipped,
            estimated_reclaimed_bytes: estimated_reclaimed,
            cooldown_remaining_secs: 0,
        }
    }
}
