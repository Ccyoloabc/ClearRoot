pub mod nvml;
pub mod pdh_dxgi;

use crate::core::gpu::nvml::LazyNvml;
use crate::core::gpu::pdh_dxgi::{enumerate_dxgi_adapters, DxgiAdapterInfo, PdhGpuCounters};
use crate::core::types::{GpuAdapterSnapshot, GpuVendor};
use std::collections::HashMap;

pub struct GpuMonitor {
    adapters: Vec<DxgiAdapterInfo>,
    pdh: Option<PdhGpuCounters>,
    nvml: LazyNvml,
}

impl GpuMonitor {
    pub fn new() -> Self {
        Self {
            adapters: enumerate_dxgi_adapters(),
            pdh: PdhGpuCounters::new(),
            nvml: LazyNvml::new(),
        }
    }

    /// Samples all GPUs while guarding hybrid laptops against accidental dGPU wake-ups.
    pub fn sample(
        &mut self,
        include_per_process: bool,
        avoid_dgpu_wake: bool,
    ) -> (Vec<GpuAdapterSnapshot>, HashMap<u32, u64>) {
        let valid_luids: std::collections::HashSet<(i32, u32)> =
            self.adapters.iter().map(|a| a.luid_key()).collect();
        let pdh_sample = self
            .pdh
            .as_mut()
            .map(|p| p.sample(include_per_process, &valid_luids))
            .unwrap_or_default();

        let mut per_pid_vram = pdh_sample.per_pid_vram;
        let has_nvidia = self.adapters.iter().any(|a| a.vendor == GpuVendor::Nvidia);

        // Determine if any NVIDIA dGPU is currently active according to passive WDDM counters.
        let nvidia_active_in_wddm = self.adapters.iter().any(|a| {
            if a.vendor != GpuVendor::Nvidia {
                return false;
            }
            let vram = *pdh_sample.adapter_vram_by_luid.get(&a.luid_key()).unwrap_or(&0);
            let util = *pdh_sample.adapter_util_by_luid.get(&a.luid_key()).unwrap_or(&0.0);
            vram > 16 * 1024 * 1024 || util > 0.5
        });

        // Strict battery guard: when `avoid_dgpu_wake` is enabled, NEVER poll NVML unless
        // passive WDDM counters explicitly confirm the NVIDIA dGPU is already awake.
        let should_query_nvml = has_nvidia && (!avoid_dgpu_wake || nvidia_active_in_wddm);
        let nvml_metrics = if should_query_nvml {
            self.nvml.query_all(include_per_process)
        } else {
            Vec::new()
        };

        for dev in &nvml_metrics {
            for (&pid, &bytes) in &dev.per_pid_vram {
                let e = per_pid_vram.entry(pid).or_insert(0);
                *e = (*e).max(bytes);
            }
        }

        let mut snapshots = Vec::with_capacity(self.adapters.len());
        let mut nvml_idx = 0usize;

        for adapter in &self.adapters {
            let luid = adapter.luid_key();
            let pdh_vram = *pdh_sample.adapter_vram_by_luid.get(&luid).unwrap_or(&0);
            let pdh_util = pdh_sample.adapter_util_by_luid.get(&luid).copied();

            if adapter.vendor == GpuVendor::Nvidia {
                if !should_query_nvml {
                    snapshots.push(GpuAdapterSnapshot {
                        name: adapter.name.clone(),
                        vendor: adapter.vendor,
                        is_dedicated: true,
                        is_sleeping: true,
                        util_pct: Some(0.0),
                        vram_used_bytes: pdh_vram,
                        vram_total_bytes: adapter.vram_total_bytes,
                        temp_c: None,
                        backend: "WDDM-Passive (dGPU Sleeping)".into(),
                    });
                    continue;
                }

                if let Some(nv) = nvml_metrics.get(nvml_idx) {
                    nvml_idx += 1;
                    snapshots.push(GpuAdapterSnapshot {
                        name: if nv.name.is_empty() { adapter.name.clone() } else { nv.name.clone() },
                        vendor: GpuVendor::Nvidia,
                        is_dedicated: true,
                        is_sleeping: false,
                        util_pct: Some(nv.util_pct.max(pdh_util.unwrap_or(0.0))),
                        vram_used_bytes: nv.vram_used_bytes.max(pdh_vram),
                        vram_total_bytes: if nv.vram_total_bytes > 0 {
                            nv.vram_total_bytes
                        } else {
                            adapter.vram_total_bytes
                        },
                        temp_c: nv.temp_c,
                        backend: "NVML + WDDM".into(),
                    });
                    continue;
                }
            }

            snapshots.push(GpuAdapterSnapshot {
                name: adapter.name.clone(),
                vendor: adapter.vendor,
                is_dedicated: adapter.is_dedicated,
                is_sleeping: false,
                util_pct: pdh_util,
                vram_used_bytes: pdh_vram,
                vram_total_bytes: adapter.vram_total_bytes,
                temp_c: None,
                backend: "WDDM-PDH".into(),
            });
        }

        // Dedicated GPUs first so UI highlights the primary GPU cleanly.
        snapshots.sort_by_key(|g| (!g.is_dedicated, std::cmp::Reverse(g.vram_total_bytes)));
        (snapshots, per_pid_vram)
    }
}
