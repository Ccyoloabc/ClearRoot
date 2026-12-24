use crate::core::types::GpuVendor;
use crate::core::win_util::{to_wide_null, wide_slice_to_string};
use std::collections::{HashMap, HashSet};
use std::mem::size_of;
use std::ptr::null_mut;
use windows::core::PCWSTR;
use windows::Win32::Graphics::Dxgi::{
    CreateDXGIFactory1, DXGI_ADAPTER_DESC1, DXGI_ADAPTER_FLAG_SOFTWARE, IDXGIFactory1,
};
use windows::Win32::System::Performance::{
    PdhAddEnglishCounterW, PdhCloseQuery, PdhCollectQueryData, PdhGetFormattedCounterArrayW,
    PdhOpenQueryW, PDH_FMT_COUNTERVALUE_ITEM_W, PDH_FMT_DOUBLE, PDH_FMT_LARGE, PDH_MORE_DATA,
};

#[derive(Debug, Clone)]
pub struct DxgiAdapterInfo {
    pub name: String,
    pub vendor: GpuVendor,
    pub is_dedicated: bool,
    pub vram_total_bytes: u64,
    pub luid_high: i32,
    pub luid_low: u32,
}

impl DxgiAdapterInfo {
    pub fn luid_key(&self) -> (i32, u32) {
        (self.luid_high, self.luid_low)
    }
}

/// Enumerates real hardware GPUs via DXGI (works for NVIDIA/AMD/Intel without waking dGPU).
pub fn enumerate_dxgi_adapters() -> Vec<DxgiAdapterInfo> {
    let mut out = Vec::new();
    let mut seen_luids: HashSet<(i32, u32)> = HashSet::new();
    let mut seen_igpu_names: HashSet<String> = HashSet::new();
    unsafe {
        let Ok(factory) = CreateDXGIFactory1::<IDXGIFactory1>() else {
            return out;
        };
        let mut idx = 0u32;
        while let Ok(adapter) = factory.EnumAdapters1(idx) {
            idx += 1;
            let Ok(desc): Result<DXGI_ADAPTER_DESC1, _> = adapter.GetDesc1() else {
                continue;
            };
            if (desc.Flags & DXGI_ADAPTER_FLAG_SOFTWARE.0 as u32) != 0 {
                continue;
            }
            let luid = (desc.AdapterLuid.HighPart, desc.AdapterLuid.LowPart);
            if !seen_luids.insert(luid) {
                continue;
            }
            let name = wide_slice_to_string(&desc.Description);
            let lower = name.to_lowercase();
            if lower.contains("virtual") || lower.contains("microsoft basic") {
                continue;
            }
            let vendor = match desc.VendorId {
                0x10DE => GpuVendor::Nvidia,
                0x1002 | 0x1022 => GpuVendor::Amd,
                0x8086 => GpuVendor::Intel,
                _ => GpuVendor::Other,
            };
            let vram = desc.DedicatedVideoMemory as u64;
            let is_dedicated = vendor == GpuVendor::Nvidia
                || (vendor == GpuVendor::Amd && vram >= 1024 * 1024 * 1024)
                || (vendor == GpuVendor::Intel && vram >= 3 * 1024 * 1024 * 1024);
            if !is_dedicated && !seen_igpu_names.insert(lower) {
                continue;
            }

            out.push(DxgiAdapterInfo {
                name,
                vendor,
                is_dedicated,
                vram_total_bytes: vram,
                luid_high: desc.AdapterLuid.HighPart,
                luid_low: desc.AdapterLuid.LowPart,
            });
        }
    }
    out
}

pub struct PdhGpuCounters {
    query: isize,
    adapter_vram_counter: isize,
    proc_vram_counter: isize,
    engine_util_counter: isize,
    primed: bool,
}

#[derive(Default)]
pub struct PdhGpuSample {
    pub adapter_vram_by_luid: HashMap<(i32, u32), u64>,
    pub adapter_util_by_luid: HashMap<(i32, u32), f32>,
    pub per_pid_vram: HashMap<u32, u64>,
}

impl PdhGpuCounters {
    pub fn new() -> Option<Self> {
        unsafe {
            let mut query: isize = 0;
            if PdhOpenQueryW(PCWSTR::null(), 0, &mut query) != 0 {
                return None;
            }
            let c_adapter = add_counter(query, r"\GPU Adapter Memory(*)\Dedicated Usage");
            let c_proc = add_counter(query, r"\GPU Process Memory(*)\Dedicated Usage");
            let c_engine = add_counter(query, r"\GPU Engine(*)\Utilization Percentage");

            if c_adapter == 0 && c_proc == 0 && c_engine == 0 {
                let _ = PdhCloseQuery(query);
                return None;
            }
            let _ = PdhCollectQueryData(query);
            Some(Self {
                query,
                adapter_vram_counter: c_adapter,
                proc_vram_counter: c_proc,
                engine_util_counter: c_engine,
                primed: false,
            })
        }
    }

    pub fn sample(
        &mut self,
        include_per_process: bool,
        valid_luids: &HashSet<(i32, u32)>,
    ) -> PdhGpuSample {
        let mut out = PdhGpuSample::default();
        unsafe {
            if PdhCollectQueryData(self.query) != 0 {
                return out;
            }
            if !self.primed {
                self.primed = true;
            }

            if self.adapter_vram_counter != 0 {
                for (name, val) in read_large_array(self.adapter_vram_counter) {
                    if let Some(luid) = parse_luid_from_instance(&name) {
                        let e = out.adapter_vram_by_luid.entry(luid).or_insert(0);
                        *e = (*e).max(val.max(0) as u64);
                    }
                }
            }

            // Match Task Manager GPU utilization calculation:
            // sum across PIDs within each (luid, engtype), then take max across engtypes per adapter!
            if self.engine_util_counter != 0 {
                let mut by_eng: HashMap<((i32, u32), String), f32> = HashMap::new();
                for (name, val) in read_double_array(self.engine_util_counter) {
                    if val > 0.0 {
                        if let Some(luid) = parse_luid_from_instance(&name) {
                            let eng = parse_engtype_from_instance(&name).unwrap_or("3D").to_string();
                            let e = by_eng.entry((luid, eng)).or_insert(0.0);
                            *e = (*e + val as f32).min(100.0);
                        }
                    }
                }
                for ((luid, _eng), util) in by_eng {
                    let e = out.adapter_util_by_luid.entry(luid).or_insert(0.0);
                    *e = e.max(util);
                }
            }

            if include_per_process && self.proc_vram_counter != 0 {
                for (name, val) in read_large_array(self.proc_vram_counter) {
                    if val > 0 {
                        // Only count real hardware adapter LUIDs (skip virtual display adapters).
                        let luid_ok = parse_luid_from_instance(&name)
                            .map(|l| valid_luids.is_empty() || valid_luids.contains(&l))
                            .unwrap_or(true);
                        if luid_ok {
                            if let Some(pid) = parse_pid_from_instance(&name) {
                                let e = out.per_pid_vram.entry(pid).or_insert(0);
                                *e = (*e).max(val as u64);
                            }
                        }
                    }
                }
            }
        }
        out
    }
}

impl Drop for PdhGpuCounters {
    fn drop(&mut self) {
        unsafe {
            if self.query != 0 {
                let _ = PdhCloseQuery(self.query);
            }
        }
    }
}

unsafe fn add_counter(query: isize, path: &str) -> isize {
    let w = to_wide_null(path);
    let mut counter: isize = 0;
    if PdhAddEnglishCounterW(query, PCWSTR(w.as_ptr()), 0, &mut counter) == 0 {
        counter
    } else {
        0
    }
}

/// Uses 8-byte aligned `Vec<u64>` backing buffer + bounded retry + strict bounds checks (no UB).
unsafe fn read_large_array(counter: isize) -> Vec<(String, i64)> {
    let mut buf_size = 0u32;
    let mut item_count = 0u32;
    let status = PdhGetFormattedCounterArrayW(
        counter,
        PDH_FMT_LARGE,
        &mut buf_size,
        &mut item_count,
        Some(null_mut()),
    );
    if status != PDH_MORE_DATA || buf_size == 0 || item_count == 0 {
        return Vec::new();
    }

    let mut aligned: Vec<u64> = Vec::new();
    for _ in 0..3 {
        let alloc_bytes = (buf_size as usize).saturating_add(512);
        aligned.resize(alloc_bytes.div_ceil(8), 0u64);
        let mut actual_size = (aligned.len() * 8) as u32;
        let mut actual_count = 0u32;
        let items_ptr = aligned.as_mut_ptr() as *mut PDH_FMT_COUNTERVALUE_ITEM_W;
        let res = PdhGetFormattedCounterArrayW(
            counter,
            PDH_FMT_LARGE,
            &mut actual_size,
            &mut actual_count,
            Some(items_ptr),
        );
        if res == PDH_MORE_DATA {
            buf_size = actual_size;
            continue;
        }
        if res != 0 {
            return Vec::new();
        }
        let Some(needed) = (actual_count as usize).checked_mul(size_of::<PDH_FMT_COUNTERVALUE_ITEM_W>()) else {
            return Vec::new();
        };
        if needed > aligned.len() * 8 {
            return Vec::new();
        }
        let slice = std::slice::from_raw_parts(items_ptr, actual_count as usize);
        let mut out = Vec::with_capacity(slice.len());
        for item in slice {
            if item.FmtValue.CStatus == 0 && !item.szName.0.is_null() {
                let name = item.szName.to_string().unwrap_or_default();
                out.push((name, item.FmtValue.Anonymous.largeValue));
            }
        }
        return out;
    }
    Vec::new()
}

unsafe fn read_double_array(counter: isize) -> Vec<(String, f64)> {
    let mut buf_size = 0u32;
    let mut item_count = 0u32;
    let status = PdhGetFormattedCounterArrayW(
        counter,
        PDH_FMT_DOUBLE,
        &mut buf_size,
        &mut item_count,
        Some(null_mut()),
    );
    if status != PDH_MORE_DATA || buf_size == 0 || item_count == 0 {
        return Vec::new();
    }

    let mut aligned: Vec<u64> = Vec::new();
    for _ in 0..3 {
        let alloc_bytes = (buf_size as usize).saturating_add(512);
        aligned.resize(alloc_bytes.div_ceil(8), 0u64);
        let mut actual_size = (aligned.len() * 8) as u32;
        let mut actual_count = 0u32;
        let items_ptr = aligned.as_mut_ptr() as *mut PDH_FMT_COUNTERVALUE_ITEM_W;
        let res = PdhGetFormattedCounterArrayW(
            counter,
            PDH_FMT_DOUBLE,
            &mut actual_size,
            &mut actual_count,
            Some(items_ptr),
        );
        if res == PDH_MORE_DATA {
            buf_size = actual_size;
            continue;
        }
        if res != 0 {
            return Vec::new();
        }
        let Some(needed) = (actual_count as usize).checked_mul(size_of::<PDH_FMT_COUNTERVALUE_ITEM_W>()) else {
            return Vec::new();
        };
        if needed > aligned.len() * 8 {
            return Vec::new();
        }
        let slice = std::slice::from_raw_parts(items_ptr, actual_count as usize);
        let mut out = Vec::with_capacity(slice.len());
        for item in slice {
            if item.FmtValue.CStatus == 0 && !item.szName.0.is_null() {
                let name = item.szName.to_string().unwrap_or_default();
                out.push((name, item.FmtValue.Anonymous.doubleValue));
            }
        }
        return out;
    }
    Vec::new()
}

pub fn parse_luid_from_instance(name: &str) -> Option<(i32, u32)> {
    let pos = name.find("luid_0x")?;
    let rest = &name[pos + 7..];
    let mut parts = rest.split('_');
    let high_hex = parts.next()?;
    let low_hex = parts.next()?.strip_prefix("0x")?;
    let high = u32::from_str_radix(high_hex, 16).ok()? as i32;
    let low = u32::from_str_radix(low_hex, 16).ok()?;
    Some((high, low))
}

pub fn parse_pid_from_instance(name: &str) -> Option<u32> {
    let pos = name.find("pid_")?;
    let rest = &name[pos + 4..];
    let digits = rest.split('_').next()?;
    digits.parse::<u32>().ok()
}

pub fn parse_engtype_from_instance(name: &str) -> Option<&str> {
    let pos = name.find("engtype_")?;
    Some(&name[pos + 8..])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_pdh_luid_pid_and_engtype() {
        let inst = "pid_4821_luid_0x00000000_0x00014A2B_phys_0_eng_0_engtype_3D";
        assert_eq!(parse_pid_from_instance(inst), Some(4821));
        assert_eq!(parse_luid_from_instance(inst), Some((0, 0x00014A2B)));
        assert_eq!(parse_engtype_from_instance(inst), Some("3D"));
    }
}
