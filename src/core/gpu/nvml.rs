use crate::core::win_util::{load_absolute_dll, load_system32_dll};
use std::collections::HashMap;
use std::ffi::{c_char, c_uint, c_void, CStr};
use std::path::PathBuf;
use windows::core::PCSTR;
use windows::Win32::Foundation::{FreeLibrary, HMODULE};
use windows::Win32::System::LibraryLoader::GetProcAddress;

type NvmlReturn = c_uint;
const NVML_SUCCESS: NvmlReturn = 0;
const NVML_ERROR_INSUFFICIENT_SIZE: NvmlReturn = 7;
const NVML_TEMPERATURE_GPU: c_uint = 0;

#[repr(C)]
#[derive(Default)]
struct NvmlUtilization {
    gpu: c_uint,
    memory: c_uint,
}

#[repr(C)]
#[derive(Default)]
struct NvmlMemory {
    total: u64,
    free: u64,
    used: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct NvmlProcessInfo {
    pid: c_uint,
    used_gpu_memory: u64,
    gpu_instance_id: c_uint,
    compute_instance_id: c_uint,
}

pub struct NvmlDeviceMetrics {
    pub name: String,
    pub util_pct: f32,
    pub vram_used_bytes: u64,
    pub vram_total_bytes: u64,
    pub temp_c: Option<u32>,
    pub per_pid_vram: HashMap<u32, u64>,
}

/// Safely loads `nvml.dll` ONLY from `System32` or `%ProgramFiles%\NVIDIA Corporation\NVSMI\nvml.dll`
/// (immune to current-directory DLL hijacking) and ONLY when the dGPU is confirmed active.
pub struct LazyNvml {
    attempted: bool,
    module: Option<HMODULE>,
    initialized: bool,
}

impl LazyNvml {
    pub fn new() -> Self {
        Self {
            attempted: false,
            module: None,
            initialized: false,
        }
    }

    unsafe fn get_sym<T>(&self, name: &CStr) -> Option<T> {
        let hmod = self.module?;
        let p = GetProcAddress(hmod, PCSTR(name.as_ptr() as *const u8))?;
        Some(std::mem::transmute_copy(&p))
    }

    fn ensure_loaded(&mut self) -> bool {
        if self.initialized {
            return true;
        }
        if self.attempted {
            return false;
        }
        self.attempted = true;

        unsafe {
            let hmod = load_system32_dll("nvml.dll").or_else(|| {
                let pf = std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".into());
                let legacy = PathBuf::from(pf)
                    .join("NVIDIA Corporation")
                    .join("NVSMI")
                    .join("nvml.dll");
                load_absolute_dll(&legacy)
            });

            let Some(hmod) = hmod else {
                return false;
            };
            self.module = Some(hmod);

            let init_fn: Option<unsafe extern "C" fn() -> NvmlReturn> = self
                .get_sym(c"nvmlInit_v2")
                .or_else(|| self.get_sym(c"nvmlInit"));

            if let Some(f) = init_fn {
                if f() == NVML_SUCCESS {
                    self.initialized = true;
                    return true;
                }
            }
            let _ = FreeLibrary(hmod);
            self.module = None;
            false
        }
    }

    pub fn query_all(&mut self, include_per_process: bool) -> Vec<NvmlDeviceMetrics> {
        if !self.ensure_loaded() {
            return Vec::new();
        }

        unsafe {
            let Some(get_count): Option<unsafe extern "C" fn(*mut c_uint) -> NvmlReturn> =
                self.get_sym(c"nvmlDeviceGetCount_v2")
            else {
                return Vec::new();
            };
            let Some(get_handle): Option<unsafe extern "C" fn(c_uint, *mut *mut c_void) -> NvmlReturn> =
                self.get_sym(c"nvmlDeviceGetHandleByIndex_v2")
            else {
                return Vec::new();
            };
            let Some(get_name): Option<unsafe extern "C" fn(*mut c_void, *mut c_char, c_uint) -> NvmlReturn> =
                self.get_sym(c"nvmlDeviceGetName")
            else {
                return Vec::new();
            };
            let Some(get_util): Option<unsafe extern "C" fn(*mut c_void, *mut NvmlUtilization) -> NvmlReturn> =
                self.get_sym(c"nvmlDeviceGetUtilizationRates")
            else {
                return Vec::new();
            };
            let Some(get_mem): Option<unsafe extern "C" fn(*mut c_void, *mut NvmlMemory) -> NvmlReturn> =
                self.get_sym(c"nvmlDeviceGetMemoryInfo")
            else {
                return Vec::new();
            };
            let get_temp: Option<unsafe extern "C" fn(*mut c_void, c_uint, *mut c_uint) -> NvmlReturn> =
                self.get_sym(c"nvmlDeviceGetTemperature");

            // Support both R515+ (_v3) and older drivers (_v2); both use the same 24-byte NvmlProcessInfo struct.
            let get_compute_procs: Option<
                unsafe extern "C" fn(*mut c_void, *mut c_uint, *mut NvmlProcessInfo) -> NvmlReturn,
            > = if include_per_process {
                self.get_sym(c"nvmlDeviceGetComputeRunningProcesses_v3")
                    .or_else(|| self.get_sym(c"nvmlDeviceGetComputeRunningProcesses_v2"))
            } else {
                None
            };
            let get_gfx_procs: Option<
                unsafe extern "C" fn(*mut c_void, *mut c_uint, *mut NvmlProcessInfo) -> NvmlReturn,
            > = if include_per_process {
                self.get_sym(c"nvmlDeviceGetGraphicsRunningProcesses_v3")
                    .or_else(|| self.get_sym(c"nvmlDeviceGetGraphicsRunningProcesses_v2"))
            } else {
                None
            };

            let mut count = 0u32;
            if get_count(&mut count) != NVML_SUCCESS || count == 0 {
                return Vec::new();
            }

            let mut devices = Vec::with_capacity(count as usize);
            for idx in 0..count {
                let mut dev: *mut c_void = std::ptr::null_mut();
                if get_handle(idx, &mut dev) != NVML_SUCCESS || dev.is_null() {
                    continue;
                }

                let mut name_buf = [0 as c_char; 128];
                let name = if get_name(dev, name_buf.as_mut_ptr(), 127) == NVML_SUCCESS {
                    name_buf[127] = 0; // Guarantee NUL termination.
                    CStr::from_ptr(name_buf.as_ptr()).to_string_lossy().to_string()
                } else {
                    format!("NVIDIA GPU #{}", idx)
                };

                let mut util = NvmlUtilization::default();
                let util_pct = if get_util(dev, &mut util) == NVML_SUCCESS {
                    util.gpu as f32
                } else {
                    0.0
                };

                let mut mem = NvmlMemory::default();
                let (vram_used, vram_total) = if get_mem(dev, &mut mem) == NVML_SUCCESS {
                    (mem.used, mem.total)
                } else {
                    (0, 0)
                };

                let temp_c = get_temp.and_then(|f| {
                    let mut t = 0u32;
                    if f(dev, NVML_TEMPERATURE_GPU, &mut t) == NVML_SUCCESS {
                        Some(t)
                    } else {
                        None
                    }
                });

                let mut per_pid = HashMap::new();
                if let Some(f) = get_compute_procs {
                    collect_nvml_procs(dev, f, &mut per_pid);
                }
                if let Some(f) = get_gfx_procs {
                    collect_nvml_procs(dev, f, &mut per_pid);
                }

                devices.push(NvmlDeviceMetrics {
                    name,
                    util_pct,
                    vram_used_bytes: vram_used,
                    vram_total_bytes: vram_total,
                    temp_c,
                    per_pid_vram: per_pid,
                });
            }
            devices
        }
    }
}

unsafe fn collect_nvml_procs(
    dev: *mut c_void,
    func: unsafe extern "C" fn(*mut c_void, *mut c_uint, *mut NvmlProcessInfo) -> NvmlReturn,
    out: &mut HashMap<u32, u64>,
) {
    let mut count = 64u32;
    let mut infos = vec![NvmlProcessInfo::default(); count as usize];
    let mut res = func(dev, &mut count, infos.as_mut_ptr());
    if res == NVML_ERROR_INSUFFICIENT_SIZE && count > 0 {
        let capped = count.min(1024);
        infos.resize(capped as usize, NvmlProcessInfo::default());
        count = capped;
        res = func(dev, &mut count, infos.as_mut_ptr());
    }
    if res == NVML_SUCCESS {
        for info in infos.into_iter().take(count as usize) {
            let mem = if info.used_gpu_memory == u64::MAX {
                0
            } else {
                info.used_gpu_memory
            };
            let entry = out.entry(info.pid).or_insert(0);
            *entry = (*entry).max(mem);
        }
    }
}

impl Drop for LazyNvml {
    fn drop(&mut self) {
        unsafe {
            if self.initialized {
                if let Some(shutdown) = self.get_sym::<unsafe extern "C" fn() -> NvmlReturn>(c"nvmlShutdown") {
                    let _ = shutdown();
                }
            }
            if let Some(hmod) = self.module.take() {
                let _ = FreeLibrary(hmod);
            }
        }
    }
}
