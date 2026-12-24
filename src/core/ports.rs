use std::collections::{BTreeMap, HashMap};
use std::mem::{offset_of, size_of};
use windows::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
use windows::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID, MIB_TCPROW_OWNER_PID,
    MIB_TCPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_LISTENER,
};
use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6};

#[derive(Debug, Clone)]
pub struct PortBinding {
    pub port: u16,
    pub pid: u32,
    pub dev_tag: Option<&'static str>,
}

/// Scans all local listening TCP ports (IPv4 + IPv6) via Win32 `GetExtendedTcpTable` in < 1ms
/// without spawning `netstat.exe`. Uses properly 4-byte aligned `Vec<u32>` backing buffers and
/// explicit bounds verification to eliminate alignment/OOB/provenance UB.
pub fn scan_listening_tcp_ports() -> (Vec<PortBinding>, HashMap<u32, Vec<u16>>) {
    let mut dedup: BTreeMap<(u16, u32), PortBinding> = BTreeMap::new();

    collect_v4(&mut dedup);
    collect_v6(&mut dedup);

    let mut by_pid: HashMap<u32, Vec<u16>> = HashMap::new();
    let mut bindings: Vec<PortBinding> = Vec::with_capacity(dedup.len());

    for ((port, pid), b) in dedup {
        let entry = by_pid.entry(pid).or_default();
        if !entry.contains(&port) {
            entry.push(port);
        }
        bindings.push(b);
    }

    bindings.sort_by(|a, b| {
        b.dev_tag
            .is_some()
            .cmp(&a.dev_tag.is_some())
            .then_with(|| a.port.cmp(&b.port))
    });

    (bindings, by_pid)
}

fn collect_v4(out: &mut BTreeMap<(u16, u32), PortBinding>) {
    unsafe {
        let mut size = 0u32;
        let first = GetExtendedTcpTable(
            None,
            &mut size,
            false,
            AF_INET.0 as u32,
            TCP_TABLE_OWNER_PID_LISTENER,
            0,
        );
        if first != ERROR_INSUFFICIENT_BUFFER.0 || size < 4 {
            return;
        }

        let mut buf: Vec<u32> = Vec::new();
        for _ in 0..3 {
            let cap_bytes = (size as usize).saturating_add(size_of::<MIB_TCPROW_OWNER_PID>() * 8);
            buf.resize(cap_bytes.div_ceil(4), 0u32);
            let mut actual_size = (buf.len() * 4) as u32;
            let res = GetExtendedTcpTable(
                Some(buf.as_mut_ptr() as *mut _),
                &mut actual_size,
                false,
                AF_INET.0 as u32,
                TCP_TABLE_OWNER_PID_LISTENER,
                0,
            );
            if res == ERROR_INSUFFICIENT_BUFFER.0 {
                size = actual_size;
                continue;
            }
            if res != NO_ERROR.0 {
                return;
            }

            let buf_bytes = buf.len() * 4;
            let count = buf[0] as usize;
            if count == 0 {
                return;
            }
            let table_offset = offset_of!(MIB_TCPTABLE_OWNER_PID, table);
            let Some(needed) = count
                .checked_mul(size_of::<MIB_TCPROW_OWNER_PID>())
                .and_then(|n| n.checked_add(table_offset))
            else {
                return;
            };
            if needed > buf_bytes {
                return;
            }

            let base_ptr = buf.as_ptr() as *const u8;
            let rows_ptr = base_ptr.add(table_offset) as *const MIB_TCPROW_OWNER_PID;
            let rows = std::slice::from_raw_parts(rows_ptr, count);
            for row in rows {
                let port = u16::from_be((row.dwLocalPort & 0xFFFF) as u16);
                let pid = row.dwOwningPid;
                if port > 0 && pid > 4 {
                    out.entry((port, pid)).or_insert(PortBinding {
                        port,
                        pid,
                        dev_tag: recognize_web_dev_port(port),
                    });
                }
            }
            return;
        }
    }
}

fn collect_v6(out: &mut BTreeMap<(u16, u32), PortBinding>) {
    unsafe {
        let mut size = 0u32;
        let first = GetExtendedTcpTable(
            None,
            &mut size,
            false,
            AF_INET6.0 as u32,
            TCP_TABLE_OWNER_PID_LISTENER,
            0,
        );
        if first != ERROR_INSUFFICIENT_BUFFER.0 || size < 4 {
            return;
        }

        let mut buf: Vec<u32> = Vec::new();
        for _ in 0..3 {
            let cap_bytes = (size as usize).saturating_add(size_of::<MIB_TCP6ROW_OWNER_PID>() * 8);
            buf.resize(cap_bytes.div_ceil(4), 0u32);
            let mut actual_size = (buf.len() * 4) as u32;
            let res = GetExtendedTcpTable(
                Some(buf.as_mut_ptr() as *mut _),
                &mut actual_size,
                false,
                AF_INET6.0 as u32,
                TCP_TABLE_OWNER_PID_LISTENER,
                0,
            );
            if res == ERROR_INSUFFICIENT_BUFFER.0 {
                size = actual_size;
                continue;
            }
            if res != NO_ERROR.0 {
                return;
            }

            let buf_bytes = buf.len() * 4;
            let count = buf[0] as usize;
            if count == 0 {
                return;
            }
            let table_offset = offset_of!(MIB_TCP6TABLE_OWNER_PID, table);
            let Some(needed) = count
                .checked_mul(size_of::<MIB_TCP6ROW_OWNER_PID>())
                .and_then(|n| n.checked_add(table_offset))
            else {
                return;
            };
            if needed > buf_bytes {
                return;
            }

            let base_ptr = buf.as_ptr() as *const u8;
            let rows_ptr = base_ptr.add(table_offset) as *const MIB_TCP6ROW_OWNER_PID;
            let rows = std::slice::from_raw_parts(rows_ptr, count);
            for row in rows {
                let port = u16::from_be((row.dwLocalPort & 0xFFFF) as u16);
                let pid = row.dwOwningPid;
                if port > 0 && pid > 4 {
                    out.entry((port, pid)).or_insert(PortBinding {
                        port,
                        pid,
                        dev_tag: recognize_web_dev_port(port),
                    });
                }
            }
            return;
        }
    }
}

/// Tags common Web Coding, Agent, and Local AI ports so developers spot conflicts instantly.
pub fn recognize_web_dev_port(port: u16) -> Option<&'static str> {
    match port {
        3000 | 3001 => Some("Next/React/Node"),
        4173 | 5173 | 5174 | 5175 => Some("Vite"),
        4200 => Some("Angular"),
        4321 => Some("Astro"),
        5000 | 5001 => Some("Flask/API"),
        5432 => Some("PostgreSQL"),
        6006 => Some("Storybook"),
        6379 => Some("Redis"),
        7860 => Some("Gradio/AI"),
        8000 | 8001 => Some("FastAPI/Django"),
        8080 | 8081 => Some("Dev/Proxy"),
        8188 => Some("ComfyUI"),
        8888 => Some("Jupyter"),
        9222 | 9229 => Some("CDP/Node Debug"),
        11434 => Some("Ollama"),
        1234 => Some("LM Studio"),
        27017 => Some("MongoDB"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn detects_live_local_listener_port_and_pid() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
        let port = listener.local_addr().unwrap().port();
        let self_pid = std::process::id();

        let (bindings, by_pid) = scan_listening_tcp_ports();
        assert!(
            bindings.iter().any(|b| b.port == port && b.pid == self_pid),
            "should find bound port {} owned by current PID {}",
            port,
            self_pid
        );
        assert!(by_pid.get(&self_pid).map(|v| v.contains(&port)).unwrap_or(false));
        drop(listener);
    }

    #[test]
    fn recognizes_common_web_dev_ports() {
        assert_eq!(recognize_web_dev_port(5173), Some("Vite"));
        assert_eq!(recognize_web_dev_port(3000), Some("Next/React/Node"));
        assert_eq!(recognize_web_dev_port(11434), Some("Ollama"));
        assert_eq!(recognize_web_dev_port(54321), None);
    }
}
