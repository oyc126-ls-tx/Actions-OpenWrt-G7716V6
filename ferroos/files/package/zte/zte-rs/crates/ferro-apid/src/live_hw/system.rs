// SPDX-License-Identifier: GPL-2.0-only
//! System identity, OS release, overlay statvfs, CPU delta sampling,
//! memory/zRAM info, and USB mount collectors.

use std::fs;
use std::path::Path;
use std::sync::{Mutex, OnceLock};

use zte_sys::libc_ffi::cstr_from_buf;
use zte_sys::uapi_shm::zte_pon_shm;

use super::cache::pct_u64;
#[cfg(test)]
use super::cache::extract_json_value_raw;

pub(super) fn read_device_compat_and_model_in(sysroot: Option<&Path>) -> (String, String) {
    let dt_path = crate::snapshot::resolve_in_sysroot(sysroot, "/proc/device-tree/compatible");
    let mut compat = fs::read(&dt_path)
        .ok()
        .map(|b| cstr_from_buf(&b).trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_default();
    if compat.is_empty() {
        let board_path = crate::snapshot::resolve_in_sysroot(sysroot, "/tmp/sysinfo/board_name");
        compat = fs::read_to_string(&board_path)
            .ok()
            .and_then(|s| s.lines().next().map(|l| l.trim().to_string()))
            .filter(|s| !s.is_empty())
            .unwrap_or_default();
    }
    let dt_entries: Vec<String> = if compat.is_empty() {
        Vec::new()
    } else if dt_path.exists() {
        vec![compat.clone()]
    } else {
        Vec::new()
    };
    let lc = compat.to_ascii_lowercase();
    let model = if lc.contains("g100s-17n3") {
        "G100S-17N3".to_string()
    } else if lc.contains("g100p-17n3") {
        "G100P-17N3".to_string()
    } else if lc.contains("g100p-17n6") {
        "G100P-17N6".to_string()
    } else if lc.contains("g7716v6") {
        "G7716V6".to_string()
    } else if lc.contains("g7715v5") {
        "G7715V5".to_string()
    } else if lc.contains("f7015tv3") {
        "F7015TV3".to_string()
    } else if lc.contains("f7715tv3") {
        "F7715TV3".to_string()
    } else if lc.contains("g7615v2") {
        "G7615V2".to_string()
    } else if lc.contains("g7615a") {
        "G7615A".to_string()
    } else if lc.contains("g7615") {
        "G7615".to_string()
    } else if lc.contains("bpi-r4-poe") || lc.contains("bpi-r4-2g5") {
        "Banana Pi BPI-R4 PoE".to_string()
    } else if lc.contains("bpi-r4") {
        "Banana Pi BPI-R4".to_string()
    } else if lc.contains("gl-mt6000") {
        "GL-MT6000".to_string()
    } else if lc.contains("redmi-router-ax6000") {
        "Redmi AX6000".to_string()
    } else if lc.contains("zenwifi-bt8-ubootmod") {
        "ZenWiFi BT8 (U-Boot mod)".to_string()
    } else if lc.contains("zenwifi-bt8") {
        "ZenWiFi BT8".to_string()
    } else if lc.contains("gl-mt3600be") {
        "GL-MT3600BE".to_string()
    } else if lc.contains("nanopi-r6s") {
        "NanoPi R6S".to_string()
    } else if lc.contains("nanopi-r6c") {
        "NanoPi R6C".to_string()
    } else if lc.contains("nanopi-r5s") {
        "NanoPi R5S".to_string()
    } else if lc.contains("tyfza1-2p5g-asic") || lc.contains("tyfza1_2p5g_asic") {
        "TYFZA1-2.5G-ASIC".to_string()
    } else if lc.contains("tyfza1-2p5g") || lc.contains("tyfza1_2p5g") {
        "TYFZA1-2.5G".to_string()
    } else if lc.contains("tyfza1-4ge-asic") || lc.contains("tyfza1_4ge_asic") {
        "TYFZA1-4GE-ASIC".to_string()
    } else if lc.contains("tyfza1-4ge") || lc.contains("tyfza1_4ge") {
        "TYFZA1-4GE".to_string()
    } else if lc.contains("tyfza1") {
        "TYFZA1-2.5G".to_string()
    } else if lc.contains("tyfca1") {
        "TYFCA1-2.5G".to_string()
    } else if lc.contains("pt1500-h10") {
        "PT1500-H10".to_string()
    } else if lc.contains("pt1500-h01") {
        "PT1500-H01".to_string()
    } else if lc.contains("pt1570-h10-ct") {
        "PT1570-H10-CT".to_string()
    } else if lc.contains("pt1570-h10-cu") {
        "PT1570-H10-CU".to_string()
    } else if lc.contains("pt1570-r10") {
        "PT1570-R10".to_string()
    } else if lc.contains("rtl9617c") || lc.contains("taurus") {
        "RTL9617C-Taurus".to_string()
    } else if zte_ota::board::is_x86_64_sysroot(sysroot, &dt_entries, &compat) {
        if compat.is_empty() {
            compat = "x86,generic".to_string();
        }
        zte_ota::board::read_dmi_model_string(sysroot)
            .unwrap_or_else(|| "Generic x86_64".to_string())
    } else {
        compat.clone()
    };
    (compat, model)
}

pub(super) fn read_device_compat_and_model() -> (String, String) {
    read_device_compat_and_model_in(None)
}

/// Read SoC temperature in millidegrees Celsius across Rockchip (`soc-thermal`,
/// `bigcore0-thermal`, `littlecore-thermal`, `cpu-thermal`), generic `thermal_zone0`,
/// or x86 hwmon (`coretemp`/`k10temp`).
pub(crate) fn read_soc_temp_millic_in(sysroot: Option<&Path>) -> Option<i64> {
    let thermal_dir = crate::snapshot::resolve_in_sysroot(sysroot, "/sys/class/thermal");
    if let Ok(rd) = fs::read_dir(&thermal_dir) {
        let mut fallback: Option<i64> = None;
        let mut best_prio = 0u8;
        let mut best_temp: Option<i64> = None;
        for ent in rd.flatten() {
            let name = ent.file_name();
            let Some(ns) = name.to_str() else {
                continue;
            };
            if !ns.starts_with("thermal_zone") {
                continue;
            }
            let p = ent.path();
            let Ok(raw_t) = fs::read_to_string(p.join("temp")) else {
                continue;
            };
            let Ok(mdeg) = raw_t.trim().parse::<i64>() else {
                continue;
            };
            if mdeg <= -100_000 || mdeg >= 200_000 {
                continue;
            }
            if ns == "thermal_zone0" && fallback.is_none() {
                fallback = Some(mdeg);
            }
            let ztype = fs::read_to_string(p.join("type"))
                .ok()
                .map(|s| s.trim().to_ascii_lowercase())
                .unwrap_or_default();
            let prio = if ztype.contains("soc-thermal") || ztype == "cpu-thermal" {
                4
            } else if ztype.contains("bigcore0") || ztype.contains("package") {
                3
            } else if ztype.contains("littlecore") || ztype.contains("cpu") {
                2
            } else {
                1
            };
            if prio > best_prio || (prio == best_prio && best_temp.is_none()) {
                best_prio = prio;
                best_temp = Some(mdeg);
            }
        }
        if let Some(t) = best_temp {
            return Some(t);
        }
        if let Some(t) = fallback {
            return Some(t);
        }
    }
    if let Ok(raw) = fs::read_to_string(crate::snapshot::resolve_in_sysroot(
        sysroot,
        "/sys/class/thermal/thermal_zone0/temp",
    )) {
        if let Ok(mdeg) = raw.trim().parse::<i64>() {
            if mdeg > -100_000 && mdeg < 200_000 {
                return Some(mdeg);
            }
        }
    }
    let hwmon_dir = crate::snapshot::resolve_in_sysroot(sysroot, "/sys/class/hwmon");
    if let Ok(rd) = fs::read_dir(&hwmon_dir) {
        let mut entries: Vec<_> = rd.flatten().collect();
        entries.sort_by_key(|e| e.file_name());
        for ent in entries {
            let name = fs::read_to_string(ent.path().join("name"))
                .ok()
                .map(|s| s.trim().to_ascii_lowercase())
                .unwrap_or_default();
            if matches!(
                name.as_str(),
                "coretemp" | "k10temp" | "zenpower" | "acpitz" | "x86_pkg_temp"
            ) {
                if let Ok(raw) = fs::read_to_string(ent.path().join("temp1_input")) {
                    if let Ok(mdeg) = raw.trim().parse::<i64>() {
                        if mdeg > -100_000 && mdeg < 200_000 {
                            return Some(mdeg);
                        }
                    }
                }
            }
        }
    }
    None
}

/// Read SoC / CPU package temperature in °C from thermal zones or x86 hwmon (`coretemp`/`k10temp`).
pub(crate) fn read_soc_temp_c_in(sysroot: Option<&Path>) -> Option<f64> {
    let mdeg = read_soc_temp_millic_in(sysroot)?;
    let tenths = if mdeg >= 0 {
        (mdeg + 50) / 100
    } else {
        (mdeg - 50) / 100
    };
    Some(tenths as f64 / 10.0)
}

pub(super) fn read_os_desc() -> String {
    if let Ok(text) = fs::read_to_string("/etc/openwrt_release") {
        for raw in text.lines() {
            let line = raw.trim();
            if let Some(val) = line.strip_prefix("DISTRIB_DESCRIPTION=") {
                let cleaned = val.trim().trim_matches(|c| c == '\'' || c == '"');
                if !cleaned.is_empty() {
                    return cleaned.to_string();
                }
            }
        }
    }
    "FerroOS 4.5".to_string()
}

/// Query available bytes on the filesystem containing `path` via Linux `statvfs` (zero fork).
#[cfg(target_os = "linux")]
pub fn fs_avail_bytes(path: &Path) -> Option<u64> {
    use std::ffi::CString;
    use std::os::raw::{c_char, c_int, c_ulong};
    use std::os::unix::ffi::OsStrExt;

    #[allow(dead_code)]
    #[repr(C)]
    struct LinuxStatvfs {
        f_bsize: c_ulong,
        f_frsize: c_ulong,
        f_blocks: u64,
        f_bfree: u64,
        f_bavail: u64,
        f_files: u64,
        f_ffree: u64,
        f_favail: u64,
        f_fsid: c_ulong,
        f_flag: c_ulong,
        f_namemax: c_ulong,
        __reserved: [c_int; 10],
    }
    extern "C" {
        fn statvfs(path: *const c_char, buf: *mut LinuxStatvfs) -> c_int;
    }

    let cpath = CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut sv: LinuxStatvfs = unsafe { std::mem::zeroed() };
    if unsafe { statvfs(cpath.as_ptr(), &mut sv) } != 0 || sv.f_blocks == 0 {
        return None;
    }
    let bsize = if sv.f_frsize != 0 {
        sv.f_frsize as u64
    } else {
        sv.f_bsize as u64
    };
    Some(sv.f_bavail.saturating_mul(bsize))
}

#[cfg(not(target_os = "linux"))]
pub fn fs_avail_bytes(_path: &Path) -> Option<u64> {
    None
}

#[cfg(target_os = "linux")]
pub(super) fn read_overlay_kb() -> (u64, u64) {
    use std::ffi::CString;
    use std::os::raw::{c_char, c_int, c_ulong};

    #[allow(dead_code)]
    #[repr(C)]
    struct LinuxStatvfs {
        f_bsize: c_ulong,
        f_frsize: c_ulong,
        f_blocks: u64,
        f_bfree: u64,
        f_bavail: u64,
        f_files: u64,
        f_ffree: u64,
        f_favail: u64,
        f_fsid: c_ulong,
        f_flag: c_ulong,
        f_namemax: c_ulong,
        __reserved: [c_int; 10],
    }
    extern "C" {
        fn statvfs(path: *const c_char, buf: *mut LinuxStatvfs) -> c_int;
    }

    for path in ["/overlay", "/"] {
        let Ok(cpath) = CString::new(path) else {
            continue;
        };
        let mut sv: LinuxStatvfs = unsafe { std::mem::zeroed() };
        if unsafe { statvfs(cpath.as_ptr(), &mut sv) } == 0 && sv.f_blocks > 0 {
            let bsize = if sv.f_frsize != 0 {
                sv.f_frsize as u64
            } else {
                sv.f_bsize as u64
            };
            if bsize >= 1024 && bsize % 1024 == 0 {
                let kpb = bsize / 1024;
                return (
                    sv.f_bavail.saturating_mul(kpb),
                    sv.f_blocks.saturating_mul(kpb),
                );
            }
            return (
                sv.f_bavail.saturating_mul(bsize) / 1024,
                sv.f_blocks.saturating_mul(bsize) / 1024,
            );
        }
    }
    (0, 0)
}

#[cfg(not(target_os = "linux"))]
pub(super) fn read_overlay_kb() -> (u64, u64) {
    (0, 0)
}

#[derive(Clone, Copy, Default)]
struct CpuTicks {
    user: u64,
    nice: u64,
    system: u64,
    idle: u64,
    iowait: u64,
    irq: u64,
    softirq: u64,
    steal: u64,
    valid: bool,
}

#[derive(Clone, Default, Debug, PartialEq, Eq)]
pub(super) struct CpuPct {
    pub(super) cpu0_pct: u32,
    pub(super) cpu1_pct: u32,
    pub(super) core_count: u32,
    pub(super) per_core_pct: Vec<u32>,
    pub(super) total_pct: u32,
    pub(super) sirq_pct: u32,
    pub(super) irq_pct: u32,
    pub(super) usr_pct: u32,
    pub(super) sys_pct: u32,
}

fn parse_cpu_ticks(rest: &str) -> Option<CpuTicks> {
    let mut it = rest
        .split_ascii_whitespace()
        .filter_map(|t| t.parse::<u64>().ok());
    let user = it.next()?;
    let nice = it.next()?;
    let system = it.next()?;
    let idle = it.next()?;
    let iowait = it.next().unwrap_or(0);
    let irq = it.next().unwrap_or(0);
    let softirq = it.next().unwrap_or(0);
    let steal = it.next().unwrap_or(0);
    Some(CpuTicks {
        user,
        nice,
        system,
        idle,
        iowait,
        irq,
        softirq,
        steal,
        valid: true,
    })
}

fn calc_busy_pct(prev: &CpuTicks, cur: &CpuTicks) -> u32 {
    if !prev.valid || !cur.valid {
        return 0;
    }
    let d_usr = cur.user.saturating_sub(prev.user) + cur.nice.saturating_sub(prev.nice);
    let d_sys = cur.system.saturating_sub(prev.system) + cur.steal.saturating_sub(prev.steal);
    let d_idle = cur.idle.saturating_sub(prev.idle) + cur.iowait.saturating_sub(prev.iowait);
    let d_irq = cur.irq.saturating_sub(prev.irq);
    let d_sirq = cur.softirq.saturating_sub(prev.softirq);
    let d_tot = d_usr + d_sys + d_idle + d_irq + d_sirq;
    pct_u64(d_tot.saturating_sub(d_idle), d_tot)
}

#[derive(Default)]
struct CpuSampleState {
    prev_all: CpuTicks,
    prev_cores: Vec<CpuTicks>,
    prev_ms: u64,
    last_pct: CpuPct,
    have_pct: bool,
}

impl CpuSampleState {
    fn update_from_stat(&mut self, stat_text: &str, now_ms: u64) -> CpuPct {
        if self.prev_all.valid && self.have_pct && now_ms.saturating_sub(self.prev_ms) < 250 {
            return self.last_pct.clone();
        }
        let mut cur_all = CpuTicks::default();
        let mut cur_cores: Vec<CpuTicks> = Vec::new();
        for line in stat_text.lines() {
            if let Some(r) = line.strip_prefix("cpu ") {
                if let Some(t) = parse_cpu_ticks(r) {
                    cur_all = t;
                }
            } else if let Some(after_cpu) = line.strip_prefix("cpu") {
                let mut parts = after_cpu.splitn(2, char::is_whitespace);
                let idx_s = parts.next().unwrap_or("");
                let rest = parts.next().unwrap_or("");
                if !idx_s.is_empty() && idx_s.bytes().all(|b| b.is_ascii_digit()) {
                    if let (Ok(idx), Some(t)) = (idx_s.parse::<usize>(), parse_cpu_ticks(rest)) {
                        if idx < 128 {
                            if cur_cores.len() <= idx {
                                cur_cores.resize(idx + 1, CpuTicks::default());
                            }
                            cur_cores[idx] = t;
                        }
                    }
                }
            } else if !line.starts_with("cpu") {
                break;
            }
        }
        if !cur_all.valid {
            return if self.have_pct {
                self.last_pct.clone()
            } else {
                CpuPct::default()
            };
        }
        if !self.prev_all.valid {
            self.prev_all = cur_all;
            self.prev_cores = cur_cores;
            self.prev_ms = now_ms;
            return CpuPct {
                core_count: self.prev_cores.len() as u32,
                per_core_pct: vec![0; self.prev_cores.len()],
                ..CpuPct::default()
            };
        }
        let d_usr = cur_all.user.saturating_sub(self.prev_all.user)
            + cur_all.nice.saturating_sub(self.prev_all.nice);
        let d_sys = cur_all.system.saturating_sub(self.prev_all.system)
            + cur_all.steal.saturating_sub(self.prev_all.steal);
        let d_idle = cur_all.idle.saturating_sub(self.prev_all.idle)
            + cur_all.iowait.saturating_sub(self.prev_all.iowait);
        let d_irq = cur_all.irq.saturating_sub(self.prev_all.irq);
        let d_sirq = cur_all.softirq.saturating_sub(self.prev_all.softirq);
        let d_tot = d_usr + d_sys + d_idle + d_irq + d_sirq;
        if d_tot > 0 {
            let mut per_core_pct = Vec::with_capacity(cur_cores.len());
            for (idx, cur) in cur_cores.iter().enumerate() {
                let prev = self.prev_cores.get(idx).copied().unwrap_or_default();
                per_core_pct.push(calc_busy_pct(&prev, cur));
            }
            let cpu0_pct = per_core_pct.first().copied().unwrap_or(0);
            let cpu1_pct = per_core_pct.get(1).copied().unwrap_or(0);
            let core_count = cur_cores.len() as u32;
            self.last_pct = CpuPct {
                total_pct: pct_u64(d_tot.saturating_sub(d_idle), d_tot),
                usr_pct: pct_u64(d_usr, d_tot),
                sys_pct: pct_u64(d_sys, d_tot),
                irq_pct: pct_u64(d_irq, d_tot),
                sirq_pct: pct_u64(d_sirq, d_tot),
                cpu0_pct,
                cpu1_pct,
                core_count,
                per_core_pct,
            };
            self.have_pct = true;
            self.prev_all = cur_all;
            self.prev_cores = cur_cores;
            self.prev_ms = now_ms;
        }
        if self.have_pct {
            self.last_pct.clone()
        } else {
            CpuPct {
                core_count: self.prev_cores.len() as u32,
                per_core_pct: vec![0; self.prev_cores.len()],
                ..CpuPct::default()
            }
        }
    }
}

pub(super) fn sample_cpu_pct(now_ms: u64) -> CpuPct {
    static STATE: OnceLock<Mutex<CpuSampleState>> = OnceLock::new();
    let mtx = STATE.get_or_init(|| Mutex::new(CpuSampleState::default()));
    let mut g = mtx.lock().unwrap_or_else(|e| e.into_inner());
    let Ok(text) = fs::read_to_string("/proc/stat") else {
        return if g.have_pct {
            g.last_pct.clone()
        } else {
            CpuPct::default()
        };
    };
    g.update_from_stat(&text, now_ms)
}

pub(super) fn parse_zram_mm_stat(line: &str) -> Option<(u64, u64, u64, u64, u64)> {
    let mut vals = [0u64; 5];
    let mut it = line.split_ascii_whitespace();
    for slot in &mut vals {
        *slot = it.next()?.parse::<u64>().ok()?;
    }
    let original = vals[0];
    let compressed = vals[1];
    let physical = vals[2];
    let peak = vals[4];
    let saved = original.saturating_sub(physical);
    Some((original, compressed, physical, peak, saved))
}

// Active pages and cached pages can overlap. Do not infer Active from the
// other counters; collect it during the existing meminfo pass.
fn active_kb(line: &str) -> Option<u32> {
    line.strip_prefix("Active:")?.split_ascii_whitespace().next()?.parse().ok()
}

pub(super) fn read_memory_info(snap: Option<&zte_pon_shm>) -> (u32, u32, u32, u32, u32, u32, u32, u32, u32, u32, Option<u32>) {
    let mut active = None;
    let (mut total, mut free, mut avail, mut buffers, mut cached, mut slab) = (0u32, 0u32, 0u32, 0u32, 0u32, 0u32);
    let mut got_avail = false;
    if let Ok(text) = fs::read_to_string("/proc/meminfo") {
        for line in text.lines() {
            let parse_first = |rest: &str| -> u32 {
                rest.split_ascii_whitespace()
                    .next()
                    .and_then(|s| s.parse::<u32>().ok())
                    .unwrap_or(0)
            };
            if let Some(r) = line.strip_prefix("MemTotal:") {
                total = parse_first(r);
            } else if let Some(r) = line.strip_prefix("MemFree:") {
                free = parse_first(r);
            } else if let Some(r) = line.strip_prefix("MemAvailable:") {
                avail = parse_first(r);
                got_avail = true;
            } else if let Some(r) = line.strip_prefix("Buffers:") {
                buffers = parse_first(r);
            } else if let Some(r) = line.strip_prefix("Cached:") {
                cached = parse_first(r);
            } else if let Some(r) = line.strip_prefix("Slab:") {
                slab = parse_first(r);
            } else if let Some(kb) = active_kb(line) {
                active = Some(kb);
            }
        }
    }
    let used = if total == 0 {
        if let Some(s) = snap {
            total = s.sys_mem_total_kb;
            avail = s.sys_mem_avail_kb;
            s.sys_mem_used_kb
        } else {
            0
        }
    } else {
        if !got_avail {
            let est = free as u64 + buffers as u64 + cached as u64;
            avail = est.min(total as u64) as u32;
        }
        total.saturating_sub(avail)
    };
    let used_pct = pct_u64(used as u64, total as u64);

    let (mut ztot, mut zused) = (0u32, 0u32);
    if let Ok(swaps) = fs::read_to_string("/proc/swaps") {
        for line in swaps.lines() {
            if line.contains("zram") {
                let toks: Vec<&str> = line.split_ascii_whitespace().collect();
                if toks.len() >= 4 {
                    ztot = ztot.saturating_add(toks[2].parse::<u32>().unwrap_or(0));
                    zused = zused.saturating_add(toks[3].parse::<u32>().unwrap_or(0));
                }
            }
        }
    } else if let Some(s) = snap {
        ztot = s.sys_zram_total_kb;
        zused = s.sys_zram_used_kb;
    }

    (total, avail, used, free, buffers, cached, slab, used_pct, ztot, zused, active)
}

fn unescape_mount_path(src: &str) -> String {
    let b = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0usize;
    while i < b.len() {
        if b[i] == b'\\'
            && i + 3 < b.len()
            && (b'0'..=b'3').contains(&b[i + 1])
            && (b'0'..=b'7').contains(&b[i + 2])
            && (b'0'..=b'7').contains(&b[i + 3])
        {
            let ch = ((b[i + 1] - b'0') << 6) | ((b[i + 2] - b'0') << 3) | (b[i + 3] - b'0');
            out.push(ch as char);
            i += 4;
        } else {
            out.push(b[i] as char);
            i += 1;
        }
    }
    out
}

pub(super) fn read_usb_mount() -> (bool, String, String) {
    let Ok(text) = fs::read_to_string("/proc/mounts") else {
        return (false, String::new(), String::new());
    };
    let mut best_prio = -1i32;
    let mut best = (false, String::new(), String::new());
    for line in text.lines() {
        let mut it = line.split_ascii_whitespace();
        let (Some(src), Some(mp_raw)) = (it.next(), it.next()) else {
            continue;
        };
        if !src.starts_with("/dev/sd")
            && !src.starts_with("/dev/nvme")
            && !src.starts_with("/dev/mmcblk")
        {
            continue;
        }
        let mp = unescape_mount_path(mp_raw);
        if src.starts_with("/dev/mmcblk") && !mp.starts_with("/mnt/") {
            continue;
        }
        let prio = if mp.starts_with("/mnt/") {
            2
        } else if mp != "/" && mp != "/overlay" {
            1
        } else {
            0
        };
        if prio > best_prio {
            best_prio = prio;
            best = (true, src[5..].to_string(), mp);
        }
    }
    best
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_kernel_active_counter_is_a_total() {
        assert_eq!(active_kb("Active:         64008 kB"), Some(64008));
        assert_eq!(active_kb("Active: 0 kB"), Some(0));
        assert_eq!(active_kb("Active(file): 123 kB"), None);
        assert_eq!(active_kb("Inactive: 123 kB"), None);
        assert_eq!(active_kb("Active: unknown"), None);
    }

    #[test]
    fn home_cpu_delta_zram_and_balanced_json_extractor() {
        let mut st = CpuSampleState::default();
        let s1 = "cpu  100 0 50 850 0 0 0 0\ncpu0 50 0 25 425 0 0 0 0\ncpu1 50 0 25 425 0 0 0 0\n";
        let s2 = "cpu  120 0 60 910 0 5 5 0\ncpu0 65 0 30 450 0 5 0 0\ncpu1 55 0 30 460 0 0 5 0\n";
        assert_eq!(st.update_from_stat(s1, 1000).total_pct, 0);
        let p = st.update_from_stat(s2, 2000);
        // total delta = 20 + 10 + 60 + 5 + 5 = 100 -> busy 40%, usr 20%, sys 10%, irq 5%, sirq 5%
        assert_eq!(p.total_pct, 40);
        assert_eq!(p.usr_pct, 20);
        assert_eq!(p.sys_pct, 10);
        assert_eq!(p.irq_pct, 5);
        assert_eq!(p.sirq_pct, 5);
        assert_eq!(p.core_count, 2);
        assert_eq!(p.per_core_pct[0], p.cpu0_pct);
        assert_eq!(p.per_core_pct[1], p.cpu1_pct);

        // Quad-core ZX279132 (cpu0..cpu3) sampling
        let mut st4 = CpuSampleState::default();
        let q1 = "cpu  400 0 0 1600 0 0 0 0\n\
                  cpu0 100 0 0 400 0 0 0 0\n\
                  cpu1 100 0 0 400 0 0 0 0\n\
                  cpu2 100 0 0 400 0 0 0 0\n\
                  cpu3 100 0 0 400 0 0 0 0\n";
        let q2 = "cpu  500 0 0 1900 0 0 0 0\n\
                  cpu0 110 0 0 490 0 0 0 0\n\
                  cpu1 120 0 0 480 0 0 0 0\n\
                  cpu2 130 0 0 470 0 0 0 0\n\
                  cpu3 140 0 0 460 0 0 0 0\n";
        assert_eq!(st4.update_from_stat(q1, 1000).core_count, 4);
        let p4 = st4.update_from_stat(q2, 2000);
        assert_eq!(p4.core_count, 4);
        assert_eq!(p4.per_core_pct[..4], [10, 20, 30, 40]);

        assert_eq!(
            parse_zram_mm_stat("8192000 2048000 4194304 0 5000000 0 0"),
            Some((8192000, 2048000, 4194304, 5000000, 3997696))
        );

        let stats = r#"{"schema":1,"sample_mono_ms":5000,"conntrack":{"total":10,"hw":4,"sw":3,"normal":3,"complete":true},"rtt_ms":6.4,"apps":{"available":true,"apps":[{"name":"抖音"}]}}"#;
        assert_eq!(extract_json_value_raw(stats, "schema"), Some("1"));
        assert_eq!(extract_json_value_raw(stats, "rtt_ms"), Some("6.4"));
        assert_eq!(
            extract_json_value_raw(stats, "apps"),
            Some(r#"{"available":true,"apps":[{"name":"抖音"}]}"#)
        );
    }

    #[test]
    fn quad_core_mt7988a_cpu_delta_tracks_all_four_cores() {
        let mut st = CpuSampleState::default();
        let s1 = "\
cpu  400 0 200 3400 0 0 0 0
cpu0 100 0 50 850 0 0 0 0
cpu1 100 0 50 850 0 0 0 0
cpu2 100 0 50 850 0 0 0 0
cpu3 100 0 50 850 0 0 0 0
";
        let s2 = "\
cpu  500 0 260 3640 0 0 0 0
cpu0 110 0 60 930 0 0 0 0
cpu1 120 0 60 920 0 0 0 0
cpu2 130 0 70 900 0 0 0 0
cpu3 140 0 70 890 0 0 0 0
";
        let first = st.update_from_stat(s1, 1000);
        assert_eq!(first.core_count, 4);
        assert_eq!(first.per_core_pct, vec![0, 0, 0, 0]);
        let p = st.update_from_stat(s2, 2000);
        assert_eq!(p.core_count, 4);
        assert_eq!(p.per_core_pct, vec![20, 30, 50, 60]);
        assert_eq!(p.cpu0_pct, 20);
        assert_eq!(p.cpu1_pct, 30);
        assert_eq!(p.total_pct, 40);
    }

    #[test]
    fn x86_64_ncore_cpu_delta_coretemp_hwmon_and_dmi_model() {
        let mut st = CpuSampleState::default();
        let s1 = "\
cpu  400 0 200 3400 0 0 0 0
cpu0 100 0 50 850 0 0 0 0
cpu1 100 0 50 850 0 0 0 0
cpu2 100 0 50 850 0 0 0 0
cpu3 100 0 50 850 0 0 0 0
";
        let s2 = "\
cpu  500 0 250 3650 0 0 0 0
cpu0 150 0 50 900 0 0 0 0
cpu1 120 0 60 920 0 0 0 0
cpu2 110 0 70 920 0 0 0 0
cpu3 120 0 70 910 0 0 0 0
";
        assert_eq!(st.update_from_stat(s1, 1000).total_pct, 0);
        let p = st.update_from_stat(s2, 2000);
        assert_eq!(p.per_core_pct.len(), 4);
        assert_eq!(p.per_core_pct[0], 50);
        assert_eq!(p.per_core_pct[1], 30);
        assert_eq!(p.per_core_pct[2], 30);
        assert_eq!(p.per_core_pct[3], 40);
        assert_eq!(p.cpu0_pct, 50);
        assert_eq!(p.cpu1_pct, 30);

        let dir = std::env::temp_dir().join(format!("ferro_sys_x86_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("sys/class/hwmon/hwmon0")).unwrap();
        fs::write(dir.join("sys/class/hwmon/hwmon0/name"), "coretemp\n").unwrap();
        fs::write(dir.join("sys/class/hwmon/hwmon0/temp1_input"), "46500\n").unwrap();
        fs::create_dir_all(dir.join("sys/devices/virtual/dmi/id")).unwrap();
        fs::write(dir.join("sys/devices/virtual/dmi/id/sys_vendor"), "Intel Corporation\n").unwrap();
        fs::write(dir.join("sys/devices/virtual/dmi/id/product_name"), "N100 Mini PC\n").unwrap();

        assert_eq!(read_soc_temp_c_in(Some(&dir)), Some(46.5));
        let (compat, model) = read_device_compat_and_model_in(Some(&dir));
        assert_eq!(compat, "x86,generic");
        assert_eq!(model, "Intel Corporation N100 Mini PC");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn taurus_four_core_cpu_delta_tracks_all_four_a55_cores() {
        let mut st = CpuSampleState::default();
        let s1 = "\
cpu  400 0 200 3400 0 0 0 0
cpu0 100 0 50 850 0 0 0 0
cpu1 100 0 50 850 0 0 0 0
cpu2 100 0 50 850 0 0 0 0
cpu3 100 0 50 850 0 0 0 0
";
        let s2 = "\
cpu  500 0 250 3650 0 0 0 0
cpu0 140 0 60 890 0 0 0 0
cpu1 120 0 60 910 0 0 0 0
cpu2 110 0 60 920 0 0 0 0
cpu3 130 0 70 930 0 0 0 0
";
        let _ = st.update_from_stat(s1, 1000);
        let p = st.update_from_stat(s2, 2000);
        assert_eq!(p.core_count, 4);
        assert_eq!(p.cpu0_pct, p.per_core_pct[0]);
        assert_eq!(p.cpu1_pct, p.per_core_pct[1]);
        assert!(p.per_core_pct[0] > p.per_core_pct[2]);
        assert!(p.per_core_pct[3] > 0);
        assert_eq!(p.total_pct, 38); // 150 / 400 = 37.5 -> rounded 38%
    }

    #[test]
    fn rk3588s_8core_cpu_delta_and_rockchip_thermal_zones() {
        let mut st = CpuSampleState::default();
        let mut s1 = String::from("cpu  800 0 400 6800 0 0 0 0\n");
        let mut s2 = String::from("cpu  960 0 480 7360 0 0 0 0\n");
        for i in 0..8 {
            s1.push_str(&format!("cpu{i} 100 0 50 850 0 0 0 0\n"));
            s2.push_str(&format!("cpu{i} 120 0 60 920 0 0 0 0\n"));
        }
        let first = st.update_from_stat(&s1, 1000);
        assert_eq!(first.core_count, 8);
        let p = st.update_from_stat(&s2, 2000);
        assert_eq!(p.core_count, 8);
        assert_eq!(p.per_core_pct.len(), 8);
        assert!(p.per_core_pct.iter().all(|&c| c == 30));
        assert_eq!(p.total_pct, 30);

        let dir = std::env::temp_dir().join(format!("ferro_sys_rk_therm_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("sys/class/thermal/thermal_zone0")).unwrap();
        fs::create_dir_all(dir.join("sys/class/thermal/thermal_zone1")).unwrap();
        fs::write(dir.join("sys/class/thermal/thermal_zone0/type"), "gpu-thermal\n").unwrap();
        fs::write(dir.join("sys/class/thermal/thermal_zone0/temp"), "36000\n").unwrap();
        fs::write(dir.join("sys/class/thermal/thermal_zone1/type"), "soc-thermal\n").unwrap();
        fs::write(dir.join("sys/class/thermal/thermal_zone1/temp"), "45700\n").unwrap();
        assert_eq!(read_soc_temp_millic_in(Some(&dir)), Some(45_700));
        assert_eq!(read_soc_temp_c_in(Some(&dir)), Some(45.7));
        let _ = fs::remove_dir_all(&dir);
    }
}
