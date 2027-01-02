// SPDX-License-Identifier: GPL-2.0-only
//! Unified truth snapshot layer, shared TTL sampling cache, honest three-board
//! capability matrix grounded in live `zte-npu-ctl` / `zte-ota` / `zte-hal` probes,
//! and strict `hw=0` anti-fake-green-light verification.

use std::fs;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use zte_npu_ctl::fttr::{
    inspect_olt_ownership_with_root, probe_fttr_capabilities_with, FttrBoardId,
    FttrCapabilityMatrix, FttrSupportTier, OltOwnershipSnapshot,
};
use zte_npu_ctl::wan_ports::{
    probe_usb_wan_offload_with, RealTopologyFs, UsbWanCapabilityReport, UsbWanOffload,
};
use zte_ota::board::{
    detect_device, is_taurus_board_id, is_x86_64_sysroot, normalize_board, read_dmi_model_string,
    FlashTopology, FIT_HARD_LIMIT_BYTES, KERNEL_PARTITION_BYTES, ROCKCHIP_BOOT_PARTITION_BYTES,
    SYZYGY_FIT_HARD_LIMIT_BYTES, SYZYGY_KERNEL_PARTITION_BYTES, TAURUS_FITBLK_COMPAT_VERSION,
    TAURUS_ITB_HARD_LIMIT_BYTES, TAURUS_KERNEL_IMAGE_LIMIT_BYTES,
};
#[cfg(test)]
use zte_ota::board::TAURUS_FIT_HARD_LIMIT_BYTES;
use zte_sqm_ctl::hw_slots::MAX_HW_RATE_SLOTS as SQM_MAX_HW_RATE_SLOTS;
use zte_sys::json::JsonWriter;
use zte_sys::libc_ffi::{monotonic_ms, realtime_sec};

use crate::receipt::{
    EvidenceLevel, ExecutionStage, Freshness, HealthStatus, HwProgrammed, Receipt5D, SupportLevel,
};

pub const DEFAULT_SNAPSHOT_TTL_MS: u64 = 5000;
pub const DEFAULT_CONNTRACK_SCAN_CAP: usize = 65_536;
pub const MAX_HW_RATE_SLOTS: u32 = SQM_MAX_HW_RATE_SLOTS as u32;

/// Unified physical port capability descriptor for multi-platform board topology discovery.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BoardPortInfo {
    pub id: String,
    pub label: String,
    pub kind: &'static str,
    pub role: &'static str,
    pub max_mbps: u32,
    pub speed_label: &'static str,
    pub phy: &'static str,
    pub hw_port_id: u8,
    pub companion_tagged: bool,
}

impl BoardPortInfo {
    pub fn simple(id: impl Into<String>, label: impl Into<String>, kind: &'static str, max_mbps: u32) -> Self {
        let id = id.into();
        let role = match kind {
            "pon" => "pon",
            "fttr" => "fttr",
            _ if id.contains("wan") => "wan",
            _ => "lan",
        };
        let speed_label = if max_mbps >= 10_000 {
            "10G"
        } else if max_mbps >= 2_500 {
            "2.5G"
        } else {
            "1G"
        };
        Self {
            id,
            label: label.into(),
            kind,
            role,
            max_mbps,
            speed_label,
            phy: "",
            hw_port_id: 0,
            companion_tagged: false,
        }
    }
}

/// Physical Ethernet NIC dynamically discovered from `/sys/class/net`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiscoveredNic {
    pub name: String,
    pub up: bool,
    pub speed_mbps: u64,
    pub duplex: String,
    pub mac: String,
    pub driver: String,
}

impl DiscoveredNic {
    pub fn speed_cap_label(&self) -> &'static str {
        if self.speed_mbps >= 10_000 {
            "10G"
        } else if self.speed_mbps >= 5_000 {
            "5G"
        } else if self.speed_mbps >= 2_500 {
            "2.5G"
        } else if self.speed_mbps >= 1_000 {
            "1G"
        } else if self.speed_mbps >= 100 {
            "100M"
        } else {
            "Auto"
        }
    }
}

pub(crate) fn ports_from_hal(specs: &[zte_hal::boards::PortSpec]) -> Vec<BoardPortInfo> {
    specs
        .iter()
        .filter(|p| p.default_role != zte_hal::boards::PortRole::Conduit)
        .map(|p| {
            let kind = match p.default_role {
                zte_hal::boards::PortRole::Pon => "pon",
                zte_hal::boards::PortRole::MiniOlt => "fttr",
                _ => {
                    if p.ifname.starts_with("sfp") {
                        "sfp"
                    } else {
                        "rj45"
                    }
                }
            };
            BoardPortInfo {
                id: p.ifname.to_string(),
                label: p.panel_label.to_string(),
                kind,
                role: p.default_role.as_str(),
                max_mbps: p.max_speed.mbps(),
                speed_label: p.max_speed.label(),
                phy: p.phy_name,
                hw_port_id: p.hw_port_id,
                companion_tagged: p.companion_tagged,
            }
        })
        .collect()
}

/// Natural interface sort key (`eth2` before `eth10`).
pub(crate) fn natural_ifname_key(name: &str) -> (String, u32, String) {
    let split_at = name
        .rfind(|c: char| !c.is_ascii_digit())
        .map(|i| i + 1)
        .unwrap_or(0);
    let prefix = name[..split_at].to_string();
    let num = name[split_at..].parse::<u32>().unwrap_or(u32::MAX);
    (prefix, num, name.to_string())
}

fn is_non_physical_netdev_name(name: &str) -> bool {
    name.is_empty()
        || name == "lo"
        || name.contains('.')
        || name.starts_with("br-")
        || name.starts_with("tun")
        || name.starts_with("tap")
        || name.starts_with("wg")
        || name.starts_with("xfrm")
        || name.starts_with("veth")
        || name.starts_with("docker")
        || name.starts_with("ifb")
        || name.starts_with("gre")
        || name.starts_with("sit")
        || name.starts_with("dummy")
        || name.starts_with("vxlan")
        || name.starts_with("ppp")
        || name.starts_with("wlan")
        || name.starts_with("phy")
        || name.starts_with("zte-mld")
        || name.starts_with("ra")
        || name.starts_with("apcli")
        || name.starts_with("macvlan")
        || name.starts_with("bond")
        || name.starts_with("teql")
        || name.starts_with("ip6tnl")
        || name.starts_with("erspan")
}

/// Dynamically discover physical Ethernet NICs (e.g. `eth0..ethN`, `enp*`, `ens*`) from `/sys/class/net`.
/// Never panics or fails when sysfs is missing or contains no interfaces.
pub fn discover_physical_nics(sysroot: Option<&Path>) -> Vec<DiscoveredNic> {
    let net_root = resolve_in_sysroot(sysroot, "/sys/class/net");
    let Ok(rd) = fs::read_dir(&net_root) else {
        return Vec::new();
    };
    let virtual_net_dir = resolve_in_sysroot(sysroot, "/sys/devices/virtual/net");
    let mut names: Vec<String> = Vec::new();
    for ent in rd.flatten() {
        let name = ent.file_name().to_string_lossy().to_string();
        if is_non_physical_netdev_name(&name) {
            continue;
        }
        let p = ent.path();
        if p.join("bridge").exists()
            || p.join("brif").exists()
            || p.join("wireless").exists()
            || p.join("phy80211").exists()
        {
            continue;
        }
        if virtual_net_dir.join(&name).exists() {
            continue;
        }
        if let Ok(t) = fs::read_to_string(p.join("type")) {
            let trimmed = t.trim();
            if !trimmed.is_empty() && trimmed != "1" {
                continue;
            }
        }
        names.push(name);
    }
    names.sort_by_key(|n| natural_ifname_key(n));
    names
        .into_iter()
        .map(|name| {
            let dir = net_root.join(&name);
            let carrier = fs::read_to_string(dir.join("carrier"))
                .ok()
                .map(|s| s.trim() == "1");
            let oper = fs::read_to_string(dir.join("operstate"))
                .ok()
                .map(|s| s.trim().to_ascii_lowercase());
            let up = match carrier {
                Some(c) => c,
                None => matches!(oper.as_deref(), Some("up")),
            };
            let speed_mbps = if up {
                fs::read_to_string(dir.join("speed"))
                    .ok()
                    .and_then(|s| s.trim().parse::<i64>().ok())
                    .filter(|&v| v > 0)
                    .map(|v| v as u64)
                    .unwrap_or(0)
            } else {
                0
            };
            let duplex = fs::read_to_string(dir.join("duplex"))
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "unknown".to_string());
            let mac = fs::read_to_string(dir.join("address"))
                .ok()
                .map(|s| s.trim().to_string())
                .unwrap_or_default();
            let driver = read_netdev_driver(&dir).unwrap_or_default();
            DiscoveredNic {
                name,
                up,
                speed_mbps,
                duplex,
                mac,
                driver,
            }
        })
        .collect()
}

/// MediaTek Filogic PPE + WED hardware offload telemetry read from Linux debugfs/sysfs
/// (zero `/dev/zx279133-ctl` dependency).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MtkWedStats {
    pub ppe_present: bool,
    pub ppe_count: u32,
    pub ppe_bind_entries: u32,
    pub wed_present: bool,
    pub wed_enabled: bool,
    pub wed_count: u32,
    pub wed_tx_packets: u64,
    pub wed_rx_packets: u64,
}

fn read_netdev_driver(net_dir: &Path) -> Option<String> {
    if let Ok(uev) = fs::read_to_string(net_dir.join("device/uevent")) {
        for line in uev.lines() {
            if let Some(drv) = line.strip_prefix("DRIVER=") {
                let d = drv.trim();
                if !d.is_empty() {
                    return Some(d.to_string());
                }
            }
        }
    }
    if let Ok(target) = fs::read_link(net_dir.join("device/driver")) {
        if let Some(name) = target.file_name().and_then(|s| s.to_str()) {
            if !name.is_empty() {
                return Some(name.to_string());
            }
        }
    }
    None
}

/// Detect AES-NI hardware acceleration from `/proc/cpuinfo` (`flags` contains `aes`) or `/proc/crypto`.
pub fn detect_aes_ni(sysroot: Option<&Path>) -> bool {
    let root = sysroot.unwrap_or_else(|| Path::new("/"));
    ferro_ipsec::status::detect_aes_ni_in(root)
}

fn count_cpu_cores(sysroot: Option<&Path>) -> Option<u32> {
    let cpu_dir = resolve_in_sysroot(sysroot, "/sys/devices/system/cpu");
    if let Ok(rd) = fs::read_dir(&cpu_dir) {
        let mut n = 0u32;
        for ent in rd.flatten() {
            let name = ent.file_name();
            if let Some(s) = name.to_str() {
                if let Some(rest) = s.strip_prefix("cpu") {
                    if !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()) {
                        n = n.saturating_add(1);
                    }
                }
            }
        }
        if n > 0 {
            return Some(n);
        }
    }
    if let Ok(cpuinfo) = fs::read_to_string(resolve_in_sysroot(sysroot, "/proc/cpuinfo")) {
        let n = cpuinfo
            .lines()
            .filter(|l| l.starts_with("processor"))
            .count() as u32;
        if n > 0 {
            return Some(n);
        }
    }
    None
}

fn read_cpu_max_mhz(sysroot: Option<&Path>) -> Option<u32> {
    for rel in [
        "/sys/devices/system/cpu/cpu0/cpufreq/cpuinfo_max_freq",
        "/sys/devices/system/cpu/cpufreq/policy0/cpuinfo_max_freq",
        "/sys/devices/system/cpu/cpu0/cpufreq/scaling_max_freq",
        "/sys/devices/system/cpu/cpufreq/policy0/scaling_max_freq",
    ] {
        if let Ok(raw) = fs::read_to_string(resolve_in_sysroot(sysroot, rel)) {
            if let Ok(khz) = raw.trim().parse::<u64>() {
                if khz >= 100_000 {
                    return Some((khz / 1000) as u32);
                }
            }
        }
    }
    if let Ok(cpuinfo) = fs::read_to_string(resolve_in_sysroot(sysroot, "/proc/cpuinfo")) {
        let mut max_mhz = 0u32;
        for line in cpuinfo.lines() {
            if let Some((k, v)) = line.split_once(':') {
                if k.trim().eq_ignore_ascii_case("cpu MHz") {
                    if let Ok(mhz) = v.trim().parse::<f64>() {
                        if mhz.is_finite() && mhz > 0.0 {
                            max_mhz = max_mhz.max(mhz.round() as u32);
                        }
                    }
                }
            }
        }
        if max_mhz > 0 {
            return Some(max_mhz);
        }
    }
    None
}

fn has_ieee80211_phy(sysroot: Option<&Path>) -> bool {
    let dir = resolve_in_sysroot(sysroot, "/sys/class/ieee80211");
    let Ok(rd) = fs::read_dir(&dir) else {
        return false;
    };
    rd.flatten().any(|e| {
        e.file_name()
            .to_str()
            .is_some_and(|n| n.starts_with("phy"))
    })
}

fn read_non_cma_ram_mib(sysroot: Option<&Path>) -> Option<f64> {
    let text = fs::read_to_string(resolve_in_sysroot(sysroot, "/proc/meminfo")).ok()?;
    let mut total: u64 = 0;
    let mut cma: u64 = 0;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            total = rest
                .split_ascii_whitespace()
                .next()
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0);
        } else if let Some(rest) = line.strip_prefix("CmaTotal:") {
            cma = rest
                .split_ascii_whitespace()
                .next()
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0);
        }
    }
    (total > cma).then_some((total - cma) as f64 / 1024.0)
}

const PON_MODES_10G_ASYM: &[&str] = &["xgpon", "10gepon_asym"];
const PON_MODES_10G_SYM: &[&str] = &["xgpon", "xgspon", "10gepon_sym"];
const PON_MODES_GPON_EPON: &[&str] = &["gpon", "epon"];
const PON_MODES_NONE: &[&str] = &[];

const LAN_PORTS_G100: &[&str] = &["lan1", "lan2", "lan3", "lan4", "lan5"];
const LAN_PORTS_QUAD: &[&str] = &["lan1", "lan2", "lan3", "lan4"];
const LAN_PORTS_TRIPLE: &[&str] = &["lan1", "lan2", "lan3"];
const LAN_PORTS_DUAL: &[&str] = &["lan1", "lan2"];
const LAN_PORTS_NONE: &[&str] = &[];

/// Honest hardware capability truth for one FerroOS board (multi-SoC / multi-arch).
#[derive(Clone, Debug, PartialEq)]
pub struct BoardCapabilities {
    pub board_id: String,
    pub compatible: String,
    pub model: String,
    pub board_vid: Option<u16>,
    pub soc_family: &'static str,
    pub soc_model: &'static str,
    pub target: &'static str,
    pub cpu_cores: u32,
    pub compat_version: String,
    pub flash_topology: FlashTopology,
    pub supports_automatic_slot_rollback: bool,
    pub kernel_partition_bytes: u64,
    pub fit_hard_limit_bytes: u64,
    pub board_maturity: SupportLevel,
    pub ram_mib: u32,
    pub flash_mib: u32,
    pub ubi_mib: u32,
    pub non_cma_ram_mib: f64,
    pub tcf_pool_mib: u32,
    pub cpu_opp_max_mhz: u32,
    pub hw_rate_slots_max: u32,
    pub slot_33_policy: &'static str,
    pub npu_backend: &'static str,
    pub pe_free_for_wired_offload: u8,
    pub crypto_backend: &'static str,
    pub usb_wan_d22: SupportLevel,
    pub usb_wan_d22_status: String,
    pub usb_wan_d22_reason: String,
    pub fttr_uni56: SupportLevel,
    pub fttr_vlan_aware_tx: bool,
    pub fttr_live_onu_verified: bool,
    pub fttr_matrix: FttrCapabilityMatrix,
    pub olt_ownership: Option<OltOwnershipSnapshot>,
    pub nand_read_only_guard: bool,
    pub arch: &'static str,
    pub aes_ni: bool,
    pub has_pon: bool,
    pub pon_modes: &'static [&'static str],
    pub pon_supports_gpon: bool,
    pub has_fttr: bool,
    pub fttr_backend: &'static str,
    pub has_wifi: bool,
    pub pon_netdev: &'static str,
    pub pon_ifname: &'static str,
    pub has_sfp_combo: bool,
    pub has_usb: bool,
    pub has_fxs: bool,
    pub panel_led_supported: bool,
    pub wifi_driver: &'static str,
    pub wifi_offload: &'static str,
    pub wifi_chipset: &'static str,
    pub wifi_standard: &'static str,
    pub wifi_wfo_supported: bool,
    pub wifi_mlo_supported: bool,
    pub wifi_woe_supported: bool,
    pub wifi_woe_ext_desc_32b: bool,
    pub wifi_mru_supported: bool,
    pub eth_2p5g_ports: u8,
    pub eth_1g_ports: u8,
    pub lan_ifnames: &'static [&'static str],
    pub ports: Vec<BoardPortInfo>,
    pub discovered_nics: Vec<DiscoveredNic>,
}

fn count_online_cpu_cores(sysroot: Option<&Path>) -> Option<u32> {
    let online = fs::read_to_string(resolve_in_sysroot(
        sysroot,
        "/sys/devices/system/cpu/online",
    ))
    .ok()?;
    let mut cores = 0u32;
    for part in online.trim().split(',') {
        let p = part.trim();
        if let Some((lo, hi)) = p.split_once('-') {
            if let (Ok(a), Ok(b)) = (lo.parse::<u32>(), hi.parse::<u32>()) {
                if b >= a {
                    cores = cores.saturating_add(b - a + 1);
                }
            }
        } else if p.parse::<u32>().is_ok() {
            cores = cores.saturating_add(1);
        }
    }
    (cores > 0).then_some(cores)
}

impl BoardCapabilities {
    pub fn is_realtek_taurus(&self) -> bool {
        self.soc_family == "realtek_taurus"
    }

    pub fn supports_mt7996_wifi7(&self) -> bool {
        self.has_wifi && self.wifi_driver == "mt7996e"
    }

    /// Detect board capabilities from `/proc/device-tree/compatible` (or `/tmp/sysinfo/board_name`),
    /// cross-checking live platform probes (`zte-npu-ctl` on ZTE, `live_hw::taurus` on Realtek Taurus),
    /// `zte-ota` flash topology, and `zte-hal` board registry.
    pub fn detect(sysroot: Option<&Path>) -> Self {
        let fs_ops = match sysroot {
            Some(r) => RealTopologyFs::with_root(r.to_path_buf()),
            None => RealTopologyFs::new(),
        };

        let dt_path = resolve_in_sysroot(sysroot, "/proc/device-tree/compatible");
        let dt_compat_entries = fs::read(&dt_path)
            .ok()
            .map(|b| {
                b.split(|&c| c == 0 || c == b'\n')
                    .filter_map(|s| std::str::from_utf8(s).ok())
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        let sysinfo_board =
            fs::read_to_string(resolve_in_sysroot(sysroot, "/tmp/sysinfo/board_name"))
                .ok()
                .map(|s| s.trim().to_string())
                .unwrap_or_default();
        let mut compat_entries = dt_compat_entries.clone();
        if compat_entries.is_empty() && !sysinfo_board.is_empty() {
            compat_entries.push(sysinfo_board.clone());
        }

        let mut base = Self::unknown_board();
        let mut matched_board = false;
        let mut matched_taurus = false;
        for entry in &compat_entries {
            match entry.to_ascii_lowercase().as_str() {
                "zte,g100s-17n3" | "zte,zxen-g100s-17n3" => {
                    base = Self::g100s_17n3();
                    matched_board = true;
                    break;
                }
                "zte,g100p-17n3-256m" | "zte,zxen-g100p-17n3-256m" => {
                    base = Self::g100p_17n3_256m();
                    matched_board = true;
                    break;
                }
                "zte,g100p-17n6" | "zte,zxen-g100p-17n6" => {
                    base = Self::g100p_17n6();
                    matched_board = true;
                    break;
                }
                // Preserve Syzygy brick-prevention guard: NEVER map zte,g7615-cmcc or zte,hx5-fm1pro.
                "zte,g7615" | "zte,g7615-cu" | "zte,g7615-ct" => {
                    base = Self::g7615_132();
                    matched_board = true;
                    break;
                }
                "zte,g7615a" | "zte,zxhn-g7615a" => {
                    base = Self::g7615a_132();
                    matched_board = true;
                    break;
                }
                "zte,g7715v5" | "zte,zxhn-g7715v5" | "zte,zx279133-g7715v5" => {
                    base = Self::g7715v5();
                    matched_board = true;
                    break;
                }
                "zte,g7716v6" | "zte,zxhn-g7716v6" | "zte,zx279133-g7716v6" => {
                    base = Self::g7716v6();
                    matched_board = true;
                    break;
                }
                "zte,f7015tv3" | "zte,zxhn-f7015tv3" => {
                    base = Self::f7015tv3();
                    matched_board = true;
                    break;
                }
                "bananapi,bpi-r4" | "bananapi_bpi-r4" => {
                    base = Self::bpi_r4();
                    matched_board = true;
                    break;
                }
                "bananapi,bpi-r4-poe"
                | "bananapi_bpi-r4-poe"
                | "bananapi,bpi-r4-2g5"
                | "bananapi_bpi-r4-2g5" => {
                    base = Self::bpi_r4_poe();
                    matched_board = true;
                    break;
                }
                "glinet,gl-mt6000" | "glinet_gl-mt6000" => {
                    base = Self::gl_mt6000();
                    matched_board = true;
                    break;
                }
                "xiaomi,redmi-router-ax6000-ubootmod" | "xiaomi_redmi-router-ax6000-ubootmod" => {
                    base = Self::redmi_ax6000_ubootmod();
                    matched_board = true;
                    break;
                }
                "asus,zenwifi-bt8" | "asus_zenwifi-bt8" => {
                    base = Self::zenwifi_bt8();
                    matched_board = true;
                    break;
                }
                "asus,zenwifi-bt8-ubootmod" | "asus_zenwifi-bt8-ubootmod" => {
                    base = Self::zenwifi_bt8_ubootmod();
                    matched_board = true;
                    break;
                }
                "glinet,gl-mt3600be" | "glinet_gl-mt3600be" => {
                    base = Self::gl_mt3600be();
                    matched_board = true;
                    break;
                }
                "friendlyarm,nanopi-r6s" | "friendlyarm_nanopi-r6s" => {
                    base = Self::nanopi_r6s();
                    matched_board = true;
                    break;
                }
                "friendlyarm,nanopi-r6c" | "friendlyarm_nanopi-r6c" => {
                    base = Self::nanopi_r6c();
                    matched_board = true;
                    break;
                }
                "friendlyarm,nanopi-r5s" | "friendlyarm_nanopi-r5s" => {
                    base = Self::nanopi_r5s();
                    matched_board = true;
                    break;
                }
                "tianyi,tyfza1-2p5g"
                | "tianyi_tyfza1-2p5g"
                | "tianyi_tyfza1_2p5g"
                | "chinatelecom,tyfza1-2p5g"
                | "chinatelecom_tyfza1-2p5g"
                | "tianyi,tyfza1"
                | "tianyi_tyfza1" => {
                    base = Self::tyfza1_2p5g();
                    matched_board = true;
                    matched_taurus = true;
                    break;
                }
                "tianyi,tyfza1-2p5g-asic"
                | "tianyi_tyfza1-2p5g-asic"
                | "tianyi_tyfza1_2p5g_asic"
                | "chinatelecom,tyfza1-2p5g-asic"
                | "chinatelecom_tyfza1-2p5g-asic" => {
                    base = Self::tyfza1_2p5g_asic();
                    matched_board = true;
                    matched_taurus = true;
                    break;
                }
                "tianyi,tyfza1-4ge"
                | "tianyi_tyfza1-4ge"
                | "tianyi_tyfza1_4ge"
                | "chinatelecom,tyfza1-4ge"
                | "chinatelecom_tyfza1-4ge" => {
                    base = Self::tyfza1_4ge();
                    matched_board = true;
                    matched_taurus = true;
                    break;
                }
                "tianyi,tyfza1-4ge-asic"
                | "tianyi_tyfza1-4ge-asic"
                | "tianyi_tyfza1_4ge_asic"
                | "chinatelecom,tyfza1-4ge-asic"
                | "chinatelecom_tyfza1-4ge-asic" => {
                    base = Self::tyfza1_4ge_asic();
                    matched_board = true;
                    matched_taurus = true;
                    break;
                }
                "youhua,pt1500-h10-2p5g"
                | "youhua_pt1500_h10_2p5g"
                | "youhua,pt1500-h10"
                | "pt1500-h10"
                | "pt1500" => {
                    base = Self::pt1500_h10();
                    matched_board = true;
                    matched_taurus = true;
                    break;
                }
                "youhua,pt1500-h01-2p5g"
                | "youhua_pt1500_h01_2p5g"
                | "youhua,pt1500-h01"
                | "pt1500-h01" => {
                    base = Self::pt1500_h01();
                    matched_board = true;
                    matched_taurus = true;
                    break;
                }
                "youhua,pt1570-h10-ct-2p5g"
                | "youhua_pt1570_h10_ct_2p5g"
                | "youhua,pt1570-h10-ct"
                | "pt1570-h10-ct"
                | "pt1570-h10"
                | "pt1570" => {
                    base = Self::pt1570_h10_ct();
                    matched_board = true;
                    matched_taurus = true;
                    break;
                }
                "youhua,pt1570-h10-cu-2p5g"
                | "youhua_pt1570_h10_cu_2p5g"
                | "youhua,pt1570-h10-cu"
                | "pt1570-h10-cu" => {
                    base = Self::pt1570_h10_cu();
                    matched_board = true;
                    matched_taurus = true;
                    break;
                }
                "youhua,pt1570-r10-4ge"
                | "youhua_pt1570_r10_4ge"
                | "youhua,pt1570-r10"
                | "pt1570-r10" => {
                    base = Self::pt1570_r10_4ge();
                    matched_board = true;
                    matched_taurus = true;
                    break;
                }
                "tianyi,tyfca1-2p5g"
                | "tianyi_tyfca1_2p5g"
                | "chinatelecom,tyfca1-2p5g"
                | "tianyi,tyfca1"
                | "tyfca1" => {
                    base = Self::tyfca1_2p5g();
                    matched_board = true;
                    matched_taurus = true;
                    break;
                }
                other => {
                    let norm = normalize_board(other);
                    if is_taurus_board_id(&norm) {
                        let primary = compat_entries
                            .first()
                            .map(|s| normalize_board(s))
                            .unwrap_or(norm);
                        let is_wired_only = primary.starts_with("youhua,pt1500");
                        let is_fttr = primary.starts_with("tianyi,tyfza1");
                        let board_id = primary
                            .split_once(',')
                            .map(|(_, slug)| slug.to_string())
                            .unwrap_or_else(|| "realtek-taurus".to_string());
                        let model = zte_ota::board::board_display_label(&primary).to_string();
                        base = Self::realtek_taurus_profile(
                            board_id,
                            primary,
                            model,
                            !is_wired_only,
                            is_fttr,
                        );
                        matched_board = true;
                        matched_taurus = true;
                        break;
                    }
                }
            }
        }

        // Realtek Taurus path: strictly skip ZTE-only `/dev/zx279133-ctl`, `zte-hal`,
        // ZTE D-22 USB-WAN, ZTE FTTR, and Heyang SPI-NAND guards.
        if matched_taurus {
            if let Some(cores) = count_online_cpu_cores(sysroot) {
                base.cpu_cores = cores;
            }
            let ota_dev = detect_device(sysroot);
            if let Some(cv) = ota_dev.compat_version {
                base.compat_version = cv;
                base.flash_topology = ota_dev.flash_topology;
                base.kernel_partition_bytes = ota_dev.flash_topology.kernel_partition_bytes();
                base.fit_hard_limit_bytes = ota_dev.flash_topology.fit_hard_limit_bytes();
                base.supports_automatic_slot_rollback =
                    ota_dev.flash_topology.supports_automatic_slot_rollback();
            }
            let wfo = crate::live_hw::taurus::read_taurus_wfo_status(sysroot);
            if wfo.rtw89_present || wfo.wfo_present {
                base.has_wifi = true;
                base.wifi_driver = "rtw89";
                base.wifi_offload = if wfo.wfo_present {
                    "rtl9617c_wfo"
                } else {
                    "none"
                };
            }
            let pe = crate::live_hw::taurus::read_taurus_pe_status(sysroot);
            if pe.cores.iter().any(|c| c.crypto_owned || c.crypto_armed) {
                base.crypto_backend = "rtl9617c_pe_ipsec";
            }
            return base;
        }

        if !matched_board && is_x86_64_sysroot(sysroot, &dt_compat_entries, &sysinfo_board) {
            let mut x86 = Self::x86_64_generic();
            if let Some(model) = read_dmi_model_string(sysroot) {
                x86.model = model;
            }
            if let Some(ram_mib) = read_non_cma_ram_mib(sysroot) {
                x86.non_cma_ram_mib = ram_mib;
                x86.ram_mib = ram_mib.round() as u32;
            }
            if let Some(cores) = count_cpu_cores(sysroot) {
                x86.cpu_cores = cores;
            }
            if let Some(max_mhz) = read_cpu_max_mhz(sysroot) {
                x86.cpu_opp_max_mhz = max_mhz;
            }
            x86.has_wifi = has_ieee80211_phy(sysroot);
            x86.aes_ni = detect_aes_ni(sysroot);
            x86.crypto_backend = if x86.aes_ni { "aes_ni" } else { "software" };
            x86.discovered_nics = discover_physical_nics(sysroot);
            x86.ports = x86
                .discovered_nics
                .iter()
                .map(|nic| {
                    let max_mbps = if nic.speed_mbps > 0 {
                        nic.speed_mbps as u32
                    } else {
                        1000
                    };
                    let mut p = BoardPortInfo::simple(
                        nic.name.clone(),
                        nic.name.to_uppercase(),
                        "rj45",
                        max_mbps,
                    );
                    p.speed_label = nic.speed_cap_label();
                    p
                })
                .collect();
            let ota_dev = detect_device(sysroot);
            if let Some(cv) = ota_dev.compat_version {
                x86.compat_version = cv;
                x86.flash_topology = ota_dev.flash_topology;
                x86.supports_automatic_slot_rollback =
                    ota_dev.flash_topology.supports_automatic_slot_rollback();
            }
            return x86;
        }

        // Cross-check live `zte-ota` flash topology / compat_version
        let ota_dev = detect_device(sysroot);
        if let Some(cv) = ota_dev.compat_version {
            base.compat_version = cv;
            base.flash_topology = ota_dev.flash_topology;
            base.kernel_partition_bytes = ota_dev.flash_topology.kernel_partition_bytes();
            base.fit_hard_limit_bytes = ota_dev.flash_topology.fit_hard_limit_bytes();
            base.supports_automatic_slot_rollback =
                ota_dev.flash_topology.supports_automatic_slot_rollback();
        }

        // Non-ZTE Rockchip ARM64 soft-router path (NanoPi R6S/R6C/R5S):
        // zero ZTE-only sysfs/FTTR/PON/Heyang probes; dynamic CPU cores, big.LITTLE freq,
        // RAM, eth0/eth1/eth2 ports, and optional USB Wi-Fi PHY detection.
        if base.is_rockchip() {
            if let Some(cores) = detect_cpu_cores(sysroot) {
                base.cpu_cores = cores;
            }
            if let Some(max_mhz) = detect_cpu_max_mhz(sysroot) {
                base.cpu_opp_max_mhz = max_mhz;
            }
            if let Some(ram_mib) = detect_non_cma_ram_mib(sysroot) {
                base.non_cma_ram_mib = ram_mib;
                base.ram_mib = ram_mib.round() as u32;
            }
            if has_ieee80211_phy(sysroot) {
                base.has_wifi = true;
                base.wifi_driver = "usb_wifi";
            } else {
                base.has_wifi = false;
                base.wifi_driver = "none";
            }
            let defaults = std::mem::take(&mut base.ports);
            base.ports = discover_rockchip_ports(sysroot, defaults);
            base.crypto_backend = detect_bpi_r4_crypto_backend(sysroot);
            return base;
        }

        // Non-ZTE MediaTek Filogic (BPI-R4 / GL-MT6000 / Redmi AX6000) clean platform path:
        // zero ZTE-only sysfs/FTTR/PON/Heyang probes, dynamic CPU/RAM/port discovery.
        if base.soc_family == "mtk_filogic" {
            let is_poe = base.board_id == "bpi-r4-poe";
            if let Some(cores) = detect_cpu_cores(sysroot) {
                base.cpu_cores = cores;
            }
            if let Some(max_mhz) = detect_cpu_max_mhz(sysroot) {
                base.cpu_opp_max_mhz = max_mhz;
            }
            if let Some(ram_mib) = detect_non_cma_ram_mib(sysroot) {
                base.non_cma_ram_mib = ram_mib;
                base.ram_mib = ram_mib.round() as u32;
            }
            base.ports = match base.board_id.as_str() {
                "gl-mt6000" => discover_gl_mt6000_ports(sysroot),
                "redmi-ax6000-ubootmod" => discover_redmi_ax6000_ports(sysroot),
                "zenwifi-bt8" | "zenwifi-bt8-ubootmod" | "gl-mt3600be" => {
                    discover_filogic_wifi7_ports(sysroot, &base.board_id)
                }
                _ => discover_bpi_r4_ports(sysroot, is_poe),
            };
            base.crypto_backend = detect_bpi_r4_crypto_backend(sysroot);
            return base;
        }

        // Cross-check `zte-hal` board profile when available
        if let Some(hal) = zte_hal::find_board(&base.compatible) {
            if base.is_zte() {
                base.board_vid = Some(hal.board_vid);
                base.soc_family = hal.soc.as_str();
                base.cpu_cores = hal.soc.cpu_cores() as u32;
            }
            base.cpu_opp_max_mhz = hal.thermal_cpu.max_cpu_mhz;
            base.has_fttr = hal.has_fttr_miniolt();
            base.has_pon = hal.has_pon();
            base.has_wifi = hal.has_wifi();
            if hal.has_wifi() {
                base.wifi_chipset = hal.wifi.chipset;
                base.wifi_standard = hal.wifi.standard;
                base.wifi_mlo_supported = hal.wifi.mlo_supported;
                base.wifi_woe_supported = hal.wifi.woe_supported;
            } else {
                base.wifi_driver = "none";
                base.wifi_chipset = "none";
                base.wifi_standard = "none";
                base.wifi_mlo_supported = false;
                base.wifi_woe_supported = false;
                base.wifi_mru_supported = false;
            }
            base.ports = ports_from_hal(hal.ports);
        }

        // Non-ZTE platforms MUST NEVER run ZTE-only SMAC0/FTTR/Heyang probes
        if !base.is_zte() && base.board_id != "unknown" {
            return base;
        }

        // Cross-check live `zte-npu-ctl` USB-WAN D-22 SMAC0 probe (never claims D-22 on G100 / ZX279132 / no-USB boards)
        let is_g100 = matches!(
            base.board_id.as_str(),
            "g100s-17n3" | "g100p-17n3-256m" | "g100p-17n6"
        );
        let usb_probe: UsbWanCapabilityReport = probe_usb_wan_offload_with(&fs_ops);
        if !base.has_usb {
            base.usb_wan_d22 = SupportLevel::Unsupported;
            base.usb_wan_d22_status = UsbWanOffload::UnsupportedPlatformTopology.as_str().to_string();
            base.usb_wan_d22_reason = "no_external_usb_port".to_string();
        } else {
            match usb_probe.status {
                UsbWanOffload::UnsupportedSmac0InUse => {
                    base.usb_wan_d22 = SupportLevel::Unsupported;
                    base.usb_wan_d22_status = usb_probe.status.as_str().to_string();
                    base.usb_wan_d22_reason = "smac0_occupied_by_lan5".to_string();
                }
                UsbWanOffload::UnsupportedPlatformTopology => {
                    base.usb_wan_d22 = SupportLevel::Unsupported;
                    base.usb_wan_d22_status = usb_probe.status.as_str().to_string();
                    if base.soc_family == "zx279132" {
                        base.usb_wan_d22_reason = "zx279132_unsupported_topology".to_string();
                    } else if is_g100 {
                        // On known G100 boards without full ethernet@19000000 DTB fixture, preserve SMAC0 truth
                        base.usb_wan_d22_reason = "smac0_occupied_by_lan5".to_string();
                    } else {
                        base.usb_wan_d22_reason = usb_probe.reason;
                    }
                }
                UsbWanOffload::SupportedD22Active | UsbWanOffload::SupportedD22Available => {
                    // Only possible on non-G100, non-ZX279132 hardware with genuinely free SMAC0 (e.g. G7715V5)
                    if !is_g100 && base.soc_family != "zx279132" {
                        base.usb_wan_d22 = SupportLevel::Experimental;
                        base.usb_wan_d22_status = usb_probe.status.as_str().to_string();
                        base.usb_wan_d22_reason = usb_probe.reason;
                    }
                }
                UsbWanOffload::Unknown => {
                    // Keep conservative board truth (Unsupported on all G100 & ZX279132 boards)
                    base.usb_wan_d22 = SupportLevel::Unsupported;
                }
            }
        }

        // Cross-check live `zte-npu-ctl` FTTR capability truth matrix + OLT ownership
        if base.has_fttr {
            let live_fttr = probe_fttr_capabilities_with(&fs_ops);
            if live_fttr.board_id != FttrBoardId::Unknown("device-tree-unavailable".to_string()) {
                base.fttr_matrix = live_fttr;
            }
            base.fttr_uni56 = match base.fttr_matrix.support_tier {
                FttrSupportTier::ExperimentalUni56 => SupportLevel::Experimental,
                FttrSupportTier::Unsupported => SupportLevel::Unsupported,
            };
            base.has_fttr = base.fttr_matrix.is_supported();
            base.fttr_vlan_aware_tx = base.fttr_matrix.vlan_aware_tx;
        } else {
            base.fttr_uni56 = SupportLevel::Unsupported;
            base.fttr_vlan_aware_tx = false;
        }
        base.olt_ownership = Some(inspect_olt_ownership_with_root(sysroot));

        // Detect Heyang HYF2GQ4UTACAE SPI-NAND read-only guard dynamically from JEDEC ID
        // (01 25 on mtd0/device/id) instead of hardcoding true for all g100p-17n3-256m units.
        if matches!(base.board_id.as_str(), "g100p-17n3-256m" | "g100s-17n3") {
            base.nand_read_only_guard = is_heyang_nand_read_only(sysroot, &base.board_id);
        }
        if let Some(cores) = count_cpu_cores(sysroot) {
            base.cpu_cores = cores;
        }
        base.discovered_nics = discover_physical_nics(sysroot);

        base
    }

    pub fn g100s_17n3() -> Self {
        Self {
            board_id: "g100s-17n3".to_string(),
            compatible: "zte,g100s-17n3".to_string(),
            model: "ZTE ZXEN G100S-17N3".to_string(),
            board_vid: Some(14),
            soc_family: "zx279133",
            soc_model: "ZX279133",
            target: "zte/zx279133",
            cpu_cores: 2,
            compat_version: "2.0".to_string(),
            flash_topology: FlashTopology::SingleUbiNoRescue,
            supports_automatic_slot_rollback: false,
            kernel_partition_bytes: KERNEL_PARTITION_BYTES,
            fit_hard_limit_bytes: FIT_HARD_LIMIT_BYTES,
            board_maturity: SupportLevel::Supported,
            ram_mib: 512,
            flash_mib: 512,
            ubi_mib: 464,
            non_cma_ram_mib: 389.44,
            tcf_pool_mib: 18,
            cpu_opp_max_mhz: 1200,
            hw_rate_slots_max: MAX_HW_RATE_SLOTS,
            slot_33_policy: "reject_default",
            npu_backend: "zx279133",
            pe_free_for_wired_offload: 0,
            crypto_backend: "bttl_sec",
            usb_wan_d22: SupportLevel::Unsupported,
            usb_wan_d22_status: UsbWanOffload::UnsupportedSmac0InUse.as_str().to_string(),
            usb_wan_d22_reason: "smac0_occupied_by_lan5".to_string(),
            fttr_uni56: SupportLevel::Experimental,
            fttr_vlan_aware_tx: false,
            fttr_live_onu_verified: false,
            fttr_matrix: FttrCapabilityMatrix::for_board(FttrBoardId::G100s17n3),
            olt_ownership: None,
            nand_read_only_guard: false,
            arch: "aarch64",
            aes_ni: false,
            has_pon: true,
            pon_modes: PON_MODES_10G_ASYM,
            pon_supports_gpon: true,
            has_fttr: true,
            fttr_backend: "zx279201",
            has_wifi: true,
            pon_netdev: "pon",
            pon_ifname: "pon",
            has_sfp_combo: true,
            has_usb: true,
            has_fxs: false,
            panel_led_supported: true,
            wifi_driver: "mt7996e",
            wifi_offload: "zte_woe",
            wifi_chipset: "MT7993",
            wifi_standard: "Wi-Fi 7 BE3600",
            wifi_wfo_supported: false,
            wifi_mlo_supported: true,
            wifi_woe_supported: true,
            wifi_woe_ext_desc_32b: false,
            wifi_mru_supported: true,
            eth_2p5g_ports: 1,
            eth_1g_ports: 4,
            lan_ifnames: LAN_PORTS_G100,
            ports: ports_from_hal(zte_hal::boards::BOARD_G100S_17N3.ports),
            discovered_nics: Vec::new(),
        }
    }

    pub fn g100p_17n3_256m() -> Self {
        Self {
            board_id: "g100p-17n3-256m".to_string(),
            compatible: "zte,g100p-17n3-256m".to_string(),
            model: "ZTE ZXEN G100P-17N3 (256 MiB NAND)".to_string(),
            board_vid: Some(10),
            soc_family: "zx279133",
            soc_model: "ZX279133",
            target: "zte/zx279133",
            cpu_cores: 2,
            compat_version: "1.0".to_string(),
            flash_topology: FlashTopology::SingleUbiNoRescue,
            supports_automatic_slot_rollback: false,
            kernel_partition_bytes: KERNEL_PARTITION_BYTES,
            fit_hard_limit_bytes: FIT_HARD_LIMIT_BYTES,
            board_maturity: SupportLevel::Supported,
            ram_mib: 512,
            flash_mib: 256,
            ubi_mib: 213,
            non_cma_ram_mib: 407.44,
            tcf_pool_mib: 0,
            cpu_opp_max_mhz: 1200,
            hw_rate_slots_max: MAX_HW_RATE_SLOTS,
            slot_33_policy: "reject_default",
            npu_backend: "zx279133",
            pe_free_for_wired_offload: 0,
            crypto_backend: "bttl_sec",
            usb_wan_d22: SupportLevel::Unsupported,
            usb_wan_d22_status: UsbWanOffload::UnsupportedSmac0InUse.as_str().to_string(),
            usb_wan_d22_reason: "smac0_occupied_by_lan5".to_string(),
            fttr_uni56: SupportLevel::Experimental,
            fttr_vlan_aware_tx: false,
            fttr_live_onu_verified: false,
            fttr_matrix: FttrCapabilityMatrix::for_board(FttrBoardId::G100p17n3_256m),
            olt_ownership: None,
            nand_read_only_guard: true,
            arch: "aarch64",
            aes_ni: false,
            has_pon: true,
            pon_modes: PON_MODES_10G_ASYM,
            pon_supports_gpon: true,
            has_fttr: true,
            fttr_backend: "zx279201",
            has_wifi: true,
            pon_netdev: "pon",
            pon_ifname: "pon",
            has_sfp_combo: false,
            has_usb: true,
            has_fxs: false,
            panel_led_supported: true,
            wifi_driver: "mt7996e",
            wifi_offload: "zte_woe",
            wifi_chipset: "MT7993",
            wifi_standard: "Wi-Fi 7 BE3600",
            wifi_wfo_supported: false,
            wifi_mlo_supported: true,
            wifi_woe_supported: true,
            wifi_woe_ext_desc_32b: false,
            wifi_mru_supported: true,
            eth_2p5g_ports: 1,
            eth_1g_ports: 4,
            lan_ifnames: LAN_PORTS_G100,
            ports: ports_from_hal(zte_hal::boards::BOARD_G100P_17N3_256M.ports),
            discovered_nics: Vec::new(),
        }
    }

    pub fn g100p_17n6() -> Self {
        Self {
            board_id: "g100p-17n6".to_string(),
            compatible: "zte,g100p-17n6".to_string(),
            model: "ZTE ZXEN G100P-17N6".to_string(),
            board_vid: Some(11),
            soc_family: "zx279133",
            soc_model: "ZX279133",
            target: "zte/zx279133",
            cpu_cores: 2,
            compat_version: "2.0".to_string(),
            flash_topology: FlashTopology::SingleUbiNoRescue,
            supports_automatic_slot_rollback: false,
            kernel_partition_bytes: KERNEL_PARTITION_BYTES,
            fit_hard_limit_bytes: FIT_HARD_LIMIT_BYTES,
            board_maturity: SupportLevel::Experimental,
            ram_mib: 512,
            flash_mib: 512,
            ubi_mib: 464,
            non_cma_ram_mib: 407.44,
            tcf_pool_mib: 0,
            cpu_opp_max_mhz: 1200,
            hw_rate_slots_max: MAX_HW_RATE_SLOTS,
            slot_33_policy: "reject_default",
            npu_backend: "zx279133",
            pe_free_for_wired_offload: 0,
            crypto_backend: "bttl_sec",
            usb_wan_d22: SupportLevel::Unsupported,
            usb_wan_d22_status: UsbWanOffload::UnsupportedSmac0InUse.as_str().to_string(),
            usb_wan_d22_reason: "smac0_occupied_by_lan5".to_string(),
            fttr_uni56: SupportLevel::Experimental,
            fttr_vlan_aware_tx: false,
            fttr_live_onu_verified: false,
            fttr_matrix: FttrCapabilityMatrix::for_board(FttrBoardId::G100p17n6),
            olt_ownership: None,
            nand_read_only_guard: false,
            arch: "aarch64",
            aes_ni: false,
            has_pon: true,
            pon_modes: PON_MODES_10G_SYM,
            pon_supports_gpon: true,
            has_fttr: true,
            fttr_backend: "zx279201",
            has_wifi: true,
            pon_netdev: "pon",
            pon_ifname: "pon",
            has_sfp_combo: false,
            has_usb: true,
            has_fxs: false,
            panel_led_supported: false,
            wifi_driver: "mt7996e",
            wifi_offload: "zte_woe",
            wifi_chipset: "MT7993",
            wifi_standard: "Wi-Fi 7 BE3600",
            wifi_wfo_supported: false,
            wifi_mlo_supported: true,
            wifi_woe_supported: true,
            wifi_woe_ext_desc_32b: false,
            wifi_mru_supported: true,
            eth_2p5g_ports: 1,
            eth_1g_ports: 4,
            lan_ifnames: LAN_PORTS_G100,
            ports: ports_from_hal(zte_hal::boards::BOARD_G100P_17N6.ports),
            discovered_nics: Vec::new(),
        }
    }

    /// Universal `x86_64` generic platform (N100/N150/N305 Mini PCs, soft-routers, PVE/ESXi/QEMU VMs).
    pub fn x86_64_generic() -> Self {
        Self {
            board_id: "x86-64-generic".to_string(),
            compatible: "x86,generic".to_string(),
            model: "Generic x86_64 (EFI/SquashFS)".to_string(),
            board_vid: None,
            soc_family: "x86_64",
            soc_model: "x86_64",
            target: "x86/64",
            cpu_cores: 2,
            compat_version: "1.0".to_string(),
            flash_topology: FlashTopology::BlockImageEfi,
            supports_automatic_slot_rollback: false,
            kernel_partition_bytes: KERNEL_PARTITION_BYTES,
            fit_hard_limit_bytes: FIT_HARD_LIMIT_BYTES,
            board_maturity: SupportLevel::Supported,
            ram_mib: 1024,
            flash_mib: 0,
            ubi_mib: 0,
            non_cma_ram_mib: 1024.0,
            tcf_pool_mib: 0,
            cpu_opp_max_mhz: 0,
            hw_rate_slots_max: 0,
            slot_33_policy: "software_tc_cake",
            npu_backend: "software_flowtable",
            pe_free_for_wired_offload: 0,
            crypto_backend: "software",
            usb_wan_d22: SupportLevel::Unsupported,
            usb_wan_d22_status: "not_applicable".to_string(),
            usb_wan_d22_reason: "x86_64_generic_platform".to_string(),
            fttr_uni56: SupportLevel::Unsupported,
            fttr_vlan_aware_tx: false,
            fttr_live_onu_verified: false,
            fttr_matrix: FttrCapabilityMatrix::for_board(FttrBoardId::Unknown(
                "x86,generic".to_string(),
            )),
            olt_ownership: None,
            nand_read_only_guard: false,
            arch: "x86_64",
            aes_ni: false,
            has_pon: false,
            pon_modes: PON_MODES_NONE,
            pon_supports_gpon: false,
            has_fttr: false,
            fttr_backend: "none",
            has_wifi: false,
            pon_netdev: "",
            pon_ifname: "",
            has_sfp_combo: false,
            has_usb: true,
            has_fxs: false,
            panel_led_supported: false,
            wifi_driver: "none",
            wifi_offload: "none",
            wifi_chipset: "none",
            wifi_standard: "none",
            wifi_wfo_supported: false,
            wifi_mlo_supported: false,
            wifi_woe_supported: false,
            wifi_woe_ext_desc_32b: false,
            wifi_mru_supported: false,
            eth_2p5g_ports: 0,
            eth_1g_ports: 0,
            lan_ifnames: LAN_PORTS_NONE,
            ports: Vec::new(),
            discovered_nics: Vec::new(),
        }
    }

    pub fn g7615_132() -> Self {
        Self {
            board_id: "g7615".to_string(),
            compatible: "zte,g7615".to_string(),
            model: "ZTE ZXHN G7615 (ZX279132)".to_string(),
            board_vid: Some(57),
            soc_family: "zx279132",
            soc_model: "ZX279132",
            target: "zte/zx279133",
            cpu_cores: 4,
            compat_version: "1.0".to_string(),
            flash_topology: FlashTopology::SyzygyDualUbi104M,
            supports_automatic_slot_rollback: false,
            kernel_partition_bytes: SYZYGY_KERNEL_PARTITION_BYTES,
            fit_hard_limit_bytes: SYZYGY_FIT_HARD_LIMIT_BYTES,
            board_maturity: SupportLevel::Experimental,
            ram_mib: 512,
            flash_mib: 256,
            ubi_mib: 104,
            non_cma_ram_mib: 384.0,
            tcf_pool_mib: 0,
            cpu_opp_max_mhz: 1100,
            hw_rate_slots_max: MAX_HW_RATE_SLOTS,
            slot_33_policy: "reject_default",
            npu_backend: "zx279132",
            pe_free_for_wired_offload: 0,
            crypto_backend: "bttl_sec",
            usb_wan_d22: SupportLevel::Unsupported,
            usb_wan_d22_status: UsbWanOffload::UnsupportedPlatformTopology.as_str().to_string(),
            usb_wan_d22_reason: "zx279132_unsupported_topology".to_string(),
            fttr_uni56: SupportLevel::Unsupported,
            fttr_vlan_aware_tx: false,
            fttr_live_onu_verified: false,
            fttr_matrix: FttrCapabilityMatrix::for_board(FttrBoardId::Unknown(
                "zte,g7615".to_string(),
            )),
            olt_ownership: None,
            nand_read_only_guard: false,
            arch: "aarch64",
            aes_ni: false,
            has_pon: true,
            pon_modes: PON_MODES_10G_ASYM,
            pon_supports_gpon: true,
            has_fttr: false,
            fttr_backend: "none",
            has_wifi: true,
            pon_netdev: "pon",
            pon_ifname: "pon",
            has_sfp_combo: false,
            has_usb: true,
            has_fxs: false,
            panel_led_supported: false,
            wifi_driver: "mt7915e",
            wifi_offload: "none",
            wifi_chipset: "MT7916",
            wifi_standard: "Wi-Fi 6 AX3000 DBDC",
            wifi_wfo_supported: false,
            wifi_mlo_supported: false,
            wifi_woe_supported: false,
            wifi_woe_ext_desc_32b: false,
            wifi_mru_supported: false,
            eth_2p5g_ports: 1,
            eth_1g_ports: 3,
            lan_ifnames: LAN_PORTS_QUAD,
            ports: ports_from_hal(zte_hal::boards::BOARD_G7615_132.ports),
            discovered_nics: Vec::new(),
        }
    }

    pub fn g7615a_132() -> Self {
        Self {
            board_id: "g7615a".to_string(),
            compatible: "zte,g7615a".to_string(),
            model: "ZTE ZXHN G7615A (ZX279132)".to_string(),
            board_vid: Some(139),
            soc_family: "zx279132",
            soc_model: "ZX279132",
            target: "zte/zx279133",
            cpu_cores: 4,
            compat_version: "1.0".to_string(),
            flash_topology: FlashTopology::SyzygyDualUbi104M,
            supports_automatic_slot_rollback: false,
            kernel_partition_bytes: SYZYGY_KERNEL_PARTITION_BYTES,
            fit_hard_limit_bytes: SYZYGY_FIT_HARD_LIMIT_BYTES,
            board_maturity: SupportLevel::Experimental,
            ram_mib: 512,
            flash_mib: 256,
            ubi_mib: 104,
            non_cma_ram_mib: 384.0,
            tcf_pool_mib: 0,
            cpu_opp_max_mhz: 1100,
            hw_rate_slots_max: MAX_HW_RATE_SLOTS,
            slot_33_policy: "reject_default",
            npu_backend: "zx279132",
            pe_free_for_wired_offload: 0,
            crypto_backend: "bttl_sec",
            usb_wan_d22: SupportLevel::Unsupported,
            usb_wan_d22_status: UsbWanOffload::UnsupportedPlatformTopology.as_str().to_string(),
            usb_wan_d22_reason: "zx279132_unsupported_topology".to_string(),
            fttr_uni56: SupportLevel::Unsupported,
            fttr_vlan_aware_tx: false,
            fttr_live_onu_verified: false,
            fttr_matrix: FttrCapabilityMatrix::for_board(FttrBoardId::Unknown(
                "zte,g7615a".to_string(),
            )),
            olt_ownership: None,
            nand_read_only_guard: false,
            arch: "aarch64",
            aes_ni: false,
            has_pon: true,
            pon_modes: PON_MODES_10G_ASYM,
            pon_supports_gpon: true,
            has_fttr: false,
            fttr_backend: "none",
            has_wifi: true,
            pon_netdev: "pon",
            pon_ifname: "pon",
            has_sfp_combo: false,
            has_usb: true,
            has_fxs: false,
            panel_led_supported: false,
            wifi_driver: "mt7915e",
            wifi_offload: "none",
            wifi_chipset: "MT7916",
            wifi_standard: "Wi-Fi 6 AX3000 DBDC",
            wifi_wfo_supported: false,
            wifi_mlo_supported: false,
            wifi_woe_supported: false,
            wifi_woe_ext_desc_32b: false,
            wifi_mru_supported: false,
            eth_2p5g_ports: 1,
            eth_1g_ports: 3,
            lan_ifnames: LAN_PORTS_QUAD,
            ports: ports_from_hal(zte_hal::boards::BOARD_G7615A_132.ports),
            discovered_nics: Vec::new(),
        }
    }

    pub fn g7715v5() -> Self {
        Self {
            board_id: "g7715v5".to_string(),
            compatible: "zte,g7715v5".to_string(),
            model: "ZTE ZXHN G7715V5".to_string(),
            board_vid: Some(115),
            soc_family: "zx279133",
            soc_model: "ZX279133",
            target: "zte/zx279133",
            cpu_cores: 2,
            compat_version: "1.0".to_string(),
            flash_topology: FlashTopology::SingleUbiNoRescue,
            supports_automatic_slot_rollback: false,
            kernel_partition_bytes: KERNEL_PARTITION_BYTES,
            fit_hard_limit_bytes: FIT_HARD_LIMIT_BYTES,
            board_maturity: SupportLevel::Experimental,
            ram_mib: 512,
            flash_mib: 256,
            ubi_mib: 217,
            non_cma_ram_mib: 343.44,
            tcf_pool_mib: 0,
            cpu_opp_max_mhz: 1200,
            hw_rate_slots_max: MAX_HW_RATE_SLOTS,
            slot_33_policy: "reject_default",
            npu_backend: "zx279133",
            pe_free_for_wired_offload: 0,
            crypto_backend: "bttl_sec",
            usb_wan_d22: SupportLevel::Unsupported,
            usb_wan_d22_status: UsbWanOffload::Unknown.as_str().to_string(),
            usb_wan_d22_reason: "smac0_free_probe_pending".to_string(),
            fttr_uni56: SupportLevel::Experimental,
            fttr_vlan_aware_tx: false,
            fttr_live_onu_verified: false,
            fttr_matrix: FttrCapabilityMatrix::for_board(FttrBoardId::G7715v5),
            olt_ownership: None,
            nand_read_only_guard: false,
            arch: "aarch64",
            aes_ni: false,
            has_pon: true,
            pon_modes: PON_MODES_10G_ASYM,
            pon_supports_gpon: true,
            has_fttr: true,
            fttr_backend: "zx279201",
            has_wifi: true,
            pon_netdev: "pon",
            pon_ifname: "pon",
            has_sfp_combo: false,
            has_usb: true,
            has_fxs: false,
            panel_led_supported: true,
            wifi_driver: "ath12k",
            wifi_offload: "none",
            wifi_chipset: "QCN9224",
            wifi_standard: "Wi-Fi 7 BE5000",
            wifi_wfo_supported: false,
            wifi_mlo_supported: true,
            wifi_woe_supported: false,
            wifi_woe_ext_desc_32b: true,
            wifi_mru_supported: false,
            eth_2p5g_ports: 1,
            eth_1g_ports: 3,
            lan_ifnames: LAN_PORTS_QUAD,
            ports: ports_from_hal(zte_hal::boards::BOARD_G7715V5.ports),
            discovered_nics: Vec::new(),
        }
    }

    /// ZTE ZXHN G7716V6 (ZX279133, 1024 MiB RAM, QCN9224 Wi-Fi 7, GN28L97 XGPON + UX3326 FTTR).
    ///
    /// Shares the 256 MiB NAND / 217 MiB single-UBI layout (compat 1.0) with G7715V5 but
    /// doubles RAM (855.44 MiB non-CMA after 96M CMA + 2M IPsec + 32M WOE + 19M BMU +
    /// 16M SE-hash + 3M IDM + 0.5625M secmon reserved) and moves the 2.5G PHY to RTL8226@MDIO1:1.
    pub fn g7716v6() -> Self {
        Self {
            board_id: "g7716v6".to_string(),
            compatible: "zte,g7716v6".to_string(),
            model: "ZTE ZXHN G7716V6".to_string(),
            board_vid: Some(116),
            soc_family: "zx279133",
            soc_model: "ZX279133",
            target: "zte/zx279133",
            cpu_cores: 2,
            compat_version: "1.0".to_string(),
            flash_topology: FlashTopology::SingleUbiNoRescue,
            supports_automatic_slot_rollback: false,
            kernel_partition_bytes: KERNEL_PARTITION_BYTES,
            fit_hard_limit_bytes: FIT_HARD_LIMIT_BYTES,
            board_maturity: SupportLevel::Experimental,
            ram_mib: 1024,
            flash_mib: 256,
            ubi_mib: 217,
            non_cma_ram_mib: 855.44,
            tcf_pool_mib: 0,
            cpu_opp_max_mhz: 1200,
            hw_rate_slots_max: MAX_HW_RATE_SLOTS,
            slot_33_policy: "reject_default",
            npu_backend: "zx279133",
            pe_free_for_wired_offload: 0,
            crypto_backend: "bttl_sec",
            usb_wan_d22: SupportLevel::Unsupported,
            usb_wan_d22_status: UsbWanOffload::Unknown.as_str().to_string(),
            usb_wan_d22_reason: "smac0_free_probe_pending".to_string(),
            fttr_uni56: SupportLevel::Experimental,
            fttr_vlan_aware_tx: false,
            fttr_live_onu_verified: false,
            fttr_matrix: FttrCapabilityMatrix::for_board(FttrBoardId::G7716v6),
            olt_ownership: None,
            nand_read_only_guard: false,
            arch: "aarch64",
            aes_ni: false,
            has_pon: true,
            pon_modes: PON_MODES_10G_ASYM,
            pon_supports_gpon: true,
            has_fttr: true,
            fttr_backend: "zx279201",
            has_wifi: true,
            pon_netdev: "pon",
            pon_ifname: "pon",
            has_sfp_combo: false,
            has_usb: true,
            has_fxs: false,
            panel_led_supported: true,
            wifi_driver: "ath12k",
            wifi_offload: "none",
            wifi_chipset: "QCN9224",
            wifi_standard: "Wi-Fi 7 BE5000",
            wifi_wfo_supported: false,
            wifi_mlo_supported: true,
            wifi_woe_supported: false,
            wifi_woe_ext_desc_32b: true,
            wifi_mru_supported: false,
            eth_2p5g_ports: 1,
            eth_1g_ports: 3,
            lan_ifnames: LAN_PORTS_QUAD,
            ports: ports_from_hal(zte_hal::boards::BOARD_G7716V6.ports),
            discovered_nics: Vec::new(),
        }
    }

    pub fn f7015tv3() -> Self {
        Self {
            board_id: "f7015tv3".to_string(),
            compatible: "zte,f7015tv3".to_string(),
            model: "ZTE ZXHN F7015TV3".to_string(),
            board_vid: Some(1),
            soc_family: "zx279133",
            soc_model: "ZX279133",
            target: "zte/zx279133",
            cpu_cores: 2,
            compat_version: "1.0".to_string(),
            flash_topology: FlashTopology::SingleUbiNoRescue,
            supports_automatic_slot_rollback: false,
            kernel_partition_bytes: KERNEL_PARTITION_BYTES,
            fit_hard_limit_bytes: FIT_HARD_LIMIT_BYTES,
            board_maturity: SupportLevel::Supported,
            ram_mib: 512,
            flash_mib: 256,
            ubi_mib: 230,
            non_cma_ram_mib: 471.44,
            tcf_pool_mib: 0,
            cpu_opp_max_mhz: 1200,
            hw_rate_slots_max: MAX_HW_RATE_SLOTS,
            slot_33_policy: "reject_default",
            npu_backend: "zx279133",
            pe_free_for_wired_offload: 0,
            crypto_backend: "bttl_sec",
            usb_wan_d22: SupportLevel::Unsupported,
            usb_wan_d22_status: UsbWanOffload::UnsupportedPlatformTopology.as_str().to_string(),
            usb_wan_d22_reason: "no_external_usb_port".to_string(),
            fttr_uni56: SupportLevel::Unsupported,
            fttr_vlan_aware_tx: false,
            fttr_live_onu_verified: false,
            fttr_matrix: FttrCapabilityMatrix::for_board(FttrBoardId::Unknown(
                "f7015tv3".to_string(),
            )),
            olt_ownership: None,
            nand_read_only_guard: false,
            arch: "aarch64",
            aes_ni: false,
            has_pon: true,
            pon_modes: PON_MODES_10G_ASYM,
            pon_supports_gpon: true,
            has_fttr: false,
            fttr_backend: "none",
            has_wifi: false,
            pon_netdev: "pon",
            pon_ifname: "pon",
            has_sfp_combo: false,
            has_usb: false,
            has_fxs: false,
            panel_led_supported: false,
            wifi_driver: "none",
            wifi_offload: "none",
            wifi_chipset: "none",
            wifi_standard: "none",
            wifi_wfo_supported: false,
            wifi_mlo_supported: false,
            wifi_woe_supported: false,
            wifi_woe_ext_desc_32b: false,
            wifi_mru_supported: false,
            eth_2p5g_ports: 1,
            eth_1g_ports: 3,
            lan_ifnames: LAN_PORTS_QUAD,
            ports: ports_from_hal(zte_hal::boards::BOARD_F7015TV3.ports),
            discovered_nics: Vec::new(),
        }
    }

    /// Banana Pi BPI-R4 (`MediaTek MT7988A` Filogic 880 · Quad Cortex-A73 @ 1.8 GHz ·
    /// Dual 10G SFP+ · Wi-Fi 7 `mt7996e` + WED Hardware Offload · ARMv8-CE IPsec default).
    pub fn bpi_r4() -> Self {
        Self {
            board_id: "bpi-r4".to_string(),
            compatible: "bananapi,bpi-r4".to_string(),
            model: "Banana Pi BPI-R4 (MT7988A)".to_string(),
            board_vid: None,
            soc_family: "mtk_filogic",
            soc_model: "MT7988A",
            target: "mediatek/filogic",
            cpu_cores: 4,
            compat_version: "1.1".to_string(),
            flash_topology: FlashTopology::FitSysupgrade,
            supports_automatic_slot_rollback: false,
            kernel_partition_bytes: KERNEL_PARTITION_BYTES,
            fit_hard_limit_bytes: FIT_HARD_LIMIT_BYTES,
            board_maturity: SupportLevel::Supported,
            ram_mib: 4096,
            flash_mib: 0,
            ubi_mib: 0,
            non_cma_ram_mib: 4096.0,
            tcf_pool_mib: 0,
            cpu_opp_max_mhz: 1800,
            hw_rate_slots_max: 0,
            slot_33_policy: "not_applicable",
            npu_backend: "mtk_wed",
            pe_free_for_wired_offload: 0,
            crypto_backend: "armv8_ce",
            usb_wan_d22: SupportLevel::Unsupported,
            usb_wan_d22_status: "not_applicable".to_string(),
            usb_wan_d22_reason: "non_zte_platform".to_string(),
            fttr_uni56: SupportLevel::Unsupported,
            fttr_vlan_aware_tx: false,
            fttr_live_onu_verified: false,
            fttr_matrix: FttrCapabilityMatrix::for_board(FttrBoardId::Unknown(
                "bananapi,bpi-r4".to_string(),
            )),
            olt_ownership: None,
            nand_read_only_guard: false,
            arch: "aarch64",
            aes_ni: false,
            has_pon: false,
            pon_modes: PON_MODES_NONE,
            pon_supports_gpon: false,
            has_fttr: false,
            fttr_backend: "none",
            has_wifi: true,
            pon_netdev: "",
            pon_ifname: "",
            has_sfp_combo: false,
            has_usb: true,
            has_fxs: false,
            panel_led_supported: false,
            wifi_driver: "mt7996e",
            wifi_offload: "mtk_wed",
            wifi_chipset: "MT7996A",
            wifi_standard: "Wi-Fi 7 BE19000",
            wifi_wfo_supported: false,
            wifi_mlo_supported: true,
            wifi_woe_supported: true,
            wifi_woe_ext_desc_32b: false,
            wifi_mru_supported: false,
            eth_2p5g_ports: 0,
            eth_1g_ports: 4,
            lan_ifnames: LAN_PORTS_TRIPLE,
            ports: default_bpi_r4_ports(false),
            discovered_nics: Vec::new(),
        }
    }

    /// Banana Pi BPI-R4 PoE / 2.5GE (`bananapi,bpi-r4-poe` / `bananapi,bpi-r4-2g5`).
    pub fn bpi_r4_poe() -> Self {
        let mut base = Self::bpi_r4();
        base.board_id = "bpi-r4-poe".to_string();
        base.compatible = "bananapi,bpi-r4-poe".to_string();
        base.model = "Banana Pi BPI-R4 PoE 2.5GE (MT7988A)".to_string();
        base.eth_2p5g_ports = 1;
        base.eth_1g_ports = 3;
        base.ports = default_bpi_r4_ports(true);
        base.fttr_matrix = FttrCapabilityMatrix::for_board(FttrBoardId::Unknown(
            "bananapi,bpi-r4-poe".to_string(),
        ));
        base
    }

    /// GL.iNet GL-MT6000 Flint 2 (`MediaTek MT7986A` Filogic 830 · Quad Cortex-A53 @ 2.0 GHz ·
    /// 1 GiB RAM · 8 GiB eMMC GPT · 2×2.5G + 4×1G · Wi-Fi 6 `mt7915e` + WED · ARMv8-CE).
    pub fn gl_mt6000() -> Self {
        let mut base = Self::bpi_r4();
        base.board_id = "gl-mt6000".to_string();
        base.compatible = "glinet,gl-mt6000".to_string();
        base.model = "GL.iNet GL-MT6000 Flint 2 (MT7986A)".to_string();
        base.soc_model = "MT7986A";
        base.compat_version = "1.0".to_string();
        base.flash_topology = FlashTopology::EmmcGpt;
        base.ram_mib = 1024;
        base.non_cma_ram_mib = 1024.0;
        base.cpu_opp_max_mhz = 2000;
        base.wifi_driver = "mt7915e";
        base.wifi_chipset = "MT7986A+MT7976C";
        base.wifi_standard = "Wi-Fi 6 AX6000";
        base.wifi_mlo_supported = false;
        base.wifi_woe_supported = true;
        base.wifi_mru_supported = false;
        base.eth_2p5g_ports = 2;
        base.eth_1g_ports = 4;
        base.lan_ifnames = LAN_PORTS_G100;
        base.ports = default_gl_mt6000_ports();
        base.fttr_matrix = FttrCapabilityMatrix::for_board(FttrBoardId::Unknown(
            "glinet,gl-mt6000".to_string(),
        ));
        base
    }

    /// Xiaomi Redmi Router AX6000 OpenWrt U-Boot Mod (`MediaTek MT7986A` Filogic 830 ·
    /// Quad Cortex-A53 @ 2.0 GHz · 512 MiB RAM · 128 MiB SPI-NAND UBI FIT · 4×1G ·
    /// Wi-Fi 6 `mt7915e` + WED · ARMv8-CE).
    pub fn redmi_ax6000_ubootmod() -> Self {
        let mut base = Self::gl_mt6000();
        base.board_id = "redmi-ax6000-ubootmod".to_string();
        base.compatible = "xiaomi,redmi-router-ax6000-ubootmod".to_string();
        base.model = "Redmi Router AX6000 U-Boot Mod (MT7986A)".to_string();
        base.flash_topology = FlashTopology::FitSysupgrade;
        base.ram_mib = 512;
        base.flash_mib = 128;
        base.non_cma_ram_mib = 512.0;
        base.has_usb = false;
        base.eth_2p5g_ports = 0;
        base.eth_1g_ports = 4;
        base.lan_ifnames = LAN_PORTS_TRIPLE;
        base.ports = default_redmi_ax6000_ports();
        base.fttr_matrix = FttrCapabilityMatrix::for_board(FttrBoardId::Unknown(
            "xiaomi,redmi-router-ax6000-ubootmod".to_string(),
        ));
        base
    }

    /// ASUS ZenWiFi BT8 (`asus,zenwifi-bt8` stock SPI-NAND · MediaTek MT7988D ·
    /// 3× Cortex-A73 @ 1.8 GHz · 1 GiB DDR4 · 128 MiB SPI-NAND · Dual 2.5G + 2×1G ·
    /// MT7996 BE14000 Tri-Band Wi-Fi 7 `mt7996e` + WED · ARMv8-CE IPsec).
    pub fn zenwifi_bt8() -> Self {
        let mut base = Self::bpi_r4();
        base.board_id = "zenwifi-bt8".to_string();
        base.compatible = "asus,zenwifi-bt8".to_string();
        base.model = "ASUS ZenWiFi BT8 (MT7988D)".to_string();
        base.soc_model = "MT7988D";
        base.cpu_cores = 3;
        base.compat_version = "1.0".to_string();
        base.flash_topology = FlashTopology::SingleUbiNoRescue;
        base.ram_mib = 1024;
        base.flash_mib = 128;
        base.non_cma_ram_mib = 1024.0;
        base.cpu_opp_max_mhz = 1800;
        base.wifi_driver = "mt7996e";
        base.wifi_chipset = "MT7996A";
        base.wifi_standard = "Wi-Fi 7 BE14000";
        base.wifi_mlo_supported = true;
        base.wifi_woe_supported = true;
        base.wifi_mru_supported = false;
        base.eth_2p5g_ports = 2;
        base.eth_1g_ports = 2;
        base.lan_ifnames = LAN_PORTS_TRIPLE;
        base.ports = default_zenwifi_bt8_ports();
        base.fttr_matrix = FttrCapabilityMatrix::for_board(FttrBoardId::Unknown(
            "asus,zenwifi-bt8".to_string(),
        ));
        base
    }

    /// ASUS ZenWiFi BT8 U-Boot mod (`asus,zenwifi-bt8-ubootmod`, FIT UBI `.itb`).
    pub fn zenwifi_bt8_ubootmod() -> Self {
        let mut base = Self::zenwifi_bt8();
        base.board_id = "zenwifi-bt8-ubootmod".to_string();
        base.compatible = "asus,zenwifi-bt8-ubootmod".to_string();
        base.model = "ASUS ZenWiFi BT8 U-Boot mod (MT7988D)".to_string();
        base.flash_topology = FlashTopology::FitSysupgrade;
        base.fttr_matrix = FttrCapabilityMatrix::for_board(FttrBoardId::Unknown(
            "asus,zenwifi-bt8-ubootmod".to_string(),
        ));
        base
    }

    /// GL.iNet GL-MT3600BE (`glinet,gl-mt3600be` · MediaTek MT7987A · 4× Cortex-A53 @ 2.0 GHz ·
    /// 512 MiB DDR4 · 512 MiB SPI-NAND / 472 MiB UBI · Dual 2.5G `eth0`/`eth1` ·
    /// MT7990 Dual-Band Wi-Fi 7 `mt7996e` + WED · ARMv8-CE IPsec).
    pub fn gl_mt3600be() -> Self {
        let mut base = Self::zenwifi_bt8();
        base.board_id = "gl-mt3600be".to_string();
        base.compatible = "glinet,gl-mt3600be".to_string();
        base.model = "GL.iNet GL-MT3600BE (MT7987A)".to_string();
        base.soc_model = "MT7987A";
        base.cpu_cores = 4;
        base.ram_mib = 512;
        base.flash_mib = 512;
        base.ubi_mib = 472;
        base.non_cma_ram_mib = 512.0;
        base.cpu_opp_max_mhz = 2000;
        base.wifi_chipset = "MT7990";
        base.wifi_standard = "Wi-Fi 7 BE3600";
        base.eth_2p5g_ports = 2;
        base.eth_1g_ports = 0;
        base.lan_ifnames = LAN_PORTS_DUAL;
        base.ports = default_gl_mt3600be_ports();
        base.fttr_matrix = FttrCapabilityMatrix::for_board(FttrBoardId::Unknown(
            "glinet,gl-mt3600be".to_string(),
        ));
        base
    }

    /// FriendlyElec NanoPi R6S (`Rockchip RK3588S` · 8-core 4×A76@2.4GHz + 4×A55@1.8GHz ·
    /// 8 GiB LPDDR4X · 32 GiB eMMC / SD · 2×2.5G RTL8125BG + 1×1G RTL8211F · ARMv8-CE).
    pub fn nanopi_r6s() -> Self {
        let mut base = Self::bpi_r4();
        base.board_id = "nanopi-r6s".to_string();
        base.compatible = "friendlyarm,nanopi-r6s".to_string();
        base.model = "FriendlyElec NanoPi R6S (RK3588S)".to_string();
        base.soc_family = "rk3588s";
        base.soc_model = "RK3588S";
        base.target = "rockchip/armv8";
        base.cpu_cores = 8;
        base.compat_version = "1.0".to_string();
        base.flash_topology = FlashTopology::BlockImageSdEmmc;
        base.kernel_partition_bytes = ROCKCHIP_BOOT_PARTITION_BYTES;
        base.fit_hard_limit_bytes = ROCKCHIP_BOOT_PARTITION_BYTES;
        base.board_maturity = SupportLevel::Experimental;
        base.ram_mib = 8192;
        base.non_cma_ram_mib = 8192.0;
        base.cpu_opp_max_mhz = 2400;
        base.npu_backend = "software_flowtable";
        base.crypto_backend = "armv8_ce";
        base.usb_wan_d22_reason = "non_zte_rockchip_platform".to_string();
        base.has_wifi = false;
        base.wifi_driver = "none";
        base.wifi_offload = "none";
        base.wifi_chipset = "none";
        base.wifi_standard = "none";
        base.wifi_mlo_supported = false;
        base.wifi_woe_supported = false;
        base.wifi_mru_supported = false;
        base.eth_2p5g_ports = 2;
        base.eth_1g_ports = 1;
        base.lan_ifnames = LAN_PORTS_DUAL;
        base.ports = default_nanopi_r6s_ports();
        base.fttr_matrix = FttrCapabilityMatrix::for_board(FttrBoardId::Unknown(
            "friendlyarm,nanopi-r6s".to_string(),
        ));
        base
    }

    /// FriendlyElec NanoPi R6C (`Rockchip RK3588S` · 8-core · 1×2.5G + 1×1G + M.2 NVMe).
    pub fn nanopi_r6c() -> Self {
        let mut base = Self::nanopi_r6s();
        base.board_id = "nanopi-r6c".to_string();
        base.compatible = "friendlyarm,nanopi-r6c".to_string();
        base.model = "FriendlyElec NanoPi R6C (RK3588S)".to_string();
        base.eth_2p5g_ports = 1;
        base.eth_1g_ports = 1;
        base.ports = default_nanopi_r6c_ports();
        base.fttr_matrix = FttrCapabilityMatrix::for_board(FttrBoardId::Unknown(
            "friendlyarm,nanopi-r6c".to_string(),
        ));
        base
    }

    /// FriendlyElec NanoPi R5S (`Rockchip RK3568` · 4×A55@2.0GHz · 4 GiB · 2×2.5G + 1×1G).
    pub fn nanopi_r5s() -> Self {
        let mut base = Self::nanopi_r6s();
        base.board_id = "nanopi-r5s".to_string();
        base.compatible = "friendlyarm,nanopi-r5s".to_string();
        base.model = "FriendlyElec NanoPi R5S (RK3568)".to_string();
        base.soc_family = "rk3568";
        base.soc_model = "RK3568";
        base.cpu_cores = 4;
        base.ram_mib = 4096;
        base.non_cma_ram_mib = 4096.0;
        base.cpu_opp_max_mhz = 2000;
        base.ports = default_nanopi_r5s_ports();
        base.fttr_matrix = FttrCapabilityMatrix::for_board(FttrBoardId::Unknown(
            "friendlyarm,nanopi-r5s".to_string(),
        ));
        base
    }

    /// Reusable Realtek Taurus (`RTL9617C` / `RTL9607DM`, 4×Cortex-A55 + 2×MIPS PE) base profile
    /// constructor shared by Taurus board profiles (`tyfza1`, `pt1500`, `pt1570`, `tyfca1`).
    pub fn realtek_taurus_profile(
        board_id: impl Into<String>,
        compatible: impl Into<String>,
        model: impl Into<String>,
        has_wifi: bool,
        has_fttr: bool,
    ) -> Self {
        let compat = compatible.into();
        let is_4ge = compat.contains("4ge") || compat.contains("r10");
        let mut ports = vec![BoardPortInfo::simple("pon0", "PON", "pon", 10_000)];
        if is_4ge {
            for i in 1..=4 {
                ports.push(BoardPortInfo::simple(
                    format!("lan{i}"),
                    format!("LAN{i}"),
                    "rj45",
                    1_000,
                ));
            }
        } else {
            ports.push(BoardPortInfo::simple("lan1", "2.5G", "rj45", 2_500));
            for i in 2..=4 {
                ports.push(BoardPortInfo::simple(
                    format!("lan{i}"),
                    format!("LAN{i}"),
                    "rj45",
                    1_000,
                ));
            }
        }
        Self {
            board_id: board_id.into(),
            compatible: compat.clone(),
            model: model.into(),
            board_vid: None,
            soc_family: "realtek_taurus",
            soc_model: "RTL9617C",
            target: "taurus/generic",
            cpu_cores: 4,
            compat_version: TAURUS_FITBLK_COMPAT_VERSION.to_string(),
            flash_topology: FlashTopology::FitblkSingleUbi,
            supports_automatic_slot_rollback: false,
            kernel_partition_bytes: TAURUS_KERNEL_IMAGE_LIMIT_BYTES,
            fit_hard_limit_bytes: TAURUS_ITB_HARD_LIMIT_BYTES,
            board_maturity: SupportLevel::Experimental,
            ram_mib: 512,
            flash_mib: 256,
            ubi_mib: 245,
            non_cma_ram_mib: 486.0,
            tcf_pool_mib: 0,
            cpu_opp_max_mhz: 1200,
            hw_rate_slots_max: 0,
            slot_33_policy: "not_applicable",
            npu_backend: "rtl9617c_pe",
            pe_free_for_wired_offload: if has_wifi { 0 } else { 2 },
            crypto_backend: "armv8_ce",
            usb_wan_d22: SupportLevel::Unsupported,
            usb_wan_d22_status: UsbWanOffload::UnsupportedPlatformTopology
                .as_str()
                .to_string(),
            usb_wan_d22_reason: "realtek_taurus_no_zte_d22".to_string(),
            fttr_uni56: SupportLevel::Unsupported,
            fttr_vlan_aware_tx: false,
            fttr_live_onu_verified: false,
            fttr_matrix: FttrCapabilityMatrix::for_board(FttrBoardId::Unknown(compat)),
            olt_ownership: None,
            nand_read_only_guard: false,
            arch: "aarch64",
            aes_ni: false,
            has_pon: true,
            pon_modes: PON_MODES_10G_ASYM,
            pon_supports_gpon: false,
            has_fttr,
            fttr_backend: "none",
            has_wifi,
            pon_netdev: "pon0",
            pon_ifname: "pon0",
            has_sfp_combo: false,
            has_usb: false,
            has_fxs: false,
            panel_led_supported: false,
            wifi_driver: if has_wifi { "rtw89" } else { "none" },
            wifi_offload: if has_wifi { "rtl9617c_wfo" } else { "none" },
            wifi_chipset: if has_wifi { "RTL8852CE" } else { "none" },
            wifi_standard: if has_wifi { "Wi-Fi 6 AX3000" } else { "none" },
            wifi_wfo_supported: has_wifi,
            wifi_mlo_supported: false,
            wifi_woe_supported: false,
            wifi_woe_ext_desc_32b: false,
            wifi_mru_supported: false,
            eth_2p5g_ports: if is_4ge { 0 } else { 1 },
            eth_1g_ports: if is_4ge { 4 } else { 3 },
            lan_ifnames: LAN_PORTS_QUAD,
            ports,
            discovered_nics: Vec::new(),
        }
    }

    pub fn realtek_taurus_generic() -> Self {
        Self::realtek_taurus_profile(
            "realtek-taurus",
            "realtek,rtl9617c",
            "Realtek Taurus (RTL9617C)",
            true,
            false,
        )
    }

    /// Tianyi TYFZA1 2.5G (Pango Cane FPGA FTTR OLT, Realtek RTL9617C Taurus).
    /// Physical laser: 10G-EPON (asym) / XG-PON ONLY — no GPON.
    pub fn tyfza1_2p5g() -> Self {
        Self::tyfza1_profile(
            "tyfza1-2p5g",
            "tianyi,tyfza1-2p5g",
            "Tianyi TYFZA1 2.5G (RTL9617C)",
            "cane_fpga",
            true,
        )
    }

    /// Tianyi TYFZA1 2.5G ASIC (UMM1001M hardwired FTTR OLT, Realtek RTL9617C Taurus).
    pub fn tyfza1_2p5g_asic() -> Self {
        Self::tyfza1_profile(
            "tyfza1-2p5g-asic",
            "tianyi,tyfza1-2p5g-asic",
            "Tianyi TYFZA1 2.5G ASIC (RTL9617C)",
            "umm1001m_asic",
            true,
        )
    }

    /// Tianyi TYFZA1 4GE (Pango Cane FPGA FTTR OLT, 4x1G, Realtek RTL9617C Taurus).
    pub fn tyfza1_4ge() -> Self {
        Self::tyfza1_profile(
            "tyfza1-4ge",
            "tianyi,tyfza1-4ge",
            "Tianyi TYFZA1 4GE (RTL9617C)",
            "cane_fpga",
            false,
        )
    }

    /// Tianyi TYFZA1 4GE ASIC (UMM1001M hardwired FTTR OLT, 4x1G, Realtek RTL9617C Taurus).
    pub fn tyfza1_4ge_asic() -> Self {
        Self::tyfza1_profile(
            "tyfza1-4ge-asic",
            "tianyi,tyfza1-4ge-asic",
            "Tianyi TYFZA1 4GE ASIC (RTL9617C)",
            "umm1001m_asic",
            false,
        )
    }

    fn tyfza1_profile(
        board_id: &str,
        compatible: &str,
        model: &str,
        fttr_backend: &'static str,
        has_2p5g_lan1: bool,
    ) -> Self {
        let mut base = Self::realtek_taurus_profile(board_id, compatible, model, true, true);
        base.fttr_backend = fttr_backend;
        base.pon_supports_gpon = false;
        base.has_usb = true;
        base.has_fxs = true;
        base.eth_2p5g_ports = if has_2p5g_lan1 { 1 } else { 0 };
        base.eth_1g_ports = if has_2p5g_lan1 { 3 } else { 4 };
        base.ports = vec![
            BoardPortInfo::simple("pon0", "10G-EPON / XG-PON (No GPON)", "pon", 10_000),
            BoardPortInfo::simple(
                "lan1",
                if has_2p5g_lan1 {
                    "LAN1 (2.5G RTL8221B)"
                } else {
                    "LAN1 (1G)"
                },
                "rj45",
                if has_2p5g_lan1 { 2_500 } else { 1_000 },
            ),
            BoardPortInfo::simple("lan2", "LAN2 (1G)", "rj45", 1_000),
            BoardPortInfo::simple("lan3", "LAN3 (1G)", "rj45", 1_000),
            BoardPortInfo::simple("lan4", "LAN4 (1G)", "rj45", 1_000),
            BoardPortInfo::simple("fttr0", "FTTR OLT (2.5G)", "fttr", 2_500),
        ];
        base
    }

    /// Youhua PT1500-H10 2.5G (Realtek RTL9617C Taurus): pure-wired 弱电箱 gateway (`has_wifi=false`),
    /// freeing BOTH 800 MHz Taroko MIPS packet engines (`PE0`+`PE1`) for wired offload/IPsec/FQ-CoDel.
    /// Physical laser: 10G-EPON (asym) / XG-PON ONLY (no legacy GPON).
    pub fn pt1500_h10() -> Self {
        let mut base = Self::realtek_taurus_profile(
            "pt1500-h10-2p5g",
            "youhua,pt1500-h10-2p5g",
            "Youhua PT1500-H10 2.5G (RTL9617C)",
            false,
            false,
        );
        base.non_cma_ram_mib = 490.5;
        base.has_fxs = true;
        base.pe_free_for_wired_offload = 2;
        base.usb_wan_d22_reason = "no_external_usb_port".to_string();
        base.ports = ports_from_hal(zte_hal::boards::BOARD_YOUHUA_PT1500_H10.ports);
        base
    }

    /// Youhua PT1500-H01 2.5G (Realtek RTL9617C Taurus): minimal pure-wired gateway (no Wi-Fi, no FXS).
    pub fn pt1500_h01() -> Self {
        Self {
            board_id: "pt1500-h01-2p5g".to_string(),
            compatible: "youhua,pt1500-h01-2p5g".to_string(),
            model: "Youhua PT1500-H01 2.5G (RTL9617C)".to_string(),
            has_fxs: false,
            fttr_matrix: FttrCapabilityMatrix::for_board(FttrBoardId::Unknown(
                "youhua,pt1500-h01-2p5g".to_string(),
            )),
            ..Self::pt1500_h10()
        }
    }

    /// Youhua PT1570-H10-CT 2.5G (Realtek RTL9617C Taurus): 1x2.5G + 3x1G, Wi-Fi 6 `rtw89`+WFO, USB 3.0, FXS.
    /// Physical laser: 10G-EPON (asym) / XG-PON ONLY (no legacy GPON).
    pub fn pt1570_h10_ct() -> Self {
        let mut base = Self::realtek_taurus_profile(
            "pt1570-h10-ct-2p5g",
            "youhua,pt1570-h10-ct-2p5g",
            "Youhua PT1570-H10-CT 2.5G (RTL9617C)",
            true,
            false,
        );
        base.has_usb = true;
        base.has_fxs = true;
        base.wifi_chipset = "RTL8852CE+RTL8192XBE";
        base.usb_wan_d22_reason = "non_zte_taurus_platform".to_string();
        base.ports = ports_from_hal(zte_hal::boards::BOARD_YOUHUA_PT1570_H10_CT.ports);
        base
    }

    /// Youhua PT1570-H10-CU 2.5G (Realtek RTL9617C Taurus): Unicom sibling with dual USB 3.0 ports + side buttons.
    pub fn pt1570_h10_cu() -> Self {
        Self {
            board_id: "pt1570-h10-cu-2p5g".to_string(),
            compatible: "youhua,pt1570-h10-cu-2p5g".to_string(),
            model: "Youhua PT1570-H10-CU 2.5G (RTL9617C)".to_string(),
            fttr_matrix: FttrCapabilityMatrix::for_board(FttrBoardId::Unknown(
                "youhua,pt1570-h10-cu-2p5g".to_string(),
            )),
            ..Self::pt1570_h10_ct()
        }
    }

    /// Youhua PT1570-R10 4GE (Realtek RTL9617C Taurus): 4x1G + Wi-Fi 6 `rtw89`+WFO + USB 2.0.
    pub fn pt1570_r10_4ge() -> Self {
        Self {
            board_id: "pt1570-r10-4ge".to_string(),
            compatible: "youhua,pt1570-r10-4ge".to_string(),
            model: "Youhua PT1570-R10 4GE (RTL9617C)".to_string(),
            eth_2p5g_ports: 0,
            eth_1g_ports: 4,
            has_fxs: false,
            ports: ports_from_hal(zte_hal::boards::BOARD_YOUHUA_PT1570_R10_4GE.ports),
            fttr_matrix: FttrCapabilityMatrix::for_board(FttrBoardId::Unknown(
                "youhua,pt1570-r10-4ge".to_string(),
            )),
            ..Self::pt1570_h10_ct()
        }
    }

    /// Tianyi TYFCA1 2.5G (Realtek RTL9607DM Taurus): GPON/EPON, 1x2.5G + 1x1G, Wi-Fi 6 `rtw89`+WFO,
    /// no USB / no FXS / no FTTR, hardware-verified CPU OPP ceiling 1050 MHz.
    pub fn tyfca1_2p5g() -> Self {
        let mut base = Self::realtek_taurus_profile(
            "tyfca1-2p5g",
            "tianyi,tyfca1-2p5g",
            "Tianyi TYFCA1 2.5G (RTL9607DM)",
            true,
            false,
        );
        base.soc_model = "RTL9607DM";
        base.pon_modes = PON_MODES_GPON_EPON;
        base.pon_supports_gpon = true;
        base.cpu_opp_max_mhz = 1050;
        base.eth_2p5g_ports = 1;
        base.eth_1g_ports = 1;
        base.lan_ifnames = LAN_PORTS_DUAL;
        base.wifi_chipset = "RTL8852CE+RTL8192XBE";
        base.usb_wan_d22_reason = "no_external_usb_port".to_string();
        base.ports = ports_from_hal(zte_hal::boards::BOARD_TIANYI_TYFCA1_2P5G.ports);
        base
    }

    pub fn unknown_board() -> Self {
        Self {
            board_id: "unknown".to_string(),
            compatible: "unknown".to_string(),
            model: "Unknown ZX279133 Board".to_string(),
            board_vid: None,
            soc_family: "zx279133",
            soc_model: "unknown",
            target: "unknown",
            cpu_cores: 2,
            compat_version: "unknown".to_string(),
            flash_topology: FlashTopology::Unsupported,
            supports_automatic_slot_rollback: false,
            kernel_partition_bytes: KERNEL_PARTITION_BYTES,
            fit_hard_limit_bytes: FIT_HARD_LIMIT_BYTES,
            board_maturity: SupportLevel::Experimental,
            ram_mib: 512,
            flash_mib: 256,
            ubi_mib: 0,
            non_cma_ram_mib: 389.44,
            tcf_pool_mib: 0,
            cpu_opp_max_mhz: 1200,
            hw_rate_slots_max: MAX_HW_RATE_SLOTS,
            slot_33_policy: "reject_default",
            npu_backend: "none",
            pe_free_for_wired_offload: 0,
            crypto_backend: "software",
            usb_wan_d22: SupportLevel::Unsupported,
            usb_wan_d22_status: UsbWanOffload::Unknown.as_str().to_string(),
            usb_wan_d22_reason: "unverified_board_dtb".to_string(),
            fttr_uni56: SupportLevel::Unsupported,
            fttr_vlan_aware_tx: false,
            fttr_live_onu_verified: false,
            fttr_matrix: FttrCapabilityMatrix::for_board(FttrBoardId::Unknown(
                "unknown".to_string(),
            )),
            olt_ownership: None,
            nand_read_only_guard: false,
            arch: "aarch64",
            aes_ni: false,
            has_pon: false,
            pon_modes: PON_MODES_10G_ASYM,
            pon_supports_gpon: false,
            has_fttr: false,
            fttr_backend: "none",
            has_wifi: true,
            pon_netdev: "pon",
            pon_ifname: "pon",
            has_sfp_combo: false,
            has_usb: true,
            has_fxs: false,
            panel_led_supported: false,
            wifi_driver: "unknown",
            wifi_offload: "none",
            wifi_chipset: "unknown",
            wifi_standard: "unknown",
            wifi_wfo_supported: false,
            wifi_mlo_supported: true,
            wifi_woe_supported: false,
            wifi_woe_ext_desc_32b: false,
            wifi_mru_supported: false,
            eth_2p5g_ports: 0,
            eth_1g_ports: 0,
            lan_ifnames: LAN_PORTS_QUAD,
            ports: Vec::new(),
            discovered_nics: Vec::new(),
        }
    }

    pub fn is_zx279133(&self) -> bool {
        matches!(self.npu_backend, "zx279133" | "zx279132")
    }

    pub fn is_zte(&self) -> bool {
        matches!(self.soc_family, "zx279133" | "zx279132")
    }

    pub fn is_mtk_wed(&self) -> bool {
        self.npu_backend == "mtk_wed"
    }

    pub fn is_rockchip(&self) -> bool {
        matches!(self.soc_family, "rk3588s" | "rk3568")
    }

    /// Compact deterministic capability revision fingerprint for SSE envelopes & blackbox frames.
    pub fn capability_rev_str(&self) -> String {
        format!("{}:{}", self.board_id, self.compat_version)
    }

    pub fn capability_rev_u16(&self) -> u16 {
        match self.board_id.as_str() {
            "g100s-17n3" => 14,
            "g100p-17n3-256m" => 10,
            "g100p-17n6" => 11,
            "g7615" => 57,
            "g7615a" => 139,
            "g7715v5" => 115,
            "g7716v6" => 116,
            "f7015tv3" => 21,
            "bpi-r4" => 40,
            "bpi-r4-poe" => 41,
            "zenwifi-bt8" => 42,
            "zenwifi-bt8-ubootmod" => 43,
            "gl-mt3600be" => 44,
            "nanopi-r5s" => 50,
            "nanopi-r6s" => 60,
            "nanopi-r6c" => 61,
            "gl-mt6000" => 8600,
            "redmi-ax6000-ubootmod" => 8601,
            "x86-64-generic" => 86,
            "pt1500-h10-2p5g" => 201,
            "pt1500-h01-2p5g" => 202,
            "pt1570-h10-ct-2p5g" => 203,
            "pt1570-h10-cu-2p5g" => 204,
            "pt1570-r10-4ge" => 205,
            "tyfca1-2p5g" => 206,
            "tyfza1-2p5g" => 211,
            "tyfza1-2p5g-asic" => 212,
            "tyfza1-4ge" => 213,
            "tyfza1-4ge-asic" => 214,
            _ if self.is_realtek_taurus() => 96,
            _ => 1,
        }
    }

    pub fn write_json(&self, w: &mut JsonWriter) {
        let now_ms = monotonic_ms();
        let receipt = Receipt5D {
            config_saved: true,
            runtime_applied: true,
            hw_programmed: HwProgrammed::NotApplicable,
            evidence_verified: if self.board_id == "unknown" {
                EvidenceLevel::Unknown
            } else {
                EvidenceLevel::Direct
            },
            rollback_ready: true,
            stage: ExecutionStage::Observed,
            health: HealthStatus::Healthy,
            evidence: if self.board_id == "unknown" {
                EvidenceLevel::Unknown
            } else {
                EvidenceLevel::Direct
            },
            freshness: Freshness::Fresh,
            support: self.board_maturity,
            sampled_mono_ms: now_ms,
            ttl_ms: 5000,
            summary: format!("probed board '{}' ({}) capabilities", self.board_id, self.compatible),
        };
        w.begin_obj();
        w.kv_str("board_id", &self.board_id);
        w.kv_str("compatible", &self.compatible);
        w.kv_str("model", &self.model);
        w.kv_str("arch", self.arch);
        w.kv_str("soc_family", self.soc_family);
        w.kv_str("soc_model", self.soc_model);
        w.kv_str("target", self.target);
        w.kv_u64("flash_mib", self.flash_mib as u64);
        w.key_arr("pon_modes");
        for m in self.pon_modes {
            w.val_str(m);
        }
        w.end_arr();
        w.kv_bool("pon_supports_gpon", self.pon_supports_gpon);
        w.kv_str("fttr_backend", self.fttr_backend);
        w.kv_bool("wifi_wfo_supported", self.wifi_wfo_supported);
        w.kv_bool("has_fxs", self.has_fxs);
        w.kv_u64("pe_free_for_wired_offload", self.pe_free_for_wired_offload as u64);
        w.key_arr("lan_ifnames");
        for l in self.lan_ifnames {
            w.val_str(l);
        }
        w.end_arr();
        w.kv_str("wifi_offload", self.wifi_offload);
        w.kv_str("pon_netdev", self.pon_netdev);
        w.kv_str("pon_ifname", self.pon_ifname);
        match self.board_vid {
            Some(v) => w.kv_u64("board_vid", v as u64),
            None => w.kv_null("board_vid"),
        }
        w.kv_str("compat_version", &self.compat_version);
        w.kv_u64("cpu_cores", self.cpu_cores as u64);
        w.kv_str("flash_topology", self.flash_topology.as_str());
        w.kv_bool(
            "supports_automatic_slot_rollback",
            self.supports_automatic_slot_rollback,
        );
        w.kv_u64("kernel_partition_bytes", self.kernel_partition_bytes);
        w.kv_u64("fit_hard_limit_bytes", self.fit_hard_limit_bytes);
        w.kv_str("board_maturity", self.board_maturity.as_str());
        w.kv_u64("ram_mib", self.ram_mib as u64);
        w.kv_u64("ubi_mib", self.ubi_mib as u64);
        w.kv_u64("ubi_mb", self.ubi_mib as u64);
        w.kv_str("npu_backend", self.npu_backend);
        w.kv_str("crypto_backend", self.crypto_backend);
        w.kv_bool("aes_ni", self.aes_ni);
        w.kv_f64("non_cma_ram_mib", self.non_cma_ram_mib, 2);
        w.kv_u64("tcf_pool_mib", self.tcf_pool_mib as u64);
        w.kv_u64("cpu_opp_max_mhz", self.cpu_opp_max_mhz as u64);
        w.kv_u64("hw_rate_slots_max", self.hw_rate_slots_max as u64);
        w.kv_str("slot_33_policy", self.slot_33_policy);
        // Structured platform summary matching the multi-SoC HAL contract
        w.key_obj("platform");
        w.kv_str("arch", self.arch);
        w.kv_str("soc_family", self.soc_family);
        w.kv_str("target", self.target);
        w.kv_bool("has_pon", self.has_pon);
        w.kv_bool("has_fttr", self.has_fttr);
        w.kv_bool("has_wifi", self.has_wifi);
        w.key_obj("features");
        w.kv_bool("pon", self.has_pon);
        w.kv_bool("fttr", self.has_fttr);
        w.kv_bool("wifi", self.has_wifi);
        w.kv_bool("wifi7_mlo", self.wifi_mlo_supported);
        w.end_obj();
        w.kv_str("npu_backend", self.npu_backend);
        w.kv_str("crypto_backend", self.crypto_backend);
        w.kv_bool("aes_ni", self.aes_ni);
        w.kv_str("wifi_driver", self.wifi_driver);
        w.kv_u64("cpu_cores", self.cpu_cores as u64);
        w.kv_u64("cpu_max_mhz", self.cpu_opp_max_mhz as u64);
        w.end_obj();
        // Canonical OpenAPI CapabilitiesResponse enum string fields
        w.kv_str("usb_wan_d22", self.usb_wan_d22.as_str());
        w.kv_str("fttr_uni56", self.fttr_uni56.as_str());
        w.kv_bool("nand_read_only_guard", self.nand_read_only_guard);
        w.kv_bool("has_pon", self.has_pon);
        w.kv_bool("has_fttr", self.has_fttr);
        w.kv_bool("has_wifi", self.has_wifi);
        w.kv_bool("has_wifi7_mlo", self.wifi_mlo_supported);
        w.kv_bool("has_sfp_combo", self.has_sfp_combo);
        w.kv_bool("has_usb", self.has_usb);
        w.kv_bool("panel_led_supported", self.panel_led_supported);
        w.kv_str("wifi_driver", self.wifi_driver);
        w.kv_str("wifi_chipset", self.wifi_chipset);
        w.kv_str("wifi_standard", self.wifi_standard);
        w.kv_bool("wifi_mlo_supported", self.wifi_mlo_supported);
        w.kv_bool("wifi_woe_supported", self.wifi_woe_supported);
        w.kv_bool("wifi_woe_ext_desc_32b", self.wifi_woe_ext_desc_32b);
        w.kv_bool("wifi_mru_supported", self.wifi_mru_supported);
        w.kv_u64("eth_2p5g_ports", self.eth_2p5g_ports as u64);
        w.kv_u64("eth_1g_ports", self.eth_1g_ports as u64);
        w.key_obj("wifi");
        if self.has_wifi && !matches!(self.wifi_chipset, "" | "none" | "unknown") {
            w.kv_str("chipset", self.wifi_chipset);
        } else {
            w.kv_null("chipset");
        }
        if self.has_wifi && !matches!(self.wifi_driver, "" | "none" | "unknown") {
            w.kv_str("driver", self.wifi_driver);
        } else {
            w.kv_null("driver");
        }
        if self.has_wifi && !matches!(self.wifi_standard, "" | "none" | "unknown") {
            w.kv_str("standard", self.wifi_standard);
        } else {
            w.kv_null("standard");
        }
        w.kv_bool("mlo_supported", self.wifi_mlo_supported);
        w.kv_bool("woe_supported", self.wifi_woe_supported);
        w.kv_bool("mru_supported", self.wifi_mru_supported);
        w.end_obj();
        w.key_arr("ports");
        for p in &self.ports {
            w.begin_obj();
            w.kv_str("id", &p.id);
            w.kv_str("ifname", &p.id);
            w.kv_str("label", &p.label);
            w.kv_str("kind", p.kind);
            w.kv_str("role", p.role);
            w.kv_u64("max_mbps", p.max_mbps as u64);
            w.kv_u64("max_speed_mbps", p.max_mbps as u64);
            w.kv_str("speed_label", p.speed_label);
            w.kv_str("phy", p.phy);
            w.kv_u64("hw_port_id", p.hw_port_id as u64);
            w.kv_bool("companion_tagged", p.companion_tagged);
            w.end_obj();
        }
        w.end_arr();
        w.key("receipt");
        receipt.write_json(w);
        // Rich structured hardware probe details alongside canonical enum fields
        w.key_obj("usb_wan_d22_detail");
        w.kv_str("support", self.usb_wan_d22.as_str());
        w.kv_str("status", &self.usb_wan_d22_status);
        w.kv_str("reason", &self.usb_wan_d22_reason);
        w.end_obj();
        w.key_obj("fttr_detail");
        w.kv_str("support", self.fttr_uni56.as_str());
        w.kv_str("support_tier", self.fttr_matrix.support_tier.as_str());
        w.kv_bool("vlan_aware_tx", self.fttr_vlan_aware_tx);
        w.kv_bool("live_onu_verified", self.fttr_live_onu_verified);
        w.kv_raw("matrix", &self.fttr_matrix.to_json());
        if let Some(ref olt) = self.olt_ownership {
            w.kv_raw("olt_ownership", &olt.to_json());
        }
        w.end_obj();
        // Dynamically discovered physical NICs (x86_64 / non-DSA platforms)
        w.key_arr("nics");
        for nic in &self.discovered_nics {
            w.begin_obj();
            w.kv_str("name", &nic.name);
            w.kv_bool("up", nic.up);
            w.kv_u64("speed_mbps", nic.speed_mbps);
            w.kv_str("cap", nic.speed_cap_label());
            w.kv_str("duplex", &nic.duplex);
            w.kv_str("mac", &nic.mac);
            w.kv_str("driver", &nic.driver);
            w.end_obj();
        }
        w.end_arr();
        w.end_obj();
    }
}

/// Bounded `/proc/net/nf_conntrack` scan strictly separating `[HW_OFFLOAD]` and `[OFFLOAD]`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ConntrackScan {
    pub complete: bool,
    pub total: u32,
    pub hw_offload: u32,
    pub sw_offload: u32,
}

/// Scan `nf_conntrack` up to `max_entries` lines. Truncated or unreadable tables
/// return `complete = false` so callers report `Unknown` instead of bogus ratios.
pub fn scan_conntrack_bounded<R: BufRead>(mut reader: R, max_entries: usize) -> ConntrackScan {
    let mut line = String::new();
    let mut total: u32 = 0;
    let mut hw: u32 = 0;
    let mut sw: u32 = 0;
    let mut count: usize = 0;

    loop {
        line.clear();
        let n = match reader.read_line(&mut line) {
            Ok(0) => break,
            Ok(n) => n,
            Err(_) => return ConntrackScan::default(),
        };
        if n > 4096 {
            return ConntrackScan::default();
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        count += 1;
        if count > max_entries {
            return ConntrackScan::default();
        }
        total = total.saturating_add(1);
        let has_hw = trimmed.contains("[HW_OFFLOAD]");
        let has_offload = trimmed.contains("[OFFLOAD]");
        if has_hw {
            hw = hw.saturating_add(1);
        } else if has_offload {
            sw = sw.saturating_add(1);
        }
    }

    ConntrackScan {
        complete: true,
        total,
        hw_offload: hw,
        sw_offload: sw,
    }
}

/// Unified single-source-of-truth overview snapshot.
#[derive(Clone, Debug)]
pub struct TruthSnapshot {
    pub sample_seq: u64,
    pub sampled_at_ms: u64,
    pub ts_sec: u64,
    pub ttl_ms: u64,
    pub board: BoardCapabilities,
    pub mem_total_kb: Option<u64>,
    pub mem_avail_kb: Option<u64>,
    pub memory_layout: crate::live_hw::MemoryLayout,
    pub zram_used_kb: Option<u64>,
    pub zcam_ready: Option<bool>,
    pub zcam_used: Option<u32>,
    pub zcam_capacity: u32,
    pub mtk_wed: MtkWedStats,
    pub conntrack: ConntrackScan,
    pub hw_offload_pct: Option<f64>,
    pub sw_offload_pct: Option<f64>,
    /// Always `None` (`Unknown`) until hardware byte conservation contract is verified.
    pub byte_offload_pct: Option<f64>,
    pub l2br: crate::live_hw::L2brDebugfsState,
    pub evidence_state: EvidenceLevel,
    pub offload_receipt: Receipt5D,
}

impl TruthSnapshot {
    /// Collect ONE fresh truth snapshot from `sysroot` (or live `/`).
    pub fn collect(
        sysroot: Option<&Path>,
        sample_seq: u64,
        ttl_ms: u64,
        conntrack_cap: usize,
    ) -> Self {
        let sampled_at_ms = monotonic_ms();
        let ts_sec = realtime_sec();
        let board = BoardCapabilities::detect(sysroot);

        let (mem_total_kb, mem_avail_kb) = read_meminfo(sysroot);
        let zram_used_kb = read_zram_used_kb(sysroot);
        let is_sw_flowtable = board.npu_backend == "software_flowtable";
        let (zcam_ready, zcam_used, zcam_capacity, mtk_wed, l2br) = if board.is_mtk_wed() {
            (
                None,
                None,
                0,
                read_mtk_wed_stats(sysroot),
                crate::live_hw::L2brDebugfsState::default(),
            )
        } else if is_sw_flowtable {
            (
                None,
                None,
                0,
                MtkWedStats::default(),
                crate::live_hw::L2brDebugfsState::default(),
            )
        } else if board.is_realtek_taurus() {
            let (zr, zu, zc) = crate::live_hw::taurus::read_taurus_offload_summary(sysroot);
            (
                zr,
                zu,
                zc,
                MtkWedStats::default(),
                crate::live_hw::L2brDebugfsState::default(),
            )
        } else if board.is_zte() {
            let (zr, zu, zc) = read_offload_summary(sysroot);
            (
                zr,
                zu,
                zc,
                MtkWedStats::default(),
                crate::live_hw::read_l2br_debugfs_state(sysroot),
            )
        } else {
            (
                None,
                None,
                0,
                MtkWedStats::default(),
                crate::live_hw::L2brDebugfsState::default(),
            )
        };

        let ct_path = resolve_in_sysroot(sysroot, "/proc/net/nf_conntrack");
        let conntrack = match fs::File::open(&ct_path) {
            Ok(f) => scan_conntrack_bounded(BufReader::new(f), conntrack_cap),
            Err(_) => ConntrackScan::default(),
        };

        let (hw_offload_pct, sw_offload_pct) = if conntrack.complete && conntrack.total > 0 {
            let total = conntrack.total as f64;
            let hw = (conntrack.hw_offload.min(conntrack.total) as f64) * 100.0 / total;
            let sw = (conntrack.sw_offload.min(conntrack.total) as f64) * 100.0 / total;
            (Some(hw), Some(sw))
        } else {
            (None, None)
        };

        // Strict `hw=0` anti-fake-green-light receipt evaluation (receipts.yaml INV-01 & INV-02),
        // extended for MediaTek PPE/WED (`mtk_wed`) and ZTE optical L2 hardware bridge (`zx279133-l2br`).
        let (evidence_state, offload_receipt) = if board.is_mtk_wed() {
            evaluate_mtk_wed_offload_receipt(&board, &conntrack, mtk_wed, sampled_at_ms, ttl_ms)
        } else if l2br.present
            && !l2br.reject_pon_omci_unmapped.is_empty()
        {
            (
                EvidenceLevel::Direct,
                Receipt5D {
                    config_saved: true,
                    runtime_applied: true,
                    hw_programmed: HwProgrammed::False,
                    evidence_verified: EvidenceLevel::Direct,
                    rollback_ready: true,
                    stage: ExecutionStage::Observed,
                    health: HealthStatus::Degraded,
                    evidence: EvidenceLevel::Direct,
                    freshness: Freshness::Fresh,
                    support: board.board_maturity,
                    sampled_mono_ms: sampled_at_ms,
                    ttl_ms,
                    summary: format!(
                        "L2 optical bridge {} rejected (pon_omci_unmapped); enable l2br_epon_untagged/l2br_gpon_untagged for NPU hardware bridge offload",
                        l2br.reject_pon_omci_unmapped.join(",")
                    ),
                },
            )
        } else if l2br.present
            && l2br.ppu_armed
            && l2br.pon_active_count > 0
            && (!conntrack.complete || conntrack.total == 0 || conntrack.hw_offload == 0)
        {
            (
                EvidenceLevel::Direct,
                Receipt5D {
                    config_saved: true,
                    runtime_applied: true,
                    hw_programmed: HwProgrammed::True,
                    evidence_verified: EvidenceLevel::Direct,
                    rollback_ready: true,
                    stage: ExecutionStage::Observed,
                    health: HealthStatus::Healthy,
                    evidence: EvidenceLevel::Direct,
                    freshness: Freshness::Fresh,
                    support: board.board_maturity,
                    sampled_mono_ms: sampled_at_ms,
                    ttl_ms,
                    summary: format!(
                        "L2 optical bridge hardware offload active (pon_bridges={}, d13u={}, fdb_hw={})",
                        l2br.pon_active_count,
                        if l2br.d13u_armed { 1 } else { 0 },
                        l2br.fdb_hw
                    ),
                },
            )
        } else if is_sw_flowtable {
            // Generic x86_64 / software_flowtable platforms have no hardware NPU; Linux
            // nf_flowtable `[OFFLOAD]` is the intended fast path and `hw_offload == 0` is Healthy.
            if !conntrack.complete {
                (
                    EvidenceLevel::Unknown,
                    Receipt5D {
                        config_saved: true,
                        runtime_applied: true,
                        hw_programmed: HwProgrammed::NotApplicable,
                        evidence_verified: EvidenceLevel::Unknown,
                        rollback_ready: true,
                        stage: ExecutionStage::Observed,
                        health: HealthStatus::Healthy,
                        evidence: EvidenceLevel::Unknown,
                        freshness: Freshness::Missing,
                        support: board.board_maturity,
                        sampled_mono_ms: sampled_at_ms,
                        ttl_ms,
                        summary: format!(
                            "x86_64 software_flowtable mode (crypto={}); conntrack scan unavailable",
                            board.crypto_backend
                        ),
                    },
                )
            } else if conntrack.total == 0 {
                (
                    EvidenceLevel::Direct,
                    Receipt5D {
                        config_saved: true,
                        runtime_applied: true,
                        hw_programmed: HwProgrammed::NotApplicable,
                        evidence_verified: EvidenceLevel::Direct,
                        rollback_ready: true,
                        stage: ExecutionStage::Observed,
                        health: HealthStatus::Healthy,
                        evidence: EvidenceLevel::Direct,
                        freshness: Freshness::Fresh,
                        support: board.board_maturity,
                        sampled_mono_ms: sampled_at_ms,
                        ttl_ms,
                        summary: format!(
                            "x86_64 software_flowtable idle (0 flows, crypto={})",
                            board.crypto_backend
                        ),
                    },
                )
            } else {
                (
                    EvidenceLevel::Direct,
                    Receipt5D {
                        config_saved: true,
                        runtime_applied: true,
                        hw_programmed: HwProgrammed::NotApplicable,
                        evidence_verified: EvidenceLevel::Direct,
                        rollback_ready: true,
                        stage: ExecutionStage::Observed,
                        health: HealthStatus::Healthy,
                        evidence: EvidenceLevel::Direct,
                        freshness: Freshness::Fresh,
                        support: board.board_maturity,
                        sampled_mono_ms: sampled_at_ms,
                        ttl_ms,
                        summary: format!(
                            "Linux nf_flowtable software offload {}/{} flows (crypto={})",
                            conntrack.sw_offload, conntrack.total, board.crypto_backend
                        ),
                    },
                )
            }
        } else if !conntrack.complete {
            (
                EvidenceLevel::Unknown,
                Receipt5D {
                    config_saved: true,
                    runtime_applied: true,
                    hw_programmed: if zcam_ready == Some(true) {
                        HwProgrammed::True
                    } else {
                        HwProgrammed::Unknown
                    },
                    evidence_verified: EvidenceLevel::Unknown,
                    rollback_ready: true,
                    stage: ExecutionStage::Programmed,
                    health: HealthStatus::Healthy,
                    evidence: EvidenceLevel::Unknown,
                    freshness: Freshness::Missing,
                    support: board.board_maturity,
                    sampled_mono_ms: sampled_at_ms,
                    ttl_ms,
                    summary: "conntrack scan unavailable or truncated; offload ratio is Unknown"
                        .to_string(),
                },
            )
        } else if conntrack.total == 0 {
            (
                EvidenceLevel::Unknown,
                Receipt5D {
                    config_saved: true,
                    runtime_applied: true,
                    hw_programmed: if zcam_ready == Some(true) {
                        HwProgrammed::True
                    } else {
                        HwProgrammed::Unknown
                    },
                    evidence_verified: EvidenceLevel::Unknown,
                    rollback_ready: true,
                    stage: ExecutionStage::Programmed,
                    health: HealthStatus::Healthy,
                    evidence: EvidenceLevel::Unknown,
                    freshness: Freshness::Fresh,
                    support: board.board_maturity,
                    sampled_mono_ms: sampled_at_ms,
                    ttl_ms,
                    summary: "no active tracked connections; hardware offload ratio is Unknown"
                        .to_string(),
                },
            )
        } else if conntrack.hw_offload == 0 {
            // Active connections exist (possibly software [OFFLOAD]),
            // but hardware [HW_OFFLOAD] is strictly 0. NEVER fabricate 100% or green.
            (
                EvidenceLevel::Direct,
                Receipt5D {
                    config_saved: true,
                    runtime_applied: true,
                    hw_programmed: HwProgrammed::False,
                    evidence_verified: EvidenceLevel::Direct,
                    rollback_ready: true,
                    stage: ExecutionStage::Observed,
                    health: HealthStatus::Degraded,
                    evidence: EvidenceLevel::Direct,
                    freshness: Freshness::Fresh,
                    support: board.board_maturity,
                    sampled_mono_ms: sampled_at_ms,
                    ttl_ms,
                    summary: format!(
                        "hw_offload=0 across {} active flows (sw_offload={}); hardware path not active",
                        conntrack.total, conntrack.sw_offload
                    ),
                },
            )
        } else {
            let hw_direct_ok = zcam_ready == Some(true) || board.is_realtek_taurus();
            (
                EvidenceLevel::Direct,
                Receipt5D {
                    config_saved: true,
                    runtime_applied: true,
                    hw_programmed: if hw_direct_ok {
                        HwProgrammed::True
                    } else {
                        HwProgrammed::Unknown
                    },
                    evidence_verified: if hw_direct_ok {
                        EvidenceLevel::Direct
                    } else {
                        EvidenceLevel::Correlated
                    },
                    rollback_ready: true,
                    stage: ExecutionStage::Observed,
                    health: HealthStatus::Healthy,
                    evidence: EvidenceLevel::Direct,
                    freshness: Freshness::Fresh,
                    support: board.board_maturity,
                    sampled_mono_ms: sampled_at_ms,
                    ttl_ms,
                    summary: format!(
                        "direct conntrack [HW_OFFLOAD] {}/{} flows (sw_offload={}, backend={})",
                        conntrack.hw_offload,
                        conntrack.total,
                        conntrack.sw_offload,
                        board.npu_backend
                    ),
                },
            )
        };

        Self {
            sample_seq,
            sampled_at_ms,
            ts_sec,
            ttl_ms,
            board,
            mem_total_kb,
            mem_avail_kb,
            memory_layout: crate::live_hw::MemoryLayout::detect(sysroot, mem_total_kb.unwrap_or(0)),
            zram_used_kb,
            zcam_ready,
            zcam_used,
            zcam_capacity,
            mtk_wed,
            conntrack,
            hw_offload_pct,
            sw_offload_pct,
            byte_offload_pct: None,
            l2br,
            evidence_state,
            offload_receipt,
        }
    }

    pub fn to_json(&self, cache_hits: u64, now_ms: u64) -> String {
        self.to_json_with_gen(cache_hits, now_ms, 0)
    }

    pub fn to_json_with_gen(&self, cache_hits: u64, now_ms: u64, config_gen: u64) -> String {
        let age_ms = now_ms.saturating_sub(self.sampled_at_ms);
        let freshness = if !self.conntrack.complete && self.mem_avail_kb.is_none() {
            Freshness::Missing
        } else if age_ms > self.ttl_ms {
            Freshness::Stale
        } else {
            Freshness::Fresh
        };

        let mut w = JsonWriter::with_capacity(2560);
        w.begin_obj();
        // Canonical OpenAPI OverviewResponse top-level required fields
        w.kv_str("board_id", &self.board.board_id);
        w.kv_str("compatible", &self.board.compatible);
        w.kv_u64("config_gen", config_gen);
        w.key("receipt");
        self.offload_receipt.write_json(&mut w);
        w.kv_u64("sample_seq", self.sample_seq);
        w.kv_u64("sampled_at_ms", self.sampled_at_ms);
        w.kv_u64("mono_ms", now_ms);
        w.kv_u64("ts_sec", self.ts_sec);
        w.kv_u64("ttl_ms", self.ttl_ms);
        w.kv_u64("age_ms", age_ms);
        w.kv_u64("shared_cache_hits", cache_hits);
        w.kv_str("freshness", freshness.as_str());
        w.kv_str("evidence_state", self.evidence_state.as_str());
        w.key("board");
        self.board.write_json(&mut w);

        w.key_obj("memory");
        match self.mem_total_kb {
            Some(v) => w.kv_u64("total_kb", v),
            None => w.kv_null("total_kb"),
        }
        match self.mem_avail_kb {
            Some(v) => w.kv_u64("available_kb", v),
            None => w.kv_null("available_kb"),
        }
        self.memory_layout.write_json(&mut w);
        match self.zram_used_kb {
            Some(v) => w.kv_u64("zram_used_kb", v),
            None => w.kv_null("zram_used_kb"),
        }
        w.end_obj();

        w.key_obj("npu");
        w.kv_str("backend", self.board.npu_backend);
        w.kv_str("crypto_backend", self.board.crypto_backend);
        w.kv_bool("aes_ni", self.board.aes_ni);
        match self.zcam_ready {
            Some(v) => w.kv_bool("zcam_ready", v),
            None => w.kv_null("zcam_ready"),
        }
        match self.zcam_used {
            Some(v) => w.kv_u64("zcam_used", v as u64),
            None => w.kv_null("zcam_used"),
        }
        w.kv_u64("zcam_capacity", self.zcam_capacity as u64);
        if self.board.is_mtk_wed() || self.mtk_wed.ppe_present || self.mtk_wed.wed_present {
            w.key_obj("mtk_wed");
            w.kv_bool("ppe_present", self.mtk_wed.ppe_present);
            w.kv_u64("ppe_count", self.mtk_wed.ppe_count as u64);
            w.kv_u64("ppe_bind_entries", self.mtk_wed.ppe_bind_entries as u64);
            w.kv_bool("wed_present", self.mtk_wed.wed_present);
            w.kv_bool("wed_enabled", self.mtk_wed.wed_enabled);
            w.kv_u64("wed_count", self.mtk_wed.wed_count as u64);
            w.kv_u64("wed_tx_packets", self.mtk_wed.wed_tx_packets);
            w.kv_u64("wed_rx_packets", self.mtk_wed.wed_rx_packets);
            w.end_obj();
        }
        w.kv_bool("conntrack_complete", self.conntrack.complete);
        if self.conntrack.complete {
            w.kv_u64("ct_total", self.conntrack.total as u64);
            w.kv_u64("ct_hw_offload", self.conntrack.hw_offload as u64);
            w.kv_u64("ct_sw_offload", self.conntrack.sw_offload as u64);
        } else {
            w.kv_null("ct_total");
            w.kv_null("ct_hw_offload");
            w.kv_null("ct_sw_offload");
        }
        match self.hw_offload_pct {
            Some(v) => w.kv_f64("hw_offload_pct", v, 2),
            None => w.kv_null("hw_offload_pct"),
        }
        match self.sw_offload_pct {
            Some(v) => w.kv_f64("sw_offload_pct", v, 2),
            None => w.kv_null("sw_offload_pct"),
        }
        // Hardware byte offload percentage is strictly Unknown in 4.0 initial release.
        match self.byte_offload_pct {
            Some(v) => w.kv_f64("byte_offload_pct", v, 2),
            None => w.kv_null("byte_offload_pct"),
        }
        w.kv_str("byte_offload_evidence", EvidenceLevel::Unknown.as_str());
        if self.l2br.present {
            w.kv_bool("l2br_ppu_armed", self.l2br.ppu_armed);
            w.kv_bool("l2br_d13u_armed", self.l2br.d13u_armed);
            w.kv_u64("l2br_pon_bridges", self.l2br.pon_active_count as u64);
            w.kv_u64("l2br_fdb_hw", self.l2br.fdb_hw as u64);
            w.kv_u64(
                "l2br_unmapped_rejects",
                self.l2br.reject_pon_omci_unmapped.len() as u64,
            );
        }
        w.end_obj();

        w.key("offload_receipt");
        self.offload_receipt.write_json(&mut w);
        w.end_obj();
        w.into_string()
    }
}

struct CachedInner {
    snapshot: Option<TruthSnapshot>,
    sample_count: u64,
    cache_hits: u64,
}

/// Single shared truth sampler with TTL caching so concurrent REST/SSE readers
/// never multiply expensive `/proc/net/nf_conntrack` scans.
pub struct SharedSnapshotCache {
    sysroot: Option<PathBuf>,
    ttl_ms: u64,
    conntrack_cap: usize,
    inner: Mutex<CachedInner>,
}

impl SharedSnapshotCache {
    pub fn new(sysroot: Option<PathBuf>, ttl_ms: u64, conntrack_cap: usize) -> Self {
        Self {
            sysroot,
            ttl_ms: ttl_ms.max(100),
            conntrack_cap: conntrack_cap.max(64),
            inner: Mutex::new(CachedInner {
                snapshot: None,
                sample_count: 0,
                cache_hits: 0,
            }),
        }
    }

    pub fn get_or_refresh(&self) -> (TruthSnapshot, u64) {
        let now_ms = monotonic_ms();
        let mut guard = self.inner.lock().unwrap();
        if let Some(snap) = guard.snapshot.clone() {
            if now_ms.saturating_sub(snap.sampled_at_ms) < self.ttl_ms {
                guard.cache_hits += 1;
                return (snap, guard.cache_hits);
            }
        }
        guard.sample_count += 1;
        let seq = guard.sample_count;
        let snap = TruthSnapshot::collect(
            self.sysroot.as_deref(),
            seq,
            self.ttl_ms,
            self.conntrack_cap,
        );
        guard.snapshot = Some(snap.clone());
        (snap, guard.cache_hits)
    }

    pub fn sample_count(&self) -> u64 {
        self.inner.lock().unwrap().sample_count
    }

    pub fn cache_hits(&self) -> u64 {
        self.inner.lock().unwrap().cache_hits
    }

    pub fn invalidate(&self) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.snapshot = None;
    }

    pub fn sysroot(&self) -> Option<&Path> {
        self.sysroot.as_deref()
    }
}

pub(crate) fn parse_jedec_id_bytes(raw: &str) -> Option<Vec<u8>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let has_sep = trimmed.contains(|c: char| c.is_ascii_whitespace() || c == ',' || c == ':' || c == '-');
    let bytes: Vec<u8> = if has_sep {
        let mut out = Vec::new();
        for tok in trimmed.split(|c: char| c.is_ascii_whitespace() || c == ',' || c == ':' || c == '-') {
            let t = tok.trim();
            if t.is_empty() {
                continue;
            }
            let hex = t
                .strip_prefix("0x")
                .or_else(|| t.strip_prefix("0X"))
                .unwrap_or(t);
            if hex.len() != 2 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                return None;
            }
            out.push(u8::from_str_radix(hex, 16).ok()?);
        }
        out
    } else {
        let hex = trimmed
            .strip_prefix("0x")
            .or_else(|| trimmed.strip_prefix("0X"))
            .unwrap_or(trimmed);
        if hex.len() < 4 || hex.len() % 2 != 0 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        let mut out = Vec::with_capacity(hex.len() / 2);
        let mut i = 0;
        while i < hex.len() {
            out.push(u8::from_str_radix(&hex[i..i + 2], 16).ok()?);
            i += 2;
        }
        out
    };
    if bytes.len() < 2 {
        return None;
    }
    if bytes.iter().all(|&b| b == 0x00) || bytes.iter().all(|&b| b == 0xff) {
        return None;
    }
    Some(bytes)
}

/// Probe `/sys/class/mtd/mtd0/device/id` for Heyang HYF2GQ4UTACAE (`01 25`).
/// - `Some(true)`: valid JEDEC bytes starting with `[0x01, 0x25]`
/// - `Some(false)`: valid non-Heyang JEDEC bytes (`len >= 2`, not all `0x00`/`0xff`)
/// - `None`: missing, unreadable, empty, malformed, `<2` bytes, or all `0x00`/`0xff`
pub(crate) fn probe_heyang_nand(sysroot: Option<&Path>) -> Option<bool> {
    let jedec_path = resolve_in_sysroot(sysroot, "/sys/class/mtd/mtd0/device/id");
    let raw = fs::read_to_string(&jedec_path).ok()?;
    let bytes = parse_jedec_id_bytes(&raw)?;
    Some(bytes[0] == 0x01 && bytes[1] == 0x25)
}

/// Centralized fail-safe Heyang HYF2GQ4UTACAE SPI-NAND read-only guard check.
pub(crate) fn is_heyang_nand_read_only(sysroot: Option<&Path>, board_id: &str) -> bool {
    probe_heyang_nand(sysroot).unwrap_or(board_id == "g100p-17n3-256m")
}

pub(crate) fn resolve_in_sysroot(sysroot: Option<&Path>, abs: &str) -> PathBuf {
    match sysroot {
        Some(root) => root.join(abs.trim_start_matches('/')),
        None => PathBuf::from(abs),
    }
}

fn read_meminfo(sysroot: Option<&Path>) -> (Option<u64>, Option<u64>) {
    let path = resolve_in_sysroot(sysroot, "/proc/meminfo");
    let Ok(text) = fs::read_to_string(path) else {
        return (None, None);
    };
    let mut total = None;
    let mut avail = None;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            total = rest
                .split_ascii_whitespace()
                .next()
                .and_then(|s| s.parse::<u64>().ok());
        } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
            avail = rest
                .split_ascii_whitespace()
                .next()
                .and_then(|s| s.parse::<u64>().ok());
        }
    }
    (total, avail)
}

fn read_zram_used_kb(sysroot: Option<&Path>) -> Option<u64> {
    let path = resolve_in_sysroot(sysroot, "/sys/block/zram0/mm_stat");
    let text = fs::read_to_string(path).ok()?;
    let mut cols = text.split_ascii_whitespace();
    let _orig = cols.next()?;
    let _compr = cols.next()?;
    let mem_used_bytes = cols.next()?.parse::<u64>().ok()?;
    Some(mem_used_bytes / 1024)
}

fn read_offload_summary(sysroot: Option<&Path>) -> (Option<bool>, Option<u32>, u32) {
    let soc_path = resolve_in_sysroot(
        sysroot,
        "/sys/devices/platform/soc/19000000.ethernet/offload_summary",
    );
    let legacy_path = resolve_in_sysroot(
        sysroot,
        "/sys/devices/platform/19000000.ethernet/offload_summary",
    );
    let text_opt = fs::read_to_string(&soc_path)
        .ok()
        .or_else(|| fs::read_to_string(&legacy_path).ok());
    if let Some(text) = text_opt {
        let mut ready = None;
        let mut used = None;
        let mut cap = 5120u32;
        for tok in text.split_ascii_whitespace() {
            if let Some((k, v)) = tok.split_once('=') {
                match k {
                    "ready" => ready = Some(v == "1"),
                    "zcam_used" => used = v.parse::<u32>().ok(),
                    "zcam_capacity" => {
                        if let Ok(c) = v.parse::<u32>() {
                            if c > 0 {
                                cap = c;
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        return (ready, used, cap);
    }
    if let Some(live) = crate::live_hw::fetch_npu_offload_summary(sysroot) {
        return live;
    }
    (None, None, 5120)
}

fn default_bpi_r4_ports(is_poe: bool) -> Vec<BoardPortInfo> {
    if is_poe {
        vec![
            BoardPortInfo::simple("sfp-wan", "SFP+ WAN (10G)", "sfp", 10000),
            BoardPortInfo::simple("wan", "WAN (1G)", "rj45", 1000),
            BoardPortInfo::simple("lan1", "LAN1 (1G)", "rj45", 1000),
            BoardPortInfo::simple("lan2", "LAN2 (1G)", "rj45", 1000),
            BoardPortInfo::simple("lan3", "LAN3 (1G)", "rj45", 1000),
            BoardPortInfo::simple("lan4", "LAN4 (2.5G)", "rj45", 2500),
        ]
    } else {
        vec![
            BoardPortInfo::simple("sfp-wan", "SFP+ WAN (10G)", "sfp", 10000),
            BoardPortInfo::simple("sfp-lan", "SFP+ LAN (10G)", "sfp", 10000),
            BoardPortInfo::simple("wan", "WAN (1G)", "rj45", 1000),
            BoardPortInfo::simple("lan1", "LAN1 (1G)", "rj45", 1000),
            BoardPortInfo::simple("lan2", "LAN2 (1G)", "rj45", 1000),
            BoardPortInfo::simple("lan3", "LAN3 (1G)", "rj45", 1000),
        ]
    }
}

/// Dynamically discover Banana Pi BPI-R4 physical network ports from `/sys/class/net`.
/// Handles both OpenWrt 25.12 case-label naming (`sfp-wan`, `sfp-lan`, `wan`, `lan1..lan3`)
/// and legacy/custom naming (`wan` 10G SFP+, `eth1` 10G SFP+, `eth2`, `sfp*`, `lan1..lan3`),
/// while excluding the internal DSA CPU conduit `eth0`.
pub fn discover_bpi_r4_ports(sysroot: Option<&Path>, is_poe: bool) -> Vec<BoardPortInfo> {
    let net_dir = resolve_in_sysroot(sysroot, "/sys/class/net");
    let Ok(entries) = fs::read_dir(&net_dir) else {
        return default_bpi_r4_ports(is_poe);
    };
    let mut names: Vec<String> = entries
        .flatten()
        .filter_map(|e| e.file_name().to_str().map(str::to_string))
        .collect();
    names.sort();

    let has = |n: &str| names.iter().any(|x| x == n);
    let read_speed = |n: &str| -> Option<u32> {
        fs::read_to_string(net_dir.join(n).join("speed"))
            .ok()
            .and_then(|s| s.trim().parse::<i32>().ok())
            .filter(|&v| v > 0)
            .map(|v| v as u32)
    };

    let has_dedicated_sfp_wan = has("sfp-wan") || has("eth2");
    let mut out: Vec<BoardPortInfo> = Vec::new();
    let mut seen: Vec<String> = Vec::new();
    let mut push_port = |ifname: &str, label: String, kind: &'static str, max_speed_mbps: u32| {
        if !seen.iter().any(|s| s == ifname) {
            seen.push(ifname.to_string());
            out.push(BoardPortInfo::simple(ifname, label, kind, max_speed_mbps));
        }
    };

    if has("sfp-wan") {
        push_port("sfp-wan", "SFP+ WAN (10G)".to_string(), "sfp", 10000);
    } else if has("eth2") {
        push_port("eth2", "ETH2 (10G SFP+)".to_string(), "sfp", 10000);
    }

    if has("wan") {
        let spd = read_speed("wan").unwrap_or(0);
        let wan_is_sfp = spd >= 10000
            || net_dir.join("wan/sfp").exists()
            || (!has_dedicated_sfp_wan && has("eth1"));
        if wan_is_sfp {
            push_port("wan", "WAN (10G SFP+)".to_string(), "sfp", 10000);
        } else {
            let max_s = if spd >= 2500 { 2500 } else { 1000 };
            let lbl = if max_s >= 2500 {
                "WAN (2.5G)".to_string()
            } else {
                "WAN (1G)".to_string()
            };
            push_port("wan", lbl, "rj45", max_s);
        }
    }

    if has("sfp-lan") {
        push_port("sfp-lan", "SFP+ LAN (10G)".to_string(), "sfp", 10000);
    } else if has("eth1") {
        push_port("eth1", "ETH1 (10G SFP+)".to_string(), "sfp", 10000);
    }

    for n in &names {
        if n == "sfp" || n.starts_with("sfp") {
            push_port(
                n,
                format!("{} (10G SFP+)", n.to_ascii_uppercase()),
                "sfp",
                10000,
            );
        }
    }

    for lan in ["lan1", "lan2", "lan3", "lan4"] {
        if !has(lan) {
            continue;
        }
        let spd = read_speed(lan).unwrap_or(0);
        let max_s = if (lan == "lan4" && is_poe) || spd >= 2500 {
            2500
        } else {
            1000
        };
        let suffix = if max_s >= 2500 { "2.5G" } else { "1G" };
        push_port(
            lan,
            format!("{} ({suffix})", lan.to_ascii_uppercase()),
            "rj45",
            max_s,
        );
    }

    if out.is_empty() {
        default_bpi_r4_ports(is_poe)
    } else {
        out
    }
}

pub fn default_gl_mt6000_ports() -> Vec<BoardPortInfo> {
    vec![
        BoardPortInfo::simple("eth1", "WAN (2.5G)", "rj45", 2500),
        BoardPortInfo::simple("lan1", "LAN1 (2.5G)", "rj45", 2500),
        BoardPortInfo::simple("lan2", "LAN2 (1G)", "rj45", 1000),
        BoardPortInfo::simple("lan3", "LAN3 (1G)", "rj45", 1000),
        BoardPortInfo::simple("lan4", "LAN4 (1G)", "rj45", 1000),
        BoardPortInfo::simple("lan5", "LAN5 (1G)", "rj45", 1000),
    ]
}

pub fn default_redmi_ax6000_ports() -> Vec<BoardPortInfo> {
    vec![
        BoardPortInfo::simple("wan", "WAN (1G)", "rj45", 1000),
        BoardPortInfo::simple("lan2", "LAN2 (1G)", "rj45", 1000),
        BoardPortInfo::simple("lan3", "LAN3 (1G)", "rj45", 1000),
        BoardPortInfo::simple("lan4", "LAN4 (1G)", "rj45", 1000),
    ]
}

pub fn default_zenwifi_bt8_ports() -> Vec<BoardPortInfo> {
    vec![
        BoardPortInfo::simple("wan", "WAN (2.5G)", "rj45", 2500),
        BoardPortInfo::simple("lan3", "LAN3 (2.5G)", "rj45", 2500),
        BoardPortInfo::simple("lan1", "LAN1 (1G)", "rj45", 1000),
        BoardPortInfo::simple("lan2", "LAN2 (1G)", "rj45", 1000),
    ]
}

pub fn default_gl_mt3600be_ports() -> Vec<BoardPortInfo> {
    vec![
        BoardPortInfo::simple("eth0", "WAN (2.5G)", "rj45", 2500),
        BoardPortInfo::simple("eth1", "LAN (2.5G)", "rj45", 2500),
    ]
}

pub fn default_nanopi_r6s_ports() -> Vec<BoardPortInfo> {
    vec![
        BoardPortInfo::simple("eth1", "WAN (2.5G)", "rj45", 2500),
        BoardPortInfo::simple("eth2", "LAN1 (2.5G)", "rj45", 2500),
        BoardPortInfo::simple("eth0", "LAN2 (1G)", "rj45", 1000),
    ]
}

pub fn default_nanopi_r6c_ports() -> Vec<BoardPortInfo> {
    vec![
        BoardPortInfo::simple("eth0", "WAN (1G)", "rj45", 1000),
        BoardPortInfo::simple("eth1", "LAN (2.5G)", "rj45", 2500),
    ]
}

pub fn default_nanopi_r5s_ports() -> Vec<BoardPortInfo> {
    vec![
        BoardPortInfo::simple("eth0", "WAN (1G)", "rj45", 1000),
        BoardPortInfo::simple("eth1", "LAN1 (2.5G)", "rj45", 2500),
        BoardPortInfo::simple("eth2", "LAN2 (2.5G)", "rj45", 2500),
    ]
}

/// Dynamically discover Rockchip physical Ethernet ports from `/sys/class/net`, preserving
/// canonical NanoPi board port ordering/labels for built-in `eth0`/`eth1`/`eth2` and appending
/// any dynamically attached USB/PCIe NICs (e.g. `eth3` RTL8152/RTL8156).
pub fn discover_rockchip_ports(
    sysroot: Option<&Path>,
    defaults: Vec<BoardPortInfo>,
) -> Vec<BoardPortInfo> {
    let net_root = resolve_in_sysroot(sysroot, "/sys/class/net");
    let Ok(rd) = fs::read_dir(&net_root) else {
        return defaults;
    };
    let virtual_net_dir = resolve_in_sysroot(sysroot, "/sys/devices/virtual/net");
    let mut live_names: Vec<String> = Vec::new();
    for ent in rd.flatten() {
        let name = ent.file_name().to_string_lossy().to_string();
        if is_non_physical_netdev_name(&name) {
            continue;
        }
        let p = ent.path();
        if p.join("bridge").exists()
            || p.join("brif").exists()
            || p.join("wireless").exists()
            || p.join("phy80211").exists()
            || virtual_net_dir.join(&name).exists()
        {
            continue;
        }
        if let Ok(t) = fs::read_to_string(p.join("type")) {
            let trimmed = t.trim();
            if !trimmed.is_empty() && trimmed != "1" {
                continue;
            }
        }
        live_names.push(name);
    }
    if live_names.is_empty() {
        return defaults;
    }
    live_names.sort_by_key(|n| natural_ifname_key(n));

    let mut out: Vec<BoardPortInfo> = Vec::new();
    for def in &defaults {
        if live_names.iter().any(|n| n == &def.id) {
            out.push(def.clone());
        }
    }
    for name in live_names {
        if out.iter().any(|d| d.id == name) {
            continue;
        }
        let speed = fs::read_to_string(net_root.join(&name).join("speed"))
            .ok()
            .and_then(|s| s.trim().parse::<i64>().ok())
            .filter(|&v| v > 0)
            .map(|v| v as u32)
            .unwrap_or(1_000);
        let cap = if speed >= 2_500 { "2.5G" } else { "1G" };
        out.push(BoardPortInfo::simple(
            name.clone(),
            format!("{} ({cap})", name.to_ascii_uppercase()),
            "rj45",
            speed.max(1_000),
        ));
    }
    if out.is_empty() {
        defaults
    } else {
        out
    }
}

pub fn discover_filogic_wifi7_ports(sysroot: Option<&Path>, board_id: &str) -> Vec<BoardPortInfo> {
    let canonical = if board_id == "gl-mt3600be" {
        default_gl_mt3600be_ports()
    } else {
        default_zenwifi_bt8_ports()
    };
    let net_dir = resolve_in_sysroot(sysroot, "/sys/class/net");
    let Ok(rd) = fs::read_dir(&net_dir) else {
        return canonical;
    };
    let mut names: Vec<String> = rd
        .flatten()
        .filter_map(|e| e.file_name().to_str().map(str::to_string))
        .collect();
    names.sort();

    let eth0_is_dsa_master = names
        .iter()
        .any(|n| net_dir.join(n).join("lower_eth0").exists());

    let mut out = Vec::new();
    for def in &canonical {
        if names.iter().any(|n| n == &def.id) {
            if def.id == "eth0" && eth0_is_dsa_master {
                continue;
            }
            out.push(def.clone());
        }
    }

    for name in &names {
        if out.iter().any(|p| p.id == *name) {
            continue;
        }
        if name == "eth0" && (eth0_is_dsa_master || board_id != "gl-mt3600be") {
            continue;
        }
        let is_eth_port = name == "wan"
            || name.starts_with("lan")
            || name.starts_with("sfp")
            || (board_id == "gl-mt3600be" && name.starts_with("eth"));
        if !is_eth_port {
            continue;
        }
        let spd = fs::read_to_string(net_dir.join(name).join("speed"))
            .ok()
            .and_then(|s| s.trim().parse::<i32>().ok())
            .filter(|&v| v > 0)
            .map(|v| v as u32)
            .unwrap_or(1000);
        let max_speed_mbps = if spd >= 2500 {
            spd
        } else if name == "wan" || name == "lan3" || board_id == "gl-mt3600be" {
            2500
        } else {
            1000
        };
        let label = if max_speed_mbps >= 2500 {
            format!("{} (2.5G)", name.to_ascii_uppercase())
        } else {
            format!("{} (1G)", name.to_ascii_uppercase())
        };
        let kind = if name.starts_with("sfp") { "sfp" } else { "rj45" };
        out.push(BoardPortInfo::simple(name, label, kind, max_speed_mbps));
    }

    if out.is_empty() {
        canonical
    } else {
        out
    }
}

pub fn discover_gl_mt6000_ports(sysroot: Option<&Path>) -> Vec<BoardPortInfo> {
    let net_dir = resolve_in_sysroot(sysroot, "/sys/class/net");
    let defaults = default_gl_mt6000_ports();
    if !net_dir.is_dir() {
        return defaults;
    }
    let discovered: Vec<BoardPortInfo> = defaults
        .iter()
        .filter(|p| net_dir.join(&p.id).exists())
        .cloned()
        .collect();
    if discovered.is_empty() {
        defaults
    } else {
        discovered
    }
}

pub fn discover_redmi_ax6000_ports(sysroot: Option<&Path>) -> Vec<BoardPortInfo> {
    let net_dir = resolve_in_sysroot(sysroot, "/sys/class/net");
    let defaults = default_redmi_ax6000_ports();
    if !net_dir.is_dir() {
        return defaults;
    }
    let discovered: Vec<BoardPortInfo> = defaults
        .iter()
        .filter(|p| net_dir.join(&p.id).exists())
        .cloned()
        .collect();
    if discovered.is_empty() {
        defaults
    } else {
        discovered
    }
}

fn detect_cpu_cores(sysroot: Option<&Path>) -> Option<u32> {
    let cpu_dir = resolve_in_sysroot(sysroot, "/sys/devices/system/cpu");
    if let Ok(entries) = fs::read_dir(&cpu_dir) {
        let count = entries
            .flatten()
            .filter_map(|e| e.file_name().to_str().map(str::to_string))
            .filter(|name| {
                name.strip_prefix("cpu")
                    .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()))
            })
            .count();
        if count > 0 {
            return Some(count as u32);
        }
    }
    let stat_path = resolve_in_sysroot(sysroot, "/proc/stat");
    if let Ok(text) = fs::read_to_string(&stat_path) {
        let count = text
            .lines()
            .filter(|line| {
                line.strip_prefix("cpu")
                    .is_some_and(|r| r.bytes().next().is_some_and(|b| b.is_ascii_digit()))
            })
            .count();
        if count > 0 {
            return Some(count as u32);
        }
    }
    None
}

fn detect_cpu_max_mhz(sysroot: Option<&Path>) -> Option<u32> {
    let mut best_khz = 0u64;
    let cpufreq_dir = resolve_in_sysroot(sysroot, "/sys/devices/system/cpu/cpufreq");
    if let Ok(rd) = fs::read_dir(&cpufreq_dir) {
        for ent in rd.flatten() {
            let p = ent.path();
            for leaf in ["cpuinfo_max_freq", "scaling_max_freq"] {
                if let Ok(raw) = fs::read_to_string(p.join(leaf)) {
                    if let Ok(khz) = raw.trim().parse::<u64>() {
                        if khz > best_khz {
                            best_khz = khz;
                        }
                    }
                }
            }
        }
    }
    if best_khz == 0 {
        for rel in [
            "/sys/devices/system/cpu/cpufreq/policy0/cpuinfo_max_freq",
            "/sys/devices/system/cpu/cpu0/cpufreq/cpuinfo_max_freq",
            "/sys/devices/system/cpu/cpufreq/policy0/scaling_max_freq",
            "/sys/devices/system/cpu/cpu0/cpufreq/scaling_max_freq",
        ] {
            if let Ok(raw) = fs::read_to_string(resolve_in_sysroot(sysroot, rel)) {
                if let Ok(khz) = raw.trim().parse::<u64>() {
                    if khz > best_khz {
                        best_khz = khz;
                    }
                }
            }
        }
    }
    (best_khz >= 100_000).then_some((best_khz / 1000) as u32)
}

fn detect_non_cma_ram_mib(sysroot: Option<&Path>) -> Option<f64> {
    let text = fs::read_to_string(resolve_in_sysroot(sysroot, "/proc/meminfo")).ok()?;
    let mut total_kb: u64 = 0;
    let mut cma_kb: u64 = 0;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            total_kb = rest
                .split_ascii_whitespace()
                .next()
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0);
        } else if let Some(rest) = line.strip_prefix("CmaTotal:") {
            cma_kb = rest
                .split_ascii_whitespace()
                .next()
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0);
        }
    }
    if total_kb > cma_kb {
        Some(((total_kb - cma_kb) as f64) / 1024.0)
    } else {
        None
    }
}

fn detect_bpi_r4_crypto_backend(sysroot: Option<&Path>) -> &'static str {
    let path = resolve_in_sysroot(sysroot, "/proc/crypto");
    match fs::read_to_string(&path) {
        Ok(text) => {
            let detected = ferro_ipsec::status::detect_proc_crypto_backend(&text);
            if detected == "software" {
                "armv8_ce"
            } else {
                detected
            }
        }
        Err(_) => "armv8_ce",
    }
}

fn parse_wed_packet_counter(text: &str, keys: &[&str]) -> u64 {
    let mut total = 0u64;
    for line in text.lines() {
        for tok in line.split_ascii_whitespace() {
            if let Some((k, v)) = tok.split_once('=') {
                if keys.iter().any(|cand| cand.eq_ignore_ascii_case(k.trim())) {
                    let clean = v.trim_end_matches(|c: char| !c.is_ascii_digit());
                    if let Ok(n) = clean.parse::<u64>() {
                        total = total.saturating_add(n);
                    }
                }
            }
        }
    }
    total
}

/// Probe MediaTek Filogic PPE (`/sys/kernel/debug/ppe{0,1,2}/bind`) and WED
/// (`/sys/kernel/debug/wed{0,1,2}/*`, `/sys/module/mt7996e/parameters/wed_enable`)
/// gracefully without ever touching `/dev/zx279133-ctl`.
pub fn read_mtk_wed_stats(sysroot: Option<&Path>) -> MtkWedStats {
    let mut st = MtkWedStats::default();

    for idx in 0..3u32 {
        let ppe_dir = resolve_in_sysroot(sysroot, &format!("/sys/kernel/debug/ppe{idx}"));
        let bind_path = ppe_dir.join("bind");
        if ppe_dir.is_dir() || bind_path.is_file() {
            st.ppe_present = true;
            st.ppe_count += 1;
            if let Ok(text) = fs::read_to_string(&bind_path) {
                let entries = text
                    .lines()
                    .map(str::trim)
                    .filter(|l| {
                        !l.is_empty()
                            && !l.starts_with('#')
                            && !l.starts_with("Index")
                            && !l.starts_with("idx")
                    })
                    .count() as u32;
                st.ppe_bind_entries = st.ppe_bind_entries.saturating_add(entries);
            }
        }
    }

    for idx in 0..3u32 {
        let wed_dir = resolve_in_sysroot(sysroot, &format!("/sys/kernel/debug/wed{idx}"));
        if wed_dir.is_dir() {
            st.wed_present = true;
            st.wed_count += 1;
            if let Ok(tx_txt) = fs::read_to_string(wed_dir.join("txinfo")) {
                st.wed_tx_packets = st.wed_tx_packets.saturating_add(
                    parse_wed_packet_counter(
                        &tx_txt,
                        &["tx_packets", "tx_pkts", "tx_cnt", "packets"],
                    ),
                );
            }
            if let Ok(rx_txt) = fs::read_to_string(wed_dir.join("rxinfo")) {
                st.wed_rx_packets = st.wed_rx_packets.saturating_add(
                    parse_wed_packet_counter(
                        &rx_txt,
                        &["rx_packets", "rx_pkts", "rx_cnt", "packets"],
                    ),
                );
            }
        }
    }

    let mut param_seen = None;
    for mod_path in [
        "/sys/module/mt7996e/parameters/wed_enable",
        "/sys/module/mt7915e/parameters/wed_enable",
        "/sys/module/mt76/parameters/wed_enable",
    ] {
        if let Ok(raw) = fs::read_to_string(resolve_in_sysroot(sysroot, mod_path)) {
            let v = raw.trim().to_ascii_lowercase();
            param_seen = Some(matches!(v.as_str(), "1" | "y" | "yes" | "true"));
            break;
        }
    }
    st.wed_enabled = param_seen.unwrap_or(st.wed_present);

    st
}

fn evaluate_mtk_wed_offload_receipt(
    board: &BoardCapabilities,
    conntrack: &ConntrackScan,
    mtk_wed: MtkWedStats,
    sampled_at_ms: u64,
    ttl_ms: u64,
) -> (EvidenceLevel, Receipt5D) {
    if conntrack.hw_offload > 0 || mtk_wed.ppe_bind_entries > 0 {
        let summary = format!(
            "MTK PPE/WED hardware offload active (ct_hw={}/{}, ppe_bind={}, wed_enabled={})",
            conntrack.hw_offload,
            conntrack.total,
            mtk_wed.ppe_bind_entries,
            if mtk_wed.wed_enabled { 1 } else { 0 }
        );
        return (
            EvidenceLevel::Direct,
            Receipt5D {
                config_saved: true,
                runtime_applied: true,
                hw_programmed: HwProgrammed::True,
                evidence_verified: EvidenceLevel::Direct,
                rollback_ready: true,
                stage: ExecutionStage::Observed,
                health: HealthStatus::Healthy,
                evidence: EvidenceLevel::Direct,
                freshness: Freshness::Fresh,
                support: board.board_maturity,
                sampled_mono_ms: sampled_at_ms,
                ttl_ms,
                summary,
            },
        );
    }
    if !conntrack.complete {
        return (
            EvidenceLevel::Unknown,
            Receipt5D {
                config_saved: true,
                runtime_applied: true,
                hw_programmed: if mtk_wed.ppe_present || mtk_wed.wed_enabled {
                    HwProgrammed::True
                } else {
                    HwProgrammed::Unknown
                },
                evidence_verified: EvidenceLevel::Unknown,
                rollback_ready: true,
                stage: ExecutionStage::Programmed,
                health: HealthStatus::Healthy,
                evidence: EvidenceLevel::Unknown,
                freshness: Freshness::Missing,
                support: board.board_maturity,
                sampled_mono_ms: sampled_at_ms,
                ttl_ms,
                summary: "MTK PPE/WED ready; conntrack scan unavailable or truncated".to_string(),
            },
        );
    }
    if conntrack.total == 0 {
        return (
            EvidenceLevel::Unknown,
            Receipt5D {
                config_saved: true,
                runtime_applied: true,
                hw_programmed: if mtk_wed.ppe_present || mtk_wed.wed_enabled {
                    HwProgrammed::True
                } else {
                    HwProgrammed::Unknown
                },
                evidence_verified: EvidenceLevel::Unknown,
                rollback_ready: true,
                stage: ExecutionStage::Programmed,
                health: HealthStatus::Healthy,
                evidence: EvidenceLevel::Unknown,
                freshness: Freshness::Fresh,
                support: board.board_maturity,
                sampled_mono_ms: sampled_at_ms,
                ttl_ms,
                summary: "MTK PPE/WED idle; no active tracked connections".to_string(),
            },
        );
    }
    // Active flows exist with 0 HW offload and 0 PPE bind entries: honest non-green report
    (
        EvidenceLevel::Direct,
        Receipt5D {
            config_saved: true,
            runtime_applied: true,
            hw_programmed: HwProgrammed::False,
            evidence_verified: EvidenceLevel::Direct,
            rollback_ready: true,
            stage: ExecutionStage::Observed,
            health: HealthStatus::Degraded,
            evidence: EvidenceLevel::Direct,
            freshness: Freshness::Fresh,
            support: board.board_maturity,
            sampled_mono_ms: sampled_at_ms,
            ttl_ms,
            summary: format!(
                "MTK PPE/WED hw_offload=0 across {} active flows (sw_offload={}); hardware offload not active",
                conntrack.total, conntrack.sw_offload
            ),
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_snapshot_cache_uses_5s_default_ttl_and_supports_invalidation() {
        assert_eq!(DEFAULT_SNAPSHOT_TTL_MS, 5000);
        let dir = std::env::temp_dir().join(format!("fa4_snap_ttl_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("proc/net")).unwrap();
        fs::write(
            dir.join("proc/net/nf_conntrack"),
            "ipv4 2 tcp 6 59 ESTABLISHED src=192.168.100.2 dst=1.1.1.1 sport=12345 dport=443 packets=10 bytes=1024\n",
        )
        .unwrap();

        let cache = SharedSnapshotCache::new(
            Some(dir.clone()),
            DEFAULT_SNAPSHOT_TTL_MS,
            DEFAULT_CONNTRACK_SCAN_CAP,
        );
        let (s1, h1) = cache.get_or_refresh();
        assert_eq!(cache.sample_count(), 1);
        assert_eq!(h1, 0);
        assert_eq!(s1.ttl_ms, 5000);
        // hw=0 anti-fake-green invariant preserved
        assert_eq!(s1.conntrack.hw_offload, 0);
        assert_eq!(s1.hw_offload_pct, Some(0.0));
        assert_eq!(s1.offload_receipt.hw_programmed, HwProgrammed::False);

        let (_s2, h2) = cache.get_or_refresh();
        assert_eq!(cache.sample_count(), 1);
        assert_eq!(h2, 1);

        cache.invalidate();
        let (_s3, _h3) = cache.get_or_refresh();
        assert_eq!(cache.sample_count(), 2);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn g100p_17n6_fttr_capability_follows_runtime_dtb_companion_fttr() {
        let dir = std::env::temp_dir().join(format!("fa4_snap_n6_fttr_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("proc/device-tree/soc/ethernet@19000000")).unwrap();
        fs::write(
            dir.join("proc/device-tree/compatible"),
            b"zte,g100p-17n6\0zte,zx279133\0",
        )
        .unwrap();

        // 1. Older DTB WITHOUT zte,companion-fttr / zte,companion-miniolt -> Unsupported
        let caps_old = BoardCapabilities::detect(Some(&dir));
        assert_eq!(caps_old.board_id, "g100p-17n6");
        assert_eq!(caps_old.board_vid, Some(11));
        assert_eq!(caps_old.fttr_uni56, SupportLevel::Unsupported);
        assert_eq!(caps_old.fttr_matrix.support_tier, FttrSupportTier::Unsupported);
        assert!(!caps_old.fttr_matrix.is_supported());

        // 2. FerroOS v4.2.2+ DTB WITH zte,companion-fttr -> ExperimentalUni56 / supported=true
        fs::write(
            dir.join("proc/device-tree/soc/ethernet@19000000/zte,companion-fttr"),
            b"",
        )
        .unwrap();
        let caps_new = BoardCapabilities::detect(Some(&dir));
        assert_eq!(caps_new.board_id, "g100p-17n6");
        assert_eq!(caps_new.board_vid, Some(11));
        assert_eq!(caps_new.fttr_uni56, SupportLevel::Experimental);
        assert_eq!(
            caps_new.fttr_matrix.support_tier,
            FttrSupportTier::ExperimentalUni56
        );
        assert!(caps_new.fttr_matrix.is_supported());
        assert!(!caps_new.fttr_vlan_aware_tx);
        assert_eq!(caps_new.fttr_matrix.optical_i2c_bus, Some(1));
        assert_eq!(caps_new.fttr_matrix.companion_chip, Some("ZX279201"));

        // 3. DTB WITH zte,companion-miniolt only -> also ExperimentalUni56 / supported=true
        fs::remove_file(dir.join("proc/device-tree/soc/ethernet@19000000/zte,companion-fttr"))
            .unwrap();
        fs::write(
            dir.join("proc/device-tree/soc/ethernet@19000000/zte,companion-miniolt"),
            b"",
        )
        .unwrap();
        let caps_mini = BoardCapabilities::detect(Some(&dir));
        assert_eq!(caps_mini.fttr_uni56, SupportLevel::Experimental);
        assert_eq!(
            caps_mini.fttr_matrix.support_tier,
            FttrSupportTier::ExperimentalUni56
        );
        assert!(caps_mini.fttr_matrix.is_supported());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn optical_l2br_receipt_handles_pon_omci_unmapped_and_active_untagged_bridge() {
        let dir = std::env::temp_dir().join(format!("fa4_snap_l2br_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("proc/net")).unwrap();
        fs::create_dir_all(dir.join("sys/kernel/debug")).unwrap();
        fs::create_dir_all(dir.join("sys/module/npu_pon/parameters")).unwrap();
        // Local management connection only (hw_offload=0) as seen in pure bridge mode.
        fs::write(
            dir.join("proc/net/nf_conntrack"),
            "ipv4 2 tcp 6 59 ESTABLISHED src=192.168.10.2 dst=192.168.10.1 sport=51234 dport=80 packets=10 bytes=1024\n",
        )
        .unwrap();
        fs::write(
            dir.join("sys/module/npu_pon/parameters/l2br_epon_untagged"),
            "N\n",
        )
        .unwrap();
        fs::write(
            dir.join("sys/module/npu_pon/parameters/l2br_gpon_untagged"),
            "N\n",
        )
        .unwrap();

        // 1. Before enabling l2br_epon_untagged: br-wan-bridge rejected with pon_omci_unmapped
        fs::write(
            dir.join("sys/kernel/debug/zx279133-l2br"),
            "ppu_armed=1 active_count=1 pon_active_count=0 fdb_cache=4 fdb_hw=4\n\
             slot[0] mode=local br=br-lan ports=lan2,lan3,lan4,lan5\n\
             reject[0] dev=br-wan-bridge detail=0 reason=pon_omci_unmapped\n",
        )
        .unwrap();
        let s_rej = TruthSnapshot::collect(Some(&dir), 1, 5000, 1024);
        assert_eq!(s_rej.offload_receipt.health, HealthStatus::Degraded);
        assert_eq!(s_rej.offload_receipt.hw_programmed, HwProgrammed::False);
        assert!(s_rej.offload_receipt.summary.contains("pon_omci_unmapped"));
        assert!(s_rej.offload_receipt.summary.contains("br-wan-bridge"));

        // 2. Enable untagged params via helper
        assert_eq!(
            crate::live_hw::enable_l2br_untagged_params(Some(&dir)),
            (true, true)
        );
        assert_eq!(
            fs::read_to_string(dir.join("sys/module/npu_pon/parameters/l2br_epon_untagged"))
                .unwrap(),
            "Y\n"
        );
        assert_eq!(
            fs::read_to_string(dir.join("sys/module/npu_pon/parameters/l2br_gpon_untagged"))
                .unwrap(),
            "Y\n"
        );

        // 3. After driver arms D-13u untagged PON bridge: offload_receipt must report Healthy!
        fs::write(
            dir.join("sys/kernel/debug/zx279133-l2br"),
            "ppu_armed=1 active_count=1\n\
             slot[0] mode=pon-untagged br=br-wan-bridge pon=pon ports=lan1 fdb_hw=12\n\
             d13u_armed=1\n",
        )
        .unwrap();
        let s_ok = TruthSnapshot::collect(Some(&dir), 2, 5000, 1024);
        assert_eq!(s_ok.offload_receipt.health, HealthStatus::Healthy);
        assert_eq!(s_ok.offload_receipt.hw_programmed, HwProgrammed::True);
        assert!(s_ok.offload_receipt.summary.contains("pon_bridges=1"));
        assert!(s_ok.offload_receipt.summary.contains("d13u=1"));
        assert!(s_ok.offload_receipt.summary.contains("fdb_hw=12"));
        let js = s_ok.to_json(0, s_ok.sampled_at_ms);
        assert!(js.contains("\"l2br_pon_bridges\":1"));
        assert!(js.contains("\"l2br_d13u_armed\":true"));
        assert!(js.contains("\"l2br_unmapped_rejects\":0"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn heyang_nand_read_only_guard_parses_jedec_and_fails_safe() {
        let dir = std::env::temp_dir().join(format!("fa4_snap_heyang_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let id_path = dir.join("sys/class/mtd/mtd0/device/id");

        // Missing file -> fail-safe true on g100p-17n3-256m, false on g100s-17n3
        assert!(is_heyang_nand_read_only(Some(&dir), "g100p-17n3-256m"));
        assert!(!is_heyang_nand_read_only(Some(&dir), "g100s-17n3"));

        fs::create_dir_all(id_path.parent().unwrap()).unwrap();
        for heyang_val in ["01 25\n", "01 25 00 00\n", "01,25\n", "0125\n", "0x01 0x25\n"] {
            fs::write(&id_path, heyang_val).unwrap();
            assert!(
                is_heyang_nand_read_only(Some(&dir), "g100p-17n3-256m"),
                "expected true for {heyang_val:?}"
            );
            assert!(
                is_heyang_nand_read_only(Some(&dir), "g100s-17n3"),
                "expected true for {heyang_val:?}"
            );
        }

        // Safe non-Heyang JEDEC IDs (e.g. GigaDevice, Winbond)
        for safe_val in ["c8 d1\n", "ef aa 21\n", "0xc8 0xd1\n"] {
            fs::write(&id_path, safe_val).unwrap();
            assert!(
                !is_heyang_nand_read_only(Some(&dir), "g100p-17n3-256m"),
                "expected false for {safe_val:?}"
            );
            assert!(
                !is_heyang_nand_read_only(Some(&dir), "g100s-17n3"),
                "expected false for {safe_val:?}"
            );
        }

        // Malformed / empty / <2 bytes / all-00 / all-ff -> fail-safe
        for bad_val in ["", "   \n", "unknown\n", "01\n", "012\n", "00 00\n", "ff ff\n", "01 25 zz\n"] {
            fs::write(&id_path, bad_val).unwrap();
            assert!(
                is_heyang_nand_read_only(Some(&dir), "g100p-17n3-256m"),
                "expected fail-safe true for {bad_val:?}"
            );
            assert!(
                !is_heyang_nand_read_only(Some(&dir), "g100s-17n3"),
                "expected fail-safe false for {bad_val:?}"
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn g7615_and_g7615a_zx279132_capabilities_and_syzygy_guard() {
        const SYZYGY_MTD: &str = "dev:    size   erasesize  name\n\
             mtd0: 00100000 00020000 \"u-boot\"\n\
             mtd4: 00c00000 00020000 \"kernel\"\n\
             mtd6: 06800000 00020000 \"rootfs\"\n\
             mtd7: 07d00000 00020000 \"rootfs_data\"\n";

        for (raw, exp_id, exp_compat, exp_vid, exp_model) in [
            ("zte,g7615", "g7615", "zte,g7615", 57u16, "ZTE ZXHN G7615 (ZX279132)"),
            ("zte,g7615-cu", "g7615", "zte,g7615", 57u16, "ZTE ZXHN G7615 (ZX279132)"),
            ("zte,g7615-ct", "g7615", "zte,g7615", 57u16, "ZTE ZXHN G7615 (ZX279132)"),
            ("zte,g7615a", "g7615a", "zte,g7615a", 139u16, "ZTE ZXHN G7615A (ZX279132)"),
        ] {
            let dir = std::env::temp_dir().join(format!(
                "fa4_snap_{}_{}",
                raw.replace(',', "_"),
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(dir.join("proc/device-tree")).unwrap();
            fs::write(
                dir.join("proc/device-tree/compatible"),
                format!("{raw}\0zte,zx279132\0"),
            )
            .unwrap();
            fs::write(dir.join("proc/mtd"), SYZYGY_MTD).unwrap();

            let caps = BoardCapabilities::detect(Some(&dir));
            assert_eq!(caps.board_id, exp_id);
            assert_eq!(caps.compatible, exp_compat);
            assert_eq!(caps.model, exp_model);
            assert_eq!(caps.board_vid, Some(exp_vid));
            assert_eq!(caps.capability_rev_u16(), exp_vid);
            assert_eq!(caps.soc_family, "zx279132");
            assert_eq!(caps.cpu_cores, 4);
            assert_eq!(caps.cpu_opp_max_mhz, 1100);
            assert_eq!(caps.compat_version, "1.0");
            assert_eq!(caps.flash_topology, FlashTopology::SyzygyDualUbi104M);
            assert_eq!(caps.kernel_partition_bytes, SYZYGY_KERNEL_PARTITION_BYTES);
            assert_eq!(caps.fit_hard_limit_bytes, SYZYGY_FIT_HARD_LIMIT_BYTES);
            assert!(!caps.supports_automatic_slot_rollback);
            assert!(caps.has_pon);
            assert!(!caps.has_fttr);
            assert_eq!(caps.fttr_uni56, SupportLevel::Unsupported);
            assert!(caps.has_wifi);
            assert_eq!(caps.wifi_chipset, "MT7916");
            assert_eq!(caps.wifi_driver, "mt7915e");
            assert!(!caps.wifi_mlo_supported);
            assert!(!caps.wifi_woe_supported);
            assert_eq!(caps.usb_wan_d22, SupportLevel::Unsupported);
            assert_eq!(caps.usb_wan_d22_reason, "zx279132_unsupported_topology");
            assert_eq!(caps.ports.len(), 5); // pon + lan1..lan4

            let mut w = JsonWriter::with_capacity(2048);
            caps.write_json(&mut w);
            let js = w.into_string();
            assert!(js.contains("\"soc_family\":\"zx279132\""), "{js}");
            assert!(js.contains("\"cpu_cores\":4"), "{js}");
            assert!(js.contains("\"flash_topology\":\"syzygy_dual_ubi_104m\""), "{js}");
            assert!(js.contains("\"kernel_partition_bytes\":12582912"), "{js}");
            assert!(js.contains("\"fit_hard_limit_bytes\":12058624"), "{js}");
            assert!(js.contains("\"driver\":\"mt7915e\""), "{js}");
            assert!(js.contains("\"has_fttr\":false"), "{js}");
            assert!(js.contains("\"ifname\":\"lan1\""), "{js}");
            assert!(!js.contains("\"ifname\":\"lan5\""), "{js}");

            let _ = fs::remove_dir_all(&dir);
        }

        // Brick-prevention guard: zte,g7615-cmcc and zte,hx5-fm1pro stay unknown/Unsupported
        for blocked in ["zte,g7615-cmcc", "zte,hx5-fm1pro"] {
            let dir = std::env::temp_dir().join(format!(
                "fa4_snap_blk_{}_{}",
                blocked.replace(',', "_"),
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(dir.join("proc/device-tree")).unwrap();
            fs::write(
                dir.join("proc/device-tree/compatible"),
                format!("{blocked}\0zte,zx279132\0"),
            )
            .unwrap();
            let caps = BoardCapabilities::detect(Some(&dir));
            assert_eq!(caps.board_id, "unknown");
            assert_eq!(caps.flash_topology, FlashTopology::Unsupported);
            let _ = fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn g7715v5_board_capabilities_and_ath12k_fttr_217m_ubi_detection() {
        let dir = std::env::temp_dir().join(format!("fa4_snap_g7715v5_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("proc/device-tree/soc/ethernet@19000000/ge-ports/port@1"))
            .unwrap();
        fs::create_dir_all(dir.join("proc/device-tree/soc/ethernet@19000000/ge-ports/port@2"))
            .unwrap();
        fs::create_dir_all(dir.join("proc/device-tree/soc/ethernet@19000000/ge-ports/port@3"))
            .unwrap();
        fs::create_dir_all(dir.join("proc/device-tree/memory@80000000")).unwrap();
        fs::create_dir_all(dir.join("proc/device-tree/reserved-memory/se-hash")).unwrap();
        fs::create_dir_all(dir.join("proc/device-tree/reserved-memory/idm")).unwrap();
        fs::create_dir_all(dir.join("proc/device-tree/reserved-memory/linux-cma")).unwrap();
        fs::create_dir_all(dir.join("sys/class/mtd/mtd6")).unwrap();
        fs::create_dir_all(dir.join("sys/class/mtd/mtd7")).unwrap();

        fs::write(
            dir.join("proc/device-tree/compatible"),
            b"zte,g7715v5\0zte,zxhn-g7715v5\0zte,zx279133-g7715v5\0zte,zx279133\0",
        )
        .unwrap();
        fs::write(
            dir.join("proc/device-tree/soc/ethernet@19000000/zte,direct-multi-port"),
            b"",
        )
        .unwrap();
        fs::write(
            dir.join("proc/device-tree/soc/ethernet@19000000/zte,companion-fttr"),
            b"",
        )
        .unwrap();
        fs::write(
            dir.join("proc/device-tree/soc/ethernet@19000000/ge-ports/port@1/reg"),
            1u32.to_be_bytes(),
        )
        .unwrap();
        fs::write(
            dir.join("proc/device-tree/soc/ethernet@19000000/ge-ports/port@2/reg"),
            2u32.to_be_bytes(),
        )
        .unwrap();
        fs::write(
            dir.join("proc/device-tree/soc/ethernet@19000000/ge-ports/port@3/reg"),
            3u32.to_be_bytes(),
        )
        .unwrap();
        // Memory layout: 512 MiB physical, 16 MiB se-hash + 3 MiB idm reserved, 96 MiB reusable CMA
        let mut mem_reg = Vec::new();
        mem_reg.extend_from_slice(&0x8000_0000u64.to_be_bytes());
        mem_reg.extend_from_slice(&0x2000_0000u64.to_be_bytes());
        fs::write(dir.join("proc/device-tree/memory@80000000/reg"), &mem_reg).unwrap();
        fs::write(
            dir.join("proc/device-tree/reserved-memory/se-hash/size"),
            0x0100_0000u64.to_be_bytes(),
        )
        .unwrap();
        fs::write(
            dir.join("proc/device-tree/reserved-memory/idm/size"),
            0x0030_0000u64.to_be_bytes(),
        )
        .unwrap();
        fs::write(
            dir.join("proc/device-tree/reserved-memory/linux-cma/size"),
            0x0600_0000u64.to_be_bytes(),
        )
        .unwrap();
        fs::write(
            dir.join("proc/device-tree/reserved-memory/linux-cma/reusable"),
            b"",
        )
        .unwrap();

        // 256M SPI-NAND: 16M kernel @ 0x01700000 + 217M shared UBI (0x0d900000) @ 0x02700000
        fs::write(
            dir.join("proc/mtd"),
            "dev:    size   erasesize  name\n\
             mtd0: 00300000 00020000 \"u-boot\"\n\
             mtd6: 01000000 00020000 \"kernel\"\n\
             mtd7: 0d900000 00020000 \"ubi\"\n",
        )
        .unwrap();
        fs::write(
            dir.join("sys/class/mtd/mtd6/offset"),
            format!("{}\n", 0x0170_0000u64),
        )
        .unwrap();
        fs::write(
            dir.join("sys/class/mtd/mtd7/offset"),
            format!("{}\n", 0x0270_0000u64),
        )
        .unwrap();
        fs::write(
            dir.join("proc/meminfo"),
            "MemTotal:        449536 kB\nMemAvailable:    320000 kB\nCmaTotal:         98304 kB\n",
        )
        .unwrap();

        let caps = BoardCapabilities::detect(Some(&dir));
        assert_eq!(caps.board_id, "g7715v5");
        assert_eq!(caps.compatible, "zte,g7715v5");
        assert_eq!(caps.model, "ZTE ZXHN G7715V5");
        assert_eq!(caps.board_vid, Some(115));
        assert_eq!(caps.compat_version, "1.0");
        assert_eq!(caps.flash_topology, FlashTopology::SingleUbiNoRescue);
        assert!(!caps.supports_automatic_slot_rollback);
        assert_eq!(caps.ubi_mib, 217);
        assert!(caps.has_pon);
        assert!(caps.has_fttr);
        assert!(caps.has_wifi);
        assert_eq!(caps.wifi_driver, "ath12k");
        assert_eq!(caps.wifi_chipset, "QCN9224");
        assert_eq!(caps.wifi_standard, "Wi-Fi 7 BE5000");
        assert!(caps.wifi_woe_ext_desc_32b);
        assert!(!caps.wifi_mru_supported);
        assert_eq!(caps.eth_2p5g_ports, 1);
        assert_eq!(caps.eth_1g_ports, 3);
        assert_eq!(caps.fttr_uni56, SupportLevel::Experimental);
        assert_eq!(caps.fttr_matrix.companion_chip, Some("ZX279201"));
        assert!(!caps.fttr_vlan_aware_tx);
        // SMAC0 (port@0) is free on G7715V5 (no lan5!) -> D-22 available, NOT smac0_occupied_by_lan5
        assert_eq!(caps.usb_wan_d22, SupportLevel::Experimental);
        assert_ne!(caps.usb_wan_d22_reason, "smac0_occupied_by_lan5");
        assert_eq!(caps.capability_rev_u16(), 115);

        let mut w = JsonWriter::with_capacity(2048);
        caps.write_json(&mut w);
        let js = w.into_string();
        assert!(js.contains("\"board_id\":\"g7715v5\""));
        assert!(js.contains("\"wifi_driver\":\"ath12k\""));
        assert!(js.contains("\"wifi_chipset\":\"QCN9224\""));
        assert!(js.contains("\"wifi_mru_supported\":false"));
        assert!(js.contains("\"eth_2p5g_ports\":1"));
        assert!(js.contains("\"eth_1g_ports\":3"));
        assert!(js.contains("\"ubi_mb\":217"));

        // Verify se-hash pool is accounted cleanly in MemoryLayout (not dumped into other)
        let snap = TruthSnapshot::collect(Some(&dir), 1, 5000, 1024);
        let snap_js = snap.to_json(0, snap.sampled_at_ms);
        assert!(snap_js.contains("\"se_hash\":16384"), "{snap_js}");
        assert!(snap_js.contains("\"idm\":3072"), "{snap_js}");

        // Alias `zte,zxhn-g7715v5` without zte,companion-fttr -> has_fttr=false gracefully
        fs::remove_file(dir.join("proc/device-tree/soc/ethernet@19000000/zte,companion-fttr"))
            .unwrap();
        fs::write(
            dir.join("proc/device-tree/compatible"),
            b"zte,zxhn-g7715v5\0zte,zx279133\0",
        )
        .unwrap();
        let caps_no_fttr = BoardCapabilities::detect(Some(&dir));
        assert_eq!(caps_no_fttr.board_id, "g7715v5");
        assert!(!caps_no_fttr.has_fttr);
        assert_eq!(caps_no_fttr.fttr_uni56, SupportLevel::Unsupported);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn g7716v6_board_capabilities_1024m_ram_ath12k_fttr_and_217m_ubi_detection() {
        // Static profile first: 1024 MiB RAM, board_vid 116, distinct from g7715v5.
        let stat = BoardCapabilities::g7716v6();
        assert_eq!(stat.board_id, "g7716v6");
        assert_eq!(stat.board_vid, Some(116));
        assert_eq!(stat.ram_mib, 1024);
        assert_eq!(stat.non_cma_ram_mib, 855.44);
        assert_eq!(stat.capability_rev_u16(), 116);
        assert_eq!(stat.fttr_matrix.board_id, FttrBoardId::G7716v6);
        assert_eq!(stat.fttr_matrix.board_vid, Some(116));
        assert_eq!(stat.ports.len(), 6);
        assert_ne!(stat.capability_rev_u16(), BoardCapabilities::g7715v5().capability_rev_u16());

        let dir = std::env::temp_dir().join(format!("fa4_snap_g7716v6_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("proc/device-tree/soc/ethernet@19000000/ge-ports/port@1"))
            .unwrap();
        fs::create_dir_all(dir.join("proc/device-tree/soc/ethernet@19000000/ge-ports/port@2"))
            .unwrap();
        fs::create_dir_all(dir.join("proc/device-tree/soc/ethernet@19000000/ge-ports/port@3"))
            .unwrap();
        fs::create_dir_all(dir.join("proc/device-tree/memory@80000000")).unwrap();
        fs::create_dir_all(dir.join("proc/device-tree/reserved-memory/se-hash")).unwrap();
        fs::create_dir_all(dir.join("proc/device-tree/reserved-memory/idm")).unwrap();
        fs::create_dir_all(dir.join("proc/device-tree/reserved-memory/linux-cma")).unwrap();
        fs::create_dir_all(dir.join("sys/class/mtd/mtd6")).unwrap();
        fs::create_dir_all(dir.join("sys/class/mtd/mtd7")).unwrap();

        fs::write(
            dir.join("proc/device-tree/compatible"),
            b"zte,g7716v6\0zte,zxhn-g7716v6\0zte,zx279133\0",
        )
        .unwrap();
        fs::write(
            dir.join("proc/device-tree/soc/ethernet@19000000/zte,direct-multi-port"),
            b"",
        )
        .unwrap();
        fs::write(
            dir.join("proc/device-tree/soc/ethernet@19000000/zte,companion-fttr"),
            b"",
        )
        .unwrap();
        fs::write(
            dir.join("proc/device-tree/soc/ethernet@19000000/ge-ports/port@1/reg"),
            1u32.to_be_bytes(),
        )
        .unwrap();
        fs::write(
            dir.join("proc/device-tree/soc/ethernet@19000000/ge-ports/port@2/reg"),
            2u32.to_be_bytes(),
        )
        .unwrap();
        fs::write(
            dir.join("proc/device-tree/soc/ethernet@19000000/ge-ports/port@3/reg"),
            3u32.to_be_bytes(),
        )
        .unwrap();
        // Memory layout: 1024 MiB physical, 16 MiB se-hash + 3 MiB idm reserved, 96 MiB reusable CMA
        let mut mem_reg = Vec::new();
        mem_reg.extend_from_slice(&0x8000_0000u64.to_be_bytes());
        mem_reg.extend_from_slice(&0x4000_0000u64.to_be_bytes());
        fs::write(dir.join("proc/device-tree/memory@80000000/reg"), &mem_reg).unwrap();
        fs::write(
            dir.join("proc/device-tree/reserved-memory/se-hash/size"),
            0x0100_0000u64.to_be_bytes(),
        )
        .unwrap();
        fs::write(
            dir.join("proc/device-tree/reserved-memory/idm/size"),
            0x0030_0000u64.to_be_bytes(),
        )
        .unwrap();
        fs::write(
            dir.join("proc/device-tree/reserved-memory/linux-cma/size"),
            0x0600_0000u64.to_be_bytes(),
        )
        .unwrap();
        fs::write(
            dir.join("proc/device-tree/reserved-memory/linux-cma/reusable"),
            b"",
        )
        .unwrap();

        // 256M SPI-NAND: 16M kernel @ 0x01700000 + 217M shared UBI (0x0d900000) @ 0x02700000
        fs::write(
            dir.join("proc/mtd"),
            "dev:    size   erasesize  name\n\
             mtd0: 00300000 00020000 \"u-boot\"\n\
             mtd6: 01000000 00020000 \"kernel\"\n\
             mtd7: 0d900000 00020000 \"ubi\"\n",
        )
        .unwrap();
        fs::write(
            dir.join("sys/class/mtd/mtd6/offset"),
            format!("{}\n", 0x0170_0000u64),
        )
        .unwrap();
        fs::write(
            dir.join("sys/class/mtd/mtd7/offset"),
            format!("{}\n", 0x0270_0000u64),
        )
        .unwrap();
        // 1 GiB board: MemTotal ~973824 kB (1024 MiB minus ~74.5 MiB kernel/firmware carveout)
        fs::write(
            dir.join("proc/meminfo"),
            "MemTotal:        973824 kB\nMemAvailable:    800000 kB\nCmaTotal:         98304 kB\n",
        )
        .unwrap();

        let caps = BoardCapabilities::detect(Some(&dir));
        assert_eq!(caps.board_id, "g7716v6");
        assert_eq!(caps.compatible, "zte,g7716v6");
        assert_eq!(caps.model, "ZTE ZXHN G7716V6");
        assert_eq!(caps.board_vid, Some(116));
        assert_eq!(caps.compat_version, "1.0");
        assert_eq!(caps.flash_topology, FlashTopology::SingleUbiNoRescue);
        assert!(!caps.supports_automatic_slot_rollback);
        assert_eq!(caps.ubi_mib, 217);
        // (973824 - 98304) / 1024 = 855.0 MiB non-CMA usable
        assert_eq!(caps.non_cma_ram_mib, 855.0);
        assert_eq!(caps.ram_mib, 855);
        assert!(caps.has_pon);
        assert!(caps.has_fttr);
        assert!(caps.has_wifi);
        assert_eq!(caps.wifi_driver, "ath12k");
        assert_eq!(caps.wifi_chipset, "QCN9224");
        assert_eq!(caps.wifi_standard, "Wi-Fi 7 BE5000");
        assert!(caps.wifi_woe_ext_desc_32b);
        assert!(!caps.wifi_mru_supported);
        assert_eq!(caps.eth_2p5g_ports, 1);
        assert_eq!(caps.eth_1g_ports, 3);
        assert_eq!(caps.fttr_uni56, SupportLevel::Experimental);
        assert_eq!(caps.fttr_matrix.board_id, FttrBoardId::G7716v6);
        assert_eq!(caps.fttr_matrix.board_vid, Some(116));
        assert_eq!(caps.fttr_matrix.companion_chip, Some("ZX279201"));
        assert!(!caps.fttr_vlan_aware_tx);
        // SMAC0 free on G7716V6 (no lan5) -> D-22 available, never smac0_occupied_by_lan5
        assert_eq!(caps.usb_wan_d22, SupportLevel::Experimental);
        assert_ne!(caps.usb_wan_d22_reason, "smac0_occupied_by_lan5");
        assert_eq!(caps.capability_rev_u16(), 116);

        let mut w = JsonWriter::with_capacity(2048);
        caps.write_json(&mut w);
        let js = w.into_string();
        assert!(js.contains("\"board_id\":\"g7716v6\""));
        assert!(js.contains("\"wifi_driver\":\"ath12k\""));
        assert!(js.contains("\"wifi_chipset\":\"QCN9224\""));
        assert!(js.contains("\"wifi_mru_supported\":false"));
        assert!(js.contains("\"eth_2p5g_ports\":1"));
        assert!(js.contains("\"eth_1g_ports\":3"));
        assert!(js.contains("\"ubi_mb\":217"));

        let snap = TruthSnapshot::collect(Some(&dir), 1, 5000, 1024);
        let snap_js = snap.to_json(0, snap.sampled_at_ms);
        assert!(snap_js.contains("\"se_hash\":16384"), "{snap_js}");
        assert!(snap_js.contains("\"idm\":3072"), "{snap_js}");

        // Alias `zte,zxhn-g7716v6` without zte,companion-fttr -> has_fttr=false gracefully
        fs::remove_file(dir.join("proc/device-tree/soc/ethernet@19000000/zte,companion-fttr"))
            .unwrap();
        fs::write(
            dir.join("proc/device-tree/compatible"),
            b"zte,zxhn-g7716v6\0zte,zx279133\0",
        )
        .unwrap();
        let caps_no_fttr = BoardCapabilities::detect(Some(&dir));
        assert_eq!(caps_no_fttr.board_id, "g7716v6");
        assert_eq!(caps_no_fttr.board_vid, Some(116));
        assert!(!caps_no_fttr.has_fttr);
        assert_eq!(caps_no_fttr.fttr_uni56, SupportLevel::Unsupported);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn f7015tv3_wired_only_capabilities_snapshot_wireless_setup_and_ota_guards() {
        use std::collections::BTreeMap;

        let dir = std::env::temp_dir().join(format!("fa4_snap_f7015tv3_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("proc/device-tree/soc/ethernet@19000000/pon")).unwrap();
        fs::create_dir_all(dir.join("proc/net")).unwrap();
        fs::create_dir_all(dir.join("etc/config")).unwrap();
        fs::create_dir_all(dir.join("sys/class/mtd/mtd3")).unwrap();
        fs::create_dir_all(dir.join("sys/class/mtd/mtd4")).unwrap();
        let tx_dir = dir.join("run/zwrt/tx");
        fs::create_dir_all(&tx_dir).unwrap();

        fs::write(
            dir.join("proc/device-tree/compatible"),
            b"zte,f7015tv3\0zte,zxhn-f7015tv3\0zte,zx279133\0",
        )
        .unwrap();
        fs::write(
            dir.join("proc/mtd"),
            "dev:    size   erasesize  name\n\
             mtd0: 00300000 00020000 \"u-boot\"\n\
             mtd1: 00200000 00020000 \"others\"\n\
             mtd2: 00400000 00020000 \"parameter tags\"\n\
             mtd3: 01000000 00020000 \"kernel\"\n\
             mtd4: 0e600000 00020000 \"ubi\"\n",
        )
        .unwrap();
        fs::write(
            dir.join("sys/class/mtd/mtd3/offset"),
            format!("{}\n", 0x0090_0000u64),
        )
        .unwrap();
        fs::write(
            dir.join("sys/class/mtd/mtd4/offset"),
            format!("{}\n", 0x0190_0000u64),
        )
        .unwrap();
        fs::write(
            dir.join("proc/meminfo"),
            "MemTotal:        482752 kB\nMemFree:         350000 kB\nMemAvailable:    420000 kB\n",
        )
        .unwrap();
        fs::write(
            dir.join("proc/net/nf_conntrack"),
            "ipv4 2 tcp 6 59 ESTABLISHED src=192.168.1.2 dst=1.1.1.1 sport=12345 dport=443 packets=10 bytes=1024 [HW_OFFLOAD]\n",
        )
        .unwrap();
        fs::write(
            dir.join("etc/config/firewall"),
            "config defaults\n\toption synflood_protect '1'\n\toption flow_offloading '1'\n\toption flow_offloading_hw '1'\n",
        )
        .unwrap();
        fs::write(
            dir.join("etc/config/network"),
            "config globals 'globals'\n\toption packet_steering '0'\nconfig interface 'lan'\n\toption device 'br-lan'\n\toption proto 'static'\n\toption ipaddr '192.168.1.1'\n",
        )
        .unwrap();
        fs::write(
            dir.join("etc/config/dhcp"),
            "config dnsmasq\n\toption cachesize '2000'\n\toption rebind_protection '1'\n",
        )
        .unwrap();

        // 1. BoardCapabilities detection + JSON contract
        let caps = BoardCapabilities::detect(Some(&dir));
        assert_eq!(caps.board_id, "f7015tv3");
        assert_eq!(caps.compatible, "zte,f7015tv3");
        assert_eq!(caps.model, "ZTE ZXHN F7015TV3");
        assert_eq!(caps.board_vid, Some(1));
        assert_eq!(caps.compat_version, "1.0");
        assert_eq!(caps.flash_topology, FlashTopology::SingleUbiNoRescue);
        assert!(!caps.supports_automatic_slot_rollback);
        assert!(!caps.has_wifi);
        assert!(!caps.has_fttr);
        assert!(caps.has_pon);
        assert!(!caps.has_usb);
        assert_eq!(caps.ram_mib, 512);
        assert_eq!(caps.ubi_mib, 230);
        assert_eq!(caps.cpu_opp_max_mhz, 1200);
        assert_eq!(caps.fttr_uni56, SupportLevel::Unsupported);
        assert_eq!(caps.usb_wan_d22, SupportLevel::Unsupported);
        assert_eq!(caps.usb_wan_d22_reason, "no_external_usb_port");
        assert!(!caps.nand_read_only_guard);
        assert_eq!(caps.ports.len(), 5);
        assert_eq!(caps.ports[0].id, "pon");
        assert_eq!(caps.ports[1].id, "lan1");
        assert_eq!(caps.ports[1].max_mbps, 2500);
        assert_eq!(caps.ports[2].id, "lan2");
        assert_eq!(caps.ports[2].max_mbps, 1000);
        assert_eq!(caps.ports[4].id, "lan4");
        assert_eq!(caps.ports[4].max_mbps, 1000);

        let mut jw = JsonWriter::with_capacity(1024);
        caps.write_json(&mut jw);
        let caps_json = jw.into_string();
        assert!(caps_json.contains(r#""board_id":"f7015tv3""#), "{caps_json}");
        assert!(caps_json.contains(r#""compatible":"zte,f7015tv3""#), "{caps_json}");
        assert!(caps_json.contains(r#""model":"ZTE ZXHN F7015TV3""#), "{caps_json}");
        assert!(caps_json.contains(r#""has_wifi":false"#), "{caps_json}");
        assert!(caps_json.contains(r#""has_fttr":false"#), "{caps_json}");
        assert!(caps_json.contains(r#""has_pon":true"#), "{caps_json}");
        assert!(caps_json.contains(r#""has_usb":false"#), "{caps_json}");
        assert!(caps_json.contains(r#""ram_mib":512"#), "{caps_json}");
        assert!(caps_json.contains(r#""ubi_mib":230"#), "{caps_json}");
        assert!(caps_json.contains(r#""fttr_uni56":"Unsupported""#), "{caps_json}");
        assert!(caps_json.contains(r#""max_mbps":2500"#), "{caps_json}");

        // 2. TruthSnapshot collects cleanly on wired-only sysroot
        let snap = TruthSnapshot::collect(Some(&dir), 1, 5000, 1024);
        assert_eq!(snap.board.board_id, "f7015tv3");
        assert!(!snap.board.has_wifi);
        let snap_json = snap.to_json(0, snap.sampled_at_ms);
        assert!(snap_json.contains(r#""has_wifi":false"#), "{snap_json}");

        // 3. All wireless GET endpoints return HTTP 200 Healthy + empty lists with zero crashes
        for (label, resp) in [
            ("radios", crate::domains_net::handle_wireless_radios_get(Some(&dir), &caps)),
            ("ssids", crate::domains_net::handle_wireless_ssids_get(Some(&dir), &caps)),
            ("roaming", crate::domains_net::handle_wireless_roaming_get(Some(&dir), &caps)),
            ("spectrum", crate::domains_net::handle_wireless_spectrum(Some(&dir), &caps)),
            ("mesh", crate::domains_net::handle_wireless_mesh_get(Some(&dir), &caps)),
            ("fttr", crate::backend::handle_fttr_status(Some(&dir), &caps)),
        ] {
            let body = String::from_utf8(resp.body).unwrap();
            assert_eq!(resp.status, 200, "{label}: {body}");
            assert!(!body.contains(r#""health":"Degraded""#), "{label}: {body}");
            if matches!(label, "radios" | "ssids" | "roaming" | "spectrum") {
                assert!(body.contains(r#""has_wifi":false"#), "{label}: {body}");
                assert!(body.contains(r#""supported":false"#), "{label}: {body}");
            }
        }

        // 4. All wireless POST mutations return 409 BOARD_CAPABILITY_UNSUPPORTED without creating wireless UCI
        for domain in ["radios", "ssids", "roaming"] {
            let req = crate::http::HttpRequest {
                method: "POST".to_string(),
                target: format!("/api/wireless/{domain}"),
                path: format!("/api/wireless/{domain}"),
                query: String::new(),
                headers: BTreeMap::new(),
                body: br#"{"action":"save","channel":"36"}"#.to_vec(),
            };
            let resp = crate::domains_net::handle_wireless_state_post_with_sysroot(
                domain,
                &req,
                Some(&dir),
                &tx_dir,
                &caps,
                "f7015-nowifi",
            );
            let body = String::from_utf8(resp.body).unwrap();
            assert_eq!(resp.status, 409, "{domain}: {body}");
            assert!(body.contains("BOARD_CAPABILITY_UNSUPPORTED"), "{domain}: {body}");
        }
        assert!(!dir.join("etc/config/wireless").exists());

        // 5. Setup audit & optimize handle wired-only cleanly with zero Wi-Fi critical failures
        let audit_resp = crate::setup_wizard::handle_setup_audit(Some(&dir), &caps);
        assert_eq!(audit_resp.status, 200);
        let audit_body = String::from_utf8(audit_resp.body).unwrap();
        assert!(
            !audit_body.contains("未读取到无线配置"),
            "wired-only board must not raise missing-wireless critical error: {audit_body}"
        );

        let opt_req = crate::http::HttpRequest {
            method: "POST".to_string(),
            target: "/api/system/setup/optimize".to_string(),
            path: "/api/system/setup/optimize".to_string(),
            query: String::new(),
            headers: BTreeMap::new(),
            body: br#"{"profile":"balanced","wifi_optimize":true}"#.to_vec(),
        };
        let opt_resp = crate::setup_wizard::handle_setup_optimize(
            &opt_req,
            Some(&dir),
            &tx_dir,
            &caps,
            "f7015-opt",
        );
        assert_eq!(opt_resp.status, 200);
        let opt_body = String::from_utf8(opt_resp.body).unwrap();
        assert!(opt_body.contains(r#""ok":true"#), "{opt_body}");
        assert!(opt_body.contains("纯有线机型"), "{opt_body}");
        assert!(!dir.join("etc/config/wireless").exists());

        // 6. OTA status & apply guard accept matching F7015TV3 compat 1.0 and reject cross-board
        let ota_get = crate::http::HttpRequest {
            method: "GET".to_string(),
            target: "/api/ota/status".to_string(),
            path: "/api/ota/status".to_string(),
            query: String::new(),
            headers: BTreeMap::new(),
            body: Vec::new(),
        };
        let ota_resp = crate::backend::handle_ota_status_req(&ota_get, Some(&dir), &caps);
        assert_eq!(ota_resp.status, 200);
        let ota_body = String::from_utf8(ota_resp.body).unwrap();
        assert!(ota_body.contains(r#""board_id":"f7015tv3""#), "{ota_body}");
        assert!(ota_body.contains(r#""compatible":"zte,f7015tv3""#), "{ota_body}");
        assert!(ota_body.contains(r#""compat_version":"1.0""#), "{ota_body}");

        let ota_ok_req = crate::http::HttpRequest {
            method: "POST".to_string(),
            target: "/api/system/ota/apply".to_string(),
            path: "/api/system/ota/apply".to_string(),
            query: String::new(),
            headers: BTreeMap::new(),
            body: br#"{"board":"zte,f7015tv3","compat_version":"1.0","filename":"ferroos-zte_f7015tv3-sysupgrade.bin"}"#.to_vec(),
        };
        let ota_ok = crate::backend::handle_ota_apply_guard(&ota_ok_req, Some(&dir), &caps, "ota-ok");
        assert_eq!(ota_ok.status, 202, "{}", String::from_utf8_lossy(&ota_ok.body));

        let ota_cross_req = crate::http::HttpRequest {
            method: "POST".to_string(),
            target: "/api/system/ota/apply".to_string(),
            path: "/api/system/ota/apply".to_string(),
            query: String::new(),
            headers: BTreeMap::new(),
            body: br#"{"board":"zte,g100p-17n3-256m","compat_version":"1.0","filename":"ferroos-g100p-17n3-256m-sysupgrade.bin"}"#.to_vec(),
        };
        let ota_cross = crate::backend::handle_ota_apply_guard(&ota_cross_req, Some(&dir), &caps, "ota-x");
        assert_eq!(ota_cross.status, 409, "{}", String::from_utf8_lossy(&ota_cross.body));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn bpi_r4_sysroot_capabilities_mtk_wed_dynamic_ports_and_zero_zte_degradation() {
        let dir = std::env::temp_dir().join(format!("fa4_snap_bpi_r4_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);

        // Simulate a real Banana Pi BPI-R4 (MT7988A Filogic 880) sysroot with:
        // - NO /dev/zx279133-ctl, NO /dev/zx279133-sec, NO /dev/zte-pon, NO /proc/mtd
        // - Quad-core Cortex-A73 @ 1800 MHz, 4 GiB RAM
        // - Dynamic ports: wan (10G SFP+), eth1 (10G SFP+), lan1..lan3 (1G), sfp (10G SFP+), eth0 (DSA conduit)
        // - MediaTek PPE0/PPE1 bind tables + WED0 + mt7996e wed_enable=Y
        // - Linux nf_conntrack [HW_OFFLOAD] + nf_flowtable_summary + ARMv8-CE /proc/crypto
        fs::create_dir_all(dir.join("proc/device-tree")).unwrap();
        fs::create_dir_all(dir.join("proc/net")).unwrap();
        fs::create_dir_all(dir.join("sys/devices/system/cpu/cpufreq/policy0")).unwrap();
        for c in 0..4 {
            fs::create_dir_all(dir.join(format!("sys/devices/system/cpu/cpu{c}"))).unwrap();
        }
        fs::create_dir_all(dir.join("sys/kernel/debug/ppe0")).unwrap();
        fs::create_dir_all(dir.join("sys/kernel/debug/ppe1")).unwrap();
        fs::create_dir_all(dir.join("sys/kernel/debug/wed0")).unwrap();
        fs::create_dir_all(dir.join("sys/module/mt7996e/parameters")).unwrap();
        fs::create_dir_all(dir.join("etc/config")).unwrap();

        fs::write(
            dir.join("proc/device-tree/compatible"),
            b"bananapi,bpi-r4\0mediatek,mt7988a\0",
        )
        .unwrap();
        fs::write(
            dir.join("proc/meminfo"),
            "MemTotal:       4096000 kB\nMemAvailable:   3600000 kB\n",
        )
        .unwrap();
        fs::write(
            dir.join("sys/devices/system/cpu/cpufreq/policy0/cpuinfo_max_freq"),
            "1800000\n",
        )
        .unwrap();
        fs::write(
            dir.join("proc/crypto"),
            "name         : rfc4106(gcm(aes))\ndriver       : rfc4106(gcm-aes-ce)\nselftest     : passed\n",
        )
        .unwrap();

        // Populate netdevs (wan 10G SFP+, eth1 10G SFP+, lan1..lan3 1G, sfp 10G, eth0 DSA master)
        for (dev, spd, carrier) in [
            ("eth0", "10000", "1"),
            ("wan", "10000", "1"),
            ("eth1", "10000", "1"),
            ("sfp", "10000", "0"),
            ("lan1", "1000", "1"),
            ("lan2", "1000", "0"),
            ("lan3", "1000", "1"),
        ] {
            let p = dir.join(format!("sys/class/net/{dev}/statistics"));
            fs::create_dir_all(&p).unwrap();
            fs::write(dir.join(format!("sys/class/net/{dev}/speed")), format!("{spd}\n")).unwrap();
            fs::write(dir.join(format!("sys/class/net/{dev}/carrier")), format!("{carrier}\n")).unwrap();
            fs::write(dir.join(format!("sys/class/net/{dev}/duplex")), "full\n").unwrap();
            fs::write(p.join("rx_bytes"), "123456\n").unwrap();
            fs::write(p.join("tx_bytes"), "654321\n").unwrap();
        }

        // MediaTek PPE + WED debugfs + Linux conntrack
        fs::write(
            dir.join("sys/kernel/debug/ppe0/bind"),
            "00001 BND IPv4 5T orig=192.168.1.10:51234->1.1.1.1:443\n\
             00002 BND IPv4 5T orig=192.168.1.11:51235->8.8.8.8:443\n",
        )
        .unwrap();
        fs::write(
            dir.join("sys/kernel/debug/ppe1/bind"),
            "00003 BND IPv6 5T orig=[fd00::2]:44321->[2606:4700::1]:443\n",
        )
        .unwrap();
        fs::write(dir.join("sys/kernel/debug/wed0/txinfo"), "tx_packets=42000\n").unwrap();
        fs::write(dir.join("sys/kernel/debug/wed0/rxinfo"), "rx_packets=84000\n").unwrap();
        fs::write(dir.join("sys/module/mt7996e/parameters/wed_enable"), "Y\n").unwrap();
        fs::write(
            dir.join("proc/net/nf_conntrack"),
            "ipv4 2 tcp 6 59 ESTABLISHED src=192.168.1.10 dst=1.1.1.1 sport=51234 dport=443 [HW_OFFLOAD]\n\
             ipv4 2 tcp 6 59 ESTABLISHED src=192.168.1.11 dst=8.8.8.8 sport=51235 dport=443 [HW_OFFLOAD]\n",
        )
        .unwrap();
        fs::write(
            dir.join("etc/config/firewall"),
            "config defaults\n\toption flow_offloading '1'\n\toption flow_offloading_hw '1'\n",
        )
        .unwrap();

        // 1. Verify BoardCapabilities detection & serialization
        let caps = BoardCapabilities::detect(Some(&dir));
        assert_eq!(caps.board_id, "bpi-r4");
        assert_eq!(caps.compatible, "bananapi,bpi-r4");
        assert_eq!(caps.soc_family, "mtk_filogic");
        assert_eq!(caps.target, "mediatek/filogic");
        assert!(!caps.has_pon);
        assert!(!caps.has_fttr);
        assert!(caps.has_wifi);
        assert!(caps.wifi_mlo_supported);
        assert_eq!(caps.wifi_driver, "mt7996e");
        assert_eq!(caps.npu_backend, "mtk_wed");
        assert_eq!(caps.crypto_backend, "armv8_ce");
        assert_eq!(caps.cpu_cores, 4);
        assert_eq!(caps.cpu_opp_max_mhz, 1800);
        assert_eq!(caps.compat_version, "1.1");
        assert_eq!(caps.flash_topology, FlashTopology::FitSysupgrade);
        assert_eq!(caps.fttr_uni56, SupportLevel::Unsupported);
        assert!(!caps.nand_read_only_guard);
        assert_eq!(caps.hw_rate_slots_max, 0);

        // Dynamic port mapping must include wan (10G SFP+), eth1 (10G SFP+), sfp (10G SFP+),
        // lan1..lan3 (1G) and MUST NOT include internal DSA master eth0!
        let ifnames: Vec<&str> = caps.ports.iter().map(|p| p.id.as_str()).collect();
        assert!(ifnames.contains(&"wan"), "{ifnames:?}");
        assert!(ifnames.contains(&"eth1"), "{ifnames:?}");
        assert!(ifnames.contains(&"sfp"), "{ifnames:?}");
        assert!(ifnames.contains(&"lan1") && ifnames.contains(&"lan2") && ifnames.contains(&"lan3"), "{ifnames:?}");
        assert!(!ifnames.contains(&"eth0"), "DSA master eth0 must be excluded: {ifnames:?}");
        assert_eq!(
            caps.ports.iter().find(|p| p.id == "wan").unwrap().max_mbps,
            10000
        );
        assert_eq!(
            caps.ports.iter().find(|p| p.id == "eth1").unwrap().kind,
            "sfp"
        );

        let mut cw = JsonWriter::with_capacity(2048);
        caps.write_json(&mut cw);
        let caps_json = cw.into_string();
        assert!(caps_json.contains(r#""board_id":"bpi-r4""#), "{caps_json}");
        assert!(caps_json.contains(r#""has_pon":false"#), "{caps_json}");
        assert!(caps_json.contains(r#""has_fttr":false"#), "{caps_json}");
        assert!(caps_json.contains(r#""has_wifi":true"#), "{caps_json}");
        assert!(caps_json.contains(r#""npu_backend":"mtk_wed""#), "{caps_json}");
        assert!(caps_json.contains(r#""crypto_backend":"armv8_ce""#), "{caps_json}");
        assert!(caps_json.contains(r#""cpu_cores":4"#), "{caps_json}");

        // 2. Verify TruthSnapshot reads MTK PPE/WED + nf_conntrack with zero ZTE devices
        let snap = TruthSnapshot::collect(Some(&dir), 1, 5000, 1024);
        assert_eq!(snap.board.board_id, "bpi-r4");
        assert!(snap.mtk_wed.ppe_present);
        assert_eq!(snap.mtk_wed.ppe_count, 2);
        assert_eq!(snap.mtk_wed.ppe_bind_entries, 3);
        assert!(snap.mtk_wed.wed_present);
        assert!(snap.mtk_wed.wed_enabled);
        assert_eq!(snap.mtk_wed.wed_tx_packets, 42_000);
        assert_eq!(snap.mtk_wed.wed_rx_packets, 84_000);
        assert_eq!(snap.zcam_ready, None);
        assert_eq!(snap.zcam_used, None);
        assert_eq!(snap.zcam_capacity, 0);
        assert_eq!(snap.offload_receipt.health, HealthStatus::Healthy);
        assert_eq!(snap.offload_receipt.hw_programmed, HwProgrammed::True);
        assert!(snap.offload_receipt.summary.contains("MTK PPE/WED"));

        let snap_json = snap.to_json(0, snap.sampled_at_ms);
        assert!(snap_json.contains(r#""backend":"mtk_wed""#), "{snap_json}");
        assert!(snap_json.contains(r#""ppe_bind_entries":3"#), "{snap_json}");
        assert!(snap_json.contains(r#""wed_enabled":true"#), "{snap_json}");

        // 3. Verify sysfs port enumeration, NPU/PON/System/OTA handlers degrade cleanly with zero panics
        let sysfs_ports = crate::live_hw::collect_sysfs_ports(Some(&dir), &caps);
        assert_eq!(sysfs_ports.len(), 6);
        assert_eq!(sysfs_ports.iter().find(|p| p.name == "wan").unwrap().cap, "10G SFP+");
        assert_eq!(sysfs_ports.iter().find(|p| p.name == "lan1").unwrap().speed, 1000);

        let npu_resp = crate::domains_ops::npu::get(Some(&dir), &caps);
        assert_eq!(npu_resp.status, 200);
        let npu_body = String::from_utf8(npu_resp.body).unwrap();
        assert!(npu_body.contains(r#""npu_backend":"mtk_wed""#), "{npu_body}");
        assert!(npu_body.contains(r#""flow_op_available":false"#), "{npu_body}");
        assert!(npu_body.contains(r#""ppe_bind_entries":3"#), "{npu_body}");

        let pon_resp = crate::domains_net::handle_wan_pon_get(Some(&dir), &dir.join("tx"), &caps);
        assert_eq!(pon_resp.status, 200);
        let pon_body = String::from_utf8(pon_resp.body).unwrap();
        assert!(pon_body.contains(r#""pon_hardware_present":false"#), "{pon_body}");

        let sys_resp = crate::domains_ops::handle_system_general_get(Some(&dir), &caps);
        assert_eq!(sys_resp.status, 200);
        let sys_body = String::from_utf8(sys_resp.body).unwrap();
        assert!(sys_body.contains(r#""cpu_opp_max_mhz":1800"#), "{sys_body}");
        assert!(sys_body.contains(r#""cpu_cores":4"#), "{sys_body}");

        let fttr_resp = crate::backend::handle_fttr_status(Some(&dir), &caps);
        assert_eq!(fttr_resp.status, 200);

        let ota_resp = crate::backend::handle_ota_status(Some(&dir), &caps);
        assert_eq!(ota_resp.status, 200);
        let ota_body = String::from_utf8(ota_resp.body).unwrap();
        assert!(ota_body.contains(r#""compat_version":"1.1""#), "{ota_body}");

        // PON write on non-PON BPI-R4 must cleanly return 400 UNSUPPORTED_HARDWARE (zero zte-pon-mgr spawn)
        let pon_post_req = crate::http::HttpRequest {
            method: "POST".to_string(),
            target: "/api/wan/pon".to_string(),
            path: "/api/wan/pon".to_string(),
            query: String::new(),
            headers: std::collections::BTreeMap::new(),
            body: br#"{"mode":"xgpon"}"#.to_vec(),
        };
        let pon_post = crate::domains_net::handle_wan_pon_set_with_sysroot(
            &pon_post_req,
            Some(&dir),
            &dir.join("tx"),
            &caps,
            "bpi-r4-pon-guard",
        );
        assert_eq!(pon_post.status, 400);
        assert!(String::from_utf8(pon_post.body).unwrap().contains("UNSUPPORTED_HARDWARE"));

        // OTA invariant check on BPI-R4 accepts sysupgrade.itb and rejects recovery.itb
        let ota_ok_req = crate::http::HttpRequest {
            method: "POST".to_string(),
            target: "/api/ota".to_string(),
            path: "/api/ota".to_string(),
            query: String::new(),
            headers: std::collections::BTreeMap::new(),
            body: br#"{"board":"bananapi,bpi-r4","compat_version":"1.1","filename":"ferroos-bananapi_bpi-r4-squashfs-sysupgrade.itb"}"#.to_vec(),
        };
        let ota_ok = crate::backend::handle_ota_apply_guard(&ota_ok_req, Some(&dir), &caps, "bpi-r4-ota-ok");
        assert_eq!(ota_ok.status, 202);
        let ota_bad_req = crate::http::HttpRequest {
            method: "POST".to_string(),
            target: "/api/ota".to_string(),
            path: "/api/ota".to_string(),
            query: String::new(),
            headers: std::collections::BTreeMap::new(),
            body: br#"{"board":"bananapi,bpi-r4","compat_version":"1.1","filename":"openwrt-bananapi_bpi-r4-initramfs-recovery.itb"}"#.to_vec(),
        };
        let ota_bad = crate::backend::handle_ota_apply_guard(&ota_bad_req, Some(&dir), &caps, "bpi-r4-ota-bad");
        assert_eq!(ota_bad.status, 409);

        // Lab hwdiag reports 1800 MHz CPU ceiling and mtk_wed without /dev/zx279133-ctl
        let hw_slots = Mutex::new(zte_sqm_ctl::hw_slots::HwRateSlotManager::new());
        let cache = SharedSnapshotCache::new(Some(dir.clone()), 5000, 1024);
        let hwdiag = crate::domains_ops::handle_lab_hwdiag(Some(&dir), &hw_slots, &cache, &caps);
        assert_eq!(hwdiag.status, 200);
        let hwdiag_body = String::from_utf8(hwdiag.body).unwrap();
        assert!(hwdiag_body.contains(r#""cpu_opp_max_mhz":1800"#), "{hwdiag_body}");
        assert!(hwdiag_body.contains(r#""npu_backend":"mtk_wed""#), "{hwdiag_body}");
        assert!(hwdiag_body.contains(r#""crypto_backend":"armv8_ce""#), "{hwdiag_body}");

        // 4. Verify OpenWrt 25.12 case-label netdevs (sfp-wan / sfp-lan / wan / lan1..lan3) also map cleanly
        let dir2 = std::env::temp_dir().join(format!("fa4_snap_bpi_r4_2512_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir2);
        fs::create_dir_all(dir2.join("tmp/sysinfo")).unwrap();
        fs::write(dir2.join("tmp/sysinfo/board_name"), "bananapi,bpi-r4\n").unwrap();
        for dev in ["eth0", "sfp-wan", "sfp-lan", "wan", "lan1", "lan2", "lan3"] {
            fs::create_dir_all(dir2.join(format!("sys/class/net/{dev}"))).unwrap();
        }
        let caps2 = BoardCapabilities::detect(Some(&dir2));
        assert_eq!(caps2.board_id, "bpi-r4");
        let names2: Vec<&str> = caps2.ports.iter().map(|p| p.id.as_str()).collect();
        assert_eq!(names2, vec!["sfp-wan", "wan", "sfp-lan", "lan1", "lan2", "lan3"]);
        assert_eq!(caps2.ports[0].max_mbps, 10000);
        assert_eq!(caps2.ports[1].max_mbps, 1000);
        assert_eq!(caps2.ports[2].max_mbps, 10000);

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&dir2);
    }

    #[test]
    fn x86_64_pure_sysroot_auto_detects_nics_aes_ni_software_flowtable_with_zero_zte_hw() {
        let dir = std::env::temp_dir().join(format!("fa4_snap_x86_64_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);

        // Pure x86_64 Intel N100 soft-router sysroot: NO /proc/device-tree, NO /dev/zx279133-ctl,
        // NO /proc/mtd, NO UBI, NO /sys/class/ieee80211 wireless PHYs.
        fs::create_dir_all(dir.join("sys/devices/virtual/dmi/id")).unwrap();
        fs::create_dir_all(dir.join("sys/firmware/efi")).unwrap();
        fs::create_dir_all(dir.join("tmp/sysinfo")).unwrap();
        fs::create_dir_all(dir.join("proc/net")).unwrap();
        fs::create_dir_all(dir.join("sys/devices/system/cpu/cpu0/cpufreq")).unwrap();
        fs::create_dir_all(dir.join("sys/devices/system/cpu/cpu1")).unwrap();
        fs::create_dir_all(dir.join("sys/devices/system/cpu/cpu2")).unwrap();
        fs::create_dir_all(dir.join("sys/devices/system/cpu/cpu3")).unwrap();
        fs::create_dir_all(dir.join("sys/devices/virtual/net/br-lan")).unwrap();

        fs::write(dir.join("sys/devices/virtual/dmi/id/sys_vendor"), "CWWK\n").unwrap();
        fs::write(
            dir.join("sys/devices/virtual/dmi/id/product_name"),
            "N100 4x2.5G SoftRouter\n",
        )
        .unwrap();
        fs::write(dir.join("tmp/sysinfo/board_name"), "cwwk-n100-4x2-5g\n").unwrap();
        fs::write(
            dir.join("proc/meminfo"),
            "MemTotal:        8192000 kB\nMemAvailable:    7600000 kB\n",
        )
        .unwrap();
        fs::write(
            dir.join("sys/devices/system/cpu/cpu0/cpufreq/cpuinfo_max_freq"),
            "3400000\n",
        )
        .unwrap();
        fs::write(
            dir.join("proc/cpuinfo"),
            "processor\t: 0\nmodel name\t: Intel(R) N100\nflags\t\t: fpu vme sse4_2 aes avx2\n",
        )
        .unwrap();

        // Populate eth0 (2.5G Intel igc) & eth1 (1G Intel e1000e) + non-physical lo/br-lan/wg0
        for (name, carrier, speed, duplex, mac, drv) in [
            ("eth0", "1", "2500", "full", "00:e0:4c:10:00:01", "igc"),
            ("eth1", "1", "1000", "full", "00:e0:4c:10:00:02", "e1000e"),
        ] {
            let nd = dir.join(format!("sys/class/net/{name}"));
            fs::create_dir_all(nd.join("device")).unwrap();
            fs::write(nd.join("type"), "1\n").unwrap();
            fs::write(nd.join("carrier"), format!("{carrier}\n")).unwrap();
            fs::write(nd.join("operstate"), "up\n").unwrap();
            fs::write(nd.join("speed"), format!("{speed}\n")).unwrap();
            fs::write(nd.join("duplex"), format!("{duplex}\n")).unwrap();
            fs::write(nd.join("address"), format!("{mac}\n")).unwrap();
            fs::write(nd.join("device/uevent"), format!("DRIVER={drv}\n")).unwrap();
        }
        for virt in ["lo", "br-lan", "wg0"] {
            let vd = dir.join(format!("sys/class/net/{virt}"));
            fs::create_dir_all(&vd).unwrap();
            fs::write(vd.join("type"), if virt == "lo" { "772\n" } else { "1\n" }).unwrap();
        }
        fs::create_dir_all(dir.join("sys/class/net/br-lan/brif")).unwrap();

        // Software flowtable conntrack entries ([OFFLOAD] only, hw_offload == 0!)
        fs::write(
            dir.join("proc/net/nf_conntrack"),
            "ipv4 2 tcp 6 59 ESTABLISHED src=192.168.1.50 dst=1.1.1.1 sport=40000 dport=443 packets=100 bytes=65536 [OFFLOAD]\n\
             ipv4 2 udp 17 30 src=192.168.1.50 dst=8.8.8.8 sport=53000 dport=53 packets=2 bytes=128\n",
        )
        .unwrap();

        let caps = BoardCapabilities::detect(Some(&dir));
        assert_eq!(caps.board_id, "x86-64-generic");
        assert_eq!(caps.compatible, "x86,generic");
        assert_eq!(caps.model, "CWWK N100 4x2.5G SoftRouter");
        assert_eq!(caps.arch, "x86_64");
        assert_eq!(caps.soc_family, "x86_64");
        assert!(!caps.has_pon);
        assert!(!caps.has_fttr);
        assert!(!caps.has_wifi);
        assert_eq!(caps.npu_backend, "software_flowtable");
        assert_eq!(caps.crypto_backend, "aes_ni");
        assert!(caps.aes_ni);
        assert_eq!(caps.cpu_cores, 4);
        assert_eq!(caps.cpu_opp_max_mhz, 3400);
        assert_eq!(caps.hw_rate_slots_max, 0);
        assert_eq!(caps.flash_topology, FlashTopology::BlockImageEfi);
        assert_eq!(caps.compat_version, "1.0");
        assert!(!caps.nand_read_only_guard);
        assert!(caps.olt_ownership.is_none());
        assert_eq!(caps.discovered_nics.len(), 2);
        assert_eq!(caps.discovered_nics[0].name, "eth0");
        assert_eq!(caps.discovered_nics[0].speed_mbps, 2500);
        assert_eq!(caps.discovered_nics[0].driver, "igc");
        assert_eq!(caps.discovered_nics[1].name, "eth1");
        assert_eq!(caps.discovered_nics[1].speed_mbps, 1000);
        assert_eq!(caps.discovered_nics[1].driver, "e1000e");

        let mut cap_json = JsonWriter::with_capacity(2048);
        caps.write_json(&mut cap_json);
        let cap_str = cap_json.into_string();
        assert!(cap_str.contains(r#""board_id":"x86-64-generic""#), "{cap_str}");
        assert!(cap_str.contains(r#""has_pon":false"#), "{cap_str}");
        assert!(cap_str.contains(r#""has_fttr":false"#), "{cap_str}");
        assert!(cap_str.contains(r#""has_wifi":false"#), "{cap_str}");
        assert!(cap_str.contains(r#""npu_backend":"software_flowtable""#), "{cap_str}");
        assert!(cap_str.contains(r#""crypto_backend":"aes_ni""#), "{cap_str}");
        assert!(cap_str.contains(r#""aes_ni":true"#), "{cap_str}");
        assert!(cap_str.contains(r#""cpu_cores":4"#), "{cap_str}");
        assert!(cap_str.contains(r#""driver":"igc""#), "{cap_str}");

        // TruthSnapshot on x86_64 must stay Healthy when hw_offload==0 & sw_offload>0!
        let snap = TruthSnapshot::collect(Some(&dir), 1, 5000, 1024);
        assert_eq!(snap.conntrack.total, 2);
        assert_eq!(snap.conntrack.hw_offload, 0);
        assert_eq!(snap.conntrack.sw_offload, 1);
        assert_eq!(snap.zcam_capacity, 0);
        assert_eq!(snap.offload_receipt.health, HealthStatus::Healthy);
        assert_eq!(snap.offload_receipt.hw_programmed, HwProgrammed::NotApplicable);
        assert!(snap.offload_receipt.summary.contains("nf_flowtable"));
        let snap_json = snap.to_json(0, snap.sampled_at_ms);
        assert!(snap_json.contains(r#""backend":"software_flowtable""#), "{snap_json}");
        assert!(snap_json.contains(r#""aes_ni":true"#), "{snap_json}");

        // Adding a wireless PHY dynamically flips has_wifi -> true; removing AES flips crypto -> software
        fs::create_dir_all(dir.join("sys/class/ieee80211/phy0")).unwrap();
        fs::write(dir.join("proc/cpuinfo"), "processor\t: 0\nflags\t\t: fpu sse2\n").unwrap();
        let caps2 = BoardCapabilities::detect(Some(&dir));
        assert!(caps2.has_wifi);
        assert!(!caps2.aes_ni);
        assert_eq!(caps2.crypto_backend, "software");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn realtek_taurus_pt1500_wired_only_pt1570_and_tyfca1_full_guards() {
        use std::collections::BTreeMap;
        use crate::http::HttpRequest;

        const TAURUS_MTD: &str = "\
dev:    size   erasesize  name\n\
mtd0: 00200000 00020000 \"boot\"\n\
mtd1: 00040000 00020000 \"env\"\n\
mtd2: 00040000 00020000 \"env2\"\n\
mtd3: 00040000 00020000 \"static_conf\"\n\
mtd4: 0f5c0000 00020000 \"ubi_device\"\n";

        let make_req = |method: &str, path: &str, body: &str| HttpRequest {
            method: method.to_string(),
            target: path.to_string(),
            path: path.to_string(),
            query: String::new(),
            headers: BTreeMap::new(),
            body: body.as_bytes().to_vec(),
        };

        // ---- 1. Youhua PT1500-H10 (wired-only RTL9617C, PE0+PE1 free, 10G-EPON/XG-PON only) ----
        let d_pt1500 =
            std::env::temp_dir().join(format!("fa4_taurus_pt1500_{}", std::process::id()));
        let _ = fs::remove_dir_all(&d_pt1500);
        fs::create_dir_all(d_pt1500.join("proc/device-tree")).unwrap();
        fs::create_dir_all(d_pt1500.join("proc/net")).unwrap();
        fs::create_dir_all(d_pt1500.join("sys/class/net/pon0")).unwrap();
        fs::create_dir_all(d_pt1500.join("etc/config")).unwrap();
        fs::create_dir_all(d_pt1500.join("run/zwrt/tx")).unwrap();
        fs::write(
            d_pt1500.join("proc/device-tree/compatible"),
            b"youhua,pt1500-h10-2p5g\0realtek,rtl9617c\0",
        )
        .unwrap();
        fs::write(d_pt1500.join("proc/mtd"), TAURUS_MTD).unwrap();
        fs::write(
            d_pt1500.join("proc/meminfo"),
            "MemTotal:        498000 kB\nMemAvailable:    380000 kB\n",
        )
        .unwrap();
        fs::write(
            d_pt1500.join("proc/net/nf_conntrack"),
            "ipv4 2 tcp 6 59 ESTABLISHED src=192.168.1.10 dst=1.1.1.1 sport=12345 dport=443 packets=10 bytes=1024 [HW_OFFLOAD]\n",
        )
        .unwrap();
        fs::write(
            d_pt1500.join("etc/config/firewall"),
            "config defaults\n\toption flow_offloading '1'\n\toption flow_offloading_hw '1'\n\toption synflood_protect '1'\n",
        )
        .unwrap();
        fs::write(
            d_pt1500.join("etc/config/network"),
            "config globals 'globals'\n\toption packet_steering '0'\n\n\
             config interface 'wan'\n\toption proto 'pppoe'\n\toption device 'pon0'\n",
        )
        .unwrap();
        fs::write(
            d_pt1500.join("etc/config/dhcp"),
            "config dnsmasq\n\toption cachesize '2000'\n\toption rebind_protection '1'\n",
        )
        .unwrap();

        let cap_pt1500 = BoardCapabilities::detect(Some(&d_pt1500));
        assert_eq!(cap_pt1500.board_id, "pt1500-h10-2p5g");
        assert_eq!(cap_pt1500.compatible, "youhua,pt1500-h10-2p5g");
        assert_eq!(cap_pt1500.soc_family, "realtek_taurus");
        assert_eq!(cap_pt1500.soc_model, "RTL9617C");
        assert_eq!(cap_pt1500.cpu_cores, 4);
        assert_eq!(cap_pt1500.cpu_opp_max_mhz, 1200);
        assert!(!cap_pt1500.is_zte());
        assert!(cap_pt1500.is_realtek_taurus());
        assert!(!cap_pt1500.has_wifi);
        assert_eq!(cap_pt1500.wifi_driver, "none");
        assert_eq!(cap_pt1500.pe_free_for_wired_offload, 2);
        assert_eq!(cap_pt1500.npu_backend, "rtl9617c_pe");
        assert_eq!(cap_pt1500.crypto_backend, "armv8_ce");
        assert!(!cap_pt1500.has_usb);
        assert!(!cap_pt1500.has_fttr);
        assert!(cap_pt1500.has_fxs);
        assert_eq!(cap_pt1500.eth_2p5g_ports, 1);
        assert_eq!(cap_pt1500.eth_1g_ports, 3);
        assert_eq!(cap_pt1500.pon_ifname, "pon0");
        assert_eq!(cap_pt1500.pon_modes, &["xgpon", "10gepon_asym"]);
        assert_eq!(cap_pt1500.flash_topology, FlashTopology::FitblkSingleUbi);
        assert_eq!(cap_pt1500.fit_hard_limit_bytes, TAURUS_FIT_HARD_LIMIT_BYTES);
        assert_eq!(cap_pt1500.board_vid, None);
        assert_eq!(cap_pt1500.usb_wan_d22_reason, "no_external_usb_port");
        assert!(!cap_pt1500.nand_read_only_guard);

        // TruthSnapshot on Taurus must recognize [HW_OFFLOAD] as Healthy without ZCAM
        let snap_pt1500 = TruthSnapshot::collect(Some(&d_pt1500), 1, 5000, 1024);
        assert_eq!(snap_pt1500.offload_receipt.health, HealthStatus::Healthy);
        assert_eq!(snap_pt1500.offload_receipt.hw_programmed, HwProgrammed::True);
        assert_eq!(snap_pt1500.zcam_capacity, 0);
        let snap_json = snap_pt1500.to_json(0, snap_pt1500.sampled_at_ms);
        assert!(snap_json.contains("\"soc_family\":\"realtek_taurus\""));
        assert!(snap_json.contains("\"has_wifi\":false"));
        assert!(snap_json.contains("\"pe_free_for_wired_offload\":2"));
        assert!(snap_json.contains("\"fit_hard_limit_bytes\":50331648"));

        // Wired-only wireless GET endpoints return HTTP 200 Healthy (has_wifi=false, empty arrays)
        for resp in [
            crate::domains_net::handle_wireless_radios_get(Some(&d_pt1500), &cap_pt1500),
            crate::domains_net::handle_wireless_ssids_get(Some(&d_pt1500), &cap_pt1500),
            crate::domains_net::handle_wireless_roaming_get(Some(&d_pt1500), &cap_pt1500),
            crate::domains_net::handle_wireless_mesh_get(Some(&d_pt1500), &cap_pt1500),
            crate::domains_net::handle_wireless_spectrum(Some(&d_pt1500), &cap_pt1500),
        ] {
            assert_eq!(resp.status, 200);
            let body = String::from_utf8_lossy(&resp.body);
            assert!(body.contains("\"has_wifi\":false"), "{body}");
            assert!(body.contains("\"health\":\"Healthy\""), "{body}");
        }

        // Wired-only wireless POST rejected with 409 BOARD_CAPABILITY_UNSUPPORTED (zero UCI writes)
        let post_w = crate::domains_net::handle_wireless_state_post_with_sysroot(
            "radios",
            &make_req("POST", "/api/wireless/radios", r#"{"action":"save"}"#),
            Some(&d_pt1500),
            &d_pt1500.join("run/zwrt/tx"),
            &cap_pt1500,
            "req-pt1500-w",
        );
        assert_eq!(post_w.status, 409);
        assert!(String::from_utf8_lossy(&post_w.body).contains("BOARD_CAPABILITY_UNSUPPORTED"));
        assert!(!d_pt1500.join("etc/config/wireless").exists());

        // Wired-only PON GET reports pon0 + strictly 10G-EPON/XG-PON (NO GPON!)
        let pon_pt1500 = crate::domains_net::handle_wan_pon_get(
            Some(&d_pt1500),
            &d_pt1500.join("run/zwrt/tx"),
            &cap_pt1500,
        );
        assert_eq!(pon_pt1500.status, 200);
        let pon_body_1500 = String::from_utf8_lossy(&pon_pt1500.body);
        assert!(pon_body_1500.contains("\"pon_hardware_present\":true"), "{pon_body_1500}");
        assert!(pon_body_1500.contains("\"device\":\"pon0\""), "{pon_body_1500}");
        assert!(
            pon_body_1500.contains("\"supported_modes\":[\"xgpon\",\"10gepon_asym\"]"),
            "{pon_body_1500}"
        );

        // Non-ZTE NPU endpoint reports flow_op_available=false without opening /dev/zx279133-ctl
        let npu_pt1500 = crate::domains_ops::npu::get(Some(&d_pt1500), &cap_pt1500);
        assert_eq!(npu_pt1500.status, 200);
        assert!(String::from_utf8_lossy(&npu_pt1500.body).contains("\"flow_op_available\":false"));

        // Setup wizard audit & optimize skip Wi-Fi checks/steps on wired-only PT1500
        let audit_1500 = crate::setup_wizard::handle_setup_audit(Some(&d_pt1500), &cap_pt1500);
        assert_eq!(audit_1500.status, 200);
        let audit_body_1500 = String::from_utf8_lossy(&audit_1500.body);
        assert!(!audit_body_1500.contains("\"id\":\"wifi_5g_bw\""), "{audit_body_1500}");
        assert!(!audit_body_1500.contains("\"id\":\"wifi_mlo_woe\""), "{audit_body_1500}");

        let opt_1500 = crate::setup_wizard::handle_setup_optimize(
            &make_req(
                "POST",
                "/api/system/setup/optimize",
                r#"{"profile":"balanced","wifi_optimize":true}"#,
            ),
            Some(&d_pt1500),
            &d_pt1500.join("run/zwrt/tx"),
            &cap_pt1500,
            "req-opt-1500",
        );
        assert_eq!(opt_1500.status, 200);
        let opt_body = String::from_utf8_lossy(&opt_1500.body);
        assert!(opt_body.contains("纯有线机型"), "{opt_body}");

        // OTA apply guard accepts *-sysupgrade.itb and rejects *-recovery.itb on FitblkSingleUbi
        let ota_ok = crate::backend::handle_ota_apply_guard(
            &make_req(
                "POST",
                "/api/system/ota",
                r#"{"filename":"ferroos-6.1.1-pt1500-sysupgrade.itb","board":"youhua,pt1500-h10-2p5g","compat_version":"1.0"}"#,
            ),
            Some(&d_pt1500),
            &cap_pt1500,
            "ota-ok",
        );
        assert_eq!(ota_ok.status, 202, "{}", String::from_utf8_lossy(&ota_ok.body));
        let ota_rec = crate::backend::handle_ota_apply_guard(
            &make_req(
                "POST",
                "/api/system/ota",
                r#"{"filename":"ferroos-6.1.1-pt1500-recovery.itb","board":"youhua,pt1500-h10-2p5g","compat_version":"1.0"}"#,
            ),
            Some(&d_pt1500),
            &cap_pt1500,
            "ota-rec",
        );
        assert_eq!(ota_rec.status, 409);

        // PT1500-H01 sibling (no FXS)
        fs::write(
            d_pt1500.join("proc/device-tree/compatible"),
            b"youhua,pt1500-h01-2p5g\0realtek,rtl9617c\0",
        )
        .unwrap();
        let cap_h01 = BoardCapabilities::detect(Some(&d_pt1500));
        assert_eq!(cap_h01.board_id, "pt1500-h01-2p5g");
        assert!(!cap_h01.has_wifi && !cap_h01.has_fxs && cap_h01.pe_free_for_wired_offload == 2);

        let _ = fs::remove_dir_all(&d_pt1500);

        // ---- 2. Youhua PT1570-H10-CT / CU / R10 (Wi-Fi 6 rtw89 + WFO + USB 3.0) ----
        let d_pt1570 =
            std::env::temp_dir().join(format!("fa4_taurus_pt1570_{}", std::process::id()));
        let _ = fs::remove_dir_all(&d_pt1570);
        fs::create_dir_all(d_pt1570.join("proc/device-tree")).unwrap();
        fs::create_dir_all(d_pt1570.join("etc/config")).unwrap();
        fs::create_dir_all(d_pt1570.join("run/zwrt/tx")).unwrap();
        fs::write(
            d_pt1570.join("proc/device-tree/compatible"),
            b"youhua,pt1570-h10-ct-2p5g\0realtek,rtl9617c\0",
        )
        .unwrap();
        fs::write(d_pt1570.join("proc/mtd"), TAURUS_MTD).unwrap();
        fs::write(
            d_pt1570.join("etc/config/wireless"),
            "config wifi-device 'radio0'\n\toption type 'mac80211'\n\toption band '5g'\n\toption channel '36'\n",
        )
        .unwrap();

        let cap_1570 = BoardCapabilities::detect(Some(&d_pt1570));
        assert_eq!(cap_1570.board_id, "pt1570-h10-ct-2p5g");
        assert!(cap_1570.has_wifi);
        assert_eq!(cap_1570.wifi_driver, "rtw89");
        assert!(cap_1570.wifi_wfo_supported);
        assert!(!cap_1570.wifi_mlo_supported);
        assert!(cap_1570.has_usb);
        assert!(cap_1570.has_fxs);
        assert_eq!(cap_1570.pon_modes, &["xgpon", "10gepon_asym"]);
        assert_eq!(cap_1570.eth_2p5g_ports, 1);
        assert_eq!(cap_1570.eth_1g_ports, 3);

        // Wireless radios GET defaults to HE80 and mlo_capable=false on Wi-Fi 6 rtw89
        let rad_1570 = crate::domains_net::handle_wireless_radios_get(Some(&d_pt1570), &cap_1570);
        assert_eq!(rad_1570.status, 200);
        let rad_body = String::from_utf8_lossy(&rad_1570.body);
        assert!(rad_body.contains("\"htmode\":\"HE80\""), "{rad_body}");
        assert!(rad_body.contains("\"mlo_capable\":false"), "{rad_body}");

        // set_mlo and set_mru rejected on rtw89 Wi-Fi 6 boards
        for action_body in [r#"{"action":"set_mlo","enabled":true}"#, r#"{"action":"set_mru","enabled":true}"#] {
            let r = crate::domains_net::handle_wireless_state_post_with_sysroot(
                "radios",
                &make_req("POST", "/api/wireless/radios", action_body),
                Some(&d_pt1570),
                &d_pt1570.join("run/zwrt/tx"),
                &cap_1570,
                "req-rtw89-mlo",
            );
            assert_eq!(r.status, 400, "must reject {action_body} on rtw89");
        }

        // PT1570-H10-CU & PT1570-R10-4GE siblings
        fs::write(
            d_pt1570.join("proc/device-tree/compatible"),
            b"youhua,pt1570-h10-cu-2p5g\0realtek,rtl9617c\0",
        )
        .unwrap();
        assert_eq!(BoardCapabilities::detect(Some(&d_pt1570)).board_id, "pt1570-h10-cu-2p5g");
        fs::write(
            d_pt1570.join("proc/device-tree/compatible"),
            b"youhua,pt1570-r10-4ge\0youhua,pt1570-r10\0realtek,rtl9617c\0",
        )
        .unwrap();
        let cap_r10 = BoardCapabilities::detect(Some(&d_pt1570));
        assert_eq!(cap_r10.board_id, "pt1570-r10-4ge");
        assert_eq!((cap_r10.eth_2p5g_ports, cap_r10.eth_1g_ports), (0, 4));
        let _ = fs::remove_dir_all(&d_pt1570);

        // ---- 3. Tianyi TYFCA1 2.5G (RTL9607DM GPON/EPON, 1x2.5G + 1x1G, 1050 MHz ceiling) ----
        let d_tyfca1 =
            std::env::temp_dir().join(format!("fa4_taurus_tyfca1_{}", std::process::id()));
        let _ = fs::remove_dir_all(&d_tyfca1);
        fs::create_dir_all(d_tyfca1.join("proc/device-tree")).unwrap();
        fs::create_dir_all(d_tyfca1.join("sys/class/net/pon0")).unwrap();
        fs::create_dir_all(d_tyfca1.join("etc/config")).unwrap();
        fs::create_dir_all(d_tyfca1.join("run/zwrt/tx")).unwrap();
        fs::write(
            d_tyfca1.join("proc/device-tree/compatible"),
            b"tianyi,tyfca1-2p5g\0realtek,rtl9617c\0",
        )
        .unwrap();
        fs::write(d_tyfca1.join("proc/mtd"), TAURUS_MTD).unwrap();

        let cap_tyfca1 = BoardCapabilities::detect(Some(&d_tyfca1));
        assert_eq!(cap_tyfca1.board_id, "tyfca1-2p5g");
        assert_eq!(cap_tyfca1.soc_model, "RTL9607DM");
        assert_eq!(cap_tyfca1.cpu_cores, 4);
        assert_eq!(cap_tyfca1.cpu_opp_max_mhz, 1050);
        assert!(cap_tyfca1.has_wifi && cap_tyfca1.wifi_wfo_supported && !cap_tyfca1.wifi_mlo_supported);
        assert_eq!(cap_tyfca1.wifi_driver, "rtw89");
        assert!(!cap_tyfca1.has_usb && !cap_tyfca1.has_fxs && !cap_tyfca1.has_fttr);
        assert_eq!(cap_tyfca1.eth_2p5g_ports, 1);
        assert_eq!(cap_tyfca1.eth_1g_ports, 1);
        assert_eq!(cap_tyfca1.lan_ifnames, &["lan1", "lan2"]);
        assert_eq!(cap_tyfca1.pon_modes, &["gpon", "epon"]);

        // PON GET on TYFCA1 defaults to GPON and advertises strictly ["gpon", "epon"]
        let pon_tyfca1 = crate::domains_net::handle_wan_pon_get(
            Some(&d_tyfca1),
            &d_tyfca1.join("run/zwrt/tx"),
            &cap_tyfca1,
        );
        assert_eq!(pon_tyfca1.status, 200);
        let pon_body_tyfca1 = String::from_utf8_lossy(&pon_tyfca1.body);
        assert!(pon_body_tyfca1.contains("\"mode\":\"gpon\""), "{pon_body_tyfca1}");
        assert!(
            pon_body_tyfca1.contains("\"supported_modes\":[\"gpon\",\"epon\"]"),
            "{pon_body_tyfca1}"
        );

        // System general GET/POST strictly enforces TYFCA1 1050 MHz ceiling (rejects 1100/1200 MHz!)
        let gen_tyfca1 =
            crate::domains_ops::handle_system_general_get(Some(&d_tyfca1), &cap_tyfca1);
        assert_eq!(gen_tyfca1.status, 200);
        let gen_body = String::from_utf8_lossy(&gen_tyfca1.body);
        assert!(gen_body.contains("\"cpu_opp_max_mhz\":1050"), "{gen_body}");
        assert!(gen_body.contains("\"safe_max_khz\":1050000"), "{gen_body}");

        let cf_reject = crate::domains_ops::handle_system_general_post(
            &make_req(
                "POST",
                "/api/system/general",
                r#"{"action":"set_cpufreq","governor":"performance","min_freq_khz":400000,"max_freq_khz":1100000}"#,
            ),
            &d_tyfca1.join("run/zwrt/tx"),
            &cap_tyfca1,
            "cf-1100",
        );
        assert_eq!(cf_reject.status, 400);
        assert!(String::from_utf8_lossy(&cf_reject.body).contains("1050 MHz"));

        let cf_ok = crate::domains_ops::handle_system_general_post(
            &make_req(
                "POST",
                "/api/system/general",
                r#"{"action":"set_cpufreq","governor":"performance","min_freq_khz":400000,"max_freq_khz":1050000}"#,
            ),
            &d_tyfca1.join("run/zwrt/tx"),
            &cap_tyfca1,
            "cf-1050",
        );
        assert_eq!(cf_ok.status, 200);

        let _ = fs::remove_dir_all(&d_tyfca1);
    }

    #[test]
    fn detects_tyfza1_fpga_and_asic_board_capabilities_and_truth_snapshot() {
        let mtd = "dev:    size   erasesize  name\n\
             mtd0: 00200000 00020000 \"boot\"\n\
             mtd1: 00040000 00020000 \"env\"\n\
             mtd2: 00040000 00020000 \"env2\"\n\
             mtd3: 00040000 00020000 \"static_conf\"\n\
             mtd4: 0f5c0000 00020000 \"ubi_device\"\n";

        for (tag, compat_bytes, exp_id, exp_compat, exp_model, exp_fttr_backend) in [
            (
                "tyfza1-ct-alias",
                b"chinatelecom,tyfza1-2p5g\0realtek,rtl9617c\0".as_slice(),
                "tyfza1-2p5g",
                "tianyi,tyfza1-2p5g",
                "Tianyi TYFZA1 2.5G (RTL9617C)",
                "cane_fpga",
            ),
            (
                "tyfza1-generic-alias",
                b"tianyi,tyfza1\0realtek,rtl9617c\0".as_slice(),
                "tyfza1-2p5g",
                "tianyi,tyfza1-2p5g",
                "Tianyi TYFZA1 2.5G (RTL9617C)",
                "cane_fpga",
            ),
            (
                "tyfza1-fpga",
                b"tianyi,tyfza1-2p5g\0realtek,rtl9617c\0".as_slice(),
                "tyfza1-2p5g",
                "tianyi,tyfza1-2p5g",
                "Tianyi TYFZA1 2.5G (RTL9617C)",
                "cane_fpga",
            ),
            (
                "tyfza1-asic",
                b"tianyi,tyfza1-2p5g-asic\0realtek,rtl9617c\0".as_slice(),
                "tyfza1-2p5g-asic",
                "tianyi,tyfza1-2p5g-asic",
                "Tianyi TYFZA1 2.5G ASIC (RTL9617C)",
                "umm1001m_asic",
            ),
        ] {
            let dir = std::env::temp_dir().join(format!(
                "fa4_snap_{tag}_{}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(dir.join("proc/device-tree")).unwrap();
            fs::create_dir_all(dir.join("proc/net")).unwrap();
            fs::write(dir.join("proc/device-tree/compatible"), compat_bytes).unwrap();
            fs::write(dir.join("proc/mtd"), mtd).unwrap();
            fs::write(
                dir.join("proc/meminfo"),
                "MemTotal:        497664 kB\nMemAvailable:    389120 kB\n",
            )
            .unwrap();
            fs::write(
                dir.join("proc/net/nf_conntrack"),
                "ipv4 2 tcp 6 120 ESTABLISHED src=192.168.1.10 dst=1.1.1.1 sport=50000 dport=443 packets=20 bytes=2048 [HW_OFFLOAD]\n",
            )
            .unwrap();

            let caps = BoardCapabilities::detect(Some(&dir));
            assert_eq!(caps.board_id, exp_id);
            assert_eq!(caps.compatible, exp_compat);
            assert_eq!(caps.model, exp_model);
            assert_eq!(caps.soc_family, "realtek_taurus");
            assert_eq!(caps.target, "taurus/generic");
            assert_eq!(caps.cpu_cores, 4);
            assert_eq!(caps.cpu_opp_max_mhz, 1200);
            assert_eq!(caps.ram_mib, 512);
            assert_eq!(caps.flash_mib, 256);
            assert_eq!(caps.compat_version, "1.0");
            assert_eq!(caps.flash_topology, FlashTopology::FitblkSingleUbi);
            assert!(!caps.supports_automatic_slot_rollback);
            assert_eq!(caps.kernel_partition_bytes, TAURUS_KERNEL_IMAGE_LIMIT_BYTES);
            assert_eq!(caps.fit_hard_limit_bytes, TAURUS_FIT_HARD_LIMIT_BYTES);
            assert!(caps.has_pon);
            assert_eq!(caps.pon_modes, &["xgpon", "10gepon_asym"]);
            assert!(!caps.pon_supports_gpon, "TYFZA1 BOSA must not advertise GPON");
            assert!(caps.has_fttr);
            assert_eq!(caps.fttr_backend, exp_fttr_backend);
            assert!(caps.has_wifi);
            assert_eq!(caps.wifi_driver, "rtw89");
            assert_eq!(caps.wifi_offload, "rtl9617c_wfo");
            assert!(caps.has_usb);
            assert!(caps.has_fxs);
            assert_eq!(caps.npu_backend, "rtl9617c_pe");
            assert_eq!(caps.crypto_backend, "armv8_ce");
            assert!(!caps.nand_read_only_guard);
            assert_eq!(caps.ports.len(), 6);
            assert_eq!(caps.ports[0].id, "pon0");
            assert_eq!(caps.ports[1].id, "lan1");
            assert_eq!(caps.ports[1].max_mbps, 2500);
            assert_eq!(caps.ports[5].id, "fttr0");
            assert_eq!(caps.ports[5].max_mbps, 2500);

            let snap = TruthSnapshot::collect(Some(&dir), 1, 5000, 1024);
            assert_eq!(snap.zcam_ready, None);
            assert_eq!(snap.zcam_capacity, 0);
            assert!(!snap.l2br.present);
            assert_eq!(snap.conntrack.hw_offload, 1);
            assert_eq!(snap.hw_offload_pct, Some(100.0));
            let json = snap.to_json(0, snap.sampled_at_ms);
            assert!(json.contains("\"soc_family\":\"realtek_taurus\""), "{json}");
            assert!(json.contains("\"npu_backend\":\"rtl9617c_pe\""), "{json}");
            assert!(json.contains("\"crypto_backend\":\"armv8_ce\""), "{json}");
            assert!(json.contains("\"wifi_driver\":\"rtw89\""), "{json}");
            assert!(json.contains("\"pon_supports_gpon\":false"), "{json}");
            assert!(json.contains("\"flash_topology\":\"fitblk_single_ubi\""), "{json}");
            assert!(json.contains("\"fit_hard_limit_bytes\":50331648"), "{json}");
            assert!(json.contains("\"backend\":\"rtl9617c_pe\""), "{json}");

            let _ = fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn gl_mt6000_flint2_full_platform_profile_wed_wifi6_and_non_zte_guards() {
        let dir = std::env::temp_dir().join(format!("fa4_snap_mt6000_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("proc/device-tree")).unwrap();
        fs::create_dir_all(dir.join("proc/net")).unwrap();
        fs::create_dir_all(dir.join("etc/config")).unwrap();
        fs::create_dir_all(dir.join("run/zwrt/tx")).unwrap();
        fs::create_dir_all(dir.join("sys/kernel/debug/ppe0")).unwrap();
        fs::create_dir_all(dir.join("sys/kernel/debug/wed0")).unwrap();
        fs::create_dir_all(dir.join("sys/module/mt7915e/parameters")).unwrap();
        fs::create_dir_all(dir.join("sys/devices/system/cpu/cpufreq/policy0")).unwrap();
        for c in 0..4 {
            fs::create_dir_all(dir.join(format!("sys/devices/system/cpu/cpu{c}"))).unwrap();
        }
        for (ifn, speed, up) in [
            ("eth0", 2500, 1),
            ("eth1", 2500, 1),
            ("lan1", 2500, 1),
            ("lan2", 1000, 1),
            ("lan3", 1000, 0),
            ("lan4", 1000, 0),
            ("lan5", 1000, 1),
        ] {
            let p = dir.join(format!("sys/class/net/{ifn}/statistics"));
            fs::create_dir_all(&p).unwrap();
            fs::write(dir.join(format!("sys/class/net/{ifn}/carrier")), format!("{up}\n")).unwrap();
            fs::write(dir.join(format!("sys/class/net/{ifn}/speed")), format!("{speed}\n")).unwrap();
            fs::write(dir.join(format!("sys/class/net/{ifn}/duplex")), "full\n").unwrap();
            fs::write(p.join("rx_bytes"), "4096\n").unwrap();
            fs::write(p.join("tx_bytes"), "8192\n").unwrap();
        }
        fs::write(
            dir.join("proc/device-tree/compatible"),
            b"glinet,gl-mt6000\0mediatek,mt7986a\0",
        )
        .unwrap();
        fs::write(
            dir.join("proc/meminfo"),
            "MemTotal:       1048576 kB\nMemAvailable:    820000 kB\n",
        )
        .unwrap();
        fs::write(
            dir.join("sys/devices/system/cpu/cpufreq/policy0/cpuinfo_max_freq"),
            "2000000\n",
        )
        .unwrap();
        fs::write(
            dir.join("sys/devices/system/cpu/cpufreq/policy0/scaling_cur_freq"),
            "2000000\n",
        )
        .unwrap();
        fs::write(dir.join("sys/module/mt7915e/parameters/wed_enable"), "Y\n").unwrap();
        fs::write(
            dir.join("sys/kernel/debug/ppe0/bind"),
            "# Index\n00010 BND IPv4 192.168.8.10:51234 -> 1.1.1.1:443\n00011 BND IPv4 192.168.8.11:51235 -> 8.8.8.8:443\n",
        )
        .unwrap();
        fs::write(dir.join("sys/kernel/debug/wed0/txinfo"), "tx_packets=120000\n").unwrap();
        fs::write(dir.join("sys/kernel/debug/wed0/rxinfo"), "rx_packets=95000\n").unwrap();
        fs::write(
            dir.join("proc/crypto"),
            "name         : rfc4106(gcm(aes))\n\
             driver       : safexcel-authenc-hmac-sha256-cbc-aes\n\
             selftest     : passed\n\n\
             name         : gcm(aes)\n\
             driver       : gcm-aes-ce\n\
             selftest     : passed\n",
        )
        .unwrap();
        fs::write(
            dir.join("proc/net/nf_conntrack"),
            "ipv4 2 tcp 6 59 ESTABLISHED src=192.168.8.10 dst=1.1.1.1 sport=51234 dport=443 [HW_OFFLOAD]\n",
        )
        .unwrap();
        fs::write(
            dir.join("etc/config/system"),
            "config system\n\toption hostname 'Flint2'\n\toption compat_version '1.0'\n",
        )
        .unwrap();
        fs::write(
            dir.join("etc/config/firewall"),
            "config defaults\n\toption flow_offloading '1'\n\toption flow_offloading_hw '1'\n",
        )
        .unwrap();
        fs::write(
            dir.join("etc/config/wireless"),
            "config wifi-device 'radio0'\n\toption type 'mac80211'\n\toption band '2g'\n\toption channel '6'\n\n\
             config wifi-device 'radio1'\n\toption type 'mac80211'\n\toption band '5g'\n\toption channel '36'\n\toption htmode 'HE160'\n",
        )
        .unwrap();

        let board = BoardCapabilities::detect(Some(&dir));
        assert_eq!(board.board_id, "gl-mt6000");
        assert_eq!(board.compatible, "glinet,gl-mt6000");
        assert_eq!(board.soc_family, "mtk_filogic");
        assert_eq!(board.target, "mediatek/filogic");
        assert_eq!(board.compat_version, "1.0");
        assert_eq!(board.flash_topology, FlashTopology::EmmcGpt);
        assert!(!board.has_pon);
        assert!(!board.has_fttr);
        assert!(board.has_wifi);
        assert!(!board.wifi_mlo_supported);
        assert_eq!(board.wifi_driver, "mt7915e");
        assert_eq!(board.npu_backend, "mtk_wed");
        assert_eq!(board.crypto_backend, "armv8_ce");
        assert_eq!(board.cpu_cores, 4);
        assert_eq!(board.cpu_opp_max_mhz, 2000);
        assert!((board.non_cma_ram_mib - 1024.0).abs() < 0.5);
        assert_eq!(board.ports.len(), 6);
        assert!(!board.ports.iter().any(|p| p.id == "eth0"));
        assert_eq!(board.ports.iter().filter(|p| p.max_mbps == 2500).count(), 2);
        assert_eq!(board.ports.iter().filter(|p| p.max_mbps == 1000).count(), 4);

        let snap = TruthSnapshot::collect(Some(&dir), 1, 5000, 1024);
        assert_eq!(snap.offload_receipt.health, HealthStatus::Healthy);
        assert_eq!(snap.offload_receipt.hw_programmed, HwProgrammed::True);
        assert!(snap.mtk_wed.ppe_present);
        assert_eq!(snap.mtk_wed.ppe_bind_entries, 2);
        assert!(snap.mtk_wed.wed_enabled);
        assert_eq!(snap.mtk_wed.wed_tx_packets, 120_000);
        assert_eq!(snap.mtk_wed.wed_rx_packets, 95_000);
        let js = snap.to_json(0, snap.sampled_at_ms);
        assert!(js.contains(r#""board_id":"gl-mt6000""#), "{js}");
        assert!(js.contains(r#""flash_topology":"emmc_gpt""#), "{js}");
        assert!(js.contains(r#""wifi_driver":"mt7915e""#), "{js}");
        assert!(js.contains(r#""npu_backend":"mtk_wed""#), "{js}");
        assert!(js.contains(r#""crypto_backend":"armv8_ce""#), "{js}");

        let ports = crate::live_hw::collect_sysfs_ports(Some(&dir), &board);
        assert_eq!(ports.len(), 6);
        assert_eq!(ports[0].name, "eth1");
        assert_eq!(ports[0].cap, "2.5G");
        assert_eq!(ports[1].name, "lan1");
        assert_eq!(ports[1].cap, "2.5G");

        let make_post = |path: &str, body: &str| crate::http::HttpRequest {
            method: "POST".into(),
            target: path.into(),
            path: path.into(),
            query: String::new(),
            headers: std::collections::BTreeMap::new(),
            body: body.as_bytes().to_vec(),
        };
        let tx_dir = dir.join("run/zwrt/tx");
        let pon_set = crate::domains_net::handle_wan_pon_set_with_sysroot(
            &make_post("/api/wan/pon", r#"{"enabled":true}"#),
            Some(&dir),
            &tx_dir,
            &board,
            "req-pon",
        );
        assert_eq!(pon_set.status, 400);

        let radios_get = crate::domains_net::handle_wireless_radios_get(Some(&dir), &board);
        assert_eq!(radios_get.status, 200);
        let radios_body = String::from_utf8(radios_get.body).unwrap();
        assert!(radios_body.contains(r#""htmode":"HE20""#), "{radios_body}");
        assert!(radios_body.contains(r#""htmode":"HE160""#), "{radios_body}");
        assert!(radios_body.contains(r#""mlo_capable":false"#), "{radios_body}");

        for bad_body in [
            r#"{"action":"set_mlo","enabled":true}"#,
            r#"{"action":"set_mru","enabled":true}"#,
            r#"{"name":"radio1","htmode":"EHT80","channel":"36"}"#,
        ] {
            let resp = crate::domains_net::handle_wireless_state_post_with_sysroot(
                "radios",
                &make_post("/api/wireless/radios", bad_body),
                Some(&dir),
                &tx_dir,
                &board,
                "req-w6",
            );
            assert_eq!(resp.status, 400, "expected 400 for {bad_body}");
        }

        let npu_resp = crate::domains_ops::npu::get(Some(&dir), &board);
        assert_eq!(npu_resp.status, 200);
        let npu_body = String::from_utf8(npu_resp.body).unwrap();
        assert!(npu_body.contains(r#""npu_backend":"mtk_wed""#), "{npu_body}");
        assert!(npu_body.contains(r#""flow_op_available":false"#), "{npu_body}");
        assert!(npu_body.contains(r#""ppe_bind_entries":2"#), "{npu_body}");

        let sys_resp = crate::domains_ops::handle_system_general_get(Some(&dir), &board);
        assert_eq!(sys_resp.status, 200);
        let sys_body = String::from_utf8(sys_resp.body).unwrap();
        assert!(sys_body.contains(r#""cpu_opp_max_mhz":2000"#), "{sys_body}");
        assert!(sys_body.contains(r#""safe_max_khz":2000000"#), "{sys_body}");

        let flush_resp = crate::backend::handle_wan_flush(
            &make_post("/api/wan/flush", r#"{"logical_wan":"wan"}"#),
            Some(&dir),
            &board,
            "req-flush",
        );
        assert_eq!(flush_resp.status, 200);
        assert!(String::from_utf8(flush_resp.body)
            .unwrap()
            .contains(r#""convergence":"not_applicable""#));

        let ota_ok = crate::backend::handle_ota_apply_guard(
            &make_post(
                "/api/ota/apply",
                r#"{"filename":"ferroos-mediatek-filogic-glinet_gl-mt6000-squashfs-sysupgrade.bin","board":"glinet,gl-mt6000","compat_version":"1.0"}"#,
            ),
            Some(&dir),
            &board,
            "req-ota-ok",
        );
        assert_eq!(ota_ok.status, 202);

        let ota_factory = crate::backend::handle_ota_apply_guard(
            &make_post(
                "/api/ota/apply",
                r#"{"filename":"openwrt-mediatek-filogic-glinet_gl-mt6000-squashfs-factory.bin","board":"glinet,gl-mt6000","compat_version":"1.0"}"#,
            ),
            Some(&dir),
            &board,
            "req-ota-bad",
        );
        assert_eq!(ota_factory.status, 409);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn redmi_ax6000_ubootmod_full_platform_profile_4x1g_fit_ota_and_guards() {
        let dir = std::env::temp_dir().join(format!("fa4_snap_ax6000_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("proc/device-tree")).unwrap();
        fs::create_dir_all(dir.join("proc/net")).unwrap();
        fs::create_dir_all(dir.join("etc/config")).unwrap();
        fs::create_dir_all(dir.join("sys/module/mt7915e/parameters")).unwrap();
        for c in 0..4 {
            fs::create_dir_all(dir.join(format!("sys/devices/system/cpu/cpu{c}"))).unwrap();
        }
        for (ifn, speed, up) in [
            ("eth0", 2500, 1),
            ("wan", 1000, 1),
            ("lan2", 1000, 1),
            ("lan3", 1000, 0),
            ("lan4", 1000, 1),
        ] {
            let p = dir.join(format!("sys/class/net/{ifn}/statistics"));
            fs::create_dir_all(&p).unwrap();
            fs::write(dir.join(format!("sys/class/net/{ifn}/carrier")), format!("{up}\n")).unwrap();
            fs::write(dir.join(format!("sys/class/net/{ifn}/speed")), format!("{speed}\n")).unwrap();
            fs::write(dir.join(format!("sys/class/net/{ifn}/duplex")), "full\n").unwrap();
            fs::write(p.join("rx_bytes"), "2048\n").unwrap();
            fs::write(p.join("tx_bytes"), "1024\n").unwrap();
        }
        fs::write(
            dir.join("proc/device-tree/compatible"),
            b"xiaomi,redmi-router-ax6000-ubootmod\0mediatek,mt7986a\0",
        )
        .unwrap();
        fs::write(
            dir.join("proc/mtd"),
            "dev:    size   erasesize  name\n\
             mtd0: 00100000 00020000 \"BL2\"\n\
             mtd1: 00040000 00020000 \"Nvram\"\n\
             mtd2: 00040000 00020000 \"Bdata\"\n\
             mtd3: 00200000 00020000 \"Factory\"\n\
             mtd4: 00200000 00020000 \"FIP\"\n\
             mtd5: 07a80000 00020000 \"ubi\"\n",
        )
        .unwrap();
        fs::write(
            dir.join("proc/meminfo"),
            "MemTotal:        524288 kB\nMemAvailable:    390000 kB\n",
        )
        .unwrap();
        fs::write(dir.join("sys/module/mt7915e/parameters/wed_enable"), "Y\n").unwrap();
        fs::write(
            dir.join("proc/net/nf_conntrack"),
            "ipv4 2 tcp 6 59 ESTABLISHED src=192.168.1.50 dst=1.1.1.1 sport=51234 dport=443 [OFFLOAD]\n",
        )
        .unwrap();

        let board = BoardCapabilities::detect(Some(&dir));
        assert_eq!(board.board_id, "redmi-ax6000-ubootmod");
        assert_eq!(board.compatible, "xiaomi,redmi-router-ax6000-ubootmod");
        assert_eq!(board.soc_family, "mtk_filogic");
        assert_eq!(board.compat_version, "1.0");
        assert_eq!(board.flash_topology, FlashTopology::FitSysupgrade);
        assert!(!board.has_pon);
        assert!(!board.has_fttr);
        assert!(board.has_wifi);
        assert!(!board.wifi_mlo_supported);
        assert_eq!(board.wifi_driver, "mt7915e");
        assert_eq!(board.npu_backend, "mtk_wed");
        assert_eq!(board.crypto_backend, "armv8_ce");
        assert_eq!(board.cpu_cores, 4);
        assert_eq!(board.cpu_opp_max_mhz, 2000);
        assert!((board.non_cma_ram_mib - 512.0).abs() < 0.5);
        assert_eq!(board.ports.len(), 4);
        assert!(board.ports.iter().all(|p| p.max_mbps == 1000));
        assert!(!board.ports.iter().any(|p| p.id == "eth0" || p.id == "lan1"));

        let ports = crate::live_hw::collect_sysfs_ports(Some(&dir), &board);
        assert_eq!(ports.len(), 4);
        assert_eq!(ports[0].name, "wan");
        assert_eq!(ports[0].cap, "1G");

        let snap = TruthSnapshot::collect(Some(&dir), 1, 5000, 1024);
        assert_eq!(snap.offload_receipt.health, HealthStatus::Degraded);
        assert_eq!(snap.offload_receipt.hw_programmed, HwProgrammed::False);

        let make_post = |path: &str, body: &str| crate::http::HttpRequest {
            method: "POST".into(),
            target: path.into(),
            path: path.into(),
            query: String::new(),
            headers: std::collections::BTreeMap::new(),
            body: body.as_bytes().to_vec(),
        };
        let ota_ok = crate::backend::handle_ota_apply_guard(
            &make_post(
                "/api/ota/apply",
                r#"{"filename":"ferroos-mediatek-filogic-xiaomi_redmi-router-ax6000-ubootmod-squashfs-sysupgrade.itb","board":"xiaomi,redmi-router-ax6000-ubootmod","compat_version":"1.0"}"#,
            ),
            Some(&dir),
            &board,
            "req-ax-ok",
        );
        assert_eq!(ota_ok.status, 202);

        for bad in [
            "openwrt-mediatek-filogic-xiaomi_redmi-router-ax6000-ubootmod-initramfs-recovery.itb",
            "openwrt-mediatek-filogic-xiaomi_redmi-router-ax6000-stock-squashfs-sysupgrade.bin",
        ] {
            let body = format!(
                r#"{{"filename":"{bad}","board":"xiaomi,redmi-router-ax6000-ubootmod","compat_version":"1.0"}}"#
            );
            let resp = crate::backend::handle_ota_apply_guard(
                &make_post("/api/ota/apply", &body),
                Some(&dir),
                &board,
                "req-ax-bad",
            );
            assert_eq!(resp.status, 409, "expected 409 for {bad}");
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn zenwifi_bt8_stock_and_ubootmod_capabilities_mtk_wed_ports_and_guards() {
        let dir = std::env::temp_dir().join(format!("fa4_snap_bt8_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        for sub in [
            "proc/device-tree",
            "proc/net",
            "sys/devices/system/cpu/cpu0",
            "sys/devices/system/cpu/cpu1",
            "sys/devices/system/cpu/cpu2",
            "sys/class/net/eth0",
            "sys/class/net/wan/statistics",
            "sys/class/net/lan3/statistics",
            "sys/class/net/lan1/statistics",
            "sys/class/net/lan2/statistics",
            "sys/kernel/debug/ppe0",
            "sys/kernel/debug/wed0",
            "sys/module/mt7996e/parameters",
            "etc/config",
            "run/zwrt/tx",
        ] {
            fs::create_dir_all(dir.join(sub)).unwrap();
        }
        fs::create_dir_all(dir.join("sys/class/net/lan1/lower_eth0")).unwrap();
        fs::write(
            dir.join("proc/device-tree/compatible"),
            b"asus,zenwifi-bt8\0mediatek,mt7988a\0",
        )
        .unwrap();
        fs::write(
            dir.join("proc/mtd"),
            "dev:    size   erasesize  name\n\
             mtd0: 00400000 00020000 \"Bootloader\"\n\
             mtd1: 07c00000 00020000 \"UBI_DEV\"\n",
        )
        .unwrap();
        fs::write(
            dir.join("proc/meminfo"),
            "MemTotal:        1015808 kB\nMemAvailable:     810000 kB\n",
        )
        .unwrap();
        fs::write(
            dir.join("proc/crypto"),
            "name         : gcm(aes)\n\
             driver       : gcm-aes-ce\n\
             selftest     : passed\n",
        )
        .unwrap();
        fs::write(
            dir.join("sys/kernel/debug/ppe0/bind"),
            "00001 BND IPv4 5T orig=192.168.1.10:51234->1.1.1.1:443\n\
             00002 BND IPv4 5T orig=192.168.1.11:51235->8.8.8.8:443\n",
        )
        .unwrap();
        fs::write(
            dir.join("sys/kernel/debug/wed0/txinfo"),
            "WED_TX_MIB: tx_cnt=12345\n",
        )
        .unwrap();
        fs::write(
            dir.join("sys/module/mt7996e/parameters/wed_enable"),
            "Y\n",
        )
        .unwrap();
        fs::write(
            dir.join("proc/net/nf_conntrack"),
            "ipv4 2 tcp 6 59 ESTABLISHED src=192.168.1.10 dst=1.1.1.1 sport=51234 dport=443 [HW_OFFLOAD]\n\
             ipv4 2 tcp 6 59 ESTABLISHED src=192.168.1.11 dst=8.8.8.8 sport=51235 dport=443 [HW_OFFLOAD]\n",
        )
        .unwrap();
        fs::write(
            dir.join("etc/config/firewall"),
            "config defaults\n\toption flow_offloading '1'\n\toption flow_offloading_hw '1'\n",
        )
        .unwrap();
        for (p, carrier, speed) in [("wan", "1", "2500"), ("lan3", "1", "2500"), ("lan1", "1", "1000"), ("lan2", "0", "-1")] {
            fs::write(dir.join(format!("sys/class/net/{p}/carrier")), format!("{carrier}\n")).unwrap();
            fs::write(dir.join(format!("sys/class/net/{p}/speed")), format!("{speed}\n")).unwrap();
            fs::write(dir.join(format!("sys/class/net/{p}/duplex")), "full\n").unwrap();
        }

        let snap = TruthSnapshot::collect(Some(&dir), 1, 5000, 1024);
        let b = &snap.board;
        assert_eq!(b.board_id, "zenwifi-bt8");
        assert_eq!(b.compatible, "asus,zenwifi-bt8");
        assert_eq!(b.soc_family, "mtk_filogic");
        assert_eq!(b.target, "mediatek/filogic");
        assert!(!b.has_pon);
        assert!(!b.has_fttr);
        assert!(b.has_wifi);
        assert!(b.wifi_mlo_supported);
        assert_eq!(b.wifi_driver, "mt7996e");
        assert_eq!(b.npu_backend, "mtk_wed");
        assert_eq!(b.crypto_backend, "armv8_ce");
        assert_eq!(b.cpu_cores, 3);
        assert_eq!(b.cpu_opp_max_mhz, 1800);
        assert_eq!(b.flash_topology, FlashTopology::SingleUbiNoRescue);
        assert_eq!(b.compat_version, "1.0");
        assert!(!b.nand_read_only_guard);
        assert!(!b.is_zx279133());
        assert!(b.is_mtk_wed());

        let ifnames: Vec<&str> = b.ports.iter().map(|p| p.id.as_str()).collect();
        assert_eq!(ifnames, vec!["wan", "lan3", "lan1", "lan2"]);
        let sysfs_ports = crate::live_hw::collect_sysfs_ports(Some(&dir), b);
        assert_eq!(sysfs_ports.len(), 4);
        assert_eq!(sysfs_ports[0].name, "wan");
        assert_eq!(sysfs_ports[0].cap, "2.5G");
        assert_eq!(sysfs_ports[0].speed, 2500);
        assert_eq!(sysfs_ports[1].name, "lan3");
        assert_eq!(sysfs_ports[1].cap, "2.5G");

        assert!(snap.mtk_wed.ppe_present);
        assert_eq!(snap.mtk_wed.ppe_bind_entries, 2);
        assert!(snap.mtk_wed.wed_present);
        assert!(snap.mtk_wed.wed_enabled);
        assert_eq!(snap.mtk_wed.wed_tx_packets, 12345);
        assert_eq!(snap.offload_receipt.health, HealthStatus::Healthy);
        assert_eq!(snap.offload_receipt.hw_programmed, HwProgrammed::True);

        let js = snap.to_json(0, snap.sampled_at_ms);
        assert!(js.contains(r#""npu_backend":"mtk_wed""#), "{js}");
        assert!(js.contains(r#""crypto_backend":"armv8_ce""#), "{js}");
        assert!(js.contains(r#""has_wifi7_mlo":true"#), "{js}");
        assert!(js.contains(r#""has_pon":false"#), "{js}");
        assert!(js.contains(r#""cpu_cores":3"#), "{js}");
        assert!(js.contains(r#""ppe_bind_entries":2"#), "{js}");

        let npu_resp = crate::domains_ops::npu::get(Some(&dir), b);
        assert_eq!(npu_resp.status, 200);
        let npu_body = String::from_utf8_lossy(&npu_resp.body);
        assert!(npu_body.contains(r#""npu_backend":"mtk_wed""#));
        assert!(npu_body.contains(r#""flow_op_available":false"#));

        let pon_get = crate::domains_net::handle_wan_pon_get(Some(&dir), &dir.join("run/zwrt/tx"), b);
        assert_eq!(pon_get.status, 200);
        assert!(String::from_utf8_lossy(&pon_get.body).contains(r#""pon_hardware_present":false"#));
        let pon_post_req = crate::http::HttpRequest {
            method: "POST".to_string(),
            target: "/api/wan/pon".to_string(),
            path: "/api/wan/pon".to_string(),
            query: String::new(),
            headers: std::collections::BTreeMap::new(),
            body: br#"{"mode":"xgpon"}"#.to_vec(),
        };
        let pon_post = crate::domains_net::handle_wan_pon_set_with_sysroot(
            &pon_post_req,
            Some(&dir),
            &dir.join("run/zwrt/tx"),
            b,
            "bt8-pon",
        );
        assert_eq!(pon_post.status, 400);

        let mru_req = crate::http::HttpRequest {
            method: "POST".to_string(),
            target: "/api/wireless/radios".to_string(),
            path: "/api/wireless/radios".to_string(),
            query: String::new(),
            headers: std::collections::BTreeMap::new(),
            body: br#"{"action":"set_mru","enabled":true}"#.to_vec(),
        };
        let mru_resp = crate::domains_net::handle_wireless_state_post_with_sysroot(
            "radios",
            &mru_req,
            Some(&dir),
            &dir.join("run/zwrt/tx"),
            b,
            "bt8-mru",
        );
        assert_eq!(mru_resp.status, 400);

        let sys_resp = crate::domains_ops::handle_system_general_get(Some(&dir), b);
        assert_eq!(sys_resp.status, 200);
        let sys_body = String::from_utf8_lossy(&sys_resp.body);
        assert!(sys_body.contains(r#""cpu_opp_max_mhz":1800"#), "{sys_body}");
        assert!(sys_body.contains(r#""cpu_cores":3"#), "{sys_body}");

        fs::write(
            dir.join("proc/device-tree/compatible"),
            b"asus,zenwifi-bt8-ubootmod\0mediatek,mt7988a\0",
        )
        .unwrap();
        fs::write(
            dir.join("proc/mtd"),
            "dev:    size   erasesize  name\n\
             mtd0: 00200000 00020000 \"bl2\"\n\
             mtd1: 07e00000 00020000 \"UBI_DEV\"\n",
        )
        .unwrap();
        let ubm = BoardCapabilities::detect(Some(&dir));
        assert_eq!(ubm.board_id, "zenwifi-bt8-ubootmod");
        assert_eq!(ubm.flash_topology, FlashTopology::FitSysupgrade);
        assert_eq!(ubm.compat_version, "1.0");
        assert_eq!(ubm.cpu_cores, 3);
        assert_eq!(ubm.cpu_opp_max_mhz, 1800);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn gl_mt3600be_capabilities_mt7987a_dual_2p5g_ports_and_mtk_wed() {
        let dir = std::env::temp_dir().join(format!("fa4_snap_mt3600be_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        for sub in [
            "proc/device-tree",
            "proc/net",
            "sys/devices/system/cpu/cpu0",
            "sys/devices/system/cpu/cpu1",
            "sys/devices/system/cpu/cpu2",
            "sys/devices/system/cpu/cpu3",
            "sys/class/net/eth0/statistics",
            "sys/class/net/eth1/statistics",
            "sys/kernel/debug/ppe0",
            "sys/kernel/debug/wed0",
            "sys/module/mt7996e/parameters",
            "etc/config",
        ] {
            fs::create_dir_all(dir.join(sub)).unwrap();
        }
        fs::write(
            dir.join("proc/device-tree/compatible"),
            b"glinet,gl-mt3600be\0mediatek,mt7987a\0mediatek,mt7987\0",
        )
        .unwrap();
        fs::write(
            dir.join("proc/mtd"),
            "dev:    size   erasesize  name\n\
             mtd0: 00100000 00020000 \"BL2\"\n\
             mtd6: 1d800000 00020000 \"ubi\"\n",
        )
        .unwrap();
        fs::write(
            dir.join("proc/meminfo"),
            "MemTotal:         503808 kB\nMemAvailable:     360000 kB\n",
        )
        .unwrap();
        fs::write(
            dir.join("proc/crypto"),
            "name         : rfc4106(gcm(aes))\n\
             driver       : rfc4106-gcm-aes-ce\n\
             selftest     : passed\n\n\
             name         : gcm(aes)\n\
             driver       : safexcel-gcm-aes\n\
             selftest     : passed\n",
        )
        .unwrap();
        for p in ["eth0", "eth1"] {
            fs::write(dir.join(format!("sys/class/net/{p}/carrier")), "1\n").unwrap();
            fs::write(dir.join(format!("sys/class/net/{p}/speed")), "2500\n").unwrap();
            fs::write(dir.join(format!("sys/class/net/{p}/duplex")), "full\n").unwrap();
        }
        fs::write(
            dir.join("sys/kernel/debug/ppe0/bind"),
            "00001 BND IPv4 5T orig=192.168.1.20:40000->9.9.9.9:443\n",
        )
        .unwrap();
        fs::write(
            dir.join("sys/module/mt7996e/parameters/wed_enable"),
            "1\n",
        )
        .unwrap();
        fs::write(
            dir.join("proc/net/nf_conntrack"),
            "ipv4 2 tcp 6 59 ESTABLISHED src=192.168.1.20 dst=9.9.9.9 sport=40000 dport=443 [HW_OFFLOAD]\n",
        )
        .unwrap();

        let snap = TruthSnapshot::collect(Some(&dir), 1, 5000, 1024);
        let b = &snap.board;
        assert_eq!(b.board_id, "gl-mt3600be");
        assert_eq!(b.compatible, "glinet,gl-mt3600be");
        assert_eq!(b.soc_family, "mtk_filogic");
        assert_eq!(b.target, "mediatek/filogic");
        assert!(!b.has_pon);
        assert!(!b.has_fttr);
        assert!(b.has_wifi);
        assert!(b.wifi_mlo_supported);
        assert_eq!(b.wifi_driver, "mt7996e");
        assert_eq!(b.npu_backend, "mtk_wed");
        assert_eq!(b.crypto_backend, "armv8_ce");
        assert_eq!(b.cpu_cores, 4);
        assert_eq!(b.cpu_opp_max_mhz, 2000);
        assert_eq!(b.flash_topology, FlashTopology::SingleUbiNoRescue);
        assert_eq!(b.compat_version, "1.0");
        assert!(!b.nand_read_only_guard);

        let ifnames: Vec<&str> = b.ports.iter().map(|p| p.id.as_str()).collect();
        assert_eq!(ifnames, vec!["eth0", "eth1"]);
        let sysfs_ports = crate::live_hw::collect_sysfs_ports(Some(&dir), b);
        assert_eq!(sysfs_ports.len(), 2);
        assert_eq!(sysfs_ports[0].name, "eth0");
        assert_eq!(sysfs_ports[0].cap, "2.5G");
        assert_eq!(sysfs_ports[0].speed, 2500);
        assert_eq!(sysfs_ports[1].name, "eth1");
        assert_eq!(sysfs_ports[1].cap, "2.5G");
        assert_eq!(sysfs_ports[1].speed, 2500);

        assert_eq!(snap.offload_receipt.health, HealthStatus::Healthy);
        assert_eq!(snap.offload_receipt.hw_programmed, HwProgrammed::True);

        let sys_resp = crate::domains_ops::handle_system_general_get(Some(&dir), b);
        assert_eq!(sys_resp.status, 200);
        let sys_body = String::from_utf8_lossy(&sys_resp.body);
        assert!(sys_body.contains(r#""cpu_opp_max_mhz":2000"#), "{sys_body}");
        assert!(sys_body.contains(r#""cpu_cores":4"#), "{sys_body}");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn nanopi_r6s_r6c_r5s_capabilities_dynamic_ports_usb_wifi_software_flowtable_and_handlers() {
        let dir = std::env::temp_dir().join(format!(
            "fa4_snap_nanopi_r6s_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let tx_dir = dir.join("tx");
        fs::create_dir_all(&tx_dir).unwrap();

        fs::create_dir_all(dir.join("proc/device-tree")).unwrap();
        fs::create_dir_all(dir.join("proc/net")).unwrap();
        fs::create_dir_all(dir.join("etc/config")).unwrap();
        fs::create_dir_all(dir.join("sys/block/mmcblk1")).unwrap();
        fs::write(
            dir.join("proc/device-tree/compatible"),
            b"friendlyarm,nanopi-r6s\0rockchip,rk3588s\0",
        )
        .unwrap();
        fs::write(
            dir.join("proc/cmdline"),
            "console=ttyS2,1500000 root=/dev/mmcblk1p2 rootwait\n",
        )
        .unwrap();
        fs::write(
            dir.join("proc/meminfo"),
            "MemTotal:        8192000 kB\nMemAvailable:    7200000 kB\n",
        )
        .unwrap();
        fs::write(
            dir.join("proc/crypto"),
            "name         : gcm(aes)\n\
             driver       : gcm-aes-ce\n\
             selftest     : passed\n\n\
             name         : sha256\n\
             driver       : sha256-ce\n\
             selftest     : passed\n",
        )
        .unwrap();
        for core in 0..8u32 {
            fs::create_dir_all(dir.join(format!("sys/devices/system/cpu/cpu{core}/cpufreq")))
                .unwrap();
        }
        fs::create_dir_all(dir.join("sys/devices/system/cpu/cpufreq/policy0")).unwrap();
        fs::create_dir_all(dir.join("sys/devices/system/cpu/cpufreq/policy4")).unwrap();
        fs::write(
            dir.join("sys/devices/system/cpu/cpufreq/policy0/cpuinfo_max_freq"),
            "1800000\n",
        )
        .unwrap();
        fs::write(
            dir.join("sys/devices/system/cpu/cpufreq/policy4/cpuinfo_max_freq"),
            "2400000\n",
        )
        .unwrap();
        fs::write(
            dir.join("sys/devices/system/cpu/cpu0/cpufreq/scaling_governor"),
            "schedutil\n",
        )
        .unwrap();
        fs::write(
            dir.join("sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq"),
            "1800000\n",
        )
        .unwrap();
        fs::create_dir_all(dir.join("sys/class/thermal/thermal_zone0")).unwrap();
        fs::write(
            dir.join("sys/class/thermal/thermal_zone0/type"),
            "soc-thermal\n",
        )
        .unwrap();
        fs::write(
            dir.join("sys/class/thermal/thermal_zone0/temp"),
            "43200\n",
        )
        .unwrap();
        for (iface, spd) in [("eth0", "1000"), ("eth1", "2500"), ("eth2", "2500"), ("eth3", "2500")]
        {
            let p = dir.join(format!("sys/class/net/{iface}"));
            fs::create_dir_all(&p).unwrap();
            fs::write(p.join("type"), "1\n").unwrap();
            fs::write(p.join("carrier"), "1\n").unwrap();
            fs::write(p.join("speed"), format!("{spd}\n")).unwrap();
            fs::write(p.join("duplex"), "full\n").unwrap();
        }
        fs::write(
            dir.join("proc/net/nf_conntrack"),
            "ipv4 2 tcp 6 300 ESTABLISHED src=192.168.1.50 dst=1.1.1.1 sport=40000 dport=443 [OFFLOAD]\n\
             ipv4 2 tcp 6 300 ESTABLISHED src=192.168.1.51 dst=8.8.8.8 sport=40001 dport=443\n",
        )
        .unwrap();
        fs::write(
            dir.join("etc/config/system"),
            "config system\n\toption hostname 'FerroOS-R6S'\n",
        )
        .unwrap();
        fs::write(
            dir.join("etc/config/firewall"),
            "config defaults\n\toption flow_offloading '1'\n\toption flow_offloading_hw '0'\n",
        )
        .unwrap();

        let caps = BoardCapabilities::detect(Some(&dir));
        assert_eq!(caps.board_id, "nanopi-r6s");
        assert_eq!(caps.compatible, "friendlyarm,nanopi-r6s");
        assert_eq!(caps.soc_family, "rk3588s");
        assert_eq!(caps.target, "rockchip/armv8");
        assert!(caps.is_rockchip());
        assert!(!caps.is_zx279133());
        assert!(!caps.has_pon);
        assert!(!caps.has_fttr);
        assert!(!caps.has_wifi);
        assert!(!caps.wifi_mlo_supported);
        assert_eq!(caps.wifi_driver, "none");
        assert_eq!(caps.npu_backend, "software_flowtable");
        assert_eq!(caps.crypto_backend, "armv8_ce");
        assert_eq!(caps.cpu_cores, 8);
        assert_eq!(caps.cpu_opp_max_mhz, 2400);
        assert_eq!(caps.flash_topology, FlashTopology::BlockImageSdEmmc);
        assert_eq!(caps.compat_version, "1.0");
        assert_eq!(caps.hw_rate_slots_max, 0);
        assert!(!caps.nand_read_only_guard);
        assert_eq!(
            caps.ports.iter().map(|p| p.id.as_str()).collect::<Vec<_>>(),
            vec!["eth1", "eth2", "eth0", "eth3"]
        );

        let snap = TruthSnapshot::collect(Some(&dir), 1, 5000, 1024);
        assert_eq!(snap.conntrack.total, 2);
        assert_eq!(snap.conntrack.sw_offload, 1);
        assert_eq!(snap.conntrack.hw_offload, 0);
        assert_eq!(snap.offload_receipt.health, HealthStatus::Healthy);
        assert_eq!(snap.offload_receipt.hw_programmed, HwProgrammed::NotApplicable);
        assert!(snap.offload_receipt.summary.contains("nf_flowtable"));
        let js = snap.to_json(0, snap.sampled_at_ms);
        assert!(js.contains("\"soc_family\":\"rk3588s\""));
        assert!(js.contains("\"npu_backend\":\"software_flowtable\""));
        assert!(js.contains("\"crypto_backend\":\"armv8_ce\""));
        assert!(js.contains("\"cpu_cores\":8"));
        assert!(js.contains("\"flash_topology\":\"block_image_sd_emmc\""));

        let post_req = |path: &str, body: &[u8]| crate::http::HttpRequest {
            method: "POST".to_string(),
            target: path.to_string(),
            path: path.to_string(),
            query: String::new(),
            headers: std::collections::BTreeMap::new(),
            body: body.to_vec(),
        };
        let body_str = |resp: &crate::http::HttpResponse| -> String {
            String::from_utf8_lossy(&resp.body).into_owned()
        };

        let r_gen = crate::domains_ops::handle_system_general_get(Some(&dir), &caps);
        assert_eq!(r_gen.status, 200);
        let r_gen_body = body_str(&r_gen);
        assert!(r_gen_body.contains("\"cpu_opp_max_mhz\":2400"));
        assert!(r_gen_body.contains("\"cpu_cores\":8"));
        assert!(r_gen_body.contains("\"soc_temp_millic\":43200"));

        let req_cpufreq_ok = post_req(
            "/api/system/general",
            br#"{"action":"set_cpufreq","governor":"schedutil","min_freq_khz":408000,"max_freq_khz":2400000}"#,
        );
        let r_cf_ok = crate::domains_ops::handle_system_general_post(
            &req_cpufreq_ok,
            &tx_dir,
            &caps,
            "req-cf-ok",
        );
        assert_eq!(r_cf_ok.status, 200, "{}", body_str(&r_cf_ok));

        let req_cpufreq_over = post_req(
            "/api/system/general",
            br#"{"action":"set_cpufreq","governor":"schedutil","min_freq_khz":408000,"max_freq_khz":2500000}"#,
        );
        let r_cf_over = crate::domains_ops::handle_system_general_post(
            &req_cpufreq_over,
            &tx_dir,
            &caps,
            "req-cf-over",
        );
        assert_eq!(r_cf_over.status, 400);

        for resp in [
            crate::domains_net::handle_wireless_radios_get(Some(&dir), &caps),
            crate::domains_net::handle_wireless_ssids_get(Some(&dir), &caps),
            crate::domains_net::handle_wireless_roaming_get(Some(&dir), &caps),
            crate::domains_net::handle_wireless_spectrum(Some(&dir), &caps),
        ] {
            assert_eq!(resp.status, 200);
            let txt = body_str(&resp);
            assert!(txt.contains("\"has_wifi\":false"), "{txt}");
        }
        let req_wifi_post = post_req("/api/wireless/radios", br#"{"action":"save"}"#);
        let r_wifi_post = crate::domains_net::handle_wireless_state_post(
            "radios",
            &req_wifi_post,
            &tx_dir,
            &caps,
            "req-wifi",
        );
        assert_eq!(r_wifi_post.status, 409);
        assert!(body_str(&r_wifi_post).contains("BOARD_CAPABILITY_UNSUPPORTED"));

        let r_pon_get = crate::domains_net::handle_wan_pon_get(Some(&dir), &tx_dir, &caps);
        assert_eq!(r_pon_get.status, 200);
        assert!(body_str(&r_pon_get).contains("NOT_PRESENT"));
        let req_pon_post = post_req("/api/wan/pon", br#"{"action":"save","mode":"xgpon"}"#);
        let r_pon_post =
            crate::domains_net::handle_wan_pon_set(&req_pon_post, &tx_dir, &caps, "req-pon");
        assert_eq!(r_pon_post.status, 400);

        let r_npu = crate::domains_ops::npu::get(Some(&dir), &caps);
        assert_eq!(r_npu.status, 200);
        let r_npu_body = body_str(&r_npu);
        assert!(r_npu_body.contains("\"npu_backend\":\"software_flowtable\""));
        assert!(r_npu_body.contains("\"flow_op_available\":false"));

        let req_flush = post_req("/api/wan/flush", br#"{"logical_wan":"wan"}"#);
        let r_flush = crate::backend::handle_wan_flush(&req_flush, Some(&dir), &caps, "req-flush");
        assert_eq!(r_flush.status, 200);
        assert!(body_str(&r_flush).contains("\"convergence\":\"not_applicable\""));

        let req_ota_ok = post_req(
            "/api/system/ota/apply",
            br#"{"board":"friendlyarm_nanopi-r6s","compat_version":"1.0","filename":"ferroos-rockchip-armv8-friendlyarm_nanopi-r6s-squashfs-sysupgrade.img.gz"}"#,
        );
        let r_ota_ok =
            crate::backend::handle_ota_apply_guard(&req_ota_ok, Some(&dir), &caps, "req-ota-ok");
        assert_eq!(r_ota_ok.status, 202, "{}", body_str(&r_ota_ok));
        assert!(body_str(&r_ota_ok).contains("\"flash_topology\":\"block_image_sd_emmc\""));

        let req_ota_bad = post_req(
            "/api/system/ota/apply",
            br#"{"board":"friendlyarm_nanopi-r6s","compat_version":"1.0","filename":"ferroos-g100s-17n3-squashfs-sysupgrade.bin"}"#,
        );
        let r_ota_bad =
            crate::backend::handle_ota_apply_guard(&req_ota_bad, Some(&dir), &caps, "req-ota-bad");
        assert_eq!(r_ota_bad.status, 409);

        fs::create_dir_all(dir.join("sys/class/ieee80211/phy0")).unwrap();
        let caps_usb_wifi = BoardCapabilities::detect(Some(&dir));
        assert!(caps_usb_wifi.has_wifi);
        assert_eq!(caps_usb_wifi.wifi_driver, "usb_wifi");
        assert!(!caps_usb_wifi.wifi_mlo_supported);
        fs::remove_dir_all(dir.join("sys/class/ieee80211")).unwrap();

        fs::write(
            dir.join("proc/device-tree/compatible"),
            b"friendlyarm,nanopi-r6c\0rockchip,rk3588s\0",
        )
        .unwrap();
        fs::remove_dir_all(dir.join("sys/class/net/eth2")).unwrap();
        fs::remove_dir_all(dir.join("sys/class/net/eth3")).unwrap();
        let caps_r6c = BoardCapabilities::detect(Some(&dir));
        assert_eq!(caps_r6c.board_id, "nanopi-r6c");
        assert_eq!(caps_r6c.soc_family, "rk3588s");
        assert_eq!(caps_r6c.cpu_cores, 8);
        assert_eq!(
            caps_r6c
                .ports
                .iter()
                .map(|p| (p.id.as_str(), p.max_mbps))
                .collect::<Vec<_>>(),
            vec![("eth0", 1000), ("eth1", 2500)]
        );

        let dir_r5s = std::env::temp_dir().join(format!(
            "fa4_snap_nanopi_r5s_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir_r5s);
        fs::create_dir_all(dir_r5s.join("proc/device-tree")).unwrap();
        fs::write(
            dir_r5s.join("proc/device-tree/compatible"),
            b"friendlyarm,nanopi-r5s\0rockchip,rk3568\0",
        )
        .unwrap();
        for core in 0..4u32 {
            fs::create_dir_all(dir_r5s.join(format!("sys/devices/system/cpu/cpu{core}"))).unwrap();
        }
        fs::create_dir_all(dir_r5s.join("sys/devices/system/cpu/cpufreq/policy0")).unwrap();
        fs::write(
            dir_r5s.join("sys/devices/system/cpu/cpufreq/policy0/cpuinfo_max_freq"),
            "1992000\n",
        )
        .unwrap();
        let caps_r5s = BoardCapabilities::detect(Some(&dir_r5s));
        assert_eq!(caps_r5s.board_id, "nanopi-r5s");
        assert_eq!(caps_r5s.soc_family, "rk3568");
        assert_eq!(caps_r5s.cpu_cores, 4);
        assert_eq!(caps_r5s.cpu_opp_max_mhz, 1992);
        assert!(!caps_r5s.has_pon);
        assert!(!caps_r5s.has_fttr);
        assert!(!caps_r5s.has_wifi);
        assert_eq!(caps_r5s.npu_backend, "software_flowtable");
        assert_eq!(caps_r5s.crypto_backend, "armv8_ce");
        assert_eq!(
            caps_r5s
                .ports
                .iter()
                .map(|p| (p.id.as_str(), p.max_mbps))
                .collect::<Vec<_>>(),
            vec![("eth0", 1000), ("eth1", 2500), ("eth2", 2500)]
        );

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&dir_r5s);
    }
}
